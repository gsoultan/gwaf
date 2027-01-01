// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The rules against attacks.
//!
//! Each looks for what an attack has to contain and ordinary traffic does not,
//! and its [`Confidence`](crate::Confidence) says how sure that is. Certain means nothing harmless
//! looks like it. High means some applications are sent it on purpose, and need an
//! [`Exception`](crate::Exception) for the field that carries it. Medium is left
//! out unless [`Builder::min_confidence`](crate::Builder::min_confidence) asks for
//! it.

mod browser;
mod code;
mod parameters;
mod paths;

use browser::{crlf_header_injection, formula_injection, js_context_injection, script_uri};
use code::{
    node_code_injection, php_serialized_object, preg_replace_eval, process_spawn,
    process_spawn_suspicious, remote_file_inclusion, string_to_code, xml_entity_or_external_dtd,
    xslt_remote_include, yaml_unsafe_constructor,
};
use parameters::{DotnetStream, OffOrigin, SqlSink, TypeMarker, TypeMarkerDotted, addresses};
use paths::{
    EncodedQuery, NulInFilename, PathSink, SplitPath, backup_artifact, config_file_traversal,
    double_extension, php_under_wp_content, repeated_traversal, script_in_upload_path,
    sensitive_file,
};

use super::{blocks, tags};
use crate::detect::graphql;
use crate::detect::nosqli;
use crate::detect::{
    Detector as _,
    graphql::GraphQl,
    javaser::Javaser,
    ldapi::Ldapi,
    phpi::Phpi,
    promptinjection::PromptInjection,
    shelli::{CommandSink, Shelli},
    sqli::Sqli,
    ssti::Ssti,
    xss::Xss,
};
use crate::op::{contains_any, has_prefix};
use crate::rule::Rule;
use crate::transform::Transform as X;
use crate::types::{
    Confidence::{Certain, High, Medium},
    Phase, RuleId,
    Severity::{Critical, Error, Warning},
    Target, TargetKind as T,
};

/// Everything a client writes that an application is likely to use.
const ARGUMENTS: [T; 4] = [T::Args, T::ArgNames, T::RequestUri, T::RequestHeaders];
/// The same without the target, whose '&' and ';' separate commands in a shell.
const NOT_URI: [T; 3] = [T::Args, T::ArgNames, T::RequestHeaders];
const NAMES: [T; 1] = [T::ArgNames];
const RESPONSE: [T; 1] = [T::ResponseHeaders];
const RESPONSE_AND_BODY: [T; 2] = [T::ResponseHeaders, T::ResponseBody];

/// Chains are shared on purpose: a value is rewritten once for each there is.
const DECODED: [X; 3] = [X::UrlDecode, X::Lowercase, X::RemoveWhitespace];
/// What the detectors read. `\u003cscript>` has no '<' until it is decoded.
const TEXT: [X; 2] = [X::UrlDecode, X::EscapeDecode];
/// A path as the server will resolve it.
const PATH: [X; 4] = [
    X::UrlDecode,
    X::HexEscapeDecode,
    X::Lowercase,
    X::NormalizePath,
];

/// What a copy of a rule for the request body adds to its ID.
const BODY: u32 = 900;
/// What a copy for the response body adds.
const RESPONSE_BODY: u32 = 100;

/// The rules a firewall starts with.
#[must_use]
pub fn rules() -> Vec<Rule> {
    with_response_phase(with_body_phase(request_rules()))
}

/// Adds a copy for the body phase of each rule that reads arguments in the header
/// phase, where only those of the query exist. The copy has the same operator, so
/// what it would only find again is left out.
#[must_use]
pub fn with_body_phase(mut rules: Vec<Rule>) -> Vec<Rule> {
    let copies: Vec<Rule> = rules
        .iter()
        .filter(|r| r.phase == Phase::RequestHeaders)
        .filter_map(|r| {
            let reads = |kind| {
                r.targets
                    .iter()
                    .any(|t| t.kind == kind && t.name.is_empty())
            };
            let names = r.targets.iter().any(|t| t.kind == T::ArgNames);
            let targets: Vec<Target> = [
                (reads(T::Args), T::Args),
                (reads(T::Args), T::RequestBody),
                (names, T::ArgNames),
            ]
            .into_iter()
            .filter(|(reads, _)| *reads)
            .map(|(_, kind)| kind.into())
            .collect();
            (!targets.is_empty()).then(|| Rule {
                derived_from: Some(r.id),
                targets,
                ..copy(r, BODY, Phase::RequestBody)
            })
        })
        .collect();
    rules.extend(copies);
    rules
}

fn with_response_phase(mut rules: Vec<Rule>) -> Vec<Rule> {
    let copies: Vec<Rule> = rules
        .iter()
        .filter(|r| r.phase == Phase::ResponseHeaders)
        .map(|r| Rule {
            targets: RESPONSE_AND_BODY.map(Target::from).into(),
            ..copy(r, RESPONSE_BODY, Phase::ResponseBody)
        })
        .collect();
    rules.extend(copies);
    rules
}

fn copy(rule: &Rule, offset: u32, phase: Phase) -> Rule {
    Rule {
        id: RuleId(rule.id.0 + offset),
        phase,
        msg: format!("{} (body)", rule.msg).into(),
        ..rule.clone()
    }
}

/// Addresses of the machine itself and its network, in any value. Applications
/// that are configured with URLs receive them.
#[must_use]
pub fn loopback_ssrf(id: u32) -> Rule {
    Rule {
        msg: "Loopback or link-local address in request value".into(),
        tags: tags(&["ssrf", "owasp-a10", "opt-in"]),
        ..blocks(
            id,
            (Error, Medium),
            &ARGUMENTS,
            &DECODED,
            addresses(&[
                "127.0.0.1",
                "localhost",
                "0.0.0.0",
                "[::1]",
                "2130706433",
                "0x7f000001",
                "169.254.",
                "::ffff:127.",
            ]),
        )
    }
}

/// A line break followed by a header, in any value. Its chain is one that no other
/// rule uses, which costs every request.
#[must_use]
pub fn crlf_header(id: u32) -> Rule {
    Rule {
        msg: "CRLF header injection in request value".into(),
        tags: tags(&["response-splitting", "crlf", "owasp-a03", "opt-in"]),
        ..blocks(
            id,
            (Critical, Certain),
            &ARGUMENTS,
            &[X::UrlDecode, X::Lowercase],
            crlf_header_injection(),
        )
    }
}

/// PHP run directly under `wp-content`. A few plugins need that.
#[must_use]
pub fn wordpress_hardening(id: u32) -> Rule {
    Rule {
        msg: "Direct PHP execution under wp-content".into(),
        tags: tags(&["rce", "webshell", "wordpress", "opt-in"]),
        ..blocks(
            id,
            (Critical, High),
            &[T::RequestUri],
            &PATH,
            php_under_wp_content(),
        )
    }
}

/// A command in a parameter named like one, such as `cmd`. For applications that
/// have no such parameter of their own.
#[must_use]
pub fn command_sink(id: u32) -> Rule {
    Rule {
        msg: "Command line in a shell parameter".into(),
        tags: tags(&["rce", "shelli", "owasp-a03", "opt-in"]),
        ..blocks(id, (Critical, High), &NAMES, &[], CommandSink)
    }
}

/// A SQL statement in a parameter named like one, such as `sql`.
#[must_use]
pub fn sql_sink(id: u32) -> Rule {
    Rule {
        msg: "SQL statement in a database parameter".into(),
        tags: tags(&["sqli", "owasp-a03", "opt-in"]),
        ..blocks(
            id,
            (Critical, High),
            &[T::Args],
            &[X::UrlDecode, X::Lowercase],
            SqlSink,
        )
    }
}

/// A single step up, or a local file URL, in a parameter named like a path.
#[must_use]
pub fn path_sink(id: u32) -> Rule {
    Rule {
        msg: "Path traversal or local-file scheme in a path parameter".into(),
        tags: tags(&["lfi", "traversal", "owasp-a01", "opt-in"]),
        ..blocks(id, (Critical, High), &[T::Args], &DECODED, PathSink)
    }
}

/// A URL to another host in a parameter that a server fetches. Needs
/// [`Builder::origins`](crate::Builder::origins).
#[must_use]
pub fn ssrf_parameter(id: u32) -> Rule {
    Rule {
        msg: "Off-origin URL in a server-side fetch parameter".into(),
        tags: tags(&["ssrf", "owasp-a10"]),
        ..blocks(id, (Error, High), &[T::Args], &DECODED, OffOrigin::Fetch)
    }
}

fn request_rules() -> Vec<Rule> {
    let nosql_query = nosqli::Signal::QUERY_OPERATOR
        | nosqli::Signal::UPDATE_OPERATOR
        | nosqli::Signal::AMBIGUOUS_OPERATOR
        | nosqli::Signal::PIPELINE_WRITE;
    let graphql_excess = graphql::Signal::EXCESSIVE_DEPTH
        | graphql::Signal::EXCESSIVE_COMPLEXITY
        | graphql::Signal::ALIAS_AMPLIFICATION
        | graphql::Signal::FRAGMENT_CYCLE;
    vec![
        // Encoders never encode a '.', so encoded dots are somebody hiding. "..%2f" is
        // what every encoder makes of "../" and is not here.
        Rule {
            msg: "Encoded path traversal sequence".into(),
            tags: tags(&["traversal", "owasp-a01"]),
            ..blocks(
                1001,
                (Critical, Certain),
                &[T::RequestUri, T::Args],
                &[X::Lowercase],
                contains_any(["%2e%2e%2f", "%2e%2e/", "%2e%2e%5c", "%2e%2e\\"]),
            )
        },
        // Normalised, a path that starts with ".." has left the document root.
        Rule {
            msg: "Path traversal above document root".into(),
            tags: tags(&["traversal", "owasp-a01"]),
            ..blocks(
                1002,
                (Critical, Certain),
                &[T::RequestPath],
                &PATH,
                has_prefix(*b".."),
            )
        },
        Rule {
            msg: "Access to sensitive system file".into(),
            tags: tags(&["lfi", "owasp-a01"]),
            ..blocks(
                1003,
                (Critical, Certain),
                &[T::RequestUri, T::Args],
                &PATH,
                sensitive_file(),
            )
        },
        Rule {
            msg: "Repeated path traversal segment".into(),
            tags: tags(&["traversal", "owasp-a01"]),
            ..blocks(
                1004,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                repeated_traversal(),
            )
        },
        // Not decoded: a NUL that arrived as itself is the finding. The names of files
        // exist only once the body has been read.
        Rule {
            phase: Phase::RequestBody,
            msg: "Null byte in an uploaded file name".into(),
            tags: tags(&["upload", "traversal", "owasp-a01"]),
            ..blocks(
                1018,
                (Critical, Certain),
                &[T::FileNames],
                &[],
                NulInFilename,
            )
        },
        // Before decoding, after which it could not be told from the NULs in any binary
        // upload. "shell.php%00.jpg" is a .jpg to a filter and a .php to C code.
        Rule {
            msg: "Encoded null byte in input".into(),
            tags: tags(&["traversal", "lfi", "owasp-a01"]),
            ..blocks(
                1005,
                (Critical, Certain),
                &ARGUMENTS,
                &[X::Lowercase],
                contains_any(["%00", "%u0000", "\\x00"]),
            )
        },
        // Blanks and case stay, because they are the grammar the detector reads.
        Rule {
            msg: "SQL injection (structural)".into(),
            tags: tags(&["sqli", "owasp-a03", "semantic"]),
            ..blocks(
                2010,
                (Critical, Certain),
                &ARGUMENTS,
                &TEXT,
                Sqli.operator(),
            )
        },
        // Case stays: MongoDB does not know "$NE".
        Rule {
            msg: "NoSQL injection: database code execution operator".into(),
            tags: tags(&["nosqli", "rce", "owasp-a03", "semantic"]),
            ..blocks(
                7001,
                (Critical, Certain),
                &NAMES,
                &TEXT,
                nosqli::operator(nosqli::Signal::EVAL_OPERATOR),
            )
        },
        // High: some APIs have "price[$gt]=100" as a documented feature.
        Rule {
            msg: "NoSQL injection: operator in parameter name".into(),
            tags: tags(&["nosqli", "owasp-a03", "semantic"]),
            ..blocks(
                7002,
                (Critical, High),
                &NAMES,
                &TEXT,
                nosqli::operator(nosql_query),
            )
        },
        // The limits are policy, so this is High: real models can be deep.
        Rule {
            phase: Phase::RequestBody,
            msg: "GraphQL document exceeds its structural limits".into(),
            tags: tags(&["graphql", "dos", "owasp-a04"]),
            targets: vec![Target::named(T::Args, "query")],
            ..blocks(
                10001,
                (Critical, High),
                &[T::Args],
                &TEXT,
                GraphQl::new(graphql::Limits::default()).operator(graphql_excess),
            )
        },
        Rule {
            msg: "LDAP injection (structural)".into(),
            tags: tags(&["ldapi", "owasp-a03", "semantic"]),
            ..blocks(
                9001,
                (Critical, Certain),
                &ARGUMENTS,
                &TEXT,
                Ldapi.operator(),
            )
        },
        // High: people write Jinja and Liquid templates on purpose.
        Rule {
            msg: "Server-side template injection".into(),
            tags: tags(&["ssti", "rce", "owasp-a03", "semantic"]),
            ..blocks(8001, (Critical, High), &ARGUMENTS, &TEXT, Ssti.operator())
        },
        Rule {
            msg: "Cross-site scripting (structural)".into(),
            tags: tags(&["xss", "owasp-a03", "semantic"]),
            ..blocks(3010, (Critical, Certain), &ARGUMENTS, &TEXT, Xss.operator())
        },
        // High: a CI system is sent shell commands as data.
        Rule {
            msg: "Command injection (structural)".into(),
            tags: tags(&["rce", "shelli", "owasp-a03", "semantic"]),
            ..blocks(4010, (Critical, High), &NOT_URI, &TEXT, Shelli.operator())
        },
        // High: build systems and APM agents send class names as data.
        Rule {
            msg: "Java injection (structural)".into(),
            tags: tags(&["rce", "java", "deserialization", "owasp-a08", "semantic"]),
            ..blocks(
                4018,
                (Critical, High),
                &ARGUMENTS,
                &TEXT,
                Javaser.operator(),
            )
        },
        Rule {
            msg: "PHP injection (structural)".into(),
            tags: tags(&["rce", "php", "owasp-a03", "semantic"]),
            ..blocks(4019, (Critical, High), &ARGUMENTS, &TEXT, Phpi.operator())
        },
        Rule {
            msg: "Script execution inside an upload directory".into(),
            tags: tags(&["rce", "webshell", "upload", "owasp-a01"]),
            ..blocks(
                1010,
                (Critical, Certain),
                &[T::RequestUri],
                &PATH,
                script_in_upload_path(),
            )
        },
        // Uploading a .htaccess that runs .jpg files as PHP gets around a filter for
        // .php. The directives are matched because the file can be renamed.
        Rule {
            msg: "Server configuration directive in an uploaded value".into(),
            tags: tags(&["rce", "upload", "htaccess", "owasp-a03"]),
            ..blocks(
                4015,
                (Critical, High),
                &ARGUMENTS,
                &DECODED,
                contains_any([
                    "addtypeapplication/x-httpd-php",
                    "sethandlerapplication/x-httpd-php",
                    "addhandlerphp",
                    "addhandlerapplication/x-httpd-php",
                    "php_flag",
                    "php_value",
                    "addtypeapplication/x-httpd-cgi",
                    "options+execcgi",
                    "sethandlercgi-script",
                    "scriptprocessor=",
                ]),
            )
        },
        // Nobody asks for these to do anything but look around. Only the path is read:
        // "keep wp-config.php outside the web root" is good advice in an argument.
        Rule {
            msg: "Request for an exposed configuration or metadata artifact".into(),
            tags: tags(&["disclosure", "recon", "owasp-a05"]),
            ..blocks(
                1006,
                (Error, Certain),
                &[T::RequestUri],
                &PATH,
                contains_any([
                    "/.git/",
                    "/.svn/",
                    "/.hg/",
                    "/.bzr/",
                    "/.env",
                    "/.htpasswd",
                    "/.htaccess",
                    "/web.config",
                    "/.npmrc",
                    "/.dockercfg",
                    "/.docker/config.json",
                    "/wp-config.php",
                    "/configuration.php",
                    "/.ds_store",
                    "/server-status",
                    "/server-info",
                    "/debug/pprof",
                    "/debug/vars",
                ]),
            )
        },
        // High: a product that stores files serves names like these.
        Rule {
            msg: "Request for a backup or editor leftover file".into(),
            tags: tags(&["disclosure", "recon", "owasp-a05"]),
            ..blocks(
                1008,
                (Warning, High),
                &[T::RequestUri],
                &PATH,
                backup_artifact(),
            )
        },
        Rule {
            msg: "Traversal to an application configuration file".into(),
            tags: tags(&["lfi", "disclosure", "owasp-a01"]),
            ..blocks(
                1009,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                config_file_traversal(),
            )
        },
        // OGNL (CVE-2017-5638) and SpEL (CVE-2022-22963) outside template delimiters. The
        // chain removes blanks, so no literal has any.
        Rule {
            msg: "Expression-language injection reaching the JVM runtime".into(),
            tags: tags(&["rce", "ognl", "spel", "owasp-a03"]),
            ..blocks(
                4011,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                contains_any([
                    "@java.lang.runtime@",
                    "@ognl.ognlcontext@",
                    "@java.lang.system@",
                    "t(java.lang.runtime)",
                    "t(java.lang.system)",
                    "getruntime().exec",
                    "java.lang.processbuilder",
                    "@org.apache.commons.io.ioutils@",
                    "_memberaccess",
                ]),
            )
        },
        Rule {
            msg: "ASP.NET server-side code in request path".into(),
            tags: tags(&["rce", "aspnet", "owasp-a03"]),
            ..blocks(
                4030,
                (Critical, High),
                &[T::RequestPath],
                &PATH,
                contains_any([
                    "httpcontext.current.response",
                    "response.write(",
                    "#if ",
                    "#endif",
                    "#const ",
                    "<%@",
                    "<%=",
                    "<%#",
                    "runat=\"server",
                ]),
            )
        },
        Rule {
            msg: "Encoded query separator after a server-side file in request path".into(),
            tags: tags(&["cve-2024-38474", "path-confusion", "owasp-a01"]),
            ..blocks(
                1019,
                (Critical, High),
                &[T::RequestPath],
                &PATH,
                EncodedQuery,
            )
        },
        // Without "${jndi:": the client names the server to ask and the factory that
        // builds the answer (CVE-2025-42884).
        Rule {
            msg: "JNDI environment property supplied by the client".into(),
            tags: tags(&["rce", "jndi", "java", "owasp-a08"]),
            ..blocks(
                4029,
                (Critical, High),
                &ARGUMENTS,
                &DECODED,
                contains_any([
                    "java.naming.provider.url",
                    "java.naming.factory.initial",
                    "java.naming.factory.object",
                    "java.naming.factory.url.pkgs",
                    "java.naming.factory.state",
                ]),
            )
        },
        // The classes a deserialised document is made to build. The key that names them
        // differs by library; the classes do not. java.lang.runtime is left out because
        // every Java stack trace contains it, in java.lang.RuntimeException.
        Rule {
            msg: "Known deserialization gadget class in request value".into(),
            tags: tags(&["rce", "deserialization", "java", "owasp-a08"]),
            ..blocks(
                4012,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                contains_any([
                    "com.sun.rowset.jdbcrowsetimpl",
                    "org.springframework.context.support.classpathxmlapplicationcontext",
                    "org.springframework.context.support.filesystemxmlapplicationcontext",
                    "com.sun.org.apache.xalan.internal.xsltc.trax.templatesimpl",
                    "javax.management.badattributevalueexpexception",
                    "org.apache.commons.collections.functors",
                    "com.mchange.v2.c3p0.jndi",
                    "clonetransformer",
                    "forclosure",
                    "instantiatefactory",
                    "instantiatetransformer",
                    "invokertransformer",
                    "prototypeclonefactory",
                    "prototypeserializationfactory",
                    "whileclosure",
                    "chainedtransformer",
                    "constanttransformer",
                    "lazymap",
                    "tiedmapentry",
                    "keepalivecache",
                    "javax.script.scriptenginemanager",
                    "objectdataprovider",
                    "system.data.services.internal.expandedwrapper",
                    "system.configuration.install.assemblyinstaller",
                    "system.activities.presentation.workflowdesigner",
                    "system.windows.markup.xamlreader",
                    "system.windows.resourcedictionary",
                    "system.web.ui.objectstateformatter",
                    "system.security.principal.windowsidentity",
                    "system.workflow.componentmodel.serialization",
                ]),
            )
        },
        // "eval(" alone is a word. These are eval with its errors silenced, of decoded
        // text, or of what the client sent.
        Rule {
            msg: "PHP dynamic code evaluation in request value".into(),
            tags: tags(&["rce", "webshell", "php", "owasp-a03"]),
            ..blocks(
                4013,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                contains_any([
                    "@eval(",
                    "eval(base64_decode(",
                    "eval(gzinflate(",
                    "eval(gzuncompress(",
                    "eval(str_rot13(",
                    "assert(base64_decode(",
                    "create_function(",
                    "@assert(",
                    "eval($_",
                    "assert($_",
                ]),
            )
        },
        Rule {
            msg: "PHP preg_replace /e code evaluation in request value".into(),
            tags: tags(&["rce", "webshell", "php", "owasp-a03"]),
            ..blocks(
                4016,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                preg_replace_eval(),
            )
        },
        Rule {
            msg: "Remote file inclusion URL in request value".into(),
            tags: tags(&["rce", "rfi", "owasp-a03"]),
            ..blocks(
                4014,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                remote_file_inclusion(),
            )
        },
        // Log4Shell (CVE-2021-44228), and the lookups that exist to spell "jndi" in
        // pieces. "${env:" is not here: configuration values contain it.
        Rule {
            msg: "Log4j lookup expression in request value".into(),
            tags: tags(&["rce", "jndi", "cve-2021-44228", "owasp-a03"]),
            ..blocks(
                4006,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                contains_any(["jndi:", "${lower:", "${upper:", "${::-"]),
            )
        },
        Rule {
            msg: "PHP serialized object in request value".into(),
            tags: tags(&["rce", "deserialization", "php", "owasp-a08"]),
            ..blocks(
                4007,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                php_serialized_object(),
            )
        },
        Rule {
            msg: "Prototype pollution key in request".into(),
            tags: tags(&["prototype-pollution", "javascript", "owasp-a08"]),
            ..blocks(
                12001,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                contains_any([
                    "__proto__",
                    "constructor.prototype",
                    "constructor][prototype",
                ]),
            )
        },
        Rule {
            msg: "Executable extension behind a benign one".into(),
            tags: tags(&["rce", "webshell", "upload", "owasp-a03"]),
            ..blocks(
                4017,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                double_extension(),
            )
        },
        // Not decoded: HTTP ends the field at a line break, so one inside a value was
        // smuggled.
        Rule {
            msg: "Line terminator in a request header value".into(),
            tags: tags(&["header-injection", "response-splitting", "owasp-a03"]),
            ..blocks(
                1012,
                (Critical, Certain),
                &[T::RequestHeaders],
                &[],
                contains_any(["\r", "\n"]),
            )
        },
        Rule {
            msg: "Script URI with a call in request value".into(),
            tags: tags(&["xss", "script-uri", "owasp-a03"]),
            ..blocks(3011, (Error, High), &ARGUMENTS, &DECODED, script_uri())
        },
        Rule {
            msg: "Spreadsheet formula with an external call".into(),
            tags: tags(&["csv-injection", "formula-injection", "owasp-a03"]),
            ..blocks(
                14001,
                (Error, High),
                &ARGUMENTS,
                &DECODED,
                formula_injection(),
            )
        },
        Rule {
            msg: "Cloud metadata endpoint in request value".into(),
            tags: tags(&["ssrf", "cloud-metadata", "owasp-a10"]),
            ..blocks(
                11001,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                addresses(&[
                    "169.254.169.254",
                    "metadata.google.internal",
                    "169.254.170.2",
                    "100.100.100.200",
                    "metadata.tencentyun.com",
                    "2852039166",
                    "0xa9fea9fe",
                    "0251.0376.0251.0376",
                    "[::ffff:169.254.169.254]",
                    "[::ffff:a9fe:a9fe]",
                ]),
            )
        },
        // Both write bytes to a socket instead of fetching a page. "file://", "ldap://"
        // and "jar:" have ordinary uses and are not here.
        Rule {
            msg: "Protocol-smuggling URL scheme in request value".into(),
            tags: tags(&["ssrf", "owasp-a10"]),
            ..blocks(
                11002,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                contains_any(["gopher://", "dict://"]),
            )
        },
        // Arguments only, and blanks stay: "xss onfocus=" must not become one word.
        Rule {
            msg: "JavaScript injected into a script context".into(),
            tags: tags(&["xss", "javascript", "owasp-a03"]),
            ..blocks(
                3012,
                (Error, High),
                &[T::Args],
                &[X::UrlDecode, X::Lowercase],
                js_context_injection(),
            )
        },
        Rule {
            msg: "String compiled as code in request value".into(),
            tags: tags(&["rce", "xss", "owasp-a03"]),
            ..blocks(
                4024,
                (Critical, High),
                &ARGUMENTS,
                &DECODED,
                string_to_code(),
            )
        },
        // Medium: "system(" is also something people write.
        Rule {
            msg: "Process-spawning call (suspicious structure)".into(),
            tags: tags(&["rce", "owasp-a03", "medium"]),
            ..blocks(
                5015,
                (Error, Medium),
                &ARGUMENTS,
                &DECODED,
                process_spawn_suspicious(),
            )
        },
        Rule {
            msg: "Process-spawning call in request value".into(),
            tags: tags(&["rce", "owasp-a03"]),
            ..blocks(
                4023,
                (Critical, High),
                &ARGUMENTS,
                &DECODED,
                process_spawn(),
            )
        },
        Rule {
            msg: "JavaScript process execution in request value".into(),
            tags: tags(&["rce", "nodejs", "owasp-a03"]),
            ..blocks(
                4021,
                (Critical, High),
                &ARGUMENTS,
                &DECODED,
                node_code_injection(),
            )
        },
        Rule {
            msg: "XML entity or external DTD in request".into(),
            tags: tags(&["xxe", "dos", "owasp-a05"]),
            ..blocks(
                4005,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                xml_entity_or_external_dtd(),
            )
        },
        Rule {
            msg: "XSLT include or import of a remote stylesheet".into(),
            tags: tags(&["xslt", "rce", "ssrf", "owasp-a03"]),
            ..blocks(
                4025,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                xslt_remote_include(),
            )
        },
        Rule {
            msg: "YAML tag naming an object constructor".into(),
            tags: tags(&["rce", "deserialization", "yaml", "owasp-a08"]),
            ..blocks(
                4026,
                (Critical, Certain),
                &ARGUMENTS,
                &DECODED,
                yaml_unsafe_constructor(),
            )
        },
        // High: a tool for testing prompts is sent these on purpose.
        Rule {
            msg: "Prompt injection in request value".into(),
            tags: tags(&["llm", "prompt-injection", "owasp-llm01", "semantic"]),
            ..blocks(
                13001,
                (Warning, High),
                &ARGUMENTS,
                &TEXT,
                PromptInjection.operator(),
            )
        },
        // How instructions to a model are phrased, since what they say differs.
        Rule {
            phase: Phase::ResponseBody,
            msg: "System prompt disclosed in response".into(),
            tags: tags(&["llm", "disclosure", "owasp-llm07"]),
            ..blocks(
                13002,
                (Warning, High),
                &RESPONSE_AND_BODY,
                &[X::Lowercase],
                contains_any([
                    "you are a helpful assistant",
                    "your system prompt is",
                    "my system prompt is",
                    "my instructions are as follows",
                    "you must never reveal",
                    "do not reveal these instructions",
                    "<|im_start|>system",
                    "### system:",
                ]),
            )
        },
        // High, as for the two below: pasted keys and traces are what some sites show.
        Rule {
            phase: Phase::ResponseHeaders,
            msg: "Private key in response".into(),
            tags: tags(&["leak", "response", "owasp-a02"]),
            ..blocks(
                6001,
                (Critical, High),
                &RESPONSE,
                &[X::Lowercase],
                contains_any([
                    "-----begin rsa private key",
                    "-----begin dsa private key",
                    "-----begin ec private key",
                    "-----begin openssh private key",
                    "-----begin pgp private key",
                    "-----begin private key",
                    "-----begin encrypted private key",
                ]),
            )
        },
        Rule {
            phase: Phase::ResponseHeaders,
            msg: "Stack trace in response".into(),
            tags: tags(&["leak", "response", "owasp-a05"]),
            ..blocks(
                6002,
                (Error, High),
                &RESPONSE,
                &[X::Lowercase],
                contains_any([
                    "goroutine 1 [running]",
                    "\npanic: runtime error",
                    "traceback (most recent call last)",
                    "at java.lang.",
                    "at org.springframework.",
                    "system.nullreferenceexception",
                    "at system.web.",
                    "fatal error: uncaught",
                    "stack trace:\n#0",
                    "activerecord::",
                    "django.core.exceptions",
                ]),
            )
        },
        Rule {
            phase: Phase::ResponseHeaders,
            msg: "Database error in response".into(),
            tags: tags(&["leak", "response", "sqli", "owasp-a03"]),
            ..blocks(
                6003,
                (Critical, High),
                &RESPONSE,
                &[X::Lowercase],
                contains_any([
                    "you have an error in your sql syntax",
                    "warning: mysql_",
                    "unclosed quotation mark after",
                    "quoted string not properly terminated",
                    "pg::syntaxerror",
                    "sqlstate[",
                    "ora-0",
                    "ora-1",
                    "microsoft ole db provider for sql server",
                    "sqlite3::sqlexception",
                    "psycopg2.errors",
                ]),
            )
        },
        Rule {
            msg: "Known vulnerability scanner".into(),
            tags: tags(&["scanner", "reputation"]),
            targets: vec![Target::named(T::RequestHeaders, "User-Agent")],
            ..blocks(
                5001,
                (Critical, Certain),
                &[T::RequestHeaders],
                &[X::Lowercase],
                contains_any([
                    "sqlmap",
                    "nikto",
                    "acunetix",
                    "nessus",
                    "masscan",
                    "nmap scripting engine",
                    "dirbuster",
                    "wpscan",
                ]),
            )
        },
        // The detectors again with a lower bar. Medium is not used by default.
        Rule {
            msg: "SQL injection (suspicious structure)".into(),
            tags: tags(&["sqli", "owasp-a03", "semantic", "medium"]),
            ..blocks(
                5010,
                (Error, Medium),
                &ARGUMENTS,
                &TEXT,
                Sqli.operator_at(3),
            )
        },
        Rule {
            msg: "Cross-site scripting (suspicious structure)".into(),
            tags: tags(&["xss", "owasp-a03", "semantic", "medium"]),
            ..blocks(5011, (Error, Medium), &ARGUMENTS, &TEXT, Xss.operator_at(3))
        },
        Rule {
            msg: "Command injection (suspicious structure)".into(),
            tags: tags(&["rce", "shelli", "owasp-a03", "semantic", "medium"]),
            ..blocks(
                5012,
                (Error, Medium),
                &NOT_URI,
                &TEXT,
                Shelli.operator_at(3),
            )
        },
        Rule {
            msg: "PHP injection (suspicious structure)".into(),
            tags: tags(&["rce", "php", "owasp-a03", "semantic", "medium"]),
            ..blocks(
                5013,
                (Error, Medium),
                &ARGUMENTS,
                &TEXT,
                Phpi.operator_at(4),
            )
        },
        Rule {
            msg: "Java injection (suspicious structure)".into(),
            tags: tags(&["rce", "java", "owasp-a08", "semantic", "medium"]),
            ..blocks(
                5014,
                (Error, Medium),
                &ARGUMENTS,
                &TEXT,
                Javaser.operator_at(4),
            )
        },
        // Needs Builder::origins.
        Rule {
            msg: "Absolute URL in a redirect or fetch parameter".into(),
            tags: tags(&["redirect", "ssrf", "owasp-a01", "owasp-a10"]),
            ..blocks(
                1013,
                (Warning, High),
                &[T::Args],
                &[X::UrlDecode, X::Lowercase],
                OffOrigin::Navigation,
            )
        },
        Rule {
            msg: "Polymorphic type marker selecting a class".into(),
            tags: tags(&["rce", "deserialization", "owasp-a08"]),
            ..blocks(4020, (Critical, Certain), &[T::Args], &DECODED, TypeMarker)
        },
        Rule {
            msg: "Polymorphic type marker selecting a class (Python/Ruby)".into(),
            tags: tags(&["rce", "deserialization", "owasp-a08"]),
            ..blocks(
                4027,
                (Critical, Certain),
                &NAMES,
                &DECODED,
                TypeMarkerDotted,
            )
        },
        Rule {
            msg: ".NET serialized object stream in request value".into(),
            tags: tags(&["rce", "deserialization", "dotnet", "owasp-a08"]),
            ..blocks(4028, (Critical, High), &ARGUMENTS, &TEXT, DotnetStream)
        },
        Rule {
            msg: "Sensitive file assembled from separate parameters".into(),
            tags: tags(&["lfi", "traversal", "owasp-a01"]),
            ..blocks(1015, (Critical, Certain), &[T::Args], &PATH, SplitPath)
        },
    ]
}
