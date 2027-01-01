// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Rules about values that an interpreter would run.

use crate::op::Func;
use crate::rulesets::test;
use crate::text::{
    contains_fold, ends_with_any, is_space, is_word, occurrences, strip_prefix_fold,
};

/// `O:8:"Gadget":`, an object for PHP's unserialize.
pub(super) fn php_serialized_object() -> Func {
    let f = |v: &[u8]| {
        (0..v.len()).any(|i| {
            let (before, here) = v.split_at_checked(i).unwrap_or_default();
            if before.last().is_some_and(|&c| is_word(c)) {
                return false;
            }
            let [b'o' | b'c', b':', rest @ ..] = here else {
                return false;
            };
            let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
            digits > 0 && matches!(rest.get(digits..), Some([b':', b'"', ..]))
        })
    };
    test(
        "php_serialized_object",
        f,
        &[";s:", ";i:", ";b:", ";d:", "{s:", "{i:", ":{s:"],
    )
}

/// PHP's `preg_replace` with the `/e` modifier, which runs the replacement. It
/// was removed in PHP 7, and the servers it still works on are the ones being
/// broken into.
pub(super) fn preg_replace_eval() -> Func {
    const CALLS: [&str; 2] = ["preg_replace('", "preg_replace(\""];
    let f = |v: &[u8]| {
        CALLS.iter().zip(*b"'\"").any(|(call, quote)| {
            occurrences(v, call.as_bytes()).any(|(_, rest)| {
                let mut quoted = rest.split(|&c| c == quote);
                quoted
                    .next()
                    .is_some_and(|p| p.len() < rest.len() && p.ends_with(b"/e"))
            })
        })
    };
    test("preg_replace_eval", f, &CALLS)
}

/// Text turned into code: a walk up to the function constructor, a timer given a
/// string, an evaluated decoder, or a function called by a name in quotes.
pub(super) fn string_to_code() -> Func {
    const ESCAPES: [&str; 7] = [
        "constructor.constructor",
        "['constructor']",
        "[\"constructor\"]",
        "globalthis[",
        "globalthis.eval",
        "self['eval']",
        "window['eval']",
    ];
    const COMPILERS: [&str; 9] = [
        "function('",
        "function(\"",
        "function(`",
        "settimeout('",
        "settimeout(\"",
        "setinterval('",
        "setinterval(\"",
        "setimmediate('",
        "execscript(",
    ];
    const DECODED: [&str; 6] = [
        "eval(atob",
        "eval(unescape",
        "eval(decodeuri",
        "eval(string.fromcharcode",
        "eval(base64",
        "eval(window.atob",
    ];
    /// Call what they are given the name of.
    const INVOKERS: [&str; 8] = [
        "call_user_func",
        "array_map(",
        "usort(",
        "array_filter(",
        "preg_replace_callback(",
        "register_shutdown_function(",
        "array_walk(",
        "forward_static_call",
    ];
    const SPAWNERS: [&str; 16] = [
        "'system'",
        "\"system\"",
        "'passthru'",
        "\"passthru\"",
        "'shell_exec'",
        "\"shell_exec\"",
        "'exec'",
        "\"exec\"",
        "'popen'",
        "\"popen\"",
        "'proc_open'",
        "\"proc_open\"",
        "'assert'",
        "\"assert\"",
        "'eval'",
        "\"eval\"",
    ];
    let f = |v: &[u8]| {
        calls_by_name(v)
            || contains_fold(v, &ESCAPES)
            || contains_fold(v, &COMPILERS)
            || contains_fold(v, &DECODED)
            || (contains_fold(v, &INVOKERS) && contains_fold(v, &SPAWNERS))
    };
    let named = NAMES
        .iter()
        .flat_map(|n| ["(", "[", "\"", "'"].map(|open| format!("{open}{n}")));
    let named: Vec<String> = named.collect();
    let mut literals: Vec<&str> = named.iter().map(String::as_str).collect();
    literals.extend(ESCAPES.iter().chain(&COMPILERS));
    literals.extend(DECODED.iter().chain(&INVOKERS));
    test("string_to_code", f, &literals)
}

const NAMES: [&str; 13] = [
    "system",
    "exec",
    "passthru",
    "shell_exec",
    "popen",
    "proc_open",
    "eval",
    "assert",
    "alert",
    "confirm",
    "prompt",
    "require",
    "include",
];

/// `('system')(`, `["eval"](` and the like: a name as a value, and then called.
fn calls_by_name(v: &[u8]) -> bool {
    v.iter().enumerate().any(|(i, &open)| {
        let close = match open {
            b'(' => b')',
            b'[' => b']',
            // Not a backtick: in Markdown, "`exec` (2)" is prose, and the chain
            // has removed the blank.
            b'"' | b'\'' => open,
            _ => return false,
        };
        let rest = v.get(i + 1..).unwrap_or_default();
        NAMES.iter().any(
            |n| matches!(strip_prefix_fold(rest, n.as_bytes()), Some([c, b'(', ..]) if *c == close),
        )
    })
}

/// A call that starts a process, under a name that means nothing else.
pub(super) fn process_spawn() -> Func {
    const CALLS: [&str; 22] = [
        "passthru(",
        "shell_exec(",
        "proc_open(",
        "pcntl_exec(",
        "popen(",
        "os.system(",
        "os.popen(",
        "os.execv",
        "commands.getoutput(",
        "getruntime().exec",
        "processbuilder(",
        ".execute()",
        "shellexecute(",
        "createprocess(",
        "posix_spawn(",
        "subprocess.run(",
        "subprocess.call(",
        "subprocess.popen(",
        "subprocess.check_output(",
        "subprocess.check_call(",
        "subprocess.getoutput(",
        "win32process.create",
    ];
    test("process_spawn", |v| contains_fold(v, &CALLS), &CALLS)
}

/// The same under a name that is also an ordinary word, which needs an argument
/// that looks like a command beside it.
pub(super) fn process_spawn_suspicious() -> Func {
    const CALLS: [&str; 3] = ["system(", "exec(", "spawn("];
    let f = |v: &[u8]| {
        CALLS
            .iter()
            .flat_map(|c| occurrences(v, c.as_bytes()))
            .any(|(_, argument)| is_quoted(argument) || is_call(argument))
    };
    test("process_spawn_suspicious", f, &CALLS)
}

fn trim_start(mut v: &[u8]) -> &[u8] {
    while let [c, rest @ ..] = v
        && is_space(*c)
    {
        v = rest;
    }
    v
}

fn is_quoted(argument: &[u8]) -> bool {
    let argument = trim_start(argument);
    let argument = argument.strip_prefix(b"\\").unwrap_or(argument);
    let [quote @ (b'\'' | b'"' | b'`'), rest @ ..] = argument else {
        return false;
    };
    let rest = rest.strip_prefix(b"\\").unwrap_or(rest);
    rest.first().is_some_and(|c| c != quote)
}

fn is_call(argument: &[u8]) -> bool {
    let argument = trim_start(argument);
    let name = argument
        .iter()
        .take_while(|&&c| is_word(c) || c == b'.')
        .count();
    name > 0 && trim_start(argument.get(name..).unwrap_or_default()).starts_with(b"(")
}

/// JavaScript that leaves a Node sandbox, or that loads `child_process` and uses
/// it. Naming the module is not enough: people write about it.
pub(super) fn node_code_injection() -> Func {
    const ESCAPES: [&str; 5] = [
        "constructor._load",
        "process.binding(",
        "mainmodule.require",
        "constructor.constructor(",
        "process.mainmodule",
    ];
    const MODULE: &str = "child_process";
    const SPAWNS: [&str; 6] = [
        "execsync(",
        "exec(",
        "spawnsync(",
        "spawn(",
        "execfile(",
        "fork(",
    ];
    let f = |v: &[u8]| {
        contains_fold(v, &ESCAPES) || (contains_fold(v, &[MODULE]) && contains_fold(v, &SPAWNS))
    };
    let literals = [&[MODULE], &ESCAPES[..]].concat();
    test("node_code_injection", f, &literals)
}

/// An XML document that declares an entity, which reads a file or expands until
/// memory runs out, or whose type is defined elsewhere.
pub(super) fn xml_entity_or_external_dtd() -> Func {
    const DECLARATIONS: [&str; 4] = ["<!entity", "<!element", "%remote;", "<!attlist"];
    const SCHEMES: [&str; 6] = [
        "http://", "https://", "ftp://", "file://", "jar:", "netdoc:",
    ];
    let f = |v: &[u8]| {
        contains_fold(v, &DECLARATIONS)
            || occurrences(v, b"<!doctype")
                .next()
                .is_some_and(|(_, rest)| {
                    contains_fold(rest, &["system"]) && contains_fold(rest, &SCHEMES)
                })
    };
    let literals = [&DECLARATIONS[..], &["<!doctype"]].concat();
    test("xml_entity_or_external_dtd", f, &literals)
}

/// A stylesheet fetched from somewhere else. Those that belong together name each
/// other by relative path.
pub(super) fn xslt_remote_include() -> Func {
    const ELEMENTS: [&str; 2] = ["<xsl:include", "<xsl:import"];
    const SCHEMES: [&str; 5] = ["http://", "https://", "ftp://", "jar:", "netdoc:"];
    let f = |v: &[u8]| {
        v.split(|&c| c == b'>').any(|tag| {
            ELEMENTS
                .iter()
                .filter_map(|e| occurrences(tag, e.as_bytes()).next())
                .any(|(_, rest)| contains_fold(rest, &SCHEMES))
        })
    };
    test("xslt_remote_include", f, &ELEMENTS)
}

/// A YAML tag that makes the loader construct an object.
pub(super) fn yaml_unsafe_constructor() -> Func {
    const TAGS: [&str; 8] = [
        "!!python/object",
        "!!python/name",
        "!!python/module",
        "!!ruby/object",
        "!!ruby/hash",
        "!!ruby/struct",
        "!!ruby/marshal",
        "!!ruby/array",
    ];
    test(
        "yaml_unsafe_constructor",
        |v| contains_fold(v, &TAGS),
        &["!!python/", "!!ruby/"],
    )
}

/// The URL of a script. Parameters hold URLs all the time; one whose path ends in
/// a script extension is there to be included.
pub(super) fn remote_file_inclusion() -> Func {
    const SCHEMES: [&str; 4] = ["http://", "https://", "ftp://", "ftps://"];
    const EXTENSIONS: [&str; 14] = [
        ".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".phps", ".inc", ".jsp", ".jspx",
        ".asp", ".aspx", ".cfm", ".cgi",
    ];
    // '?' and NUL hide the extension from a check of the last characters.
    let f = |v: &[u8]| {
        v.split(|c| matches!(c, b'?' | 0 | b'#'))
            .enumerate()
            .any(|(n, path)| {
                let mut urls = path
                    .split(|c| matches!(c, b'=' | b','))
                    .skip(usize::from(n > 0));
                ends_with_any(path, &EXTENSIONS)
                    && urls.any(|u| SCHEMES.iter().any(|s| u.starts_with(s.as_bytes())))
            })
    };
    test("remote_file_inclusion", f, &EXTENSIONS)
}
