// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Turns directives into rules.

use std::borrow::Cow;
use std::ops::RangeInclusive;
use std::sync::Arc;

use gwaf::detect::{Detector as _, sqli::Sqli, xss::Xss};
use gwaf::{
    Action, Confidence, Exception, Phase, Rule, RuleId, Severity, Target, TargetKind, Transform,
};
use gwaf_patterns::Pattern;

use crate::parse::{self, Directive, has, value};
use crate::{Imported, Options, Skipped};

/// Why something has no equivalent.
type Reason = Cow<'static, str>;

/// What a rule tests, as it is written in source.
#[derive(Debug, Clone)]
pub(crate) enum Test {
    Pattern { pattern: String, is_negated: bool },
    Contains(String),
    ContainsAny(Vec<Vec<u8>>),
    Equals(String),
    HasPrefix(String),
    Sqli,
    Xss,
}

pub(crate) fn compile(directives: &[Directive<'_>], options: &Options<'_>) -> Imported {
    let mut compiler = Compiler {
        options,
        out: Imported {
            directives: directives.len(),
            ..Imported::default()
        },
        defaults: Vec::new(),
        gate: None,
    };
    let removed = compiler.removals(directives);
    compiler.rules(directives, &removed);
    compiler.out
}

struct Compiler<'a> {
    options: &'a Options<'a>,
    out: Imported,
    /// The actions of the last `SecDefaultAction`.
    defaults: Vec<parse::Action>,
    /// The paranoia level of the rules up to a marker, and the marker.
    gate: Option<(i32, String)>,
}

impl Compiler<'_> {
    fn skip(
        &mut self,
        d: &Directive<'_>,
        rule: u32,
        what: impl Into<String>,
        why: impl Into<String>,
    ) {
        self.out.skipped.push(Skipped {
            file: d.file.into(),
            line: d.line,
            rule: (rule != 0).then_some(rule),
            what: what.into(),
            why: why.into(),
        });
    }

    /// Applies what changes rules elsewhere, before or after it, and returns the
    /// IDs of those to remove.
    fn removals(&mut self, directives: &[Directive<'_>]) -> Vec<RangeInclusive<u32>> {
        let mut removed = Vec::new();
        for d in directives {
            match d.name.to_ascii_lowercase().as_str() {
                "secruleremovebyid" => {
                    let ids = d.args.iter().flat_map(|a| a.split_whitespace());
                    removed.extend(ids.filter_map(|ids| {
                        let (first, last) = ids.split_once('-').unwrap_or((ids, ids));
                        Some(parse::number(first.trim())?..=parse::number(last.trim())?)
                    }));
                }
                "secruleremovebytag" | "secruleremovebymsg" => self.skip(
                    d,
                    0,
                    &d.name,
                    "removal by tag or message needs the rule text at import time; re-express it \
                     as SecRuleRemoveById or a gwaf exception",
                ),
                "secruleupdatetargetbyid" => self.update_target(d),
                _ => {}
            }
        }
        removed
    }

    fn rules(&mut self, directives: &[Directive<'_>], removed: &[RangeInclusive<u32>]) {
        let mut directives = directives.iter().peekable();
        while let Some(d) = directives.next() {
            match d.name.to_ascii_lowercase().as_str() {
                "secrule" => {
                    if let Some(gate) = paranoia_gate(d) {
                        self.gate = Some(gate);
                        continue;
                    }
                    let actions = parse::actions(d.arg(2));
                    if d.args.len() >= 2 && has(&actions, "chain") {
                        while let Some(next) = directives.next_if(|d| d.is("secrule")) {
                            if !has(&parse::actions(next.arg(2)), "chain") {
                                break;
                            }
                        }
                        self.out.chains += 1;
                        self.skip(
                            d,
                            parse::id(&actions),
                            "chained SecRule",
                            "a chain is a conjunction across several variables and gwaf \
                             evaluates one value per rule; importing only the head would be more \
                             permissive than the original",
                        );
                        continue;
                    }
                    let id = parse::id(&actions);
                    match self.rule(d, id, actions) {
                        Ok(_) if removed.iter().any(|r| r.contains(&id)) => {}
                        Ok((rule, test)) => {
                            self.out.rules.push(rule);
                            self.out.tests.push(test);
                        }
                        Err((what, why)) => self.skip(d, id, what, why),
                    }
                }
                "secdefaultaction" => {
                    if let Some(actions) = d.args.last() {
                        self.defaults = parse::actions(actions);
                    }
                }
                "secmarker" => {
                    let marker = d.arg(0).trim_matches(['\'', '"']);
                    let is_end = |(_, end): &mut (i32, String)| end.eq_ignore_ascii_case(marker);
                    self.gate.take_if(is_end);
                }
                "secruleremovebyid"
                | "secruleupdatetargetbyid"
                | "secruleremovebytag"
                | "secruleremovebymsg" => {}
                other => {
                    let mut id = 0;
                    if other == "secaction" {
                        let actions: Vec<_> =
                            d.args.iter().flat_map(|a| parse::actions(a)).collect();
                        id = parse::id(&actions);
                    }
                    self.skip(d, id, &d.name, why_unsupported(other));
                }
            }
        }
    }

    fn rule(
        &mut self,
        d: &Directive<'_>,
        id: u32,
        actions: Vec<parse::Action>,
    ) -> Result<(Rule, Test), (String, Reason)> {
        if d.args.len() < 2 {
            return Err((
                "SecRule".into(),
                "needs at least a variable list and an operator".into(),
            ));
        }
        let in_variables = |why| ("SecRule variables".to_owned(), why);
        let (targets, exclusions) = targets(d.arg(0)).map_err(in_variables)?;
        let imported_id = self.options.prefix.wrapping_add(id);
        if targets.is_empty() {
            return Err(in_variables("no variable maps to a gwaf target".into()));
        }
        let operator = parse::operator(d.arg(1));
        let test = self
            .test(&operator)
            .map_err(|why| (format!("@{}", operator.name), why))?;
        let op = test
            .operator()
            .map_err(|why| (format!("@{}", operator.name), why))?;
        let mut transforms =
            transforms(&actions).map_err(|why| ("transformation".to_owned(), why))?;
        if targets.iter().any(|t| is_sent_encoded(t.kind))
            && transforms.first() != Some(&Transform::UrlDecode)
        {
            transforms.insert(0, Transform::UrlDecode);
        }
        if id == 0 || imported_id == 0 {
            return Err((
                "SecRule".into(),
                "no id: action, so the rule cannot be referenced in an audit log or an exception"
                    .into(),
            ));
        }
        for target in exclusions {
            let note = format!("SecLang !{} exclusion on rule {id}", target.name);
            self.except(imported_id, target, note);
        }
        let all = [self.defaults.clone(), actions].concat();
        let level = self.gate.as_ref().map(|(level, _)| *level);
        let msg = value(&all, "msg").filter(|m| !m.is_empty());
        let tags = all.iter().filter(|a| a.name.eq_ignore_ascii_case("tag"));
        let tags = tags.filter(|a| !a.value.is_empty());
        let rule = Rule {
            id: RuleId(imported_id),
            derived_from: None,
            phase: phase_of(&all),
            targets,
            transforms,
            op,
            actions: vec![action_of(&all)],
            severity: severity_of(&all),
            confidence: level.map_or(self.options.confidence, Confidence::from_paranoia_level),
            msg: msg.unwrap_or("imported SecLang rule").to_owned().into(),
            tags: tags
                .map(|a| a.value.clone().into())
                .chain(["seclang".into()])
                .collect(),
        };
        Ok((rule, test))
    }

    fn except(&mut self, rule: u32, target: Target, note: String) {
        let exception = Exception {
            rule: Some(RuleId(rule)),
            path: None,
            target: Some(target.kind),
            key: (!target.name.is_empty()).then(|| target.name.as_bytes().to_vec()),
            note,
        };
        let is_same = |e: &Exception| {
            (e.rule, e.target, &e.key) == (exception.rule, exception.target, &exception.key)
        };
        if !self.out.exceptions.iter().any(is_same) {
            self.out.exceptions.push(exception);
        }
    }

    fn update_target(&mut self, d: &Directive<'_>) {
        let [id, variables, ..] = d.args.as_slice() else {
            self.skip(d, 0, &d.name, "expected a rule ID and a variable list");
            return;
        };
        let Some(id) = parse::number(id.trim()) else {
            self.skip(d, 0, &d.name, format!("rule ID {id:?} is not a number"));
            return;
        };
        if self.options.prefix.wrapping_add(id) == 0 {
            self.skip(d, 0, &d.name, "no rule has the ID 0");
            return;
        }
        for variable in parse::variables(variables) {
            let target = match variable.strip_prefix('!') {
                Some(excluded) => exclusion(excluded),
                None => Err(
                    "adding a target to an imported rule widens what it inspects; only \
                     exclusions (!VAR:key) are translated"
                        .into(),
                ),
            };
            match target {
                Ok(target) => {
                    let note = format!("SecRuleUpdateTargetById {id}");
                    self.except(self.options.prefix.wrapping_add(id), target, note);
                }
                Err(why) => self.skip(d, id, &d.name, why),
            }
        }
    }

    fn test(&self, op: &parse::Operator<'_>) -> Result<Test, Reason> {
        let (name, arg) = (op.name.as_str(), op.arg);
        let limit = self.options.max_pattern_len;
        if arg.len() > limit {
            return Err(format!(
                "@{name} argument is {} bytes, over the {limit} byte limit",
                arg.len()
            )
            .into());
        }
        if let Some(name) = macro_in(arg) {
            return Err(format!(
                "operator argument contains the unexpanded macro {name}, which would be matched \
                 as literal text and could never fire; configure this as policy instead"
            )
            .into());
        }
        if arg.is_empty()
            && matches!(
                name,
                "rx" | "contains" | "containsword" | "beginswith" | "endswith"
            )
        {
            return Err(
                "an empty argument is part of every value, so the rule would match all of them"
                    .into(),
            );
        }
        if op.is_negated {
            match name {
                "streq" | "beginswith" | "pm" | "pmf" | "pmfromfile" | "detectsqli"
                | "detectxss" => {
                    return Err(format!(
                        "negated @{name} cannot be expressed as a gwaf operator, and importing it \
                         without the negation would invert the rule"
                    )
                    .into());
                }
                "contains" => {
                    return Err(
                        "negated @contains has no required literal and would run against \
                                every value; express it as a gwaf exception"
                            .into(),
                    );
                }
                "containsword" => {
                    return Err("negated @containsWord would run against every value".into());
                }
                _ => {}
            }
        }
        let pattern = |pattern: String| {
            Ok(Test::Pattern {
                pattern,
                is_negated: op.is_negated,
            })
        };
        let words = || arg.split_whitespace();
        match name {
            "rx" => pattern(arg.into()),
            "contains" => Ok(Test::Contains(arg.into())),
            "containsword" => pattern(format!(r"\b{}\b", quote(arg))),
            "streq" => Ok(Test::Equals(arg.into())),
            "beginswith" => Ok(Test::HasPrefix(arg.into())),
            "endswith" => pattern(format!("{}$", quote(arg))),
            "pm" => match words().map(|w| w.as_bytes().to_vec()).collect() {
                phrases if Vec::is_empty(&phrases) => Err("no phrases".into()),
                phrases => Ok(Test::ContainsAny(phrases)),
            },
            "pmf" | "pmfromfile" => self.phrases(name, arg).map(Test::ContainsAny),
            // The list contains the value, not the other way around. ModSecurity
            // accepts any part of the list, and what is meant is one of its words.
            "within" => match words().map(quote).collect::<Vec<_>>() {
                words if words.is_empty() => Err("no values".into()),
                words => pattern(format!("^(?:{})$", words.join("|"))),
            },
            "detectsqli" => Ok(Test::Sqli),
            "detectxss" => Ok(Test::Xss),
            _ => Err(why_no_operator(name).into()),
        }
    }

    fn phrases(&self, name: &str, file: &str) -> Result<Vec<Vec<u8>>, Reason> {
        let Some(read) = self.options.read_file else {
            return Err(format!(
                "@{name} needs a phrase list; set Options::read_file to resolve {file:?}"
            )
            .into());
        };
        let data = read(file).map_err(|e| format!("@{name} could not read {file}: {e}"))?;
        let lines = data.split(|c| *c == b'\n').map(<[u8]>::trim_ascii);
        let phrases: Vec<_> = lines
            .filter(|l| !l.is_empty() && !l.starts_with(b"#"))
            .map(<[u8]>::to_vec)
            .collect();
        if phrases.is_empty() {
            return Err("no phrases".into());
        }
        Ok(phrases)
    }
}

impl Test {
    fn operator(&self) -> Result<Arc<dyn gwaf::Operator>, Reason> {
        Ok(match self {
            Self::Pattern {
                pattern,
                is_negated,
            } => {
                let compile = if *is_negated {
                    Pattern::negated
                } else {
                    Pattern::new
                };
                Arc::new(compile(pattern).map_err(|e| {
                    format!(
                        "pattern is not RE2-compatible ({e}); backreferences and lookarounds \
                         cannot be linear-time"
                    )
                })?)
            }
            Self::Contains(s) => Arc::new(gwaf::op::contains(s)),
            Self::ContainsAny(all) => Arc::new(gwaf::op::contains_any(all)),
            Self::Equals(s) => Arc::new(gwaf::op::equals(s.as_bytes())),
            Self::HasPrefix(s) => Arc::new(gwaf::op::has_prefix(s.as_bytes())),
            Self::Sqli => Arc::new(Sqli.operator()),
            Self::Xss => Arc::new(Xss.operator()),
        })
    }
}

/// The level and the end of the rules that `SecRule TX:DETECTION_PARANOIA_LEVEL
/// "@lt 2" "...,skipAfter:END"` jumps over.
fn paranoia_gate(d: &Directive<'_>) -> Option<(i32, String)> {
    let variables = d.arg(0).to_ascii_uppercase();
    if !["TX:DETECTION_PARANOIA_LEVEL", "TX:BLOCKING_PARANOIA_LEVEL"]
        .iter()
        .any(|v| variables.contains(v))
    {
        return None;
    }
    let (op, level) = d.arg(1).trim().split_once(' ')?;
    let level = level.trim().parse().ok()?;
    if !op.eq_ignore_ascii_case("@lt") || !(1..=4).contains(&level) {
        return None;
    }
    let parts = d.args.iter().skip(2).flat_map(|a| a.split(','));
    let marker = parts
        .filter_map(|p| p.trim().strip_prefix("skipAfter:"))
        .next()?;
    Some((level, marker.trim_matches(['\'', '"']).to_owned()))
}

/// What a list of variables selects and what it excludes.
fn targets(list: &str) -> Result<(Vec<Target>, Vec<Target>), Reason> {
    let (mut out, mut excluded) = (Vec::<Target>::new(), Vec::new());
    for variable in parse::variables(list) {
        if let Some(variable) = variable.strip_prefix('!') {
            excluded.push(exclusion(variable)?);
            continue;
        }
        if variable.starts_with('&') {
            return Err("counting a collection (&ARGS) is not a value gwaf inspects".into());
        }
        let (name, key) = variable.split_once(':').unwrap_or((variable, ""));
        let target = if name.trim().eq_ignore_ascii_case("xml") {
            // The text of every element and the value of every attribute. The
            // parser hands both out as arguments of the body.
            if !matches!(key.trim(), "" | "/*" | "//@*" | "/*|//@*") {
                return Err(format!(
                    "XML XPath {:?} is not one of the whole-document forms gwaf can map to the \
                     arguments of the body",
                    key.trim()
                )
                .into());
            }
            Target::all(TargetKind::ArgsPost)
        } else {
            let kind = target_kind(name)
                .ok_or_else(|| format!("variable {name:?} has no gwaf equivalent"))?;
            if key.starts_with('/') {
                return Err(
                    "regex-qualified variables (ARGS:/^x/) select by name pattern, which gwaf \
                     targets do not express"
                        .into(),
                );
            }
            Target::named(kind, key.trim().to_owned())
        };
        if !out.contains(&target) {
            out.push(target);
        }
    }
    // `ARGS|XML:/*` names the arguments of the body twice, and a rule should not
    // look at them twice.
    if out.contains(&Target::all(TargetKind::Args)) {
        out.retain(|t| !matches!(t.kind, TargetKind::ArgsPost | TargetKind::ArgsGet));
    }
    Ok((out, excluded))
}

fn exclusion(variable: &str) -> Result<Target, Reason> {
    let (name, key) = variable.trim().split_once(':').unwrap_or((variable, ""));
    let Some(kind) = target_kind(name) else {
        let name = name.trim();
        return Err(
            format!("exclusion names variable {name:?}, which has no gwaf equivalent").into(),
        );
    };
    let key = key.trim();
    if key.len() > 1 && key.starts_with('/') && key.ends_with('/') {
        return Err(format!(
            "exclusion key {key} is a regex; an exception matches a key exactly and widening it \
             to a prefix would suppress more than the ruleset asked for -- write the exception by \
             hand"
        )
        .into());
    }
    Ok(Target::named(kind, key.to_owned()))
}

fn target_kind(name: &str) -> Option<TargetKind> {
    Some(match name.trim().to_ascii_uppercase().as_str() {
        "ARGS" | "ARGS_COMBINED_SIZE" => TargetKind::Args,
        "ARGS_NAMES" | "ARGS_GET_NAMES" => TargetKind::ArgNames,
        "ARGS_GET" => TargetKind::ArgsGet,
        "ARGS_POST" => TargetKind::ArgsPost,
        "REQUEST_URI" | "REQUEST_URI_RAW" | "QUERY_STRING" => TargetKind::RequestUri,
        "REQUEST_FILENAME" | "REQUEST_BASENAME" => TargetKind::RequestPath,
        "REQUEST_METHOD" => TargetKind::RequestMethod,
        "REQUEST_PROTOCOL" => TargetKind::RequestProtocol,
        "REQUEST_HEADERS" => TargetKind::RequestHeaders,
        "REQUEST_HEADERS_NAMES" => TargetKind::RequestHeaderNames,
        "REQUEST_LINE" => TargetKind::RequestLine,
        "REQUEST_BODY" => TargetKind::RequestBody,
        "MULTIPART_FILENAME" | "FILES" | "FILES_NAMES" => TargetKind::FileNames,
        "REQUEST_COOKIES" => TargetKind::RequestCookies,
        "REQUEST_COOKIES_NAMES" => TargetKind::RequestCookieNames,
        "REMOTE_ADDR" => TargetKind::RemoteAddr,
        "RESPONSE_BODY" => TargetKind::ResponseBody,
        "RESPONSE_HEADERS" => TargetKind::ResponseHeaders,
        "RESPONSE_STATUS" => TargetKind::ResponseStatus,
        _ => return None,
    })
}

/// Whether gwaf keeps these values percent-encoded, where `SecLang` has them
/// decoded before a rule asks for it.
const fn is_sent_encoded(kind: TargetKind) -> bool {
    matches!(
        kind,
        TargetKind::Args
            | TargetKind::ArgsGet
            | TargetKind::ArgsPost
            | TargetKind::ArgNames
            | TargetKind::ArgsJoined
            | TargetKind::RequestCookies
            | TargetKind::RequestCookieNames
            | TargetKind::RequestBody
            | TargetKind::FileNames
    )
}

fn transforms(actions: &[parse::Action]) -> Result<Vec<Transform>, Reason> {
    let mut out = Vec::new();
    for action in actions.iter().filter(|a| a.name.eq_ignore_ascii_case("t")) {
        out.push(match action.value.to_ascii_lowercase().as_str() {
            "none" => {
                out.clear();
                continue;
            }
            // gwaf reads every value with entities decoded and without NULs as
            // well, and does not need the ends of one cut off to find something.
            "trim" | "trimleft" | "trimright" | "removenulls" | "utf8tounicode"
            | "htmlentitydecode" => continue,
            "lowercase" => Transform::Lowercase,
            "urldecode" | "urldecodeuni" => Transform::UrlDecode,
            "removewhitespace" => Transform::RemoveWhitespace,
            "compresswhitespace" => Transform::CompressWhitespace,
            "normalizepath" | "normalizepathwin" | "normalisepath" => Transform::NormalizePath,
            "jsdecode" | "escapeseqdecode" => Transform::EscapeDecode,
            "cssdecode" => Transform::CssDecode,
            "cmdline" => Transform::CmdLine,
            "replacecomments" => Transform::ReplaceComments,
            "removecommentschar" => Transform::RemoveCommentsChar,
            "base64decode" | "base64decodeext" => Transform::Base64Decode,
            _ => {
                return Err(
                    format!("transformation t:{} has no gwaf equivalent", action.value).into(),
                );
            }
        });
    }
    Ok(out)
}

fn phase_of(actions: &[parse::Action]) -> Phase {
    let phase = value(actions, "phase").unwrap_or_default();
    match phase.to_ascii_lowercase().as_str() {
        "1" | "request_headers" => Phase::RequestHeaders,
        "3" | "response_headers" => Phase::ResponseHeaders,
        "4" | "response_body" => Phase::ResponseBody,
        _ => Phase::RequestBody,
    }
}

fn action_of(actions: &[parse::Action]) -> Action {
    if ["deny", "drop", "redirect"].iter().any(|a| has(actions, a)) {
        return Action::Block;
    }
    if has(actions, "allow") {
        return Action::Allow;
    }
    Action::Score
}

fn severity_of(actions: &[parse::Action]) -> Severity {
    let Some(severity) = value(actions, "severity") else {
        return Severity::Warning;
    };
    let severity = severity.trim_matches(['\'', '"']).to_ascii_uppercase();
    match severity.as_str() {
        "0" | "EMERGENCY" | "1" | "ALERT" | "2" | "CRITICAL" => Severity::Critical,
        "3" | "ERROR" => Severity::Error,
        "4" | "WARNING" => Severity::Warning,
        _ => Severity::Notice,
    }
}

/// The first `%{...}` in an argument.
fn macro_in(arg: &str) -> Option<&str> {
    let (_, rest) = arg.split_at(arg.find("%{")?);
    Some(rest.split_at(rest.find('}')? + 1).0)
}

/// Writes text as a pattern that matches it.
fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if r"\.+*?()|[]{}^$".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn why_no_operator(name: &str) -> &'static str {
    match name {
        "eq" | "gt" | "lt" | "ge" | "le" => {
            "numeric comparison operates on a counted collection (&ARGS and friends), which gwaf \
             does not model as a value"
        }
        "ipmatch" | "ipmatchf" | "ipmatchfromfile" | "geolookup" | "rbl" => {
            "address and reputation matching needs data or a network lookup; supply it as a \
             Resolver input from the embedder"
        }
        "validatebyterange" | "validateurlencoding" | "validateutf8encoding" => {
            "encoding validation is gwaf's canonicalization tier and runs before rules rather \
             than as one"
        }
        "inspectfile" | "fuzzyhash" => "file inspection needs the filesystem at request time",
        "verifycc" | "verifycpf" | "verifyssn" | "verifysvnr" => {
            "checksum operators are not implemented"
        }
        "unconditionalmatch" => {
            "an unconditional match has no literal and would run against every value in its phase"
        }
        _ => "unsupported operator",
    }
}

fn why_unsupported(directive: &str) -> &'static str {
    match directive {
        "secaction" => {
            "unconditional actions set variables or jump; both are cross-request state that \
             belongs to the embedder"
        }
        "secrequestbodyaccess"
        | "secresponsebodyaccess"
        | "secruleengine"
        | "secrequestbodylimit"
        | "secresponsebodylimit"
        | "secauditengine"
        | "secauditlog"
        | "secauditlogparts"
        | "secdebuglog"
        | "secdebugloglevel"
        | "sectmpdir"
        | "secdatadir"
        | "secpcrematchlimit"
        | "seccomponentsignature"
        | "secargumentseparator"
        | "seccookieformat"
        | "secstatusengine"
        | "secunicodemapfile"
        | "secresponsebodymimetype"
        | "sechttpblkey"
        | "seccollectiontimeout"
        | "secxmlexternalentity" => "engine configuration is a gwaf Option, set by the embedder",
        "include" | "secremoterules" => {
            "file inclusion is the caller's: read the files and concatenate, so what is imported \
             is visible rather than resolved at parse time"
        }
        _ => "unknown or unsupported directive",
    }
}
