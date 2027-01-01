// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Puts whole requests through the firewall and holds what it reads, what it
//! matches and what it decides to the Go engine's answers.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use common::{number, read, unhex};
use gwaf::detect::{Detector as _, sqli::Sqli, xss::Xss};
use gwaf::op::{contains, contains_any, equals, has_prefix};
use gwaf::schema::{Field, Format, Kind, Operation, Schema};
use gwaf::{
    Action, Confidence, Decision, EvalContext, Exception, FailMode, Limits, Mode, Operator, Phase,
    Reason, Resolver, Rule, RuleId, SchemaMode, Severity, Span, TargetKind, Transaction, Transform,
    Waf,
};

type Out = Arc<Mutex<String>>;

/// Writes down every value it is asked about and matches none.
#[derive(Debug)]
struct Everything(Out);

impl Operator for Everything {
    fn name(&self) -> Cow<'_, str> {
        "everything".into()
    }

    fn eval(&self, ctx: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        let (kind, key) = (ctx.target as u8, hex(ctx.key));
        writeln!(self.0.lock().unwrap(), "v {kind} {key} {}", hex(value)).unwrap();
        None
    }
}

#[derive(Debug)]
struct Geo;

impl Resolver for Geo {
    fn name(&self) -> &str {
        "geo"
    }

    fn resolve(&self, emit: &mut dyn FnMut(&str, &[u8])) {
        emit("country", b"XX");
        emit("", b"PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==");
    }
}

const HEAD: Phase = Phase::RequestHeaders;
const BODY: Phase = Phase::RequestBody;

fn rule(
    id: u32,
    phase: Phase,
    severity: Severity,
    op: impl Operator,
    action: Action,
    targets: &[TargetKind],
) -> Rule {
    Rule {
        severity,
        confidence: Confidence::Certain,
        msg: format!("test {id}").into(),
        targets: targets.iter().map(|&t| t.into()).collect(),
        actions: vec![action],
        ..Rule::new(id, phase, TargetKind::Args, op)
    }
}

fn rules() -> Vec<Rule> {
    use Severity::{Critical, Error, Notice, Warning};
    use TargetKind as T;
    let mut rules = vec![
        rule(
            1_000_001,
            HEAD,
            Critical,
            Sqli.operator(),
            Action::Block,
            &[T::Args, T::RequestCookies],
        ),
        Rule {
            derived_from: Some(RuleId(1_000_001)),
            ..rule(
                1_000_002,
                BODY,
                Critical,
                Sqli.operator(),
                Action::Block,
                &[T::Args],
            )
        },
        Rule {
            transforms: vec![Transform::Lowercase],
            ..rule(
                1_000_003,
                HEAD,
                Warning,
                contains("alpha"),
                Action::Score,
                &[T::Args, T::RequestHeaders, T::ArgNames],
            )
        },
        rule(
            1_000_004,
            BODY,
            Notice,
            contains("alpha"),
            Action::Score,
            &[T::ArgsPost, T::ArgsGet, T::RequestBody],
        ),
        rule(
            1_000_005,
            HEAD,
            Error,
            contains("/secret"),
            Action::BlockWithStatus(418),
            &[T::RequestLine, T::RequestPath],
        ),
        rule(
            1_000_006,
            HEAD,
            Notice,
            equals(*b"letmein"),
            Action::Allow,
            &[T::RequestHeaders],
        ),
        rule(
            1_000_007,
            BODY,
            Error,
            contains_any(["unionselect", "alphabeta"]),
            Action::Block,
            &[T::ArgsJoined],
        ),
        rule(
            1_000_008,
            BODY,
            Critical,
            contains_any([".php", ".jsp"]),
            Action::Block,
            &[T::FileNames],
        ),
        rule(
            1_000_009,
            BODY,
            Critical,
            contains("<!entity"),
            Action::Block,
            &[T::RequestBody, T::Args],
        ),
        rule(
            1_000_010,
            HEAD,
            Critical,
            Xss.operator(),
            Action::Score,
            &[T::RequestCookies, T::RequestHeaders],
        ),
        rule(
            1_000_011,
            Phase::ResponseHeaders,
            Error,
            has_prefix(*b"50"),
            Action::Score,
            &[T::ResponseStatus],
        ),
        rule(
            1_000_012,
            Phase::ResponseBody,
            Critical,
            contains("stack trace"),
            Action::Block,
            &[T::ResponseBody],
        ),
        rule(
            1_000_013,
            HEAD,
            Notice,
            contains("beta"),
            Action::Log,
            &[T::RequestUri],
        ),
    ];
    // A copy only counts as one when it applies the very same test.
    rules[1].op = Arc::clone(&rules[0].op);
    rules
}

fn everything(out: &Out) -> Vec<Rule> {
    use TargetKind as T;
    let request = [
        T::RequestMethod,
        T::RequestUri,
        T::RequestPath,
        T::RequestProtocol,
        T::RequestLine,
        T::RequestHeaders,
        T::RequestHeaderNames,
        T::Args,
        T::ArgNames,
        T::ArgsGet,
        T::RequestCookies,
        T::RequestCookieNames,
        T::RemoteAddr,
        T::Resolved,
    ];
    let response = [
        T::ResponseStatus,
        T::ResponseHeaders,
        T::ResponseHeaderNames,
    ];
    let body = [T::ArgsPost, T::RequestBody, T::ArgsJoined, T::FileNames];
    let phases = [
        (HEAD, request.to_vec()),
        (BODY, [&request[..], &body].concat()),
        (Phase::ResponseHeaders, response.to_vec()),
        (
            Phase::ResponseBody,
            [&response[..], &[T::ResponseBody]].concat(),
        ),
    ];
    (1_000_100..)
        .zip(phases)
        .map(|(id, (phase, targets))| {
            let op = Everything(Arc::clone(out));
            rule(id, phase, Severity::Notice, op, Action::Score, &targets)
        })
        .collect()
}

fn schema() -> Schema {
    let text = |name: &str, format| Field::new(name, Kind::String(format));
    let operations = vec![
        Operation {
            method: "GET".into(),
            path: "/".into(),
            no_body: true,
            query: vec![
                Field {
                    min: Some(1.0),
                    max: Some(99.5),
                    ..Field::new("a", Kind::Integer)
                },
                Field::new("b", Kind::Enum(vec!["1".into(), "alpha".into()])),
                Field::new("id", Kind::Number),
            ],
            ..Operation::default()
        },
        Operation {
            path: "/".into(),
            strict: true,
            query: vec![
                Field {
                    max_length: 12,
                    ..text("a", Format::Any)
                },
                Field::new("id", Kind::Integer),
            ],
            body: vec![
                Field {
                    required: true,
                    ..Field::new("a", Kind::Integer)
                },
                text("name", Format::Email),
                Field::new("", Kind::Unknown),
            ],
            ..Operation::default()
        },
        Operation {
            path: "/api/{id}/items".into(),
            query: vec![
                text("a", Format::Uuid),
                text("b", Format::DateTime),
                text("id", Format::Ipv4),
                Field::new("name", Kind::Boolean),
                text("c", Format::Base64),
                text("d", Format::Hex),
                text("e", Format::Date),
                text("", Format::Email),
            ],
            ..Operation::default()
        },
        Operation {
            path: "/files/*".into(),
            strict: true,
            ..Operation::default()
        },
    ];
    Schema::new(operations).unwrap().closed()
}

fn waf(name: &str, out: &Out) -> Waf {
    let small = Limits {
        body: 400,
        args: 6,
        headers: 5,
        value_len: 120,
        memory: 1500,
    };
    let b = Waf::builder();
    let b = match name {
        "values" => b.rules(everything(out)),
        "values-small" => b.rules(everything(out)).limits(small),
        "rules" => b.rules(rules()),
        "rules-small" => b.rules(rules()).limits(small),
        "rules-open" => b
            .rules(rules())
            .limits(small)
            .fail_mode(FailMode::Open)
            .threshold(3)
            .block_status(406),
        "detect" => b.rules(rules()).mode(Mode::DetectionOnly),
        "exceptions" => b
            .rules(rules())
            .exception(Exception {
                rule: Some(RuleId(1_000_001)),
                key: Some(b"a".to_vec()),
                ..Exception::default()
            })
            .exception(Exception {
                path: Some(b"/api/*".to_vec()),
                target: Some(TargetKind::RequestHeaders),
                ..Exception::default()
            })
            .exception(Exception {
                rule: Some(RuleId(1_000_009)),
                path: Some(b"/".to_vec()),
                ..Exception::default()
            }),
        "mirror" => b.rules(rules().into_iter().take(2)),
        "strict" => b.rules(rules()).schema(schema()),
        "observe" => b
            .rules(rules())
            .schema(schema())
            .schema_mode(SchemaMode::Observe),
        "fuel" => b.rules(rules()).fuel_limit(2000),
        _ => panic!("no configuration {name}"),
    };
    b.build().unwrap()
}

/// Puts a recorded request through `waf` and writes down what comes of it.
fn run(waf: &Waf, record: &str, out: &Out, values: bool) {
    let lines = |kind: &'static str| {
        record.lines().filter_map(move |l| {
            let (k, rest) = l.split_once(' ')?;
            (k == kind).then_some(rest)
        })
    };
    let pairs = |kind| {
        lines(kind).map(|l| {
            let (name, value) = l.split_once(' ').unwrap();
            (unhex(name), unhex(value))
        })
    };
    let head: Vec<&str> = record.lines().next().unwrap().split(' ').collect();

    let mut tx = waf.transaction();
    tx.set_remote_addr("192.0.2.1");
    if values {
        tx.add_resolver(Arc::new(Geo));
    }
    tx.set_request_line(unhex(head[1]), unhex(head[2]), unhex(head[3]));
    for (name, value) in pairs("h") {
        tx.add_request_header(name, value);
    }
    let d = tx.process_request_headers();
    describe(out, &tx, 1, &d);
    if let Some(body) = lines("b").next() {
        tx.set_request_body(unhex(body));
    }
    let d = tx.process_request_body();
    describe(out, &tx, 2, &d);
    let Some(status) = lines("s").next() else {
        return;
    };
    tx.set_response_status(status.parse().unwrap());
    for (name, value) in pairs("p") {
        tx.add_response_header(name, value);
    }
    let d = tx.process_response_headers();
    describe(out, &tx, 3, &d);
    for chunk in lines("c") {
        tx.write_response_body(unhex(chunk));
    }
    let d = tx.process_response_body();
    describe(out, &tx, 4, &d);
}

fn describe(out: &Out, tx: &Transaction, phase: u32, d: &Decision) {
    let mut out = out.lock().unwrap();
    for m in tx.matches() {
        writeln!(
            out,
            "m {} {} {} {} {} {} {}",
            m.rule.id,
            m.target as u8,
            hex(m.key),
            m.span.off,
            m.span.len,
            m.reading.to_string().replace(' ', "_"),
            m.score
        )
        .unwrap();
    }
    // Go does not say what an accepting rule matched.
    let is_accepted = d.reason() == Reason::Rule && d.status() == 0;
    let f = d.finding();
    let matched = f.filter(|_| !is_accepted);
    let (violation, at) = tx
        .schema_violation()
        .map_or(("none", ""), |(v, at)| (v.name(), at));
    writeln!(
        out,
        "d {phase} {} {} {} {} {} {} {} {} {} {} {} {violation} {}",
        d.verdict().name(),
        d.reason().name(),
        d.status(),
        d.score(),
        f.map_or(0, |f| f.rule().id.0),
        d.rules_evaluated(),
        tx.fuel_spent(),
        hex(matched.map_or(&[], |f| f.key())),
        hex(f.map_or(&[], |f| f.path())),
        hex(matched.map_or(&[], |f| f.matched())),
        hex(d.detail().unwrap_or_default().as_bytes()),
        hex(at.as_bytes())
    )
    .unwrap();
}

#[test]
fn whole_requests_are_decided_as_go_does() {
    let text = read("decisions.txt", "gwaf-golden-decisions 1\n");
    let out = Out::default();
    let mut wafs = BTreeMap::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut damaged = 0;
    let mut wrong: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for record in text.split("\nr ").skip(1) {
        let config = record.split_once(' ').unwrap().0;
        let waf = wafs.entry(config).or_insert_with(|| waf(config, &out));
        out.lock().unwrap().clear();
        run(waf, record, &out, config.starts_with("values"));
        let is_answer = |l: &&str| l.starts_with(['v', 'm', 'd']);
        let want: Vec<&str> = record.lines().skip(1).filter(is_answer).collect();
        for line in &want {
            let f: Vec<&str> = line.split(' ').collect();
            let what = match f[0] {
                "v" => format!("value of {}", f[1]),
                "m" => format!("match of {}", number(f[1])),
                _ => format!("{} {}", f[2], f[3]),
            };
            *counts.entry(what).or_default() += 1;
        }
        // Go names the package an error comes from.
        let prefix = hex(b"not structured: body: ");
        let without = hex(b"not structured: ");
        let want: Vec<String> = want.iter().map(|l| l.replace(&prefix, &without)).collect();
        let want: Vec<&str> = want.iter().map(String::as_str).collect();
        let got = out.lock().unwrap();
        let got: Vec<&str> = got.lines().collect();
        // What is kept of a damaged body, and what the damage is called, is up to
        // how it is decompressed. Both must find it, and decide the same.
        let verdict = |lines: &[&str]| lines.last()?.split(' ').nth(2).map(str::to_owned);
        if want.iter().any(|l| l.contains(" undecidable ")) && verdict(&got) == verdict(&want) {
            damaged += 1;
            continue;
        }
        if got != want {
            let at = got.iter().zip(&want).take_while(|(a, b)| a == b).count();
            let asked: String = record
                .lines()
                .enumerate()
                .filter(|(i, l)| *i == 0 || !is_answer(l))
                .fold(String::new(), |s, (_, l)| s + "  " + &readable(l) + "\n");
            wrong.entry(config).or_default().push(format!(
                "{asked}  go  {}\n  us  {}",
                want.get(at).map_or("-".into(), |l| readable(l)),
                got.get(at).map_or("-".into(), |l| readable(l)),
            ));
        }
    }
    let mut message = String::new();
    for (config, all) in &mut wrong {
        all.sort_by_key(String::len);
        let _ = writeln!(message, "{config} differs on {} requests", all.len());
        for w in all.iter().take(3) {
            let _ = writeln!(message, "{w}");
        }
    }
    assert!(message.is_empty(), "{message}");

    assert!(damaged < text.matches("\nr ").count() / 20, "{damaged}");
    // That both agree means something only where both had something to say.
    for reason in [
        "allow no_match",
        "block rule",
        "allow rule",
        "block threshold",
        "allow threshold",
        "block budget_exhausted",
        "block limit_exceeded",
        "allow limit_exceeded",
        "block schema_violation",
        "block framing_ambiguous",
        "allow framing_ambiguous",
        "block undecidable",
        "allow undecidable",
    ] {
        let n = counts.get(reason).copied().unwrap_or_default();
        assert!(n > 20, "{reason} was decided {n} times");
    }
    for kind in TargetKind::ALL {
        let n = counts.get(&format!("value of {}", kind as u8));
        assert!(n.is_some_and(|&n| n > 20), "{kind} was read {n:?} times");
    }
    for r in rules() {
        let n = counts.get(&format!("match of {}", r.id));
        assert!(n.is_some_and(|&n| n > 10), "{} matched {n:?} times", r.id);
    }
}

fn hex(b: &[u8]) -> String {
    if b.is_empty() {
        return "-".into();
    }
    b.iter().fold(String::new(), |mut s, c| {
        let _ = write!(s, "{c:02x}");
        s
    })
}

/// A line with its hexadecimal fields as text.
fn readable(line: &str) -> String {
    let show = |f: &str| {
        let is_hex =
            f.len() > 3 && f.len().is_multiple_of(2) && f.bytes().all(|c| c.is_ascii_hexdigit());
        if is_hex {
            format!("'{}'", unhex(f).escape_ascii())
        } else {
            f.into()
        }
    };
    line.split(' ').map(show).collect::<Vec<_>>().join(" ")
}
