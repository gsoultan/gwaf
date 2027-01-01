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
use std::fmt::Write as _;
use std::sync::Arc;

use common::read;
use common::requests::{Out, compare, hex};
use gwaf::detect::{Detector as _, sqli::Sqli, xss::Xss};
use gwaf::op::{contains, contains_any, equals, has_prefix};
use gwaf::schema::{Field, Format, Kind, Operation, Schema};
use gwaf::{
    Action, Confidence, EvalContext, Exception, FailMode, Limits, Mode, Operator, Phase, Rule,
    RuleId, SchemaMode, Severity, Span, TargetKind, Transform, Waf,
};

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
    let required = |field| Field {
        required: true,
        ..field
    };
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
            method: "POST".into(),
            path: "/".into(),
            strict: true,
            optional_body: true,
            query: vec![
                Field::new("a", Kind::Object),
                Field {
                    nullable: true,
                    ..Field::new("b", Kind::Integer)
                },
                Field::new("a.b.c", Kind::Integer),
            ],
            body: vec![
                required(Field::new("a", Kind::Object)),
                required(Field::new("b", Kind::Array)),
                required(Field::new("c", Kind::Unknown)),
                required(Field {
                    nullable: true,
                    ..Field::new("id", Kind::Integer)
                }),
                Field {
                    max_length: 5,
                    ..text("name", Format::Any)
                },
                Field::new("a.b", Kind::Object),
                text("a.b.c", Format::Any),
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
    let b = Waf::builder().without_core_rules();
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

#[test]
fn whole_requests_are_decided_as_go_does() {
    let text = read("decisions.txt", "gwaf-golden-decisions 1\n");
    let counts = compare(&text, |name, out| Some(waf(name, out)));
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
        counts.more_than(20, reason);
    }
    for kind in TargetKind::ALL {
        counts.more_than(20, &format!("value of {}", kind as u8));
    }
    for r in rules() {
        counts.more_than(10, &format!("match of {}", r.id));
    }
}
