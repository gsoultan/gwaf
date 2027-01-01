// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Rules written as Rust, compiled and compared with those they came from.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    dead_code
)]

#[path = "../../gwaf/tests/common/mod.rs"]
mod common;
#[path = "generated/rules.rs"]
mod rules;

use common::rules::describe;
use gwaf::{Confidence, Waf};
use gwaf_seclang::{Error, Imported, Options, Source, parse};

const CONF: Source<'_> = Source {
    name: "rules.conf",
    data: include_bytes!("generated/rules.conf"),
};

fn imported() -> Imported {
    let options = Options {
        read_file: Some(&|_| Ok(b"etc/passwd\n\xff\"\\\n".to_vec())),
        ..Options::new(Confidence::High)
    };
    parse(&[CONF], &options).unwrap()
}

/// Write the file again with `UPDATE=1 cargo test -p gwaf-seclang`.
#[test]
fn generated_rules_are_those_imported() {
    let imported = imported();
    let source = imported.to_source();
    if std::env::var_os("UPDATE").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/generated/rules.rs");
        std::fs::write(path, &source).unwrap();
    }
    assert_eq!(source, include_str!("generated/rules.rs"));

    let generated = rules::rules().unwrap();
    assert_eq!(generated.len(), 10);
    let all = |rules: &[gwaf::Rule]| rules.iter().map(describe).collect::<Vec<_>>();
    assert_eq!(all(&generated), all(imported.rules()));
    let all =
        |rules: &[gwaf::Rule]| format!("{:?}", rules.iter().map(|r| &r.op).collect::<Vec<_>>());
    assert_eq!(all(&generated), all(imported.rules()));
    let exceptions = format!("{:?}", imported.exceptions);
    assert_eq!(format!("{:?}", rules::exceptions()), exceptions);
}

#[test]
fn generated_rules_protect() {
    let waf = Waf::builder()
        .without_core_rules()
        .rules(rules::rules().unwrap());
    let waf = rules::exceptions()
        .into_iter()
        .fold(waf, gwaf::Builder::exception);
    let waf = waf.min_confidence(Confidence::Low).build().unwrap();
    let is_blocked = |method: &str, uri: &str| {
        let mut tx = waf.transaction();
        tx.set_request_line(method, uri, "HTTP/1.1");
        tx.process_request_headers().is_blocked() || tx.process_request_body().is_blocked()
    };
    assert!(is_blocked("GET", "/?q=1+UNION++SELECT+2"));
    assert!(!is_blocked("GET", "/?comment=union+select"));
    assert!(is_blocked("TRACE", "/"));
    assert!(is_blocked("GE", "/"), "a part of a word is not one");
    assert!(!is_blocked("POST", "/?q=reunion"));
    assert!(is_blocked("GET", "/?q=1'+or+1=1--"));
    assert!(!is_blocked("GET", "/?sql=1'+or+1=1--"));
}

#[test]
fn limits_hold() {
    let options = Options::new(Confidence::High);
    let parse = |options: Options<'_>| parse(&[CONF], &options).map(|_| ());
    let strict = Options {
        strict: true,
        ..options
    };
    assert!(matches!(parse(strict), Err(Error::Untranslatable(s)) if s.rule == Some(9)));
    let short = Options {
        max_source_len: 100,
        ..options
    };
    assert!(matches!(parse(short), Err(Error::TooLong(_))));
    let few = Options {
        max_rules: 3,
        ..options
    };
    assert_eq!(parse(few), Err(Error::TooManyRules(9)));
}
