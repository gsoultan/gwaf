// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Runs the command as a user does.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

const CORPUS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/corpus/benign.jsonl"
);
const RULES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../gwaf-seclang/tests/generated/rules.conf"
);

/// Whether it succeeded, and what it said.
fn gwaf(args: &[&str]) -> (bool, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gwaf"));
    let done = command.args(args).output().unwrap();
    let text = |b| String::from_utf8(b).unwrap();
    (done.status.success(), text(done.stdout), text(done.stderr))
}

fn succeeds(args: &[&str]) -> String {
    let (is_ok, out, err) = gwaf(args);
    assert!(is_ok, "{args:?}: {err}");
    out
}

fn fails(args: &[&str]) -> String {
    let (is_ok, out, err) = gwaf(args);
    assert!(!is_ok, "{args:?}: {out}");
    err
}

#[test]
fn rules_are_measured() {
    let out = succeeds(&["calibrate", "-corpus", CORPUS, "-v"]);
    assert!(out.contains("Every rule is as sure as it claims to be."));
    assert!(out.lines().filter(|l| l.starts_with("ok ")).count() > 100);

    let out = succeeds(&["lint", "--corpus", CORPUS]);
    assert!(out.contains("2010      7"), "{out}");
    let err = fails(&["lint", "-corpus", CORPUS, "-max-selectivity=0.5"]);
    assert!(err.contains("run on more than 50% of requests"), "{err}");

    let out = succeeds(&["tune", "-corpus", CORPUS]);
    assert!(out.contains("rule: Some(RuleId(5913))"), "{out}");
    let out = succeeds(&["tune", "-corpus", CORPUS, "-schema"]);
    assert!(out.starts_with("{\n  \"openapi\""));
}

#[test]
fn rules_and_requests_are_explained() {
    let out = succeeds(&["explain", "7002"]);
    assert!(out.contains("operator:   detect_nosqli"));
    let out = succeeds(&["explain", "-target", "/?q=1'+or+'1'='1"]);
    assert!(out.starts_with("blocked") && out.contains("rule: Some(RuleId(2010))"));
    let out = succeeds(&["explain", "-body", r#"{"q": "<script>alert(1)</script>"}"#]);
    assert!(out.contains("rule 3910"), "{out}");
    let out = succeeds(&["explain", "-arg", "q=hello", "-header", "Accept: text/html"]);
    assert!(out.starts_with("allowed"));
    assert!(fails(&["explain", "1"]).contains("there is no core rule 1"));
}

#[test]
fn rules_are_converted() {
    let out = succeeds(&["report", "-conf", "high", RULES]);
    assert!(out.starts_with("15 directives made 9 rules."), "{out}");
    let out = succeeds(&["convert", "-conf", "high", "-prefix", "500000", RULES]);
    assert!(out.contains("id: RuleId(500001)"));
    assert!(fails(&["convert", "-conf", "high", "-strict", RULES]).contains("rule 9"));
    assert!(fails(&["convert", RULES]).contains("-conf has to be"));
}

#[test]
fn mistakes_are_named() {
    assert!(fails(&[]).contains("Usage: gwaf"));
    assert!(fails(&["calibrate", "-x"]).contains("unknown option -x"));
    assert!(fails(&["calibrate", "-corpus"]).contains("-corpus needs a value"));
    assert!(fails(&["calibrate", "-corpus", "missing"]).contains("missing: "));
    assert!(fails(&["tune", "-min-samples", "x"]).contains("-min-samples x is not a number"));
}
