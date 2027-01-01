// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Measures rules on a corpus with attacks in it, and compares the counts with
//! those of the Go library.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    dead_code
)]

#[path = "../../gwaf/tests/common/mod.rs"]
mod common;

use std::collections::BTreeMap;

use common::{number, read};
use gwaf::Confidence;
use gwaf_tools::{load, measure, requests_needed, selectivity, waf};

#[test]
fn rules_match_as_often_as_in_go() {
    let text = read("calibrate.txt", "gwaf-golden-calibrate 1\n");
    let lines = |kind: char| {
        text.lines()
            .filter_map(move |l| l.strip_prefix([kind, ' ']))
    };
    let lines = |kind: char| {
        lines(kind)
            .filter_map(|l| l.strip_prefix(' '))
            .collect::<Vec<_>>()
    };
    let corpus = load(lines('q').join("\n").as_bytes()).unwrap();
    assert!(corpus.len() > 2000);
    assert_eq!(corpus[0].name, "0 \u{2028}\u{1}\\/\u{1f600}");

    let waf = waf().unwrap();
    let report = measure(&waf, &corpus);
    assert_eq!(report.blocking, number(lines('b')[0]));
    assert!(report.has_attacks());
    let parse = |l: &str| l.split(' ').map(str::to_owned).collect::<Vec<_>>();
    let want: BTreeMap<_, _> = lines('c')
        .into_iter()
        .map(parse)
        .map(|f| (number(&f[0]), number(&f[1])))
        .collect();
    let got: BTreeMap<_, _> = report
        .rules
        .iter()
        .map(|r| (r.id.0 as usize, r.hits))
        .collect();
    assert_eq!(got, want);
    assert!(want.values().filter(|n| **n > 0).count() > 90);

    let mut wrong = Vec::new();
    let runs = selectivity(&waf, &corpus);
    let runs: BTreeMap<_, _> = runs.iter().map(|r| (r.id.0 as usize, r)).collect();
    assert_eq!(runs.len(), want.len());
    for f in lines('s').into_iter().map(parse) {
        let rule = runs[&number(&f[0])];
        // A literal that holds another one is left out here.
        let most = f[2].split(',').next().unwrap();
        if (rule.requests, rule.literals[0].requests) != (number(&f[1]), number(most)) {
            wrong.push(format!("{f:?} {rule:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_corpus_that_is_wrong_is_refused() {
    let error = |line: &str| load(format!("# x\n\n{line}").as_bytes()).unwrap_err();
    for (line, what) in [
        ("x", "an object is expected"),
        (r#"{"target" "/"}"#, "a colon is missing"),
        (r#"{"target": "/" "name": "a"}"#, "a comma is missing"),
        (r#"{"target": "/"#, "a string is not closed"),
        (r#"{"target": "\q"}"#, "an escape is unknown"),
        (r#"{"target": "\u12"}"#, "an escape is incomplete"),
        (
            r#"{"target": "\ud83d\u0041"}"#,
            "half of a surrogate pair is missing",
        ),
        (r#"{"target": "/"} {}"#, "there is more after the object"),
        (
            r#"{"taget": "/"}"#,
            "the field \"taget\" is unknown or of another type",
        ),
        (
            r#"{"args": "/"}"#,
            "the field \"args\" is unknown or of another type",
        ),
    ] {
        let e = error(line);
        assert_eq!((e.line, e.what.as_str()), (3, what), "{line}");
    }
}

#[test]
fn a_suggestion_covers_what_all_matches_have_in_common() {
    let request = |path: &str, arg: &str| {
        format!(r#"{{"target": "{path}", "args": {{"{arg}": "<script>alert(1)</script>"}}}}"#)
    };
    let scope = |lines: &[String]| {
        let report = measure(&waf().unwrap(), &load(lines.join("\n").as_bytes()).unwrap());
        let rule = report.rules.into_iter().find(|r| r.id.0 == 3010).unwrap();
        assert_eq!(rule.hits, lines.len());
        assert_eq!(rule.measured_confidence(), Confidence::Heuristic);
        (rule.scope.path, rule.scope.key)
    };
    let mut lines = vec![request("/a", "q"); 7];
    let (path, key) = (Some("/a".to_owned()), Some(b"q".to_vec()));
    assert_eq!(scope(&lines), (path, key.clone()));
    // One that is not among the samples counts as well.
    lines.push(request("/b", "q"));
    assert_eq!(scope(&lines), (None, key));
    lines.push(request("/b", "r"));
    assert_eq!(scope(&lines), (None, None));
}

#[test]
fn few_requests_prove_little() {
    let waf = waf().unwrap();
    let corpus = load(br#"{"target": "/"}"#).unwrap();
    let report = measure(&waf, &vec![corpus[0].clone(); 1500]);
    assert_eq!(report.unproven_tiers(), [Confidence::Certain]);
    assert_eq!(requests_needed(Confidence::Certain), 10_001);
}
