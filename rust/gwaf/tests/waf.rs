// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! What the firewall promises apart from what it finds.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use gwaf::op::contains;
use gwaf::{
    Action, BuildError, Confidence, Exception, FailMode, Limits, Mode, Operator, Phase, Problem,
    Reason, Rule, TargetKind, Waf,
};

fn rule(id: u32, phase: Phase, op: impl Operator, action: Action) -> Rule {
    Rule {
        actions: vec![action],
        confidence: Confidence::Certain,
        msg: "test".into(),
        ..Rule::new(id, phase, TargetKind::Args, op)
    }
}

fn blocks(needle: &str) -> Rule {
    let op = contains(needle);
    rule(1_000_001, Phase::RequestHeaders, op, Action::Block)
}

fn is_blocked(waf: &Waf, target: &str) -> bool {
    let mut tx = waf.transaction();
    tx.set_request_line("GET", target, "HTTP/1.1");
    tx.process_request_headers().is_blocked()
}

#[test]
fn a_decision_is_final_and_told_once() {
    let told = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&told);
    let waf = Waf::builder()
        .without_core_rules()
        .rules([blocks("attack")])
        .fail_mode(FailMode::Open)
        .limits(Limits {
            body: 10,
            ..Limits::default()
        })
        .on_decision(move |_| {
            count.fetch_add(1, Ordering::Relaxed);
        })
        .build()
        .unwrap();
    let mut tx = waf.transaction();
    tx.set_request_line("POST", "/?q=attack", "HTTP/1.1");
    assert!(tx.process_request_headers().is_blocked());
    tx.set_request_body([b'x'; 11]);
    let d = tx.process_request_body();
    assert_eq!((d.is_blocked(), d.reason()), (true, Reason::Rule));
    assert_eq!(told.load(Ordering::Relaxed), 1);
}

#[test]
fn an_exception_covers_only_what_it_names() {
    let rules = || {
        let block = |id, needle| {
            let op = contains(needle);
            rule(id, Phase::RequestHeaders, op, Action::Block)
        };
        [block(1_000_001, "alpha"), block(1_000_002, "attack")]
    };
    let waf = Waf::builder()
        .without_core_rules()
        .rules(rules())
        .build()
        .unwrap();
    let mut tx = waf.transaction();
    tx.set_request_line("GET", "/a?x=alpha", "HTTP/1.1");
    let d = tx.process_request_headers();
    let exception = d.finding().unwrap().narrowest_exception();

    let waf = Waf::builder()
        .without_core_rules()
        .rules(rules())
        .exception(exception);
    let waf = waf.build().unwrap();
    assert!(!is_blocked(&waf, "/a?x=alpha"));
    for other in [
        "/b?x=alpha",
        "/a?y=alpha",
        "/a?x=alpha&y=attack",
        "/a?x=alpha+attack",
        "/a?x=alpha&x=attack",
    ] {
        assert!(is_blocked(&waf, other), "{other}");
    }
}

#[test]
fn an_exception_for_everything_is_refused() {
    let waf = Waf::builder()
        .without_core_rules()
        .exception(Exception::default())
        .build();
    assert!(matches!(waf, Err(BuildError::Exception(_))));
}

/// The rules can be replaced while requests are under way, and each request is
/// held to one set from its beginning to its end.
#[test]
fn swapping_rules_takes_effect_on_every_thread() {
    let waf = Waf::builder()
        .without_core_rules()
        .rules([blocks("old")])
        .build()
        .unwrap();
    let mut before = waf.transaction();
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..200 {
                    assert!(is_blocked(&waf, "/?q=old+new"));
                }
            });
        }
        waf.swap_rules(waf.compile(vec![blocks("new")]).unwrap());
    });
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                assert!(is_blocked(&waf, "/?q=new"));
                assert!(!is_blocked(&waf, "/?q=old"));
            });
        }
    });
    before.set_request_line("GET", "/?q=old", "HTTP/1.1");
    assert!(before.process_request_headers().is_blocked());
    assert_eq!(waf.rules().rules().len(), 1);
}

/// What one request held must not be seen by the next one to use its memory.
#[test]
fn nothing_is_left_over_from_the_request_before() {
    let waf = Waf::builder()
        .without_core_rules()
        .rules([blocks("attack")])
        .mode(Mode::DetectionOnly)
        .build()
        .unwrap();
    for _ in 0..3 {
        let mut tx = waf.transaction();
        tx.set_request_line("POST", "/?q=attack", "HTTP/1.1");
        tx.add_request_header("Content-Encoding", "br");
        assert_eq!(tx.process_request_headers().reason(), Reason::Rule);
        tx.set_request_body("{");
        drop(tx);

        let mut tx = waf.transaction();
        assert_eq!(tx.matches().count(), 0);
        tx.set_request_line("POST", "/", "HTTP/1.1");
        tx.process_request_headers();
        tx.set_request_body("fine");
        let d = tx.process_request_body();
        assert_eq!((d.reason(), d.score()), (Reason::NoMatch, 0));
        assert!(d.finding().is_none() && tx.body_error().is_none());
    }
}

#[test]
fn rules_that_cannot_work_are_named() {
    let waf = Waf::builder()
        .without_core_rules()
        .rules([blocks("x")])
        .build()
        .unwrap();
    let found: Vec<_> = waf.diagnostics().iter().map(|d| d.problem).collect();
    assert_eq!(found, [Problem::QueryOnly]);

    let first = blocks("x");
    let copy = Rule {
        derived_from: Some(first.id),
        ..rule(1_000_002, Phase::RequestBody, contains("x"), Action::Block)
    };
    let waf = Waf::builder()
        .without_core_rules()
        .rules([first, copy])
        .build()
        .unwrap();
    assert!(waf.diagnostics().is_empty());
}

/// Only so many matches are kept, and a refusal still names the worst of all.
#[test]
fn many_small_matches_keep_the_worst_one() {
    let waf = Waf::builder()
        .without_core_rules()
        .rules([
            rule(
                1_000_001,
                Phase::RequestHeaders,
                contains("a"),
                Action::Score,
            ),
            Rule {
                severity: gwaf::Severity::Critical,
                ..rule(
                    1_000_002,
                    Phase::RequestHeaders,
                    contains("b"),
                    Action::Score,
                )
            },
        ])
        .build()
        .unwrap();
    let mut tx = waf.transaction();
    tx.set_request_line(
        "GET",
        "/?".to_owned() + &"k=a&".repeat(900) + "k=ab",
        "HTTP/1.1",
    );
    let d = tx.process_request_headers();
    assert_eq!(d.reason(), Reason::Threshold);
    assert_eq!(d.finding().unwrap().rule().id.0, 1_000_002);
    assert!(tx.matches().count() <= 256);
    assert_eq!(d.score(), 901 * 2 + 5);
}
