// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Logs and counts decisions. That records say what Go's do is in `decisions.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::time::Duration;

use gwaf::audit::{Log, Record, Request};
use gwaf::metrics::Metrics;
use gwaf::{Decision, Severity, Waf};

fn decide(waf: &Waf, query: &str) -> Decision {
    let mut tx = waf.transaction();
    tx.set_request_line("GET", format!("/s?{query}"), "HTTP/1.1");
    tx.process_request_headers()
}

const SQLI: &str = "q=1'+OR+1=1--";
const XSS: &str = "q=<script>alert(1)</script>";

#[test]
fn a_client_cannot_fill_the_log() {
    let waf = Waf::builder().build().unwrap();
    for piece in ["k", "é", "<", "\u{1}", "%a3"] {
        let big = piece.repeat(1 << 20);
        let query = format!("{big}1'+OR+1=1--={big}1'+OR+1=1--");
        let mut tx = waf.transaction();
        tx.set_request_line("GET", format!("/{big}?{query}"), "HTTP/1.1");
        let decision = tx.process_request_headers();
        let request = Request {
            method: big.as_bytes(),
            path: big.as_bytes(),
            client_ip: &big,
            route: &big,
        };
        let line = Record::new(&decision, request).to_string();
        assert!(line.len() < 16 << 10, "{piece}: {} bytes", line.len());
        assert!(line.contains("…(truncated)"));
    }
}

#[test]
fn a_log_leaves_out_what_it_is_told_to() {
    let waf = Waf::builder().build().unwrap();
    let decisions = [decide(&waf, "q=hello"), decide(&waf, SQLI)];
    let lines = |configure: fn(&mut Log<Vec<u8>>)| {
        let mut log = Log::new(Vec::new());
        configure(&mut log);
        for decision in &decisions {
            log.write(&Record::new(decision, Request::default()))
                .unwrap();
        }
        String::from_utf8(log.into_inner()).unwrap().lines().count()
    };
    assert_eq!(lines(|_| {}), 2);
    assert_eq!(lines(|log| log.only_findings = true), 1);
    assert_eq!(lines(|log| log.min_severity = Severity::Critical), 2);
}

#[test]
fn lines_of_threads_do_not_mix() {
    let waf = Waf::builder().build().unwrap();
    let log = Log::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..50 {
                    let decision = decide(&waf, SQLI);
                    log.write(&Record::new(&decision, Request::default()))
                        .unwrap();
                }
            });
        }
    });
    let text = String::from_utf8(log.into_inner()).unwrap();
    assert_eq!(text.lines().count(), 400);
    let is_whole = |l: &str| l.starts_with(r#"{"time":""#) && l.ends_with("}}");
    assert!(text.lines().all(is_whole));
}

#[test]
fn decisions_are_counted() {
    let waf = Waf::builder().build().unwrap();
    let metrics = Metrics::default();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for (query, nanos) in [("q=hello", 900), (SQLI, 1200), (SQLI, 900), (XSS, 1000)] {
                    metrics.observe(&decide(&waf, query), Duration::from_nanos(nanos));
                }
            });
        }
    });
    metrics.observe_undeclared();
    let counts = metrics.snapshot();
    assert_eq!(
        (counts.requests, counts.blocked, counts.allowed),
        (16, 12, 4)
    );
    assert!((counts.block_rate() - 0.75).abs() < 1e-9);
    assert_eq!(counts.undeclared, 1);
    assert_eq!(counts.mean_latency, Duration::from_micros(1));
    assert_eq!(counts.max_latency, Duration::from_nanos(1200));
    assert_eq!(counts.by_severity[&Severity::Critical], 12);
    let top = counts.top_rules(1);
    assert_eq!(top.len(), 1);
    assert_eq!((top[0].1, counts.by_rule.len()), (8, 2));
    assert!(Metrics::default().snapshot().block_rate() < 1e-9);
}
