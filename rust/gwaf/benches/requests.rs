// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Whole requests, the same ones as `TestLatencyDistribution` and the
//! benchmarks in `bench_test.go`, so that the two engines can be compared line
//! by line. Allocations are counted by `tests/allocations.rs`, not here.

#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use gwaf::{Action, Confidence, Phase, Rule, Severity, TargetKind, Waf, op};

const SAMPLES: usize = 200_000;

fn benign_json(size: usize) -> String {
    let mut out = String::from(r#"{"items":["#);
    let mut i = 0;
    while out.len() < size - 64 {
        if i > 0 {
            out.push(',');
        }
        let qty = i % 10 + 1;
        out +=
            &format!(r#"{{"id":{i},"sku":"SKU-{i:06}","qty":{qty},"note":"standard delivery"}}"#);
        i += 1;
    }
    out + "]}"
}

fn latency(name: &str, mut run: impl FnMut()) {
    (0..2000).for_each(|_| run());
    let mut times: Vec<Duration> = (0..SAMPLES)
        .map(|_| {
            let start = Instant::now();
            run();
            start.elapsed()
        })
        .collect();
    times.sort_unstable();
    let at = |permille: usize| times[SAMPLES * permille / 1000];
    println!(
        "{name:<34} p50 {:>9.2?}  p90 {:>9.2?}  p99 {:>9.2?}  p99.9 {:>9.2?}  max {:>9.2?}",
        at(500),
        at(900),
        at(990),
        at(999),
        times[SAMPLES - 1]
    );
}

/// The median of five runs of about half a second each, as `-count=5` gives.
fn mean(name: &str, mut run: impl FnMut()) {
    let start = Instant::now();
    let mut warm = 0u32;
    while start.elapsed() < Duration::from_millis(200) {
        run();
        warm += 1;
    }
    let rounds = warm * 5 / 2 + 1;
    let mut times = [0; 5].map(|_| {
        let start = Instant::now();
        (0..rounds).for_each(|_| run());
        start.elapsed() / rounds
    });
    times.sort_unstable();
    println!("{name:<34} {:>9.2?}", times[2]);
}

fn main() {
    let waf = Waf::builder().build().unwrap();
    let body = benign_json(1024);

    latency("benign GET, no body", || {
        let mut tx = waf.transaction();
        tx.set_request_line("GET", "/api/v1/orders/12345", "HTTP/1.1");
        tx.set_remote_addr("192.0.2.1");
        tx.add_request_header("User-Agent", "Mozilla/5.0");
        tx.add_request_header("Accept", "application/json");
        tx.process_request_headers();
        black_box(tx.process_request_body());
    });
    latency("benign GET with query arguments", || {
        let mut tx = waf.transaction();
        let uri = "/api/v2/search?q=running+shoes&page=2&sort=price_asc";
        tx.set_request_line("GET", uri, "HTTP/1.1");
        tx.set_remote_addr("192.0.2.1");
        tx.add_request_header("User-Agent", "Mozilla/5.0");
        tx.process_request_headers();
        black_box(tx.process_request_body());
    });
    latency("benign POST, 1 KiB JSON", || {
        let mut tx = waf.transaction();
        tx.set_request_line("POST", "/api/v1/orders", "HTTP/1.1");
        tx.set_remote_addr("192.0.2.1");
        tx.add_request_header("Content-Type", "application/json");
        tx.add_request_header("User-Agent", "Mozilla/5.0");
        tx.process_request_headers();
        tx.set_request_body(&body);
        assert!(!tx.process_request_body().is_blocked());
    });
    latency("blocked SQL injection", || {
        let mut tx = waf.transaction();
        tx.set_request_line("GET", "/search", "HTTP/1.1");
        tx.add_argument("q", "1' OR 1=1--");
        assert!(tx.process_request_headers().is_blocked());
        black_box(tx.process_request_body());
    });

    let large = benign_json(1 << 20);
    mean("BenignLargeBody, 1 MiB", || {
        let mut tx = waf.transaction();
        tx.set_request_line("POST", "/api/v1/bulk", "HTTP/1.1");
        tx.process_request_headers();
        tx.set_request_body(&large);
        black_box(tx.process_request_body());
    });
    let page: Vec<u8> = (b'a'..=b'z').cycle().take(256 << 10).collect();
    mean("ResponseText", || {
        let mut tx = waf.transaction();
        tx.set_request_line("GET", "/asset", "HTTP/1.1");
        tx.process_request_headers();
        tx.set_response_status(200);
        tx.add_response_header("Content-Type", "text/html");
        tx.process_response_headers();
        for chunk in page.chunks(32 << 10) {
            tx.write_response_body(chunk);
        }
        assert!(!tx.process_response_body().is_blocked());
    });
    mean("Attack", || {
        let mut tx = waf.transaction();
        tx.set_request_line("GET", "/search", "HTTP/1.1");
        tx.add_argument("id", "1' OR 1=1-- UNION SELECT password FROM users");
        assert!(tx.process_request_headers().is_blocked());
    });
    let args: Vec<(String, String)> = (0..200)
        .map(|i| (format!("field_{i}"), format!("value-{i}-abcdefghijklmnop")))
        .collect();
    mean("ManyArgs", || {
        let mut tx = waf.transaction();
        tx.set_request_line("POST", "/form", "HTTP/1.1");
        for (name, value) in &args {
            tx.add_argument(name, value);
        }
        black_box(tx.process_request_headers());
    });
    for n in [10, 100, 1000, 10_000] {
        let rules = (0..n).map(|i| {
            let literal = op::contains(format!("synthetic_attack_token_{i:06}"));
            Rule {
                actions: vec![Action::Block],
                severity: Severity::Error,
                confidence: Confidence::Certain,
                ..Rule::new(
                    100_000 + i,
                    Phase::RequestHeaders,
                    TargetKind::Args,
                    literal,
                )
            }
        });
        let waf = Waf::builder()
            .without_core_rules()
            .rules(rules)
            .build()
            .unwrap();
        mean(&format!("RulesetScaling, {n} rules"), || {
            let mut tx = waf.transaction();
            tx.set_request_line("GET", "/api/v1/orders/12345", "HTTP/1.1");
            tx.add_request_header("User-Agent", "Mozilla/5.0");
            tx.add_argument("q", "an ordinary search query with no attack content");
            black_box(tx.process_request_headers());
        });
    }
}
