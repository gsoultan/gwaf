// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Holds every detector to what its Go original finds in the same values.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use common::{read, unhex};
use gwaf::detect::graphql::{self, GraphQl, Limits};
use gwaf::detect::javaser::Javaser;
use gwaf::detect::ldapi::Ldapi;
use gwaf::detect::nosqli;
use gwaf::detect::phpi::Phpi;
use gwaf::detect::promptinjection::PromptInjection;
use gwaf::detect::shelli::{CommandSink, Shelli};
use gwaf::detect::sqli::Sqli;
use gwaf::detect::ssti::Ssti;
use gwaf::detect::xss::Xss;
use gwaf::detect::{Detector, Verdict};
use gwaf::{EvalContext, Operator, TargetKind};

fn operators() -> Vec<(&'static str, Box<dyn Operator>)> {
    use nosqli::Signal;
    let written = Signal::QUERY_OPERATOR
        | Signal::UPDATE_OPERATOR
        | Signal::AMBIGUOUS_OPERATOR
        | Signal::PIPELINE_WRITE;
    vec![
        ("sqli", Box::new(Sqli.operator())),
        ("xss", Box::new(Xss.operator())),
        ("shelli", Box::new(Shelli.operator())),
        ("shelli3", Box::new(Shelli.operator_at(3))),
        ("ldapi", Box::new(Ldapi.operator())),
        ("javaser", Box::new(Javaser.operator())),
        ("phpi", Box::new(Phpi.operator())),
        ("ssti", Box::new(Ssti.operator())),
        ("prompt", Box::new(PromptInjection.operator())),
        ("nosqli", Box::new(nosqli::operator(written))),
        (
            "nosqlieval",
            Box::new(nosqli::operator(Signal::EVAL_OPERATOR)),
        ),
        (
            "graphql",
            Box::new(GraphQl::default().operator(graphql::Signal::EXCESSIVE_DEPTH)),
        ),
        ("sink", Box::new(CommandSink)),
    ]
}

/// Writes what the recorder writes.
fn report(out: &mut String, graphql: &GraphQl, ops: &[(&str, Box<dyn Operator>)], v: &[u8]) {
    macro_rules! verdict {
        ($name:literal, $v:expr) => {
            let Verdict {
                signals,
                score,
                span,
            } = $v;
            if signals.bits() != 0 {
                let _ = writeln!(
                    out,
                    "{} {} {score} {} {}",
                    $name,
                    signals.bits(),
                    span.off,
                    span.len
                );
            }
        };
    }
    verdict!("sqli", Sqli.analyze(v));
    verdict!("xss", Xss.analyze(v));
    verdict!("shelli", Shelli.analyze(v));
    verdict!("command", Shelli.analyze_command(v));
    verdict!("ldapi", Ldapi.analyze(v));
    verdict!("javaser", Javaser.analyze(v));
    verdict!("phpi", Phpi.analyze(v));
    verdict!("ssti", Ssti.analyze(v));
    verdict!("prompt", PromptInjection.analyze(v));
    verdict!("nosqli", nosqli::analyze(v));
    let g = graphql.analyze(v);
    if g.signals.bits() != 0 {
        let _ = writeln!(
            out,
            "graphql {} {} {} {}",
            g.signals.bits(),
            g.depth,
            g.fields,
            g.max_alias
        );
    }
    if v.len() > 8 << 10 {
        for (name, op) in ops {
            if let Some(span) = op.eval(&EvalContext::new(TargetKind::Args), v) {
                let _ = writeln!(out, "op {name} {} {}", span.off, span.len);
            }
        }
    }
}

#[test]
fn every_detector_finds_what_the_go_one_finds() {
    let text = read("detectors.txt", "gwaf-golden-detectors 1\n");
    let (header, values) = text.split_once("\nv ").unwrap();
    let ops = operators();

    let recorded: BTreeMap<&str, Vec<Vec<u8>>> = header
        .lines()
        .filter_map(|l| l.strip_prefix("literals "))
        .map(|l| {
            let (name, lits) = l.split_once(' ').unwrap();
            (name, lits.split(' ').map(unhex).collect())
        })
        .collect();
    assert_eq!(recorded.len(), ops.len());
    for (name, op) in &ops {
        let text = |l: &[u8]| l.escape_ascii().to_string();
        let ours: BTreeSet<_> = op.literals().iter().map(|l| text(l)).collect();
        let theirs: BTreeSet<_> = recorded[name].iter().map(|l| text(l)).collect();
        let differ: Vec<_> = ours.symmetric_difference(&theirs).collect();
        assert!(differ.is_empty(), "the literals of {name}: {differ:?}");
    }

    let graphql = GraphQl::new(Limits {
        max_depth: 4,
        max_fields: 30,
        max_aliases: 3,
    });
    let mut found: BTreeMap<(String, u32), usize> = BTreeMap::new();
    let mut wrong: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut out = String::new();
    let mut count = 0;
    for record in values.split("\nv ") {
        count += 1;
        let record = record.trim_end();
        let (hex, want) = record.split_once('\n').unwrap_or((record, ""));
        let value = unhex(hex);
        out.clear();
        report(&mut out, &graphql, &ops, &value);
        for line in want.lines() {
            let mut f = line.split(' ');
            let (name, bits) = (f.next().unwrap(), f.next().unwrap());
            if name == "op" {
                *found.entry((bits.into(), 99)).or_default() += 1;
                continue;
            }
            let bits: u32 = bits.parse().unwrap();
            for bit in (0..32).filter(|b| bits & (1 << b) != 0) {
                *found.entry((name.into(), bit)).or_default() += 1;
            }
        }
        if out.trim_end() == want {
            continue;
        }
        let differs = |a: &str, b: &str| {
            a.lines()
                .filter(|l| !b.lines().any(|m| m == *l))
                .map(String::from)
                .collect::<Vec<_>>()
        };
        let (go, rust) = (differs(want, &out), differs(&out, want));
        let first = go.iter().chain(&rust).next().cloned().unwrap_or_default();
        let name = first.split(' ').next().unwrap().to_string();
        let shown = String::from_utf8_lossy(&value[..value.len().min(300)]).into_owned();
        wrong
            .entry(name)
            .or_default()
            .push(format!("{shown:?}\n    go   {go:?}\n    rust {rust:?}"));
    }
    let mut message = String::new();
    for (name, all) in &mut wrong {
        all.sort_by_key(String::len);
        let _ = writeln!(message, "{name} differs on {} values", all.len());
        for w in all.iter().take(3) {
            let _ = writeln!(message, "  {w}");
        }
    }
    assert!(message.is_empty(), "{message}");

    // Agreement that nothing was found would prove nothing.
    assert!(count > 100_000, "only {count} values recorded");
    // The sink reads the argument a name belongs to, and here there is none.
    for (name, _) in ops.iter().filter(|(name, _)| *name != "sink") {
        let n = found.get(&((*name).into(), 99)).copied().unwrap_or(0);
        assert!(n > 0, "the operator of {name} never matched");
    }
    for (name, signals) in [
        ("sqli", 11),
        ("xss", 11),
        ("shelli", 9),
        ("command", 9),
        ("ldapi", 5),
        ("javaser", 8),
        ("phpi", 10),
        ("ssti", 7),
        ("prompt", 8),
        ("nosqli", 5),
        ("graphql", 5),
    ] {
        for bit in 0..signals {
            let n = found.get(&(name.into(), bit)).copied().unwrap_or(0);
            assert!(n > 20, "{name} reported signal {bit} only {n} times");
        }
    }
}

/// A detector is charged the same fuel whatever it reads, so one that took
/// longer than the value is long would be a way to hold a core.
#[test]
fn every_detector_takes_time_in_proportion_to_the_value() {
    const SMALL: usize = 2 << 10;
    const LARGE: usize = 32 << 10;
    let ops = operators();
    let text = read("detectors.txt", "gwaf-golden-detectors 1\n");
    let mut seeds: Vec<Vec<u8>> = text
        .lines()
        .filter_map(|l| l.strip_prefix("v "))
        .filter(|h| h.len() < 48)
        .step_by(37)
        .map(unhex)
        .filter(|v| !v.is_empty())
        .take(1500)
        .collect();
    seeds.extend(
        [
            "<a",
            "<",
            "$(",
            "`",
            "'",
            "\"",
            "/*",
            "{{",
            "${",
            "$a[",
            "(&",
            "{a",
            "\\",
            "*",
            "?",
            "&#",
            "human:",
            "\"role\"",
            "-->",
            "(",
            "a ",
            " ",
            "[",
            "<?",
            "...a",
            "fragment a{...a",
        ]
        .map(|s| s.as_bytes().to_vec()),
    );
    let fastest = |op: &dyn Operator, v: &[u8], runs: usize| {
        (0..runs)
            .map(|_| {
                let start = Instant::now();
                std::hint::black_box(op.eval(&EvalContext::new(TargetKind::Args), v));
                start.elapsed()
            })
            .min()
            .unwrap()
    };
    for (name, op) in &ops {
        for seed in &seeds {
            let large: Vec<u8> = seed.iter().copied().cycle().take(LARGE).collect();
            // 30 ns a byte is far above what any of them needs.
            if fastest(&**op, &large, 1) < Duration::from_micros(1000) {
                continue;
            }
            let small = fastest(&**op, &large[..SMALL], 20).max(Duration::from_micros(2));
            let ratio = fastest(&**op, &large, 5).as_secs_f64() / small.as_secs_f64();
            assert!(
                ratio < 3.0 * (LARGE / SMALL) as f64,
                "{name} takes {ratio:.0} times as long for {} times as much of {:?}",
                LARGE / SMALL,
                String::from_utf8_lossy(seed)
            );
        }
    }
}
