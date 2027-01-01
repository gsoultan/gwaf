// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Holds the rules gwaf ships, and what they match, to those of the Go library.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::read;
use common::requests::{compare, hex};
use common::rules::{assert_same_rules, scoring};
use gwaf::rulesets::{core, profiles};
use gwaf::{Confidence, Rule, Waf};

fn optional() -> Vec<Rule> {
    vec![
        core::loopback_ssrf(1_000_001),
        core::crlf_header(1_000_002),
        core::wordpress_hardening(1_000_003),
        core::command_sink(1_000_004),
        core::sql_sink(1_000_005),
        core::path_sink(1_000_006),
        core::ssrf_parameter(1_000_007),
    ]
}

#[test]
fn the_rules_are_the_same() {
    let text = read("rulesets.txt", "gwaf-golden-rulesets 1\n");
    assert_same_rules(&text, "attacks", &core::rules());
    assert_same_rules(&text, "optional", &optional());
}

#[test]
fn the_rules_match_the_same() {
    let text = read("rulesets.txt", "gwaf-golden-rulesets 1\n");
    let counts = compare(&text, |name, _| {
        let own = Waf::builder().origins(["shop.example.com"]);
        let waf = match name {
            "core" => own,
            "medium" => own.min_confidence(Confidence::Medium),
            "attacks" => scoring(core::rules()),
            "optional" => scoring(optional()),
            _ => return None,
        };
        Some(waf.build().unwrap())
    });
    for rule in core::rules().iter().chain(&optional()) {
        counts.more_than(10, &format!("match of {}", rule.id));
    }
}

#[test]
fn the_profiles_are_the_same() {
    let text = read("rulesets.txt", "gwaf-golden-rulesets 1\n");
    let want: Vec<&str> = text.lines().filter(|l| l.starts_with("X ")).collect();
    let got: Vec<String> = [
        ("wordpress", profiles::wordpress()),
        ("drupal", profiles::drupal()),
        ("laravel", profiles::laravel()),
        ("issue_tracker", profiles::issue_tracker()),
    ]
    .iter()
    .flat_map(|(name, set)| {
        set.iter().map(move |x| {
            format!(
                "X {name} {} {} {} {} {}",
                x.rule.unwrap(),
                String::from_utf8_lossy(x.path.as_deref().unwrap()),
                x.target.unwrap() as u8,
                String::from_utf8_lossy(x.key.as_deref().unwrap()),
                hex(x.note.as_bytes())
            )
        })
    })
    .collect();
    assert_eq!(got, want);
}
