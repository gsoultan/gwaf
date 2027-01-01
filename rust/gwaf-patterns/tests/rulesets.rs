// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Holds the leak rules and the signatures, and what they match, to those of the
//! Go library.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../gwaf/tests/common/mod.rs"]
mod common;

use common::read;
use common::requests::compare;
use common::rules::{assert_same_rules, scoring};
use gwaf_patterns::{leaks, signatures};

#[test]
fn the_rules_are_the_same() {
    let text = read("rulesets.txt", "gwaf-golden-rulesets 1\n");
    assert_same_rules(&text, "leaks", &leaks::rules().unwrap());
    assert_same_rules(&text, "signatures", &signatures::rules().unwrap());
}

#[test]
fn the_rules_match_the_same() {
    let text = read("rulesets.txt", "gwaf-golden-rulesets 1\n");
    let rules = |name: &str| match name {
        "leaks" => leaks::rules().ok(),
        "signatures" => signatures::rules().ok(),
        _ => None,
    };
    let counts = compare(&text, |name, _| {
        Some(scoring(rules(name)?).build().unwrap())
    });
    for rule in rules("leaks")
        .into_iter()
        .chain(rules("signatures"))
        .flatten()
    {
        counts.more_than(10, &format!("match of {}", rule.id));
    }
}
