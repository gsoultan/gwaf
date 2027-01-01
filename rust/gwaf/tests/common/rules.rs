// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Compares rules with the description of them in `rulesets.txt`.

use std::collections::BTreeSet;

use gwaf::{Action, Builder, Confidence, Rule, Waf};

use crate::common::requests::hex;

/// A firewall in which every rule only scores, so that all matches are seen.
pub fn scoring(mut rules: Vec<Rule>) -> Builder {
    for rule in &mut rules {
        rule.actions = vec![Action::ScoreBy(1)];
    }
    Waf::builder()
        .without_core_rules()
        .rules(rules)
        .min_confidence(Confidence::Low)
        .threshold(1 << 20)
        .fuel_limit(1 << 40)
        .origins(["shop.example.com"])
}

pub fn assert_same_rules(text: &str, set: &str, rules: &[Rule]) {
    let prefix = format!("R {set} ");
    let want: Vec<&str> = text.lines().filter(|l| l.starts_with(&prefix)).collect();
    for (want, rule) in want.iter().zip(rules) {
        assert_eq!(
            without_spare_literals(want),
            prefix.clone() + &describe(rule)
        );
    }
    assert_eq!(want.len(), rules.len());
}

/// A literal that contains another one adds nothing, and is left out here.
pub fn without_spare_literals(line: &str) -> String {
    let (line, literals) = line.rsplit_once(' ').unwrap();
    format!("{line} {}", needed(literals.split(',')))
}

pub fn describe(r: &Rule) -> String {
    let list = |items: Vec<String>| {
        if items.is_empty() {
            return "-".to_owned();
        }
        items.join(",")
    };
    let targets = r.targets.iter();
    let targets = targets.map(|t| format!("{}:{}", t.kind as u8, t.name));
    let literals = r.op.literals().into_iter();
    format!(
        "{} {} {} {} {} {} {} {} {} {} {} {} {}",
        r.id,
        r.derived_from.map_or(0, |id| id.0),
        r.phase as u8,
        list(targets.collect()),
        list(r.transforms.iter().map(|t| t.name().to_owned()).collect()),
        r.severity as u8,
        r.confidence as u8,
        match *r.actions {
            [Action::Block] => "block",
            [Action::Log] => "log",
            [Action::Score] => "score",
            [Action::Allow] => "allow",
            _ => "other",
        },
        r.op.cost(),
        r.op.name().replace(' ', "_"),
        hex(r.msg.as_bytes()),
        list(r.tags.iter().map(ToString::to_string).collect()),
        needed(
            literals
                .map(|l| hex(&l.to_ascii_lowercase()))
                .collect::<Vec<_>>()
                .iter()
                .map(String::as_str)
        ),
    )
}

/// The literals, in hexadecimal, without those that contain another.
fn needed<'a>(literals: impl Iterator<Item = &'a str>) -> String {
    let all: BTreeSet<&str> = literals.collect();
    let contains = |a: &str, b: &str| a.match_indices(b).any(|(i, _)| i % 2 == 0);
    let is_needed = |l: &&&str| !all.iter().any(|o| o != *l && contains(l, o));
    let needed: Vec<&str> = all.iter().filter(is_needed).copied().collect();
    if needed.is_empty() {
        return "-".to_owned();
    }
    needed.join(",")
}
