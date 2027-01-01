// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Compares rules with the description of them in `rulesets.txt`.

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
        assert_eq!(*want, prefix.clone() + &describe(rule));
    }
    assert_eq!(want.len(), rules.len());
}

fn describe(r: &Rule) -> String {
    let list = |mut items: Vec<String>, sorted: bool| {
        if sorted {
            items.sort();
            items.dedup();
        }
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
        list(targets.collect(), false),
        list(
            r.transforms.iter().map(|t| t.name().to_owned()).collect(),
            false
        ),
        r.severity as u8,
        r.confidence as u8,
        match *r.actions {
            [Action::Block] => "block",
            [Action::Log] => "log",
            _ => "other",
        },
        r.op.cost(),
        r.op.name().replace(' ', "_"),
        hex(r.msg.as_bytes()),
        list(r.tags.iter().map(ToString::to_string).collect(), false),
        list(
            literals.map(|l| hex(&l.to_ascii_lowercase())).collect(),
            true
        ),
    )
}
