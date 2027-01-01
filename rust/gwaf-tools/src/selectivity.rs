// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Counts how many harmless requests the literals of each rule let through to it.
//!
//! A rule with literals costs nothing on requests without one. A quote or an
//! equals sign is one too, and with it the rule runs on most of them.

use std::collections::BTreeSet;

use gwaf::testing::{PrefilterBuilder, Scratch};
use gwaf::{Exhausted, FuelMeter, RuleId, Waf};

use crate::corpus::Request;

/// How often a rule has to run.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Selectivity {
    /// The rule.
    pub id: RuleId,
    /// What it is for.
    pub msg: String,
    /// How many requests it runs on, which is all of them without literals.
    pub requests: usize,
    /// Its literals, those found most first.
    pub literals: Vec<LiteralUse>,
}

/// How many requests a literal is in.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LiteralUse {
    /// The literal.
    pub literal: Vec<u8>,
    /// How many.
    pub requests: usize,
}

/// Searches the values of each request for the literals of the rules that read
/// them. The rules that run most often come first.
#[must_use]
pub fn selectivity(waf: &Waf, corpus: &[Request]) -> Vec<Selectivity> {
    let rules = waf.rules();
    // A literal of a rule takes the place of a rule here, to be told apart.
    let mut builder = PrefilterBuilder::default();
    let mut literals = Vec::new();
    let mut groups = Vec::new();
    for (i, rule) in rules.rules().iter().enumerate() {
        let of_rule = rule.op.literals();
        builder.group(&rule.transforms, of_rule.iter().map(|l| [l]));
        groups.push(literals.len());
        literals.extend(of_rule.iter().map(|l| (i, l.to_vec())));
    }
    let prefilter = builder.build();
    let mut scratch = Scratch::default();
    let mut runs = vec![0; rules.rules().len()];
    let mut uses = vec![0; literals.len()];
    for request in corpus {
        let mut found = BTreeSet::new();
        for (kind, value) in request.values() {
            let reads = |i: usize| {
                let rule = rules.rules().get(i);
                rule.is_some_and(|r| r.targets.iter().any(|t| t.kind == kind))
            };
            let mut meter = FuelMeter::new(0);
            // Without a limit there is nothing to run out of.
            let _ = prefilter.run(
                value.as_bytes(),
                &mut meter,
                &mut scratch,
                reads,
                |i, _, candidates, _| {
                    let first = groups.get(i).copied().unwrap_or_default();
                    found.extend(candidates.iter().map(|n| first + n as usize));
                    Ok::<_, Exhausted>(())
                },
            );
        }
        let mut last = None;
        for n in found {
            if let Some(uses) = uses.get_mut(n) {
                *uses += 1;
            }
            let rule = literals.get(n).map(|(rule, _)| *rule);
            if rule != last {
                last = rule;
                if let Some(runs) = rule.and_then(|i| runs.get_mut(i)) {
                    *runs += 1;
                }
            }
        }
    }
    let mut out: Vec<_> = rules
        .rules()
        .iter()
        .zip(runs)
        .map(|(rule, requests)| Selectivity {
            id: rule.id,
            msg: rule.msg.clone().into_owned(),
            requests,
            literals: Vec::new(),
        })
        .collect();
    for ((rule, literal), requests) in literals.into_iter().zip(uses) {
        if let Some(rule) = out.get_mut(rule) {
            rule.literals.push(LiteralUse { literal, requests });
        }
    }
    for rule in &mut out {
        rule.literals.sort_by_key(|l| std::cmp::Reverse(l.requests));
        if rule.literals.is_empty() {
            rule.requests = corpus.len();
        }
    }
    out.sort_by_key(|r| std::cmp::Reverse(r.requests));
    out
}
