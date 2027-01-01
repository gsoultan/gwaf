// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Counts how many harmless requests each rule matches.

use std::collections::{BTreeMap, BTreeSet};

use gwaf::{BuildError, Confidence, Mode, Reading, RuleId, TargetKind, Waf};

use crate::corpus::Request;

/// How many requests are kept as examples of what a rule matches.
const SAMPLES: usize = 5;

/// What was measured.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Report {
    /// How many requests there were.
    pub requests: usize,
    /// How many of them matched a rule of confidence `High` or `Certain`, which
    /// by default would have been refused.
    pub blocking: usize,
    /// The rules, those that matched most first.
    pub rules: Vec<RuleResult>,
}

/// How a rule did.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RuleResult {
    /// The rule.
    pub id: RuleId,
    /// What it is for.
    pub msg: String,
    /// What it claims.
    pub confidence: Confidence,
    /// How many requests it matched.
    pub hits: usize,
    /// The share of requests that is.
    pub rate: f64,
    /// Some of them.
    pub samples: Vec<Sample>,
    /// What all of them have in common.
    pub scope: Scope,
}

/// Where a rule matched.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Sample {
    /// The name of the request.
    pub request: String,
    /// The part of it.
    pub target: TargetKind,
    /// The name of the value.
    pub key: Vec<u8>,
    /// How the value had to be read.
    pub reading: Reading,
}

/// What every match of a rule has in common, if anything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scope {
    /// The path of the request.
    pub path: Option<String>,
    /// The part of the request.
    pub target: Option<TargetKind>,
    /// The name of the value.
    pub key: Option<Vec<u8>>,
}

impl Scope {
    fn narrow_to(&mut self, other: &Self) {
        if self.path != other.path {
            self.path = None;
        }
        if self.target != other.target {
            self.target = None;
        }
        if self.key != other.key {
            self.key = None;
        }
    }
}

impl RuleResult {
    /// Whether it matched no more often than its confidence allows.
    #[must_use]
    pub fn is_within_tier(&self) -> bool {
        self.rate <= self.confidence.max_false_positive_rate()
    }

    /// The highest confidence the measurement agrees with.
    #[must_use]
    pub fn measured_confidence(&self) -> Confidence {
        let mut tiers = Confidence::ALL.into_iter().rev();
        let fits = |c: &Confidence| self.rate <= c.max_false_positive_rate();
        tiers.find(fits).unwrap_or_default()
    }
}

impl Report {
    /// The smallest rate that can be told from zero. A rule that matched nothing
    /// was shown to be wrong less often than this, and not that it never is.
    #[must_use]
    #[expect(clippy::cast_precision_loss, reason = "a rate needs no more")]
    pub fn resolution(&self) -> f64 {
        1.0 / self.requests.max(1) as f64
    }

    /// The tiers of which there are too few requests to confirm one.
    #[must_use]
    pub fn unproven_tiers(&self) -> Vec<Confidence> {
        let tiers = Confidence::ALL.into_iter().rev();
        tiers
            .filter(|c| c.max_false_positive_rate() < self.resolution())
            .collect()
    }

    /// The share of requests that would have been refused.
    #[must_use]
    #[expect(clippy::cast_precision_loss, reason = "a rate needs no more")]
    pub fn blocking_rate(&self) -> f64 {
        self.blocking as f64 * self.resolution()
    }

    /// Whether so many would have been refused that there are likely attacks
    /// among them. An exception made for one of those would let it pass.
    #[must_use]
    pub fn has_attacks(&self) -> bool {
        self.blocking_rate() > Confidence::High.max_false_positive_rate()
    }
}

/// How many requests it takes to see one wrong match at the rate a tier allows.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "rates are between 0.0001 and 1"
)]
pub fn requests_needed(tier: Confidence) -> usize {
    (1.0 / tier.max_false_positive_rate()) as usize + 1
}

/// A firewall with every core rule in use that refuses nothing, so that no match
/// keeps another from being seen.
pub fn waf() -> Result<Waf, BuildError> {
    Waf::builder()
        .mode(Mode::DetectionOnly)
        .min_confidence(Confidence::Heuristic)
        .fuel_limit(0)
        .build()
}

/// Puts each request through `waf` and counts which rules match it. Several
/// matches of a rule in one request are one.
#[must_use]
#[expect(clippy::cast_precision_loss, reason = "a rate needs no more")]
pub fn measure(waf: &Waf, corpus: &[Request]) -> Report {
    let rules = waf.rules();
    let mut results: BTreeMap<RuleId, RuleResult> = BTreeMap::new();
    for rule in rules.rules() {
        let result = RuleResult {
            id: rule.id,
            msg: rule.msg.clone().into_owned(),
            confidence: rule.confidence,
            hits: 0,
            rate: 0.0,
            samples: Vec::new(),
            scope: Scope::default(),
        };
        results.insert(rule.id, result);
    }
    let mut blocking = 0;
    for request in corpus {
        let mut seen = BTreeSet::new();
        let mut tx = waf.transaction();
        request.apply(&mut tx);
        tx.process_request_headers();
        collect(&tx, request, &mut seen, &mut results);
        if !request.body.is_empty() {
            tx.set_request_body(&request.body);
        }
        tx.process_request_body();
        collect(&tx, request, &mut seen, &mut results);
        let is_sure = |id| {
            results
                .get(id)
                .is_some_and(|r| r.confidence >= Confidence::High)
        };
        blocking += usize::from(seen.iter().any(is_sure));
    }
    let mut rules: Vec<_> = results.into_values().collect();
    for rule in &mut rules {
        rule.rate = rule.hits as f64 / corpus.len().max(1) as f64;
    }
    rules.sort_by_key(|r| std::cmp::Reverse(r.hits));
    Report {
        requests: corpus.len(),
        blocking,
        rules,
    }
}

/// Counts the matches of a phase for the rules that have none in `seen`.
fn collect(
    tx: &gwaf::Transaction,
    request: &Request,
    seen: &mut BTreeSet<RuleId>,
    results: &mut BTreeMap<RuleId, RuleResult>,
) {
    for m in tx.matches() {
        let Some(result) = results.get_mut(&m.rule.id) else {
            continue;
        };
        let scope = Scope {
            path: Some(request.split_target().0.to_owned()),
            target: Some(m.target),
            key: (!m.key.is_empty()).then(|| m.key.to_vec()),
        };
        if result.hits == 0 {
            result.scope = scope;
        } else {
            result.scope.narrow_to(&scope);
        }
        if !seen.insert(m.rule.id) {
            continue;
        }
        result.hits += 1;
        if result.samples.len() < SAMPLES {
            result.samples.push(Sample {
                request: request.name.clone(),
                target: m.target,
                key: m.key.to_vec(),
                reading: m.reading,
            });
        }
    }
}
