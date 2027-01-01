// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Counts decisions, for whatever shows them.
//!
//! ```
//! use std::time::Instant;
//!
//! use gwaf::Waf;
//! use gwaf::metrics::Metrics;
//!
//! let waf = Waf::builder().build()?;
//! let metrics = Metrics::default();
//!
//! let start = Instant::now();
//! let mut tx = waf.transaction();
//! tx.set_request_line("GET", "/search?q=1'+or+'1'='1", "HTTP/1.1");
//! metrics.observe(&tx.process_request_headers(), start.elapsed());
//!
//! let counts = metrics.snapshot();
//! assert_eq!((counts.requests, counts.blocked), (1, 1));
//! # Ok::<(), gwaf::BuildError>(())
//! ```

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use crate::decision::{Decision, Reason};
use crate::types::{RuleId, Severity};

/// Counts since it was made. It may be shared by threads.
///
/// There is a count for each rule that decided something and none for what a
/// client can choose, such as a path, so its size does not depend on traffic.
#[derive(Debug, Default)]
pub struct Metrics {
    blocked: AtomicU64,
    allowed: AtomicU64,
    undecided: AtomicU64,
    exhausted: AtomicU64,
    undeclared: AtomicU64,
    nanos: AtomicU64,
    max_nanos: AtomicU64,
    severities: [AtomicU64; 4],
    /// Locked for requests that a rule had something to say about, which are few.
    rules: Mutex<BTreeMap<RuleId, u64>>,
}

impl Metrics {
    /// Counts a request by the last decision about it and the time it took.
    pub fn observe(&self, decision: &Decision, elapsed: Duration) {
        let verdict = if decision.is_blocked() {
            &self.blocked
        } else {
            &self.allowed
        };
        verdict.fetch_add(1, Relaxed);
        match decision.reason() {
            Reason::Budget => drop(self.exhausted.fetch_add(1, Relaxed)),
            Reason::Limit | Reason::Framing | Reason::Undecidable => {
                self.undecided.fetch_add(1, Relaxed);
            }
            _ => {}
        }
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.nanos.fetch_add(nanos, Relaxed);
        self.max_nanos.fetch_max(nanos, Relaxed);
        if let Some(finding) = decision.finding() {
            let rule = finding.rule();
            if let Some(count) = self.severities.get(rule.severity as usize) {
                count.fetch_add(1, Relaxed);
            }
            let mut rules = self.rules.lock().unwrap_or_else(PoisonError::into_inner);
            *rules.entry(rule.id).or_default() += 1;
        }
    }

    /// Counts a request to a route that no schema describes.
    pub fn observe_undeclared(&self) {
        self.undeclared.fetch_add(1, Relaxed);
    }

    /// The counts as they are now. Those of requests that are being counted
    /// meanwhile may be in some of them and not in others.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        let (blocked, allowed) = (self.blocked.load(Relaxed), self.allowed.load(Relaxed));
        let requests = blocked + allowed;
        let rules = self.rules.lock().unwrap_or_else(PoisonError::into_inner);
        Snapshot {
            requests,
            blocked,
            allowed,
            undecided: self.undecided.load(Relaxed),
            exhausted: self.exhausted.load(Relaxed),
            undeclared: self.undeclared.load(Relaxed),
            mean_latency: Duration::from_nanos(
                self.nanos.load(Relaxed).checked_div(requests).unwrap_or(0),
            ),
            max_latency: Duration::from_nanos(self.max_nanos.load(Relaxed)),
            by_rule: rules.clone(),
            by_severity: [
                Severity::Notice,
                Severity::Warning,
                Severity::Error,
                Severity::Critical,
            ]
            .into_iter()
            .zip(self.severities.iter().map(|n| n.load(Relaxed)))
            .filter(|(_, n)| *n > 0)
            .collect(),
        }
    }
}

/// The counts at one time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Snapshot {
    /// All requests.
    pub requests: u64,
    /// Those refused.
    pub blocked: u64,
    /// Those let through.
    pub allowed: u64,
    /// Those that could not be read for certain: too large, damaged or sent in a
    /// way that two servers read differently.
    pub undecided: u64,
    /// Those that used up their fuel.
    pub exhausted: u64,
    /// Those to routes that no schema describes.
    pub undeclared: u64,
    /// The mean time.
    pub mean_latency: Duration,
    /// The longest time.
    pub max_latency: Duration,
    /// How often each rule was the one a decision names.
    pub by_rule: BTreeMap<RuleId, u64>,
    /// The same by the severity of the rule.
    pub by_severity: BTreeMap<Severity, u64>,
}

impl Snapshot {
    /// The share of requests refused, from 0 to 1.
    #[must_use]
    #[expect(clippy::cast_precision_loss, reason = "a share needs no more")]
    pub fn block_rate(&self) -> f64 {
        if self.requests == 0 {
            return 0.0;
        }
        self.blocked as f64 / self.requests as f64
    }

    /// The `n` rules that decided most often, the most frequent first.
    #[must_use]
    pub fn top_rules(&self, n: usize) -> Vec<(RuleId, u64)> {
        let mut rules: Vec<_> = self.by_rule.iter().map(|(id, n)| (*id, *n)).collect();
        rules.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        rules.truncate(n);
        rules
    }
}
