// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! What was decided about a request, and why.

use std::fmt;
use std::sync::Arc;

use crate::exception::Exception;
use crate::readings::Reading;
use crate::rule::Rule;
use crate::ruleset::Ruleset;
use crate::types::{Span, TargetKind};

/// Whether a request may go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// It may.
    Allow,
    /// It should be refused.
    Block,
}

impl Verdict {
    /// The name used in reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
        }
    }
}

/// What a decision rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Reason {
    /// Nothing was found.
    NoMatch,
    /// One rule decided.
    Rule,
    /// Several matches together reached the threshold.
    Threshold,
    /// The request needed more work than it may have.
    Budget,
    /// The request is larger than what is inspected.
    Limit,
    /// The request is not what the schema allows.
    Schema,
    /// The request's length can be read in two ways, so that a server behind
    /// this one may see a different request.
    Framing,
    /// Part of the request could not be read.
    Undecidable,
}

impl Reason {
    /// The name used in reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoMatch => "no_match",
            Self::Rule => "rule",
            Self::Threshold => "threshold",
            Self::Budget => "budget_exhausted",
            Self::Limit => "limit_exceeded",
            Self::Schema => "schema_violation",
            Self::Framing => "framing_ambiguous",
            Self::Undecidable => "undecidable",
        }
    }
}

/// The outcome of a phase. What to do about it is up to the caller.
#[derive(Debug, Clone)]
pub struct Decision {
    pub(crate) verdict: Verdict,
    pub(crate) reason: Reason,
    pub(crate) status: u16,
    pub(crate) score: i32,
    pub(crate) evaluated: u64,
    pub(crate) detail: Option<Arc<str>>,
    pub(crate) finding: Option<Arc<Finding>>,
}

impl Decision {
    /// Whether the request should be refused.
    #[must_use]
    pub fn is_blocked(&self) -> bool {
        self.verdict == Verdict::Block
    }

    /// Whether the request may go on.
    #[must_use]
    pub const fn verdict(&self) -> Verdict {
        self.verdict
    }

    /// What the decision rests on. Where nothing is blocked because the firewall
    /// only observes, this still says what would have been.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        self.reason
    }

    /// The HTTP status to refuse with, or zero when there was nothing to refuse.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// The anomaly score so far.
    #[must_use]
    pub const fn score(&self) -> i32 {
        self.score
    }

    /// How many operators ran.
    #[must_use]
    pub const fn rules_evaluated(&self) -> u64 {
        self.evaluated
    }

    /// Further explanation, for people.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    /// The match the decision rests on, when it rests on one.
    #[must_use]
    pub fn finding(&self) -> Option<&Finding> {
        self.finding.as_deref()
    }
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (verdict, reason) = (self.verdict.name(), self.reason.name());
        write!(f, "{verdict} reason={reason}")?;
        if let Some(finding) = self.finding() {
            write!(f, " rule={}", finding.rule().id)?;
        }
        if self.score != 0 {
            write!(f, " score={}", self.score)?;
        }
        if let Some(finding) = self.finding() {
            if finding.reading != Reading::VERBATIM {
                write!(f, " via={}", finding.reading)?;
            }
            write!(f, " msg={:?}", finding.rule().msg)?;
        }
        if let Some(detail) = self.detail() {
            write!(f, " detail={detail:?}")?;
        }
        Ok(())
    }
}

/// A rule that matched and what it matched. It holds its own copy of everything,
/// so it can be kept for as long as a report needs it.
#[derive(Debug)]
pub struct Finding {
    pub(crate) rules: Arc<Ruleset>,
    pub(crate) index: usize,
    pub(crate) target: TargetKind,
    pub(crate) key: Box<[u8]>,
    pub(crate) span: Span,
    pub(crate) transformed: bool,
    pub(crate) reading: Reading,
    pub(crate) matched: Box<[u8]>,
    pub(crate) path: Box<[u8]>,
}

impl Finding {
    /// The rule.
    #[must_use]
    #[expect(clippy::indexing_slicing, reason = "made from a rule of this ruleset")]
    pub fn rule(&self) -> &Rule {
        &self.rules.rules()[self.index]
    }

    /// What part of the request it matched in.
    #[must_use]
    pub const fn target(&self) -> TargetKind {
        self.target
    }

    /// The name of the value it matched in.
    #[must_use]
    pub const fn key(&self) -> &[u8] {
        &self.key
    }

    /// Where it matched in the value the rule saw.
    #[must_use]
    pub const fn span(&self) -> Span {
        self.span
    }

    /// Whether the rule saw the value as it was sent, so that the span applies
    /// to that as well.
    #[must_use]
    pub fn is_verbatim(&self) -> bool {
        !self.transformed && self.reading == Reading::VERBATIM
    }

    /// How the value was read to find this.
    #[must_use]
    pub const fn reading(&self) -> Reading {
        self.reading
    }

    /// The bytes that matched, cut short when there are very many. They come
    /// from the client, so escape them before showing them.
    #[must_use]
    pub const fn matched(&self) -> &[u8] {
        &self.matched
    }

    /// The path of the request.
    #[must_use]
    pub const fn path(&self) -> &[u8] {
        &self.path
    }

    /// The exception that silences this finding and as little else as possible.
    #[must_use]
    pub fn narrowest_exception(&self) -> Exception {
        let rule = self.rule();
        Exception {
            // The rule as it was written, so that its copies are covered too.
            rule: Some(rule.derived_from.unwrap_or(rule.id)),
            path: Some(self.path.to_vec()),
            target: Some(self.target),
            key: Some(self.key.to_vec()),
            note: format!("suppresses {} for this route and field only", rule.msg),
        }
    }
}

/// Everything someone needs to judge the finding, over several lines.
impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rule = self.rule();
        writeln!(f, "rule {}: {}", rule.id, rule.msg)?;
        writeln!(f, "  severity:   {}", rule.severity.name())?;
        writeln!(f, "  confidence: {}", rule.confidence.name())?;
        write!(f, "  target:     {}", self.target)?;
        if !self.key.is_empty() {
            write!(f, " [{}]", self.key.escape_ascii())?;
        }
        if !self.matched.is_empty() {
            let (matched, at) = (self.matched.escape_ascii(), self.span.off);
            write!(f, "\n  matched:    \"{matched}\" at offset {at}")?;
        }
        for (i, t) in rule.transforms.iter().enumerate() {
            let before = if i == 0 { "\n  transforms: " } else { " → " };
            write!(f, "{before}{}", t.name())?;
        }
        if self.reading != Reading::VERBATIM {
            write!(f, "\n  found under: {}", self.reading)?;
        }
        Ok(())
    }
}
