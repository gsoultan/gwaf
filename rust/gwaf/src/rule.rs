// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! What a rule is made of.

use std::borrow::Cow;
use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;

use crate::transform::Transform;
use crate::types::{Confidence, Phase, RuleId, Severity, Span, Target, TargetKind};
use crate::values::Values;

/// One rule.
#[derive(Debug, Clone)]
pub struct Rule {
    /// The rule's ID. Embedders use [`RuleId::USER_MIN`] and above.
    pub id: RuleId,
    /// The rule this one repeats in a later phase, if it is a copy.
    pub derived_from: Option<RuleId>,
    /// When it runs.
    pub phase: Phase,
    /// What it reads.
    pub targets: Vec<Target>,
    /// How a value is normalised first.
    pub transforms: Vec<Transform>,
    /// The test.
    pub op: Arc<dyn Operator>,
    /// What a match does. Empty means [`Action::Score`].
    pub actions: Vec<Action>,
    /// How bad a match is.
    pub severity: Severity,
    /// How sure a match is to be an attack.
    pub confidence: Confidence,
    /// What the rule finds, for people.
    pub msg: Cow<'static, str>,
    /// Labels for filtering.
    pub tags: Vec<Cow<'static, str>>,
}

impl Rule {
    /// A rule with no transforms, actions or tags, for struct update syntax.
    pub fn new(id: u32, phase: Phase, target: impl Into<Target>, op: impl Operator) -> Self {
        Self {
            id: RuleId(id),
            derived_from: None,
            phase,
            targets: vec![target.into()],
            transforms: Vec::new(),
            op: Arc::new(op),
            actions: Vec::new(),
            severity: Severity::default(),
            confidence: Confidence::default(),
            msg: Cow::Borrowed(""),
            tags: Vec::new(),
        }
    }

    /// Whether the rule carries `tag`.
    #[must_use]
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }

    pub(crate) fn effective_actions(&self) -> &[Action] {
        if self.actions.is_empty() {
            &[Action::Score]
        } else {
            &self.actions
        }
    }
}

/// The test a rule applies to a value.
///
/// One operator is shared by every thread, so it keeps no state between calls.
pub trait Operator: fmt::Debug + Send + Sync + 'static {
    /// The name used in reports.
    fn name(&self) -> Cow<'_, str>;

    /// Tests a value, returning where it matched.
    fn eval(&self, ctx: &EvalContext<'_>, value: &[u8]) -> Option<Span>;

    /// Literals of which a matching value must contain at least one, in any case.
    ///
    /// They are what keeps a rule from running on traffic it cannot match. With
    /// none, which is the default, the rule runs on every value it targets.
    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        Vec::new()
    }

    /// The fuel one call costs.
    fn cost(&self) -> u64 {
        crate::cost::CUSTOM_OPERATOR
    }
}

/// What an operator can see besides the value.
#[derive(Debug, Clone, Copy)]
pub struct EvalContext<'a> {
    /// What the value is.
    pub target: TargetKind,
    /// The value's key.
    pub key: &'a [u8],
    /// The embedder's own host names.
    ///
    /// The request's Host header is not a substitute: the client writes it.
    pub origins: &'a [String],
    pub(crate) values: Values<'a>,
    pub(crate) scratch: Option<&'a RefCell<Vec<u8>>>,
}

impl<'a> EvalContext<'a> {
    /// A value of this kind with nothing else known, to test an operator with.
    #[must_use]
    pub fn new(target: TargetKind) -> Self {
        Self {
            target,
            key: &[],
            origins: &[],
            values: Values::default(),
            scratch: None,
        }
    }

    /// Lends `f` an empty buffer that keeps its memory for the next call, for an
    /// operator that has to rewrite a value to test it.
    pub fn with_scratch<R>(&self, f: impl FnOnce(&mut Vec<u8>) -> R) -> R {
        match self.scratch.map(RefCell::try_borrow_mut) {
            Some(Ok(mut buf)) => {
                buf.clear();
                f(&mut buf)
            }
            // An operator that calls another from inside `f`.
            _ => f(&mut Vec::new()),
        }
    }

    /// The request method, when this phase can see it.
    #[must_use]
    pub fn method(&self) -> Option<&'a [u8]> {
        self.values.first(TargetKind::RequestMethod)
    }

    /// The request target, when this phase can see it.
    #[must_use]
    pub fn request_uri(&self) -> Option<&'a [u8]> {
        self.values.first(TargetKind::RequestUri)
    }

    /// The Host header, when this phase can see it. The client chooses it.
    #[must_use]
    pub fn host(&self) -> Option<&'a [u8]> {
        self.values
            .iter()
            .find(|v| v.kind == TargetKind::RequestHeaders && v.key.eq_ignore_ascii_case(b"host"))
            .map(|v| v.data)
    }

    /// The named arguments of the request.
    pub fn siblings(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + 'a {
        self.values
            .iter()
            .filter(|v| v.kind == TargetKind::Args && !v.key.is_empty())
            .map(|v| (v.key, v.data))
    }

    /// The first argument called `name`.
    #[must_use]
    pub fn sibling(&self, name: &[u8]) -> Option<&'a [u8]> {
        self.siblings()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value)
    }
}

/// What a match does.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Action {
    /// Adds the rule's severity to the anomaly score.
    Score,
    /// Adds a fixed amount to the anomaly score.
    ScoreBy(i32),
    /// Refuses the request.
    Block,
    /// Refuses the request with a particular status.
    BlockWithStatus(u16),
    /// Accepts the request and stops evaluating.
    Allow,
    /// Records the match and nothing else.
    Log,
    /// Decides per match.
    Custom(Arc<dyn CustomAction>),
}

/// An action an embedder supplies.
pub trait CustomAction: fmt::Debug + Send + Sync + 'static {
    /// Decides what one match does.
    fn run(&self, ctx: &EvalContext<'_>, span: Span) -> Outcome;
}

impl Action {
    pub(crate) fn run(&self, ctx: &EvalContext<'_>, span: Span) -> Outcome {
        match self {
            Self::Score => Outcome::Score(None),
            Self::ScoreBy(n) => Outcome::Score(Some(*n)),
            Self::Block => Outcome::Block(None),
            Self::BlockWithStatus(s) => Outcome::Block(Some(*s)),
            Self::Allow => Outcome::Allow,
            Self::Log => Outcome::Log,
            Self::Custom(c) => c.run(ctx, span),
        }
    }
}

/// What an action decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Add to the anomaly score: this much, or what the severity is worth.
    Score(Option<i32>),
    /// Refuse the request, with this status if one is given.
    Block(Option<u16>),
    /// Accept the request.
    Allow,
    /// Record the match.
    Log,
}

impl Outcome {
    /// Whether evaluation stops here.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Block(_) | Self::Allow)
    }

    /// The name used in reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Score(_) => "score",
            Self::Block(_) => "block",
            Self::Allow => "allow",
            Self::Log => "log",
        }
    }
}

/// Supplies values only the embedder has, such as a reputation score.
///
/// Called at most once per transaction, and only when a rule reads it.
pub trait Resolver: fmt::Debug + Send + Sync {
    /// The name rules refer to it by.
    fn name(&self) -> &str;

    /// Gives each value to `emit`. An empty key stands for the resolver itself.
    fn resolve(&self, emit: &mut dyn FnMut(&str, &[u8]));
}
