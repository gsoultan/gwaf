// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The firewall and how it is set up.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use crate::cost;
use crate::decision::Decision;
use crate::exception::{Exception, ExceptionTooBroad};
use crate::pool::Pool;
use crate::rule::Rule;
use crate::ruleset::{CompileError, Ruleset};
use crate::rulesets;
use crate::schema::Schema;
use crate::transaction::Transaction;
use crate::types::{Confidence, Phase, RuleId, TargetKind};

/// Whether findings refuse a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Mode {
    /// They do.
    #[default]
    Blocking,
    /// They are only reported. This is how to try a ruleset out.
    DetectionOnly,
}

/// What happens to a request that could not be inspected in full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FailMode {
    /// It is refused.
    #[default]
    Closed,
    /// It goes on. An attacker can then get past by sending more than fits.
    Open,
}

/// What a request outside the schema leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SchemaMode {
    /// It is refused.
    #[default]
    Enforce,
    /// It can be asked for with [`Transaction::schema_violation`].
    Observe,
}

/// How much of a request is inspected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The size of a body, also once decompressed.
    pub body: usize,
    /// The number of arguments, and of cookies.
    pub args: usize,
    /// The number of headers.
    pub headers: usize,
    /// The length of one value.
    pub value_len: usize,
    /// The memory for all values of one request.
    pub memory: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            body: 1 << 20,
            args: 1000,
            headers: 200,
            value_len: 2 << 20,
            memory: 4 << 20,
        }
    }
}

type OnDecision = dyn Fn(&Decision) + Send + Sync;

pub(crate) struct Config {
    pub(crate) mode: Mode,
    pub(crate) fail_mode: FailMode,
    pub(crate) limits: Limits,
    pub(crate) fuel: u64,
    pub(crate) threshold: i32,
    pub(crate) min_confidence: Confidence,
    pub(crate) block_status: u16,
    pub(crate) on_decision: Option<Box<OnDecision>>,
    pub(crate) schema: Option<Arc<Schema>>,
    pub(crate) schema_mode: SchemaMode,
    pub(crate) exceptions: Vec<Exception>,
    pub(crate) origins: Vec<String>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("mode", &self.mode)
            .field("fail_mode", &self.fail_mode)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Sets up a [`Waf`].
#[derive(Debug)]
#[must_use]
pub struct Builder {
    config: Config,
    core: bool,
    rules: Vec<Rule>,
}

/// Why a firewall could not be built.
#[derive(Debug)]
#[non_exhaustive]
pub enum BuildError {
    /// Some rules are wrong.
    Rules(CompileError),
    /// An exception would disable every rule.
    Exception(ExceptionTooBroad),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rules(e) => e.fmt(f),
            Self::Exception(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for BuildError {}

impl From<CompileError> for BuildError {
    fn from(e: CompileError) -> Self {
        Self::Rules(e)
    }
}

impl From<ExceptionTooBroad> for BuildError {
    fn from(e: ExceptionTooBroad) -> Self {
        Self::Exception(e)
    }
}

impl Builder {
    /// Whether findings refuse a request.
    pub const fn mode(mut self, mode: Mode) -> Self {
        self.config.mode = mode;
        self
    }

    /// What happens to a request that could not be inspected in full.
    pub const fn fail_mode(mut self, mode: FailMode) -> Self {
        self.config.fail_mode = mode;
        self
    }

    /// How much of a request is inspected.
    pub fn limits(mut self, limits: Limits) -> Self {
        // Places in the buffer are 32-bit numbers.
        let most = u32::MAX as usize / 2;
        self.config.limits = Limits {
            memory: limits.memory.min(most),
            value_len: limits.value_len.min(most),
            ..limits
        };
        self
    }

    /// How much work one request may cause, in the units of [`cost`].
    pub const fn fuel_limit(mut self, fuel: u64) -> Self {
        self.config.fuel = fuel;
        self
    }

    /// The score at which several matches together refuse a request.
    pub const fn threshold(mut self, score: i32) -> Self {
        self.config.threshold = score;
        self
    }

    /// The least confidence a rule must have to be used.
    pub const fn min_confidence(mut self, confidence: Confidence) -> Self {
        self.config.min_confidence = confidence;
        self
    }

    /// [`Self::min_confidence`] as a paranoia level of the OWASP Core Rule Set.
    pub const fn paranoia_level(self, level: i32) -> Self {
        self.min_confidence(Confidence::from_paranoia_level(level))
    }

    /// Leaves out the [core rules](crate::rulesets::core), so that only the rules
    /// added are used.
    pub const fn without_core_rules(mut self) -> Self {
        self.core = false;
        self
    }

    /// Adds rules.
    pub fn rules(mut self, rules: impl IntoIterator<Item = Rule>) -> Self {
        self.rules.extend(rules);
        self
    }

    /// Describes what the API accepts.
    pub fn schema(mut self, schema: impl Into<Arc<Schema>>) -> Self {
        self.config.schema = Some(schema.into());
        self
    }

    /// What a request outside the schema leads to.
    pub const fn schema_mode(mut self, mode: SchemaMode) -> Self {
        self.config.schema_mode = mode;
        self
    }

    /// The status to refuse requests with. A rule can name its own.
    pub const fn block_status(mut self, status: u16) -> Self {
        self.config.block_status = status;
        self
    }

    /// Calls `f` once for each request that something was decided about, which
    /// leaves out those in which nothing was found. It runs on the thread of the
    /// request, so it must not wait for anything.
    pub fn on_decision(mut self, f: impl Fn(&Decision) + Send + Sync + 'static) -> Self {
        self.config.on_decision = Some(Box::new(f));
        self
    }

    /// Adds a finding to ignore.
    pub fn exception(mut self, exception: Exception) -> Self {
        self.config.exceptions.push(exception);
        self
    }

    /// The host names under which the application is reached. Rules about links
    /// that lead elsewhere need them.
    pub fn origins<S: AsRef<str>>(mut self, hosts: impl IntoIterator<Item = S>) -> Self {
        let hosts = hosts.into_iter();
        let hosts = hosts.map(|h| h.as_ref().trim().to_ascii_lowercase());
        self.config.origins.extend(hosts.filter(|h| !h.is_empty()));
        self
    }

    /// Builds the firewall.
    pub fn build(self) -> Result<Waf, BuildError> {
        let Self {
            config,
            core,
            rules: added,
        } = self;
        let mut rules = if core {
            rulesets::core::rules()
        } else {
            Vec::new()
        };
        rules.extend(added);
        config.exceptions.iter().try_for_each(Exception::check)?;
        rules.retain(|r| r.confidence >= config.min_confidence);
        let rules = Arc::new(Ruleset::compile(rules)?);
        Ok(Waf(Arc::new(Inner {
            diagnostics: diagnose(&config, rules.rules()),
            pool: Pool::new(&rules),
            config,
        })))
    }
}

/// A firewall. Threads share it, and a clone is the same firewall.
#[derive(Debug, Clone)]
pub struct Waf(pub(crate) Arc<Inner>);

#[derive(Debug)]
pub(crate) struct Inner {
    pub(crate) config: Config,
    pub(crate) pool: Pool,
    diagnostics: Vec<Diagnostic>,
}

impl Waf {
    /// Starts from the defaults: the [core rules](crate::rulesets::core) are
    /// used, findings refuse a request with status 403, and
    /// so does a request that could not be inspected in full.
    pub fn builder() -> Builder {
        Builder {
            config: Config {
                mode: Mode::default(),
                fail_mode: FailMode::default(),
                limits: Limits::default(),
                fuel: cost::DEFAULT_LIMIT,
                threshold: 5,
                min_confidence: Confidence::High,
                block_status: 403,
                on_decision: None,
                schema: None,
                schema_mode: SchemaMode::default(),
                exceptions: Vec::new(),
                origins: Vec::new(),
            },
            core: true,
            rules: Vec::new(),
        }
    }

    /// Begins to inspect a request. Dropping the transaction ends it.
    #[must_use]
    pub fn transaction(&self) -> Transaction {
        Transaction::new(self)
    }

    /// Compiles rules for [`Self::swap_rules`], leaving out those with too little
    /// confidence.
    pub fn compile(&self, mut rules: Vec<Rule>) -> Result<Ruleset, CompileError> {
        rules.retain(|r| r.confidence >= self.0.config.min_confidence);
        Ruleset::compile(rules)
    }

    /// Replaces the rules for the transactions that begin after this. Those
    /// under way keep the rules they began with.
    pub fn swap_rules(&self, rules: impl Into<Arc<Ruleset>>) {
        self.0.pool.set_rules(&rules.into());
    }

    /// The rules in force.
    #[must_use]
    pub fn rules(&self) -> Arc<Ruleset> {
        self.0.pool.rules()
    }

    /// The rules given to the builder that cannot find what they seem to.
    #[must_use]
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.0.diagnostics
    }

    /// How much of a request is inspected.
    #[must_use]
    pub fn limits(&self) -> Limits {
        self.0.config.limits
    }

    /// Whether findings refuse a request.
    #[must_use]
    pub fn mode(&self) -> Mode {
        self.0.config.mode
    }

    /// What the API accepts.
    #[must_use]
    pub fn schema(&self) -> Option<&Schema> {
        self.0.config.schema.as_deref()
    }
}

/// A rule that cannot find what it seems to, and what to do about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// The rule.
    pub id: RuleId,
    /// What it is for.
    pub msg: Cow<'static, str>,
    /// Why it does not work.
    pub problem: Problem,
}

/// Why a rule cannot work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Problem {
    /// It looks for links to other hosts, and nothing says which host is ours.
    NoOrigins,
    /// It reads arguments before the body has arrived, so it only sees those of
    /// the query.
    QueryOnly,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoOrigins => {
                "no origins are declared, so no destination can be shown to be elsewhere; \
                 name your hosts with Builder::origins"
            }
            Self::QueryOnly => {
                "it reads arguments in the header phase only, so it sees the query and not a form \
                 or JSON body; add a copy of it for the body phase"
            }
        })
    }
}

fn diagnose(config: &Config, rules: &[Rule]) -> Vec<Diagnostic> {
    let copied: HashSet<RuleId> = rules.iter().filter_map(|r| r.derived_from).collect();
    let needs_origins = |r: &Rule| {
        matches!(
            &*r.op.name(),
            "off_origin_navigation_url" | "off_origin_fetch_url"
        )
    };
    let query_only = |r: &Rule| {
        r.phase == Phase::RequestHeaders
            && !copied.contains(&r.id)
            && r.targets
                .iter()
                .any(|t| t.kind == TargetKind::Args && t.name.is_empty())
    };
    let found = |r: &Rule, problem| Diagnostic {
        id: r.id,
        msg: r.msg.clone(),
        problem,
    };
    let origins = rules
        .iter()
        .filter(|r| config.origins.is_empty() && needs_origins(r))
        .map(|r| found(r, Problem::NoOrigins));
    let query = rules
        .iter()
        .filter(|r| query_only(r))
        .map(|r| found(r, Problem::QueryOnly));
    origins.chain(query).collect()
}
