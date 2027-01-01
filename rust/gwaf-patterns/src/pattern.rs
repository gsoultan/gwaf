// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The operator that matches a regular expression.

use std::borrow::Cow;
use std::fmt;
use std::sync::{Mutex, PoisonError};

use gwaf::{EvalContext, Operator, Span, cost};
use kinex::{Cache, Fuel, Regex, RegexBuilder};

use crate::literals;

/// The memory one search may keep for its automaton. A firewall has dozens of
/// patterns, and a hostile client can make each use all it is allowed.
const AUTOMATON_LIMIT: usize = 64 << 10;

/// A pattern that is not a regular expression.
pub type PatternError = kinex::Error;

/// Matches values with a regular expression.
///
/// The syntax and the answers are those of Go's `regexp`, and the time a match
/// takes grows with the length of the value and no faster, whatever the pattern.
///
/// A pattern every match of which contains certain text runs only on values that
/// contain it. Others, such as `\d{3}-\d{2}`, run on every value their rule
/// targets, which [`Report`](gwaf::Report) lists.
///
/// ```
/// use gwaf::{Phase, Rule, RuleId, TargetKind, Waf};
/// use gwaf_patterns::Pattern;
///
/// let waf = Waf::builder()
///     .rules([Rule {
///         actions: vec![gwaf::Action::Block],
///         confidence: gwaf::Confidence::Certain,
///         ..Rule::new(
///             RuleId::USER_MIN.0,
///             Phase::RequestHeaders,
///             TargetKind::Args,
///             Pattern::new(r"^legacy-[0-9]+$")?,
///         )
///     }])
///     .build()?;
///
/// let mut tx = waf.transaction();
/// tx.set_request_line("GET", "/orders?id=legacy-17", "HTTP/1.1");
/// assert!(tx.process_request_headers().is_blocked());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Pattern {
    regex: Regex,
    literals: Vec<String>,
    is_negated: bool,
    /// Memory for searches to work in, as much as have run at once.
    caches: Mutex<Vec<Cache>>,
}

impl Pattern {
    /// Matches the values `pattern` matches, in any part.
    pub fn new(pattern: &str) -> Result<Self, PatternError> {
        let compile = || {
            let regex = RegexBuilder::new(pattern)
                .dfa_cache_limit(AUTOMATON_LIMIT)
                .build()?;
            Ok((regex, literals::required(pattern)))
        };
        let (regex, literals) = if pattern.contains(['(', '|', '{']) {
            on_deep_stack(compile)?
        } else {
            compile()?
        };
        Ok(Self {
            regex,
            literals,
            is_negated: false,
            caches: Mutex::default(),
        })
    }

    /// Matches the values `pattern` does not match.
    ///
    /// Such a rule runs on every value it targets, since there is nothing its
    /// matches have in common.
    pub fn negated(pattern: &str) -> Result<Self, PatternError> {
        Ok(Self {
            literals: Vec::new(),
            is_negated: true,
            ..Self::new(pattern)?
        })
    }

    /// The pattern.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.regex.as_str()
    }

    /// Whether it matches what the pattern does not.
    #[must_use]
    pub const fn is_negated(&self) -> bool {
        self.is_negated
    }

    fn find(&self, value: &[u8]) -> Option<Span> {
        // A cache another thread left behind when it panicked is rebuilt by its
        // next search, so the lock is as good as before.
        let lock = || self.caches.lock().unwrap_or_else(PoisonError::into_inner);
        let taken = lock().pop();
        let mut cache = taken.unwrap_or_else(|| self.regex.create_cache());
        let found = self
            .regex
            .find_with(&mut cache, value, &mut Fuel::unlimited());
        lock().push(cache);
        let range = found.ok().flatten()?.range();
        Some(Span::new(range.start, range.len()))
    }
}

/// Runs `f`, which recurses as deeply as a pattern nests.
///
/// Groups may be a thousand deep, and `a{0,250}` is as deep as 250 of them. Without optimization that takes more than the 2 MiB a thread has,
/// and running out of stack ends the process. Only what is used of a stack takes
/// memory.
fn on_deep_stack<T: Send>(f: impl Fn() -> T + Sync) -> T {
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new().stack_size(16 << 20);
        let done = thread.spawn_scoped(scope, &f).map(|t| t.join());
        match done {
            Ok(Ok(done)) => done,
            Ok(Err(panic)) => std::panic::resume_unwind(panic),
            // No thread can be had, and the stack at hand is mostly enough.
            Err(_) => f(),
        }
    })
}

impl fmt::Debug for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pattern")
            .field("pattern", &self.as_str())
            .field("is_negated", &self.is_negated)
            .finish_non_exhaustive()
    }
}

impl Operator for Pattern {
    fn name(&self) -> Cow<'_, str> {
        "rx".into()
    }

    fn eval(&self, _: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        let found = self.find(value);
        if self.is_negated {
            return found.is_none().then(|| Span::new(0, value.len()));
        }
        found
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        let literals = self.literals.iter();
        literals.map(|l| Cow::Borrowed(l.as_bytes())).collect()
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH * 20
    }
}
