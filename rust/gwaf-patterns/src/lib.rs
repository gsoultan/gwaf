// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Regular expressions for [`gwaf`], and the rulesets that need them.
//!
//! [`leaks`] finds secrets and error pages in responses. [`signatures`] finds
//! particular exploits, tools and file names in requests. Neither is part of
//! what a firewall starts with:
//!
//! ```
//! let waf = gwaf::Waf::builder()
//!     .rules(gwaf_patterns::signatures::rules()?)
//!     .build()?;
//!
//! let mut tx = waf.transaction();
//! tx.set_request_line("GET", "/", "HTTP/1.1");
//! tx.add_request_header("User-Agent", "sqlmap/1.8");
//! assert!(tx.process_request_headers().is_blocked());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod leaks;
mod literals;
mod pattern;
pub mod signatures;

pub use pattern::{Pattern, PatternError};

use std::borrow::Cow;
use std::sync::Arc;

use gwaf::{EvalContext, Operator, Span, cost, op};

/// How a rule of this crate tests a value, in a form its tables can hold.
#[derive(Clone, Copy)]
enum Test {
    Matches(&'static str),
    Contains(&'static str),
    ContainsAny(&'static [&'static str]),
    StartsWith(&'static str),
    /// Any value at all, for a header whose presence is enough.
    Present(&'static str),
    CardNumber,
}

impl Test {
    fn operator(self) -> Result<Arc<dyn Operator>, PatternError> {
        Ok(match self {
            Self::Matches(pattern) => Arc::new(Pattern::new(pattern)?),
            Self::Contains(text) => Arc::new(op::contains(text)),
            Self::ContainsAny(texts) => Arc::new(op::contains_any(texts)),
            Self::StartsWith(text) => Arc::new(op::has_prefix(text.as_bytes())),
            Self::Present(name) => Arc::new(Present(name)),
            Self::CardNumber => Arc::new(leaks::card_number()),
        })
    }
}

#[derive(Debug)]
struct Present(&'static str);

impl Operator for Present {
    fn name(&self) -> Cow<'_, str> {
        format!("present:{}", self.0).into()
    }

    fn eval(&self, _: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        Some(Span::new(0, value.len()))
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH
    }
}
