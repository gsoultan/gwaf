// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Measures how often rules are wrong, and what they cost, on requests that are
//! known to be harmless. The `gwaf` command is made of it.
//!
//! ```
//! use gwaf_tools::{load, measure, waf};
//!
//! let corpus = load(br#"{"name": "a search", "target": "/search?q=union+square"}"#)?;
//! let report = measure(&waf()?, &corpus);
//! assert!(report.rules.iter().all(|r| r.is_within_tier()));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod corpus;
mod json;
mod measure;
mod selectivity;

pub use corpus::{CorpusError, Request, load};
pub use measure::{Report, RuleResult, Sample, Scope, measure, requests_needed, waf};
pub use selectivity::{LiteralUse, Selectivity, selectivity};
