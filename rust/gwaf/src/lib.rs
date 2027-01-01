// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The gwaf engine in Rust.
//!
//! A [`Waf`] holds compiled rules and is shared by every thread. Each request
//! gets a [`Transaction`], which takes the request in as it arrives and answers
//! with a [`Decision`] at the end of each phase.
//!
//! ```
//! let waf = gwaf::Waf::builder().build()?;
//!
//! let mut tx = waf.transaction();
//! tx.set_request_line("GET", "/search?q=1'%20OR%20'1'='1", "HTTP/1.1");
//! tx.add_request_header("Host", "example.com");
//! assert!(tx.process_request_headers().is_blocked());
//! # Ok::<(), gwaf::BuildError>(())
//! ```
//!
//! The port from Go is not finished. What is here is held to the Go engine's own
//! answers by the files in `tests/`.

#![forbid(unsafe_code)]

pub mod audit;
mod automaton;
mod bits;
mod body;
mod decision;
pub mod detect;
mod engine;
mod exception;
mod fuel;
pub mod metrics;
pub mod op;
mod pool;
mod prefilter;
mod readings;
mod recorder;
mod request_body;
mod rule;
mod ruleset;
pub mod rulesets;
pub mod schema;
mod stages;
#[doc(hidden)]
pub mod testing;
mod text;
mod transaction;
mod transform;
mod types;
mod values;
mod waf;

pub use decision::{Decision, Finding, Reason, Verdict};
pub use exception::{Exception, ExceptionTooBroad};
pub use fuel::{Exhausted, FuelMeter, cost};
pub use readings::Reading;
pub use rule::{Action, CustomAction, EvalContext, Operator, Outcome, Resolver, Rule};
pub use ruleset::{CompileError, Report, RuleError, RuleErrorKind, Ruleset, UnconditionalRule};
pub use transaction::{Match, Transaction};
pub use transform::Transform;
pub use types::{Confidence, Namespace, Phase, RuleId, Severity, Span, Target, TargetKind};
pub use waf::{BuildError, Builder, Diagnostic, FailMode, Limits, Mode, Problem, SchemaMode, Waf};
