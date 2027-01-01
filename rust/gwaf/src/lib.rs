// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The gwaf engine in Rust.
//!
//! This is the first slice of the port: the fuel meter, the transforms, and the
//! prefilter that decides which rules a value is worth evaluating against, the
//! rule compiler, and the detectors. There is no transaction yet, so it cannot
//! protect anything on its own; the Go library in the same repository is still
//! the one to use.
//!
//! What is here is held to the Go engine's own answers by the files in `tests/`.

#![forbid(unsafe_code)]
#![expect(
    dead_code,
    reason = "nothing drives the evaluator until there is a transaction"
)]

mod automaton;
mod bits;
mod body;
pub mod detect;
mod engine;
mod fuel;
pub mod op;
mod prefilter;
mod readings;
mod rule;
mod ruleset;
mod stages;
#[doc(hidden)]
pub mod testing;
mod text;
mod transform;
mod types;
mod values;

pub use fuel::{Exhausted, FuelMeter, cost};
pub use readings::Reading;
pub use rule::{Action, CustomAction, EvalContext, Operator, Outcome, Resolver, Rule};
pub use ruleset::{CompileError, Report, RuleError, RuleErrorKind, Ruleset, UnconditionalRule};
pub use transform::Transform;
pub use types::{Confidence, Namespace, Phase, RuleId, Severity, Span, Target, TargetKind};
