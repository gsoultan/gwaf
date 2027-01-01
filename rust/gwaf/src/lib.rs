// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The gwaf engine in Rust.
//!
//! This is the first slice of the port: the fuel meter, the transforms, and the
//! prefilter that decides which rules a value is worth evaluating against. It
//! does not yet evaluate rules, so it cannot protect anything on its own; the
//! Go library in the same repository is still the one to use.
//!
//! What is here is held to the Go engine's own answers by `tests/golden.rs`.

#![forbid(unsafe_code)]

mod automaton;
mod bits;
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
