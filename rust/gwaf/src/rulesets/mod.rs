// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The rules gwaf ships.
//!
//! [`core`] is what [`Waf::builder`](crate::Waf::builder) starts with. The
//! others are added with [`Builder::rules`](crate::Builder::rules).

pub mod core;
pub mod profiles;

use std::borrow::Cow;

use crate::op::{self, Func};
use crate::rule::{Action, Operator, Rule};
use crate::transform::Transform;
use crate::types::{Confidence, Phase, Severity, TargetKind};

/// A rule of the header phase that blocks.
fn blocks(
    id: u32,
    (severity, confidence): (Severity, Confidence),
    targets: &[TargetKind],
    transforms: &[Transform],
    op: impl Operator,
) -> Rule {
    Rule {
        targets: targets.iter().map(|&t| t.into()).collect(),
        transforms: transforms.to_vec(),
        actions: vec![Action::Block],
        severity,
        confidence,
        ..Rule::new(id, Phase::RequestHeaders, TargetKind::Args, op)
    }
}

fn tags(tags: &[&'static str]) -> Vec<Cow<'static, str>> {
    tags.iter().map(|&t| t.into()).collect()
}

/// An operator made of a function, and what every value it accepts contains.
fn test(name: &str, f: fn(&[u8]) -> bool, literals: &[&str]) -> Func {
    op::func(name, f).with_literals(literals.iter().map(|l| l.as_bytes()))
}
