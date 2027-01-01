// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Findings an operator has decided are not attacks.

use std::fmt;

use crate::types::{RuleId, TargetKind};

/// A finding to ignore. Whatever is left out matches anything, so the narrowest
/// one names all four. [`Finding::narrowest_exception`] builds it.
///
/// [`Finding::narrowest_exception`]: crate::Finding::narrowest_exception
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Exception {
    /// The rule. It covers the copies of that rule in other phases too.
    pub rule: Option<RuleId>,
    /// The request path, or the start of one when it ends with `*`.
    pub path: Option<Vec<u8>>,
    /// What part of the request.
    pub target: Option<TargetKind>,
    /// Which field of it.
    pub key: Option<Vec<u8>>,
    /// Why, for whoever reads the configuration next.
    pub note: String,
}

/// An exception names nothing, and so would switch everything off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExceptionTooBroad;

impl fmt::Display for ExceptionTooBroad {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "the exception names no rule, path, target or key, so it would disable every rule; \
             set at least one",
        )
    }
}

impl std::error::Error for ExceptionTooBroad {}

/// What a rule matched, as far as exceptions are concerned.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Subject<'a> {
    pub(crate) rule: RuleId,
    pub(crate) derived_from: Option<RuleId>,
    pub(crate) path: &'a [u8],
    pub(crate) target: TargetKind,
    pub(crate) key: &'a [u8],
}

impl Exception {
    pub(crate) const fn check(&self) -> Result<(), ExceptionTooBroad> {
        if self.rule.is_none() && self.path.is_none() && self.target.is_none() && self.key.is_none()
        {
            return Err(ExceptionTooBroad);
        }
        Ok(())
    }

    pub(crate) fn covers(&self, s: &Subject<'_>) -> bool {
        self.rule
            .is_none_or(|r| r == s.rule || Some(r) == s.derived_from)
            && self.target.is_none_or(|t| t == s.target)
            && self.key.as_ref().is_none_or(|k| k == s.key)
            && self.path.as_ref().is_none_or(|p| match p.as_slice() {
                [prefix @ .., b'*'] => s.path.starts_with(prefix),
                p => p == s.path,
            })
    }
}
