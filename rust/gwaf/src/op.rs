// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The literal operators. Detectors have modules of their own.

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use crate::cost;
use crate::rule::{EvalContext, Operator};
use crate::text::find_fold;
use crate::types::Span;

/// Matches a value containing `needle`, in any case.
#[must_use]
pub fn contains(needle: impl AsRef<[u8]>) -> ContainsAny {
    ContainsAny {
        name: "contains",
        ..contains_any([needle])
    }
}

/// Matches a value containing any of `needles`, in any case. The match is the
/// first needle in this order that occurs, wherever that is.
#[must_use]
pub fn contains_any<N: AsRef<[u8]>>(needles: impl IntoIterator<Item = N>) -> ContainsAny {
    let needles = needles
        .into_iter()
        .map(|n| n.as_ref().to_ascii_lowercase().into_boxed_slice())
        .filter(|n| !n.is_empty())
        .collect();
    ContainsAny {
        name: "contains_any",
        needles,
    }
}

/// See [`contains_any`].
#[derive(Debug, Clone)]
pub struct ContainsAny {
    name: &'static str,
    needles: Box<[Box<[u8]>]>,
}

impl Operator for ContainsAny {
    fn name(&self) -> Cow<'_, str> {
        self.name.into()
    }

    fn eval(&self, _: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        self.needles
            .iter()
            .find_map(|n| Some(Span::new(find_fold(value, n)?, n.len())))
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        self.needles.iter().map(|n| Cow::Borrowed(&**n)).collect()
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH
    }
}

/// Matches exactly `want`, case included.
#[must_use]
pub fn equals(want: impl Into<Box<[u8]>>) -> Equals {
    Equals(want.into())
}

/// See [`equals`].
#[derive(Debug, Clone)]
pub struct Equals(Box<[u8]>);

impl Operator for Equals {
    fn name(&self) -> Cow<'_, str> {
        "equals".into()
    }

    fn eval(&self, _: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        (*value == *self.0).then(|| Span::new(0, value.len()))
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        one_literal(&self.0)
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH
    }
}

/// Matches a value starting with `prefix`, in any case.
#[must_use]
pub fn has_prefix(prefix: impl Into<Box<[u8]>>) -> HasPrefix {
    HasPrefix(prefix.into())
}

/// See [`has_prefix`].
#[derive(Debug, Clone)]
pub struct HasPrefix(Box<[u8]>);

impl Operator for HasPrefix {
    fn name(&self) -> Cow<'_, str> {
        "has_prefix".into()
    }

    fn eval(&self, _: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        let start = value.get(..self.0.len())?;
        start
            .eq_ignore_ascii_case(&self.0)
            .then(|| Span::new(0, start.len()))
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        one_literal(&self.0)
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH
    }
}

fn one_literal(l: &[u8]) -> Vec<Cow<'_, [u8]>> {
    if l.is_empty() {
        Vec::new()
    } else {
        vec![Cow::Borrowed(l)]
    }
}

/// Matches when `f` says so.
///
/// It runs on every value its rule targets unless it is given literals with
/// [`Func::with_literals`], which costs every request.
pub fn func(name: impl Into<String>, f: impl Fn(&[u8]) -> bool + Send + Sync + 'static) -> Func {
    Func {
        name: format!("func:{}", name.into()),
        f: Arc::new(f),
        literals: Box::default(),
    }
}

type Test = dyn Fn(&[u8]) -> bool + Send + Sync;

/// See [`func`].
#[derive(Clone)]
pub struct Func {
    name: String,
    f: Arc<Test>,
    literals: Box<[Box<[u8]>]>,
}

impl Func {
    /// Declares that `f` only ever accepts a value containing one of `literals`.
    #[must_use]
    pub fn with_literals<L: Into<Box<[u8]>>>(
        mut self,
        literals: impl IntoIterator<Item = L>,
    ) -> Self {
        self.literals = literals.into_iter().map(Into::into).collect();
        self
    }
}

impl fmt::Debug for Func {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Func")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Operator for Func {
    fn name(&self) -> Cow<'_, str> {
        self.name.as_str().into()
    }

    fn eval(&self, _: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        (self.f)(value).then(|| Span::new(0, value.len()))
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        self.literals.iter().map(|l| Cow::Borrowed(&**l)).collect()
    }
}
