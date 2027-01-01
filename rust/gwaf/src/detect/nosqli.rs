// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! NoSQL injection, found in the names of arguments.
//!
//! `?user[$ne]=x` becomes a query operator in a MongoDB filter. The attack is in
//! the name; the value is harmless, so reading values finds nothing. Names that
//! start with `$` for other reasons, such as OData's `$filter` and JSON Schema's
//! `$ref`, are no operators and are not in the list.

use std::borrow::Cow;

use super::{Marks, Verdict, from, head, skip};
use crate::cost;
use crate::rule::{EvalContext, Operator};
use crate::types::Span;

signals! {
    /// What an operator in a name does.
    Signal:
    /// Changes what a query matches.
    QUERY_OPERATOR = 0, "query_operator", 5;
    /// Runs JavaScript in the database.
    EVAL_OPERATOR = 1, "eval_operator", 5;
    /// Changes what an update writes.
    UPDATE_OPERATOR = 2, "update_operator", 3;
    /// Also a common word elsewhere.
    AMBIGUOUS_OPERATOR = 3, "ambiguous_operator", 2;
    /// Writes a collection from a pipeline.
    PIPELINE_WRITE = 4, "pipeline_write", 5;
}

/// The operators, sorted.
const OPERATORS: [(&str, Signal); 58] = {
    const Q: Signal = Signal::QUERY_OPERATOR;
    const E: Signal = Signal::EVAL_OPERATOR;
    const U: Signal = Signal::UPDATE_OPERATOR;
    const W: Signal = Signal::PIPELINE_WRITE;
    [
        ("$accumulator", E),
        ("$addToSet", U),
        ("$all", Q),
        ("$and", Q),
        ("$bit", U),
        ("$bitsAllClear", Q),
        ("$bitsAllSet", Q),
        ("$bitsAnyClear", Q),
        ("$bitsAnySet", Q),
        ("$currentDate", U),
        ("$each", U),
        ("$elemMatch", Q),
        ("$eq", Q),
        ("$exists", Q),
        ("$expr", E),
        ("$facet", Q),
        ("$function", E),
        ("$geoIntersects", Q),
        ("$geoWithin", Q),
        ("$graphLookup", Q),
        ("$gt", Q),
        ("$gte", Q),
        ("$in", Q),
        ("$inc", U),
        ("$jsonSchema", Q),
        ("$lookup", Q),
        ("$lt", Q),
        ("$lte", Q),
        ("$merge", W),
        ("$mod", Q),
        ("$mul", U),
        ("$ne", Q),
        ("$near", Q),
        ("$nearSphere", Q),
        ("$nin", Q),
        ("$nor", Q),
        ("$not", Q),
        ("$options", Q),
        ("$or", Q),
        ("$out", W),
        ("$pop", U),
        ("$position", U),
        ("$pull", U),
        ("$pullAll", U),
        ("$push", U),
        ("$regex", Q),
        ("$rename", U),
        ("$replaceRoot", Q),
        ("$replaceWith", Q),
        ("$set", U),
        ("$setOnInsert", U),
        ("$size", Q),
        ("$slice", U),
        ("$sort", U),
        ("$type", Signal::AMBIGUOUS_OPERATOR),
        ("$unionWith", Q),
        ("$unset", U),
        ("$where", E),
    ]
};

/// How much of a name is read. Names are short; a longer one is not a name.
const MOST: usize = 1 << 10;

/// Finds NoSQL operators in the name of an argument.
#[must_use]
pub fn analyze(name: &[u8]) -> Verdict<Signal> {
    let src = head(name, MOST);
    let mut marks = Marks::default();
    let mut i = 0;
    while let Some(at) = from(src, i).iter().position(|&c| c == b'$').map(|k| i + k) {
        let start = at + 1 + usize::from(src.get(at + 1) == Some(&b'$'));
        i = skip(src, start, |c| c.is_ascii_alphabetic());
        let token = src.get(at..i).unwrap_or_default();
        if let Ok(found) = OPERATORS.binary_search_by(|(o, _)| o.as_bytes().cmp(token))
            && let Some(&(_, signal)) = OPERATORS.get(found)
        {
            marks.mark(signal, at, token.len());
        }
    }
    marks.verdict()
}

/// Matches a name holding any operator of a kind in `accept`.
#[must_use]
pub const fn operator(accept: Signal) -> NoSql {
    NoSql { accept }
}

/// See [`operator`].
#[derive(Debug, Clone, Copy)]
pub struct NoSql {
    accept: Signal,
}

impl Operator for NoSql {
    fn name(&self) -> Cow<'_, str> {
        "detect_nosqli".into()
    }

    fn eval(&self, _: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        let v = analyze(value);
        (v.detected() && v.signals.intersects(self.accept)).then_some(v.span)
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        OPERATORS
            .iter()
            .filter(|(_, signal)| self.accept.contains(*signal))
            .map(|(o, _)| Cow::Borrowed(o.as_bytes()))
            .collect()
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH * 2
    }
}
