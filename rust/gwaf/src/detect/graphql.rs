// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! GraphQL documents that ask for too much.
//!
//! There is no payload to find. The document is valid and its names are real;
//! the harm is in its shape: nesting that multiplies the work, one field under
//! two thousand aliases, a fragment that contains itself. All of it can be
//! counted from the one document.

use std::borrow::Cow;
use std::hash::{BuildHasher, RandomState};

use super::{from, head, is_word, skip};
use crate::cost;
use crate::rule::{Action, EvalContext, Operator, Rule};
use crate::transform::Transform;
use crate::types::{Confidence, Phase, RuleId, Severity, Span, Target, TargetKind};

signals! {
    /// What a document asks too much of.
    Signal:
    /// Selections nested past the limit. Each level multiplies the work.
    EXCESSIVE_DEPTH = 0, "excessive_depth", 0;
    /// More fields than the limit, or a document too long to read.
    EXCESSIVE_COMPLEXITY = 1, "excessive_complexity", 0;
    /// One field asked for under more aliases than the limit.
    ALIAS_AMPLIFICATION = 2, "alias_amplification", 0;
    /// A query for the schema. Tools do this, and so does reconnaissance.
    INTROSPECTION = 3, "introspection", 0;
    /// A fragment that contains itself, which the specification forbids.
    FRAGMENT_CYCLE = 4, "fragment_cycle", 0;
}

/// What one document may ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The deepest nesting of selections. Real queries are at 5 to 8.
    pub max_depth: usize,
    /// How many fields in all.
    pub max_fields: usize,
    /// How many times one field.
    pub max_aliases: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: 15,
            max_fields: 1000,
            max_aliases: 20,
        }
    }
}

/// What was measured, and which limits it passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Verdict {
    /// The limits passed.
    pub signals: Signal,
    /// The deepest nesting.
    pub depth: usize,
    /// How many fields.
    pub fields: usize,
    /// How often the most repeated field appears. Once more different fields
    /// have been seen than the limit allows, no more are counted.
    pub max_alias: usize,
    /// The whole document, when a limit was passed.
    pub span: Span,
}

/// How much of a document is read. Passing it is excessive by itself.
const MOST: usize = 512 << 10;

/// How many fragments are followed, and how many spreads in each.
const MAX_FRAGMENTS: usize = 256;

/// Measures GraphQL documents.
#[derive(Debug, Clone, Default)]
pub struct GraphQl {
    limits: Limits,
    /// Seeds the table of names, so that no document can be written to make
    /// every name land in the same place.
    hasher: RandomState,
}

impl GraphQl {
    /// A detector with these limits.
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            hasher: RandomState::new(),
        }
    }

    /// Measures one document.
    #[must_use]
    pub fn analyze(&self, doc: &[u8]) -> Verdict {
        let src = head(doc, MOST);
        let mut v = Verdict::default();
        let mut fragments = false;
        let mut spreads = false;
        let (depth, max_depth) = (&mut 0usize, &mut v.depth);
        events(src, |e| match e {
            Event::Open => {
                *depth += 1;
                *max_depth = (*max_depth).max(*depth);
            }
            Event::Close => *depth = depth.saturating_sub(1),
            Event::Field(_) => v.fields += 1,
            Event::Introspection => v.signals |= Signal::INTROSPECTION,
            Event::Fragment(_) => fragments = true,
            Event::Spread(_) => spreads = true,
        });
        v.max_alias = self.max_alias(src, v.fields);

        let limits = &self.limits;
        for (passed, signal) in [
            (v.depth > limits.max_depth, Signal::EXCESSIVE_DEPTH),
            (
                v.fields > limits.max_fields || doc.len() > MOST,
                Signal::EXCESSIVE_COMPLEXITY,
            ),
            (
                v.max_alias > limits.max_aliases,
                Signal::ALIAS_AMPLIFICATION,
            ),
            (
                fragments && spreads && self.has_fragment_cycle(src),
                Signal::FRAGMENT_CYCLE,
            ),
        ] {
            if passed {
                v.signals |= signal;
            }
        }
        if v.signals != Signal::NONE {
            v.span = Span::new(0, doc.len());
        }
        v
    }

    fn max_alias(&self, src: &[u8], fields: usize) -> usize {
        // Twice as many places as there can be names keeps the searches short.
        let names = fields.min(self.limits.max_fields.saturating_add(1));
        match names.saturating_mul(2).next_power_of_two() {
            ..=128 => self.count_names(src, &mut [Slot::default(); 128]),
            129..=2048 => self.count_names(src, &mut [Slot::default(); 2048]),
            // Only with a limit above the default one.
            n => self.count_names(src, &mut vec![Slot::default(); n]),
        }
    }

    fn count_names(&self, src: &[u8], slots: &mut [Slot]) -> usize {
        let mut names = Names::new(slots, &self.hasher);
        let mut most = 0;
        events(src, |e| {
            if let Event::Field(name) = e
                && names.len <= self.limits.max_fields
                && let Some(count) = names.entry(src, name)
            {
                *count += 1;
                most = most.max(*count);
            }
        });
        most as usize
    }

    fn has_fragment_cycle(&self, src: &[u8]) -> bool {
        let mut slots = [Slot::default(); 2 * MAX_FRAGMENTS];
        let mut names = Names::new(&mut slots, &self.hasher);
        events(src, |e| {
            if let Event::Fragment(name) = e {
                let next = names.len as u32;
                if names.len < MAX_FRAGMENTS
                    && let Some(number) = names.entry(src, name)
                    && *number == 0
                {
                    *number = next + 1;
                }
            }
        });

        // Which fragments each one contains.
        let mut contains = [[0u64; MAX_FRAGMENTS / 64]; MAX_FRAGMENTS];
        let mut spreads = [0u16; MAX_FRAGMENTS];
        let mut current = None;
        let mut defined = 0;
        events(src, |e| match e {
            Event::Fragment(name) => {
                // Past the limit a fragment's spreads are taken for those of the
                // last one followed.
                if defined < MAX_FRAGMENTS {
                    current = names.get(src, name);
                    defined = defined.max(current.map_or(0, |n| n + 1));
                }
            }
            Event::Spread(name) => {
                let Some(from) = current else { return };
                let Some(count) = spreads.get_mut(from) else {
                    return;
                };
                if usize::from(*count) >= MAX_FRAGMENTS {
                    return;
                }
                *count += 1;
                if let Some(to) = names.get(src, name)
                    && let Some(row) = contains.get_mut(from)
                {
                    crate::bits::insert(row, to as u32);
                }
            }
            _ => {}
        });

        // Taking away what contains nothing that is left, over and over, leaves
        // only cycles and what leads to one.
        let mut left = [u64::MAX; MAX_FRAGMENTS / 64];
        loop {
            let mut changed = false;
            for (i, row) in contains.iter().enumerate() {
                let (Some(word), bit) = (left.get(i / 64).copied(), 1 << (i % 64)) else {
                    continue;
                };
                if word & bit != 0 && row.iter().zip(&left).all(|(a, b)| a & b == 0) {
                    if let Some(w) = left.get_mut(i / 64) {
                        *w &= !bit;
                    }
                    changed = true;
                }
            }
            if !changed {
                return left.iter().any(|&w| w != 0);
            }
        }
    }

    /// The detector as a rule's test, matching a document that passes any of the
    /// limits in `accept`.
    #[must_use]
    pub const fn operator(self, accept: Signal) -> GraphQlOperator {
        GraphQlOperator {
            detector: self,
            accept,
        }
    }
}

/// See [`GraphQl::operator`].
#[derive(Debug, Clone)]
pub struct GraphQlOperator {
    detector: GraphQl,
    accept: Signal,
}

impl Operator for GraphQlOperator {
    fn name(&self) -> Cow<'_, str> {
        "detect_graphql".into()
    }

    fn eval(&self, _: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        let v = self.detector.analyze(value);
        v.signals.intersects(self.accept).then_some(v.span)
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        // Every document has a brace, and so does all JSON. Introspection alone
        // can ask for the names it is made with.
        if self.accept == Signal::INTROSPECTION {
            super::literals([["__schema", "__type"].as_slice()])
        } else {
            super::literals([["{"].as_slice()])
        }
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH * 8
    }
}

/// A rule that refuses introspection, for an API that has no reason to answer
/// it. Not in the core ruleset: every GraphQL development tool introspects.
#[must_use]
pub fn introspection_rule(id: RuleId) -> Rule {
    Rule {
        transforms: vec![Transform::UrlDecode],
        actions: vec![Action::Block],
        severity: Severity::Warning,
        confidence: Confidence::High,
        msg: "GraphQL introspection query".into(),
        tags: vec!["graphql".into(), "recon".into(), "owasp-a01".into()],
        ..Rule::new(
            id.0,
            Phase::RequestBody,
            Target::named(TargetKind::Args, "query"),
            GraphQl::default().operator(Signal::INTROSPECTION),
        )
    }
}

enum Event {
    Open,
    Close,
    Field(Span),
    Introspection,
    Fragment(Span),
    Spread(Span),
}

/// Reads a document and reports what it is made of.
fn events(src: &[u8], mut on: impl FnMut(Event)) {
    let mut i = 0;
    while let Some(&c) = src.get(i) {
        i = match c {
            b'#' => skip(src, i, |c| c != b'\n'),
            b'"' => end_of_string(src, i),
            b'(' => end_of_arguments(src, i),
            b'{' => {
                on(Event::Open);
                i + 1
            }
            b'}' => {
                on(Event::Close);
                i + 1
            }
            b'.' if from(src, i).starts_with(b"...") => {
                let start = skip_ignored(src, i + 3);
                let end = skip(src, start, is_word);
                if end > start {
                    on(Event::Spread(Span::new(start, end - start)));
                }
                end
            }
            _ if c.is_ascii_alphabetic() || c == b'_' => read_name(src, i, &mut on),
            _ => i + 1,
        };
    }
}

fn read_name(src: &[u8], start: usize, on: &mut impl FnMut(Event)) -> usize {
    let end = skip(src, start, is_word);
    let name = src.get(start..end).unwrap_or_default();
    match name {
        b"query" | b"mutation" | b"subscription" | b"on" | b"true" | b"false" | b"null" => {
            return end;
        }
        b"fragment" => {
            let start = skip_ignored(src, end);
            let end = skip(src, start, is_word);
            if end > start {
                on(Event::Fragment(Span::new(start, end - start)));
            }
            return end;
        }
        b"__" | b"__typename" => {}
        [b'_', b'_', ..] => on(Event::Introspection),
        _ => {}
    }
    // An alias comes before the field it stands for, and it is the field that is
    // counted.
    let colon = skip_ignored(src, end);
    if src.get(colon) != Some(&b':') {
        on(Event::Field(Span::new(start, end - start)));
        return end;
    }
    let start = skip_ignored(src, colon + 1);
    let end = skip(src, start, is_word);
    if end == start {
        return colon + 1;
    }
    on(Event::Field(Span::new(start, end - start)));
    end
}

/// Commas are blanks in GraphQL.
fn skip_ignored(src: &[u8], i: usize) -> usize {
    skip(src, i, |c| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b','))
}

fn end_of_string(src: &[u8], i: usize) -> usize {
    if from(src, i).starts_with(b"\"\"\"") {
        return from(src, i + 3)
            .array_windows()
            .position(|w| w == b"\"\"\"")
            .map_or(src.len(), |k| i + 6 + k);
    }
    let mut i = i + 1;
    while let Some(&c) = src.get(i) {
        i += match c {
            b'"' => return i + 1,
            b'\\' => 2,
            _ => 1,
        };
    }
    src.len()
}

/// Arguments hold values, whose braces and names are none of the document's.
fn end_of_arguments(src: &[u8], mut i: usize) -> usize {
    let mut depth = 0;
    while let Some(&c) = src.get(i) {
        match c {
            b'"' => {
                i = end_of_string(src, i);
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    src.len()
}

/// A name and a number kept for it. An empty name is a free place.
#[derive(Clone, Copy, Default)]
struct Slot {
    name: Span,
    number: u32,
}

/// A hash table of names over memory the caller provides, which must be a power
/// of two long and larger than what is put in.
struct Names<'s> {
    slots: &'s mut [Slot],
    hasher: &'s RandomState,
    len: usize,
}

impl<'s> Names<'s> {
    fn new(slots: &'s mut [Slot], hasher: &'s RandomState) -> Self {
        Self {
            slots,
            hasher,
            len: 0,
        }
    }

    /// Where `name` is, or the free place it belongs in.
    fn place(&self, src: &[u8], name: Span) -> Option<usize> {
        let mask = self.slots.len() - 1;
        let name = name.of(src);
        let start = self.hasher.hash_one(name) as usize;
        (0..self.slots.len())
            .map(|k| start.wrapping_add(k) & mask)
            .find(|&i| {
                self.slots
                    .get(i)
                    .is_some_and(|s| s.name.len == 0 || s.name.of(src) == name)
            })
    }

    fn entry(&mut self, src: &[u8], name: Span) -> Option<&mut u32> {
        let i = self.place(src, name)?;
        let slot = self.slots.get_mut(i)?;
        if slot.name.len == 0 {
            slot.name = name;
            self.len += 1;
        }
        Some(&mut slot.number)
    }

    /// The number of a name counted from zero, when its number counts from one.
    fn get(&self, src: &[u8], name: Span) -> Option<usize> {
        let slot = self.slots.get(self.place(src, name)?)?;
        (slot.number as usize).checked_sub(1)
    }
}
