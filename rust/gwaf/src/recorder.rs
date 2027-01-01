// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Keeps the values of a request where rules can read them.

use crate::body::{self, Parser};
use crate::schema::{Field, Schema, Violation, find, is_within};
use crate::transform::Transform;
use crate::types::{Span, TargetKind};
use crate::values::{Value, Values};
use crate::waf::Limits;

/// The smallest buffer worth allocating. A typical request fits in it.
const MIN_BUFFER: usize = 8 << 10;

/// How many times base64 is undone in one value.
const MAX_BASE64_DEPTH: usize = 2;

/// The most values among which repeated arguments are looked for.
const MAX_JOIN_SCAN: usize = 64;

/// How much of a name is quoted in a decision.
const MAX_SHOWN: usize = 512;

/// Which fields of an operation a value is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Part {
    Query,
    Body,
}

/// The values recorded so far and what was wrong with them.
#[derive(Debug, Default)]
pub(crate) struct Recorder {
    pub(crate) buf: Vec<u8>,
    pub(crate) values: Vec<Value>,
    pub(crate) limits: Limits,
    /// The first value that was too long to record, by name and length.
    pub(crate) oversize: Option<(String, usize)>,
    /// Set when a value did not fit in the buffer.
    pub(crate) full: bool,

    /// The place of the request's operation in the schema.
    pub(crate) operation: Option<u32>,
    /// How the request first broke the schema, and where.
    pub(crate) violation: Option<(Violation, String)>,
    /// Which of the operation's body fields were there.
    seen: Vec<bool>,

    /// Finds text inside binary values while another parser is at work.
    runs: Parser,
    decoded: Vec<u8>,
    nested: Vec<u8>,
}

impl Recorder {
    pub(crate) fn reset(&mut self, limits: Limits) {
        self.buf.clear();
        self.values.clear();
        self.limits = limits;
        self.oversize = None;
        self.full = false;
        self.operation = None;
        self.violation = None;
        self.seen.clear();
    }

    /// The bytes held for reuse.
    pub(crate) fn retained(&self) -> usize {
        self.buf.capacity()
            + self.values.capacity() * size_of::<Value>()
            + self.seen.capacity()
            + self.runs.retained()
            + self.decoded.capacity()
            + self.nested.capacity()
    }

    pub(crate) fn from(&self, start: usize) -> Values<'_> {
        Values {
            items: self.values.get(start..).unwrap_or_default(),
            buf: &self.buf,
        }
    }

    /// What a parser may produce from a body.
    pub(crate) const fn body_limits(&self) -> body::Limits {
        body::Limits {
            fields: self.limits.args,
            value_len: self.limits.value_len,
            total: self.limits.body,
        }
    }

    /// Makes room for `n` more bytes, or says that there is none.
    fn reserve(&mut self, n: usize) -> bool {
        let need = self.buf.len().saturating_add(n);
        if need > self.limits.memory {
            self.full = true;
            return false;
        }
        if need > self.buf.capacity() {
            let size = (self.buf.capacity() * 2)
                .clamp(MIN_BUFFER, self.limits.memory.max(MIN_BUFFER))
                .max(need);
            self.buf.reserve_exact(size - self.buf.len());
        }
        true
    }

    /// [`Self::reserve`] for a length the peer announced. Too large a claim is
    /// ignored: only bytes that arrive count against the limit.
    pub(crate) fn expect(&mut self, n: usize) {
        let need = self.buf.len().saturating_add(n);
        if need <= self.limits.memory {
            self.buf.reserve_exact(n);
        }
    }

    /// Copies `bytes` into the buffer.
    pub(crate) fn store(&mut self, bytes: &[u8]) -> Option<Span> {
        self.reserve(bytes.len()).then(|| {
            let span = Span::new(self.buf.len(), bytes.len());
            self.buf.extend_from_slice(bytes);
            span
        })
    }

    /// Copies part of the buffer to its end.
    pub(crate) fn store_again(&mut self, span: Span) {
        let (from, to) = (span.off as usize, span.end());
        if to <= self.buf.len() && self.reserve(to - from) {
            self.buf.extend_from_within(from..to);
        }
    }

    pub(crate) fn push(&mut self, kind: TargetKind, key: Span, data: Span, inert: bool) {
        self.values.push(Value {
            kind,
            key,
            data,
            inert,
        });
    }

    /// Whether a value of this length can be recorded. One that cannot is noted,
    /// because a request holding it has not been inspected in full.
    pub(crate) fn fits(&mut self, kind: TargetKind, key: &[u8], len: usize) -> bool {
        if len <= self.limits.value_len {
            return true;
        }
        if self.oversize.is_none() {
            let name = if key.is_empty() {
                kind.name().into()
            } else {
                shown(key)
            };
            self.oversize = Some((name, len));
        }
        false
    }

    /// Records a value and returns where it and its key are.
    pub(crate) fn record(
        &mut self,
        kind: TargetKind,
        key: &[u8],
        data: &[u8],
        inert: bool,
    ) -> Option<(Span, Span)> {
        if !self.fits(kind, key, data.len()) {
            return None;
        }
        let key = self.store(key)?;
        let data = self.store(data)?;
        self.push(kind, key, data, inert);
        Some((key, data))
    }

    pub(crate) fn record_number(&mut self, kind: TargetKind, n: u64) {
        let mut digits = std::mem::take(&mut self.decoded);
        digits.clear();
        body::push_number(&mut digits, n);
        self.record(kind, b"", &digits, false);
        self.decoded = digits;
    }

    /// Records a value with the name it was sent under as a value of its own.
    pub(crate) fn record_named(
        &mut self,
        (kind, names): (TargetKind, TargetKind),
        name: &[u8],
        data: &[u8],
        inert: bool,
    ) -> Option<Span> {
        let recorded = self.record(kind, name, data, inert);
        if self.fits(names, name, name.len())
            && let Some(name) = match recorded {
                Some((name, _)) => Some(name),
                None => self.store(name),
            }
        {
            self.push(names, name, name, false);
        }
        recorded.map(|(_, data)| data)
    }

    /// The bytes of the value at `i` when it is an argument, called `key` where
    /// one is given.
    fn argument(&self, i: usize, key: Option<Span>) -> Option<Span> {
        let v = self.values.get(i).filter(|v| v.kind == TargetKind::Args)?;
        key.is_none_or(|key| v.key.of(&self.buf) == key.of(&self.buf))
            .then_some(v.data)
    }

    /// Records the arguments that occur more than once from `start` on as some
    /// servers join them, with commas. An attack can be split over the parts.
    pub(crate) fn join_repeated(&mut self, start: usize) {
        let end = self.values.len();
        if end - start > MAX_JOIN_SCAN {
            return;
        }
        for i in start..end {
            let Some(key) = self.values.get(i).map(|v| v.key).filter(|k| k.len > 0) else {
                continue;
            };
            let parts = || (i..end).filter_map(|j| self.argument(j, Some(key)));
            let is_first = (start..i).all(|j| self.argument(j, Some(key)).is_none());
            if self.argument(i, None).is_none() || !is_first || parts().nth(1).is_none() {
                continue;
            }
            let len = parts().map(|p| p.len as usize + 1).sum::<usize>() - 1;
            if len > self.limits.value_len {
                let name = key.of(&self.buf).to_vec();
                self.fits(TargetKind::Args, &name, len);
                continue;
            }
            let from = self.buf.len();
            for j in i..end {
                if let Some(part) = self.argument(j, Some(key)) {
                    if j > i {
                        self.store(b",");
                    }
                    self.store_again(part);
                }
            }
            let joined = Span::new(from, self.buf.len() - from);
            self.push(TargetKind::Args, key, joined, false);
        }
    }

    /// Records the first `end` values' arguments run together.
    pub(crate) fn join_all(&mut self, end: usize) {
        let parts = (0..end).filter_map(|i| self.argument(i, None));
        let len = parts.map(|p| p.len as usize).sum();
        if len == 0 || !self.fits(TargetKind::ArgsJoined, b"", len) {
            return;
        }
        let from = self.buf.len();
        for i in 0..end {
            if let Some(part) = self.argument(i, None) {
                self.store_again(part);
            }
        }
        let joined = Span::new(from, self.buf.len() - from);
        self.push(TargetKind::ArgsJoined, Span::default(), joined, false);
    }

    /// Records the name of a body's member. A name that changes what the
    /// application does with an object is also recorded with its path, as a
    /// query string would spell it.
    pub(crate) fn record_member(&mut self, parent: &[u8], name: &[u8]) {
        self.record(TargetKind::ArgNames, parent, name, false);
        let special = matches!(name, b"prototype" | b"__proto__" | b"constructor");
        let len = parent.len() + 1 + name.len();
        if parent.is_empty() || !special || len > self.limits.value_len || !self.reserve(len) {
            return;
        }
        let path = Span::new(self.buf.len(), len);
        self.buf.extend_from_slice(parent);
        self.buf.push(b'.');
        self.buf.extend_from_slice(name);
        self.push(TargetKind::ArgNames, path, path, false);
    }

    /// Records a value that the application may decode, with what it decodes to.
    pub(crate) fn record_decoded(
        &mut self,
        kind: TargetKind,
        key: &[u8],
        value: &[u8],
        inert: bool,
    ) {
        let mut decoded = std::mem::take(&mut self.decoded);
        if !body::is_base64(value) {
            // Short values look like base64 by chance, so both are kept.
            if body::decode_base64_text(value, &mut decoded) {
                self.record(kind, key, &decoded, false);
                self.record_nested(kind, key, &decoded, 1);
            }
            self.record(kind, key, value, inert);
        } else if !body::decode_base64(value, &mut decoded) {
            self.record(kind, key, value, inert);
        } else if body::is_binary(&decoded) {
            self.record_stream(kind, key, &decoded);
            let mut runs = std::mem::take(&mut self.runs);
            runs.reset(self.body_limits());
            runs.text_in(key, &decoded, &mut |name, text, _| {
                self.record(kind, name, text, false);
            });
            self.runs = runs;
        } else {
            self.record(kind, key, &decoded, false);
            self.record_nested(kind, key, &decoded, 1);
        }
        self.decoded = decoded;
    }

    fn record_nested(&mut self, kind: TargetKind, key: &[u8], value: &[u8], depth: usize) {
        if depth >= MAX_BASE64_DEPTH {
            return;
        }
        let mut next = std::mem::take(&mut self.nested);
        let is_encoded = if body::is_base64(value) {
            body::decode_base64(value, &mut next)
        } else {
            body::decode_base64_text(value, &mut next)
        };
        if is_encoded && !next.is_empty() {
            if body::is_binary(&next) {
                self.record_stream(kind, key, &next);
            } else {
                self.record(kind, key, &next, false);
            }
        }
        self.nested = next;
    }

    /// Records what identifies a serialized object, if `data` is one.
    pub(crate) fn record_stream(&mut self, kind: TargetKind, key: &[u8], data: &[u8]) {
        if let Some(header) = body::serialized_stream_header(data) {
            self.record(kind, key, header, false);
        }
    }

    /// Holds a field to the schema and returns whether it cannot be an attack.
    pub(crate) fn check(
        &mut self,
        schema: Option<&Schema>,
        part: Part,
        name: &[u8],
        value: &[u8],
    ) -> bool {
        let Some(op) = schema.zip(self.operation).and_then(|(s, i)| s.operation(i)) else {
            return false;
        };
        let fields: &[Field] = match part {
            Part::Query => &op.query,
            Part::Body if op.body.is_empty() => return false,
            Part::Body => &op.body,
        };
        if part == Part::Body {
            return self.check_field(op.strict, part, fields, name, [value, value]);
        }
        // A query is recorded as it was sent, and the schema describes what the
        // application reads. Otherwise every date a browser encodes would be
        // refused, and `user%5Fid` would not be checked as `user_id` is.
        let mut names = std::mem::take(&mut self.nested);
        let mut values = std::mem::take(&mut self.decoded);
        let name = decoded(name, &mut names);
        let value = [value, decoded(value, &mut values)];
        let inert = self.check_field(op.strict, part, fields, name, value);
        (self.nested, self.decoded) = (names, values);
        inert
    }

    /// Checks a field of which either form of the value may be valid.
    fn check_field(
        &mut self,
        is_strict: bool,
        part: Part,
        fields: &[Field],
        name: &[u8],
        [raw, decoded]: [&[u8]; 2],
    ) -> bool {
        let Some((i, field)) = find(fields, name).and_then(|i| Some((i, fields.get(i)?))) else {
            if is_strict && !is_within(fields, name) {
                self.violate(Violation::Undeclared, name);
            }
            return false;
        };
        if part == Part::Body {
            self.seen.resize(fields.len(), false);
            if let Some(seen) = self.seen.get_mut(i) {
                *seen = true;
            }
        }
        if let Some(violation) = field.check(raw).and_then(|_| field.check(decoded)) {
            self.violate(violation, name);
            return false;
        }
        field.is_inert()
    }

    /// The first required body field that was not there.
    pub(crate) fn missing<'s>(&self, schema: Option<&'s Schema>) -> Option<&'s str> {
        let op = schema?.operation(self.operation?)?;
        let seen = self.seen.iter().copied().chain(std::iter::repeat(false));
        op.body
            .iter()
            .zip(seen)
            .find(|(f, seen)| f.is_due() && !seen)
            .map(|(f, _)| f.name.as_str())
    }

    /// Notes how the request breaks the schema. The first time counts.
    pub(crate) fn violate(&mut self, violation: Violation, at: &[u8]) {
        if self.violation.is_none() {
            self.violation = Some((violation, shown(at)));
        }
    }
}

/// Undoes the percent encoding of part of a query.
fn decoded<'a>(src: &'a [u8], buf: &'a mut Vec<u8>) -> &'a [u8] {
    let is_encoded = src.iter().any(|c| matches!(c, b'%' | b'+'));
    if is_encoded && Transform::UrlDecode.apply(src, buf) {
        buf
    } else {
        src
    }
}

/// A name from the request, short enough to put in a decision.
pub(crate) fn shown(name: &[u8]) -> String {
    String::from_utf8_lossy(name.get(..MAX_SHOWN).unwrap_or(name)).into_owned()
}
