// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The other ways an origin might read a value.
//!
//! Decoding a value once and matching the result is how CVE-2026-21876 worked:
//! the firewall and the origin settled on different readings. Here a value that
//! can be read several ways is evaluated under each of them, and a rule that
//! matches any one has matched.

use crate::text::{any, is_alpha, unhex};

/// The kinds of ambiguity found in a value, and which one a match came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct Reading(u16);

impl Reading {
    /// The bytes as sent.
    pub const VERBATIM: Self = Self(0);
    /// A percent escape that decodes to another percent escape.
    pub const DOUBLE_ENCODED: Self = Self(1);
    /// A backslash read as a path separator.
    pub const SEPARATOR: Self = Self(1 << 1);
    /// A value cut off at a null byte.
    pub const NULL_TRUNCATE: Self = Self(1 << 2);
    /// UTF-8 that uses more bytes than it needs.
    pub const OVERLONG_UTF8: Self = Self(1 << 3);
    /// UTF-7.
    pub const UTF7: Self = Self(1 << 4);
    /// HTML character references.
    pub const HTML_ENTITY: Self = Self(1 << 5);
    /// Three or more layers of percent encoding.
    pub const MULTI_ENCODED: Self = Self(1 << 6);
    /// The IIS `%uXXXX` form.
    pub const PERCENT_U: Self = Self(1 << 7);
    /// Characters a code page folds to ASCII, such as the fullwidth forms.
    pub const BEST_FIT: Self = Self(1 << 8);
    /// String literals joined by an operator, or written with escapes.
    pub const STRING_CONCAT: Self = Self(1 << 9);
    /// UTF-16.
    pub const UTF16: Self = Self(1 << 10);

    const NAMES: [(Self, &'static str); 11] = [
        (Self::DOUBLE_ENCODED, "double_encoded"),
        (Self::SEPARATOR, "separator"),
        (Self::NULL_TRUNCATE, "null_truncate"),
        (Self::OVERLONG_UTF8, "overlong_utf8"),
        (Self::UTF7, "utf7"),
        (Self::HTML_ENTITY, "html_entity"),
        (Self::MULTI_ENCODED, "multi_encoded"),
        (Self::PERCENT_U, "percent_u"),
        (Self::STRING_CONCAT, "string_concat"),
        (Self::BEST_FIT, "best_fit"),
        (Self::UTF16, "utf16"),
    ];

    /// Whether the two have a kind in common.
    #[must_use]
    pub const fn has(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    pub(crate) const fn bits(self) -> u16 {
        self.0
    }

    const fn add(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

impl core::fmt::Display for Reading {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if *self == Self::VERBATIM {
            return f.write_str("none");
        }
        let mut first = true;
        for (kind, name) in Self::NAMES {
            if self.has(kind) {
                if !first {
                    f.write_str("|")?;
                }
                first = false;
                f.write_str(name)?;
            }
        }
        Ok(())
    }
}

/// The longest run of an encoded token that is followed.
const MAX_RUN: usize = 32;

const fn is_lead(c: u8) -> bool {
    // Spelled so that it compiles to comparisons of whole vectors. As one
    // pattern it compiles to a lookup per byte, five times as slow.
    matches!(c, b'%' | b'&' | b'\'')
        | (c == b'"')
        | (c == b'+')
        | (c == b'\\')
        | (c == 0)
        | matches!(c, 0xc0 | 0xc1)
        | (c == 0xca)
        | (c == 0xe2)
        | (c == 0xef)
}

/// Finds which kinds of ambiguity `src` contains.
#[must_use]
pub(crate) fn detect(src: &[u8]) -> Reading {
    let mut found = Reading::VERBATIM;
    if has_utf16_mark(src) {
        found.add(Reading::UTF16);
    }
    // Few values hold any of the bytes that can start one, so whole blocks are
    // passed over at once.
    let mut start = 0;
    for block in src.chunks(32) {
        if any(block, is_lead) {
            for (i, &c) in (start..).zip(block) {
                if is_lead(c) {
                    detect_at(src, i, c, &mut found);
                }
            }
        }
        start += block.len();
    }
    found
}

fn detect_at(src: &[u8], i: usize, c: u8, found: &mut Reading) {
    let at = |k: usize| src.get(i + k).copied();
    match c {
        b'\'' | b'"' => {
            let j = skip_blanks(src, i + 1);
            if matches!(src.get(j), Some(b'.' | b'+'))
                && matches!(src.get(skip_blanks(src, j + 1)), Some(b'\'' | b'"'))
            {
                found.add(Reading::STRING_CONCAT);
            }
        }
        b'%' => detect_percent(src, i, found),
        b'\\' => {
            found.add(Reading::SEPARATOR);
            let hex = |k| at(k).is_some_and(|c| c.is_ascii_hexdigit());
            match at(1) {
                Some(b'x' | b'X') if hex(2) && hex(3) => found.add(Reading::STRING_CONCAT),
                Some(b'0'..=b'7') => found.add(Reading::STRING_CONCAT),
                _ => {}
            }
        }
        0 => {
            found.add(Reading::NULL_TRUNCATE);
            if is_utf16_interleave(src, i) {
                found.add(Reading::UTF16);
            }
        }
        0xc0 | 0xc1 => found.add(Reading::OVERLONG_UTF8),
        0xca | 0xe2 | 0xef => {
            if decode_rune(src, i).is_some_and(|(r, _)| best_fit(r).is_some()) {
                found.add(Reading::BEST_FIT);
            }
        }
        b'+' => {
            let j = utf7_run_end(src, i);
            if j > i + 1 && src.get(j) == Some(&b'-') {
                found.add(Reading::UTF7);
            }
        }
        b'&' if at(1).is_some_and(|c| c == b'#' || is_alpha(c)) => {
            found.add(Reading::HTML_ENTITY);
        }
        _ => {}
    }
}

fn detect_percent(src: &[u8], i: usize, found: &mut Reading) {
    let at = |k: usize| src.get(i + k).copied();
    // 0x15 is what the Go engine compares with beside '5'. It is kept so that
    // the two agree on every input.
    let five = |k| matches!(at(k), Some(b'5' | 0x15));
    if at(1) == Some(b'2') && five(2) {
        found.add(Reading::DOUBLE_ENCODED);
        if at(3) == Some(b'2') && five(4) {
            found.add(Reading::MULTI_ENCODED);
        }
    }
    if at(1) == Some(b'%') {
        found.add(Reading::DOUBLE_ENCODED);
    }
    if at(1) == Some(b'0') && at(2) == Some(b'0') {
        found.add(Reading::NULL_TRUNCATE);
    }
    if percent_u(src, i).is_some() {
        found.add(Reading::PERCENT_U);
    }
    if percent_rune_at(src, i).is_some_and(|(r, _)| best_fit(r).is_some()) {
        found.add(Reading::BEST_FIT);
    }
    let Some((b, 3)) = percent_byte_at(src, i) else {
        return;
    };
    match b {
        b'&' => {
            if percent_byte_at(src, i + 3).is_some_and(|(c, _)| c == b'#' || is_alpha(c)) {
                found.add(Reading::HTML_ENTITY);
            }
        }
        b'+' => {
            let j = utf7_run_end(src, i + 3);
            if src.get(j) == Some(&b'-') {
                found.add(Reading::UTF7);
            }
        }
        b'\\' => found.add(Reading::SEPARATOR),
        0xc0 | 0xc1 | 0xe0 => found.add(Reading::OVERLONG_UTF8),
        _ => {}
    }
}

type Decoder = fn(src: &[u8], dst: &mut Vec<u8>, scratch: &mut Vec<u8>);

/// Every decoder, in the order its reading is evaluated.
const DECODERS: [(Reading, Decoder); 11] = [
    (Reading::DOUBLE_ENCODED, |src, dst, _| url_decode(src, dst)),
    (Reading::MULTI_ENCODED, url_decode_repeated),
    (Reading::PERCENT_U, |src, dst, _| decode_percent_u(src, dst)),
    (Reading::STRING_CONCAT, |src, dst, _| {
        fold_string_concat(src, dst)
    }),
    (Reading::BEST_FIT, |src, dst, _| fold_best_fit(src, dst)),
    (Reading::SEPARATOR, |src, dst, _| {
        backslash_to_slash(src, dst)
    }),
    (Reading::NULL_TRUNCATE, |src, dst, _| {
        truncate_at_null(src, dst)
    }),
    (Reading::OVERLONG_UTF8, decode_overlong),
    (Reading::UTF7, decode_utf7),
    (Reading::UTF16, |src, dst, _| decode_utf16(src, dst)),
    (Reading::HTML_ENTITY, decode_entities),
];

/// The readings of one value, in memory that is reused for the next.
///
/// There is room for every kind at once, so a value can never have more readings
/// than are evaluated.
#[derive(Debug, Default)]
pub(crate) struct Readings {
    bufs: [Vec<u8>; DECODERS.len()],
    kinds: [Reading; DECODERS.len()],
    len: usize,
    scratch: Vec<u8>,
}

impl Readings {
    /// Finds every other reading of `src`. One that decodes to the same bytes as
    /// an earlier one says nothing new and is dropped.
    pub(crate) fn build(&mut self, src: &[u8]) {
        self.len = 0;
        let found = detect(src);
        if found == Reading::VERBATIM {
            return;
        }
        for (kind, decode) in DECODERS {
            if !found.has(kind) || (kind == Reading::HTML_ENTITY && has_raw_markup(src)) {
                continue;
            }
            let (earlier, rest) = self.bufs.split_at_mut(self.len);
            let (Some(buf), Some(slot)) = (rest.first_mut(), self.kinds.get_mut(self.len)) else {
                return;
            };
            buf.clear();
            decode(src, buf, &mut self.scratch);
            if buf.as_slice() != src && !earlier.contains(buf) {
                *slot = kind;
                self.len += 1;
            }
        }
    }

    /// The value itself, then its other readings.
    pub(crate) fn iter<'a>(
        &'a self,
        src: &'a [u8],
    ) -> impl Iterator<Item = (Reading, &'a [u8])> + 'a {
        let others = self
            .kinds
            .iter()
            .copied()
            .zip(self.bufs.iter().map(Vec::as_slice));
        core::iter::once((Reading::VERBATIM, src)).chain(others.take(self.len))
    }

    /// The bytes held for reuse.
    pub(crate) fn retained(&self) -> usize {
        self.bufs.iter().map(Vec::capacity).sum::<usize>() + self.scratch.capacity()
    }
}

fn skip_blanks(src: &[u8], mut i: usize) -> usize {
    while matches!(src.get(i), Some(b' ' | b'\t')) {
        i += 1;
    }
    i
}

/// Whether a tag is written out, percent-encoded or not. Then the value is
/// markup already, and its character references are text inside it.
fn has_raw_markup(src: &[u8]) -> bool {
    let mut i = 0;
    while i < src.len() {
        let Some((b, n)) = percent_byte_at(src, i) else {
            i += 1;
            continue;
        };
        i += n;
        if b == b'<' {
            let mut next = percent_byte_at(src, i);
            if let Some((b'/', n)) = next {
                next = percent_byte_at(src, i + n);
            }
            if next.is_some_and(|(c, _)| is_alpha(c)) {
                return true;
            }
        }
    }
    false
}

/// Decodes `%XX` at the front of `s`.
#[inline]
fn percent(s: &[u8]) -> Option<(u8, &[u8])> {
    let [b'%', h, l, rest @ ..] = s else {
        return None;
    };
    Some((unhex(*h)? << 4 | unhex(*l)?, rest))
}

fn url_decode(src: &[u8], dst: &mut Vec<u8>) {
    let mut rest = src;
    while let [c, tail @ ..] = rest {
        if let Some((b, after)) = percent(rest) {
            dst.push(b);
            rest = after;
        } else {
            dst.push(if *c == b'+' { b' ' } else { *c });
            rest = tail;
        }
    }
}

fn url_decode_repeated(src: &[u8], dst: &mut Vec<u8>, _: &mut Vec<u8>) {
    url_decode(src, dst);
    for _ in 0..3 {
        // Decoding in place: what is written never passes what is read. A plus
        // sign is an escape in the first layer only.
        let (mut from, mut to) = (0, 0);
        while let Some(rest) = dst.get(from..).filter(|r| !r.is_empty()) {
            let (b, n) = match percent(rest) {
                Some((b, _)) => (b, 3),
                None => (rest.first().copied().unwrap_or_default(), 1),
            };
            if let Some(slot) = dst.get_mut(to) {
                *slot = b;
            }
            from += n;
            to += 1;
        }
        if to == dst.len() {
            break;
        }
        dst.truncate(to);
    }
}

fn hex4(s: &[u8]) -> Option<u16> {
    s.get(..4)?
        .iter()
        .try_fold(0u16, |v, &c| Some(v << 4 | u16::from(unhex(c)?)))
}

/// Reads `%uXXXX` at `i`.
fn percent_u(src: &[u8], i: usize) -> Option<u16> {
    match src.get(i..)? {
        [b'%', b'u' | b'U', digits @ ..] => hex4(digits),
        _ => None,
    }
}

/// The ASCII a Windows code page turns a character into.
const fn best_fit(r: u16) -> Option<u8> {
    Some(match r {
        0x2215 | 0x2044 | 0xff0f => b'/',
        0xff3c => b'\\',
        0xff0e => b'.',
        0xff07 | 0x2032 | 0x02bc => b'\'',
        0xff1c => b'<',
        0xff1e => b'>',
        0xff08 => b'(',
        0xff09 => b')',
        0xff1d => b'=',
        0xff5c => b'|',
        0xff1b => b';',
        0xff06 => b'&',
        0xff04 => b'$',
        0xff40 => b'`',
        _ => return None,
    })
}

/// One byte at `i`, decoding a percent escape, and how much it took. A percent
/// sign with two bytes after it that are not hexadecimal has no reading; one
/// closer to the end is itself.
#[inline]
fn percent_byte_at(src: &[u8], i: usize) -> Option<(u8, usize)> {
    match src.get(i..)? {
        [b'%', h, l, ..] => Some((unhex(*h)? << 4 | unhex(*l)?, 3)),
        [c, ..] => Some((*c, 1)),
        [] => None,
    }
}

fn compose(b: u8, next: impl Fn(usize) -> Option<(u8, usize)>, n: usize) -> Option<(u16, usize)> {
    let tail = |at| next(at).filter(|(c, _)| c & 0xc0 == 0x80);
    let bits = |c: u8| u16::from(c & 0x3f);
    if b & 0xf0 == 0xe0 {
        let (b1, n1) = tail(n)?;
        let (b2, n2) = tail(n + n1)?;
        Some((
            u16::from(b & 0x0f) << 12 | bits(b1) << 6 | bits(b2),
            n + n1 + n2,
        ))
    } else if b & 0xe0 == 0xc0 {
        let (b1, n1) = tail(n)?;
        Some((u16::from(b & 0x1f) << 6 | bits(b1), n + n1))
    } else {
        None
    }
}

/// A two or three byte character at `i` whose bytes may be percent-encoded.
fn percent_rune_at(src: &[u8], i: usize) -> Option<(u16, usize)> {
    let (b, n) = percent_byte_at(src, i)?;
    compose(b, |k| percent_byte_at(src, i + k), n)
}

/// A two or three byte character at `i`, as it stands.
fn decode_rune(src: &[u8], i: usize) -> Option<(u16, usize)> {
    compose(*src.get(i)?, |k| src.get(i + k).map(|&c| (c, 1)), 1)
}

/// Folds the characters a code page would turn into ASCII. Returns false, with
/// nothing useful in `dst`, when there are none.
pub(crate) fn fold_best_fit_if_present(src: &[u8], dst: &mut Vec<u8>) -> bool {
    dst.clear();
    if !detect(src).has(Reading::BEST_FIT) {
        return false;
    }
    fold_best_fit(src, dst);
    true
}

fn fold_best_fit(src: &[u8], dst: &mut Vec<u8>) {
    let mut i = 0;
    while let Some(&c) = src.get(i) {
        let folded = |rune: Option<(u16, usize)>| rune.and_then(|(r, n)| Some((best_fit(r)?, n)));
        let whole = decode_rune(src, i);
        if let Some((b, n)) = folded(percent_rune_at(src, i)).or_else(|| folded(whole)) {
            dst.push(b);
            i += n;
        } else {
            let n = whole.map_or(1, |(_, n)| n);
            match src.get(i..i + n) {
                Some(s) => dst.extend_from_slice(s),
                None => dst.push(c),
            }
            i += n;
        }
    }
}

fn decode_percent_u(src: &[u8], dst: &mut Vec<u8>) {
    let mut i = 0;
    while let Some(&c) = src.get(i) {
        if c == b'%'
            && let Some(v) = percent_u(src, i)
        {
            let low = v.to_le_bytes()[0];
            dst.push(if v < 0x80 {
                low
            } else {
                best_fit(v).unwrap_or(low)
            });
            i += 6;
        } else {
            dst.push(c);
            i += 1;
        }
    }
}

fn backslash_to_slash(src: &[u8], dst: &mut Vec<u8>) {
    let mut rest = src;
    while let [c, tail @ ..] = rest {
        if let Some((b'\\', after)) = percent(rest) {
            dst.push(b'/');
            rest = after;
        } else {
            dst.push(if *c == b'\\' { b'/' } else { *c });
            rest = tail;
        }
    }
}

fn truncate_at_null(src: &[u8], dst: &mut Vec<u8>) {
    let mut rest = src;
    while let [c, tail @ ..] = rest {
        if matches!(rest, [0, ..] | [b'%', b'0', b'0', ..]) {
            return;
        }
        dst.push(*c);
        rest = tail;
    }
}

/// The value with its percent escapes decoded, if it has any.
fn percent_decoded<'a>(src: &'a [u8], scratch: &'a mut Vec<u8>) -> &'a [u8] {
    if !src.contains(&b'%') {
        return src;
    }
    scratch.clear();
    url_decode(src, scratch);
    scratch
}

fn decode_overlong(src: &[u8], dst: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    let mut rest = percent_decoded(src, scratch);
    while let [c, tail @ ..] = rest {
        rest = match rest {
            [0xc0 | 0xc1, c1, after @ ..] if c1 & 0xc0 == 0x80 => {
                dst.push((c & 0x1f) << 6 | (c1 & 0x3f));
                after
            }
            // Below 0x80 the first continuation byte carries at most one bit.
            [0xe0, c1 @ (0x80 | 0x81), c2, after @ ..] if c2 & 0xc0 == 0x80 => {
                dst.push((c1 & 1) << 6 | (c2 & 0x3f));
                after
            }
            _ => {
                dst.push(*c);
                tail
            }
        };
    }
}

fn has_utf16_mark(src: &[u8]) -> bool {
    matches!(src, [0xff, 0xfe, ..] | [0xfe, 0xff, ..])
}

/// Whether the null at `i` is one of a run of every other byte, beside text.
fn is_utf16_interleave(src: &[u8], i: usize) -> bool {
    let before = |k: usize| i.checked_sub(k).and_then(|j| src.get(j));
    let printable = |c: Option<&u8>| c.is_some_and(|c| (0x20..0x7f).contains(c));
    (printable(before(1)) || printable(src.get(i + 1)))
        && (before(2) == Some(&0) || src.get(i + 2) == Some(&0))
}

fn decode_utf16(src: &[u8], dst: &mut Vec<u8>) {
    let text = if has_utf16_mark(src) {
        src.get(2..).unwrap_or_default()
    } else {
        src
    };
    dst.extend(text.iter().filter(|&&b| b != 0));
}

const fn utf7_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// The end of the base64 run after the byte at `start`.
fn utf7_run_end(src: &[u8], start: usize) -> usize {
    let run = src.get(start + 1..).unwrap_or_default();
    start
        + 1
        + run
            .iter()
            .take(MAX_RUN)
            .take_while(|&&c| utf7_value(c).is_some())
            .count()
}

fn decode_utf7(src: &[u8], dst: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    let src = percent_decoded(src, scratch);
    let mut i = 0;
    while let Some(&c) = src.get(i) {
        if c != b'+' {
            dst.push(c);
            i += 1;
            continue;
        }
        if src.get(i + 1) == Some(&b'-') {
            dst.push(b'+');
            i += 2;
            continue;
        }
        let end = utf7_run_end(src, i);
        if end == i + 1 {
            dst.push(b'+');
            i += 1;
            continue;
        }
        let (mut acc, mut bits) = (0u32, 0);
        for v in src
            .get(i + 1..end)
            .unwrap_or_default()
            .iter()
            .filter_map(|&c| utf7_value(c))
        {
            acc = acc << 6 | u32::from(v);
            bits += 6;
            if bits >= 16 {
                bits -= 16;
                // Only ASCII can spell a payload the rules know.
                let [low, high, ..] = (acc >> bits).to_le_bytes();
                if high == 0 && low < 0x80 {
                    dst.push(low);
                }
            }
        }
        i = end + usize::from(src.get(end) == Some(&b'-'));
    }
}

fn decode_entities(src: &[u8], dst: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    let mut rest = percent_decoded(src, scratch);
    while let [c, tail @ ..] = rest {
        if *c == b'&'
            && let Some((r, n)) = decode_entity(rest)
        {
            push_rune(dst, r);
            rest = rest.get(n..).unwrap_or_default();
        } else {
            dst.push(*c);
            rest = tail;
        }
    }
}

const NAMED_ENTITIES: [(&[u8], u8); 13] = [
    (b"&quot;", b'"'),
    (b"&apos;", b'\''),
    (b"&amp;", b'&'),
    (b"&lt;", b'<'),
    (b"&gt;", b'>'),
    (b"&sol;", b'/'),
    (b"&bsol;", b'\\'),
    (b"&colon;", b':'),
    (b"&lpar;", b'('),
    (b"&rpar;", b')'),
    (b"&period;", b'.'),
    (b"&NewLine;", b'\n'),
    (b"&Tab;", b'\t'),
];

/// Reads the character reference at the front of `s`, with or without its
/// semicolon, as browsers do.
///
/// The value is signed and wraps because that is what the Go engine does with
/// eight hexadecimal digits, and the two must read every input alike.
fn decode_entity(s: &[u8]) -> Option<(i32, usize)> {
    let [b'&', b'#', after @ ..] = s else {
        return NAMED_ENTITIES
            .iter()
            .find(|(name, _)| s.starts_with(name))
            .map(|&(name, c)| (i32::from(c), name.len()));
    };
    let (digits, radix, mut size) = match after {
        [b'x' | b'X', d @ ..] => (d, 16, 3),
        d => (d, 10, 2),
    };
    let mut v = 0i32;
    let mut count = 0;
    for d in digits
        .iter()
        .take(8)
        .map_while(|&c| char::from(c).to_digit(radix))
    {
        v = v
            .wrapping_mul(radix.cast_signed())
            .wrapping_add(d.cast_signed());
        count += 1;
    }
    if count == 0 || v > 0x0010_ffff {
        return None;
    }
    size += count;
    if s.get(size) == Some(&b';') {
        size += 1;
    }
    Some((v, size))
}

fn push_rune(dst: &mut Vec<u8>, r: i32) {
    let [b0, ..] = r.to_le_bytes();
    let tail = |shift: u32| 0x80 | ((r >> shift) & 0x3f) as u8;
    match r {
        ..0x80 => dst.push(b0),
        0x80..0x800 => dst.extend_from_slice(&[0xc0 | (r >> 6) as u8, tail(0)]),
        0x800..0x10000 => dst.extend_from_slice(&[0xe0 | (r >> 12) as u8, tail(6), tail(0)]),
        _ => dst.extend_from_slice(&[0xf0 | (r >> 18) as u8, tail(12), tail(6), tail(0)]),
    }
}

/// Joins `'a' . 'b'` and `"a" + "b"` into one literal and resolves the escapes
/// inside quotes, which is how a keyword is split up in PHP and JavaScript.
fn fold_string_concat(src: &[u8], dst: &mut Vec<u8>) {
    let mut i = 0;
    while let Some(&c) = src.get(i) {
        if !is_quote(c) {
            dst.push(c);
            i += 1;
            continue;
        }
        let mut literal = scan_quoted(src, i, c);
        let Some(mut next) = joined_literal_at(src, literal.end) else {
            dst.push(c);
            push_unescaped(dst, literal.content);
            if literal.closed {
                dst.push(c);
            }
            i = literal.end;
            continue;
        };
        push_unescaped(dst, literal.content);
        while let Some(&q) = src.get(next) {
            literal = scan_quoted(src, next, q);
            push_unescaped(dst, literal.content);
            match joined_literal_at(src, literal.end) {
                Some(n) => next = n,
                None => break,
            }
        }
        i = literal.end;
    }
}

const fn is_quote(c: u8) -> bool {
    matches!(c, b'\'' | b'"' | b'`')
}

struct Quoted<'a> {
    content: &'a [u8],
    /// Just past the closing quote, or past the end when there is none.
    end: usize,
    closed: bool,
}

fn scan_quoted(src: &[u8], open: usize, quote: u8) -> Quoted<'_> {
    let mut j = open + 1;
    while let Some(&c) = src.get(j) {
        if c == quote {
            let content = src.get(open + 1..j).unwrap_or_default();
            return Quoted {
                content,
                end: j + 1,
                closed: true,
            };
        }
        j += if c == b'\\' && j + 1 < src.len() {
            2
        } else {
            1
        };
    }
    Quoted {
        content: src.get(open + 1..).unwrap_or_default(),
        end: src.len(),
        closed: false,
    }
}

/// Where the next literal starts, if the one ending at `i` is joined to it.
fn joined_literal_at(src: &[u8], i: usize) -> Option<usize> {
    let j = skip_blanks(src, i);
    if !matches!(src.get(j), Some(b'.' | b'+')) {
        return None;
    }
    let k = skip_blanks(src, j + 1);
    src.get(k).is_some_and(|&c| is_quote(c)).then_some(k)
}

fn push_unescaped(dst: &mut Vec<u8>, run: &[u8]) {
    let mut rest = run;
    while let [c, tail @ ..] = rest {
        if *c == b'\\'
            && let Some((b, n)) = unescape(tail)
        {
            dst.push(b);
            rest = tail.get(n..).unwrap_or_default();
        } else {
            dst.push(*c);
            rest = tail;
        }
    }
}

/// Reads the escape after a backslash: its byte and how much it took.
fn unescape(s: &[u8]) -> Option<(u8, usize)> {
    match s {
        [b'x' | b'X', h, l, ..] => Some((unhex(*h)? << 4 | unhex(*l)?, 3)),
        [b'n', ..] => Some((b'\n', 1)),
        [b't', ..] => Some((b'\t', 1)),
        [b'r', ..] => Some((b'\r', 1)),
        [b'0'..=b'7', ..] => {
            let digits = s.iter().take(3).take_while(|c| matches!(c, b'0'..=b'7'));
            let (v, n) = digits.fold((0u32, 0), |(v, n), d| (v * 8 + u32::from(d - b'0'), n + 1));
            Some((u8::try_from(v).ok()?, n))
        }
        _ => None,
    }
}
