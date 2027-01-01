// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Cross-site scripting, found by reading a value as markup and as script.
//!
//! A word such as `onerror` is nothing in prose. Between a tag's name and its
//! `>`, followed by `=`, it is code the browser runs, and that position is what
//! is looked for.
//!
//! Every scan remembers what it has read. Input made of openings that never
//! close would otherwise be read again from each of them, which costs the square
//! of its length.

use std::borrow::Cow;

use super::{Detector, Lower, Verdict, from, head, literals, skip, starts_with};
use crate::text::{any, is_alpha, is_space};
use crate::types::Span;

signals! {
    /// What a value does in a page.
    Signal:
    /// An element that runs or loads code.
    EXECUTING_TAG = 0, "executing_tag", 5;
    /// An `on...=` attribute.
    EVENT_HANDLER = 1, "event_handler", 5;
    /// A scheme such as `javascript:` outside an attribute.
    SCRIPT_URI = 2, "script_uri", 3;
    /// Such a scheme where an attribute takes a URL.
    SCHEME_IN_ATTRIBUTE = 3, "scheme_in_attribute", 5;
    /// A quote closed and another attribute begun.
    ATTRIBUTE_BREAKOUT = 4, "attribute_breakout", 3;
    /// Style that runs code in old browsers.
    STYLE_EXPRESSION = 5, "style_expression", 5;
    /// An element whose content is text closed, and markup after it.
    TAG_BREAKOUT = 6, "tag_breakout", 3;
    /// A call to a function that runs its argument.
    SINK_CALL = 7, "sink_call", 2;
    /// The page's own script closed, a call, and the rest made to parse.
    SCRIPT_BREAKOUT = 8, "script_breakout", 5;
    /// A comment closed.
    COMMENT_BREAKOUT = 9, "comment_breakout", 2;
    /// A handler assigned a call, with no tag around it.
    HANDLER_ASSIGNMENT = 10, "handler_assignment", 2;
}

const SCHEMES: [&[u8]; 7] = [
    b"javascript:",
    b"vbscript:",
    b"livescript:",
    b"mocha:",
    b"data:text/html",
    b"data:application/javascript",
    b"data:text/javascript",
];

/// Finds cross-site scripting.
#[derive(Debug, Clone, Copy, Default)]
pub struct Xss;

impl Detector for Xss {
    type Signals = Signal;
    const NAME: &'static str = "detect_xss";
    const WINDOW: usize = 64 << 10;
    const COST: u64 = 4;

    fn analyze(&self, value: &[u8]) -> Verdict<Signal> {
        if value.is_empty() {
            return Verdict::default();
        }
        let src = head(value, Self::WINDOW);
        let mut signals = scan_markup(src);
        // Most values call nothing and assign nothing, and then there is no
        // need to look for how they do it.
        if any(src, |c| c == b'(') {
            signals |= scan_script_breakout(src);
        }
        if any(src, |c| c == b'=') {
            signals |= scan_breakout(src) | scan_handler(src);
        }
        Verdict {
            signals,
            score: signals.score(),
            span: Span::new(0, value.len()),
        }
    }

    fn literals(&self, _: i32) -> Vec<Cow<'static, [u8]>> {
        literals([[
            "<",
            "javascript:",
            "vbscript:",
            "livescript:",
            "mocha:",
            "data:",
            "expression",
            "-moz-binding",
            "behavior:",
            "eval",
            "settimeout",
            "setinterval",
            "atob",
            "unescape",
            "function",
            "\"",
            "'",
            "-->",
            "(",
        ]
        .as_slice()])
    }
}

const fn is_name(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b':')
}

fn is_executing_tag(name: &[u8]) -> bool {
    matches!(
        name,
        b"script"
            | b"iframe"
            | b"object"
            | b"embed"
            | b"applet"
            | b"math"
            | b"base"
            | b"meta"
            | b"link"
            | b"style"
            | b"frame"
            | b"frameset"
            | b"isindex"
            | b"portal"
            | b"animate"
            | b"set"
            | b"handler"
    )
}

/// Elements whose content is text, so closing one is a way out of text.
fn is_raw_text_tag(name: &[u8]) -> bool {
    matches!(
        name,
        b"textarea"
            | b"title"
            | b"script"
            | b"style"
            | b"xmp"
            | b"iframe"
            | b"noembed"
            | b"noframes"
            | b"plaintext"
    )
}

fn is_sink(name: &[u8]) -> bool {
    matches!(
        name,
        b"eval"
            | b"settimeout"
            | b"setinterval"
            | b"function"
            | b"atob"
            | b"unescape"
            | b"execscript"
            | b"createcontextualfragment"
    )
}

fn is_event_handler(attr: &[u8]) -> bool {
    attr.len() >= 4 && attr.starts_with(b"on") && attr.iter().all(u8::is_ascii_lowercase)
}

fn is_uri_attr(attr: &[u8]) -> bool {
    matches!(
        attr,
        b"href"
            | b"src"
            | b"action"
            | b"formaction"
            | b"data"
            | b"poster"
            | b"background"
            | b"codebase"
            | b"cite"
            | b"longdesc"
            | b"usemap"
            | b"xlink:href"
    )
}

fn is_boolean_attr(attr: &[u8]) -> bool {
    matches!(
        attr,
        b"autofocus"
            | b"autoplay"
            | b"checked"
            | b"controls"
            | b"default"
            | b"defer"
            | b"disabled"
            | b"formnovalidate"
            | b"hidden"
            | b"ismap"
            | b"loop"
            | b"multiple"
            | b"muted"
            | b"nomodule"
            | b"novalidate"
            | b"open"
            | b"playsinline"
            | b"readonly"
            | b"required"
            | b"reversed"
            | b"selected"
    )
}

/// The word at `i`, in lower case, and where it ends.
fn word(src: &[u8], i: usize) -> (Lower, usize) {
    let end = skip(src, i, is_name);
    (Lower::of(src.get(i..end).unwrap_or_default()), end)
}

/// Looks for tags, schemes and sinks.
fn scan_markup(src: &[u8]) -> Signal {
    let mut found = Signal::NONE;
    let mut tags = TagWalker::new(src);
    let calls = any(src, |c| c == b'(');
    let mut i = 0;
    while let Some(rest) = src.get(i..).filter(|r| !r.is_empty()) {
        match *rest {
            [b'<', b'/', c, ..] if is_alpha(c) => {
                let (name, end) = word(src, i + 2);
                if is_raw_text_tag(name.bytes()) && has_markup(from(src, end)) {
                    found |= Signal::TAG_BREAKOUT;
                }
            }
            // A '<' opens a tag only when a name follows at once. "if (a < b)"
            // is arithmetic.
            [b'<', c, ..] if is_alpha(c) => {
                let (name, end) = word(src, i + 1);
                tags.open(end, is_executing_tag(name.bytes()));
                i = end - 1;
            }
            [
                b'j' | b'J' | b'v' | b'V' | b'l' | b'L' | b'm' | b'M' | b'd' | b'D',
                ..,
            ] if matches_scheme(src, i) => {
                found |= Signal::SCRIPT_URI;
            }
            [b'e' | b'E', ..] if starts_with(rest, b"expression") && is_called(src, i + 10) => {
                found |= Signal::STYLE_EXPRESSION;
            }
            [b'-', b'-', b'>', ..] => found |= Signal::COMMENT_BREAKOUT,
            [b'-', ..] if starts_with(rest, b"-moz-binding") => found |= Signal::STYLE_EXPRESSION,
            [b'b' | b'B', ..] if starts_with(rest, b"behavior:") => {
                found |= Signal::STYLE_EXPRESSION;
            }
            _ => {}
        }
        let leads_sink = calls
            && src.get(i).is_some_and(|c| {
                matches!(
                    c.to_ascii_lowercase(),
                    b'e' | b's' | b'f' | b'a' | b'u' | b'c'
                )
            });
        let starts_word = i
            .checked_sub(1)
            .and_then(|b| src.get(b))
            .is_none_or(|&c| !is_name(c));
        if leads_sink && starts_word {
            let end = skip(src, i, is_name);
            if is_called(src, end) && is_sink(word(src, i).0.bytes()) {
                found |= Signal::SINK_CALL;
            }
        }
        i += 1;
    }
    found | tags.finish()
}

fn has_markup(rest: &[u8]) -> bool {
    rest.array_windows()
        .any(|&[a, b]| a == b'<' && (is_alpha(b) || b == b'/'))
}

/// Whether a call's parenthesis is at `i`, past any blanks.
fn is_called(src: &[u8], i: usize) -> bool {
    src.get(skip(src, i, is_space)) == Some(&b'(')
}

/// Above what can be apart at once; see [`TagWalker`]. Should that reasoning be
/// wrong, the walk that does not fit is run to its end on its own, which is
/// slower and finds the same.
const MOST_WALKS: usize = 8;

/// Walks the attributes of every tag, from just after the tag's name.
///
/// A tag with no `>` runs to the end of the value, and the next `<` opens
/// another inside it. Two walks that reach the same byte between attributes go
/// on identically from there, so they are joined. Walks that have not met are
/// inside an attribute value, and a value ends at the next single quote, double
/// quote or blank, so only a handful can be apart at once.
struct TagWalker<'a> {
    src: &'a [u8],
    walks: [TagWalk; MOST_WALKS],
    len: usize,
    found: Signal,
    single: NextByte,
    double: NextByte,
    bare: std::ops::Range<usize>,
    /// One past the last "expression", once looked for.
    expression_end: Option<usize>,
}

#[derive(Clone, Copy, Default)]
struct TagWalk {
    at: usize,
    /// A tag that executes was opened and has not proved to be markup yet, by
    /// reaching `>` or by carrying an attribute. A name with neither is text
    /// about a tag.
    executing: bool,
}

impl<'a> TagWalker<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            walks: [TagWalk::default(); MOST_WALKS],
            len: 0,
            found: Signal::NONE,
            single: NextByte::new(b'\''),
            double: NextByte::new(b'"'),
            bare: 0..0,
            expression_end: None,
        }
    }

    fn open(&mut self, at: usize, executing: bool) {
        self.advance(at);
        self.push(TagWalk { at, executing });
    }

    fn finish(mut self) -> Signal {
        self.advance(usize::MAX);
        self.found
    }

    /// Adds a walk, or joins it to the one already at the same place.
    fn push(&mut self, mut walk: TagWalk) {
        let taken = self.walks.iter_mut().take(self.len);
        if let Some(same) = taken.into_iter().find(|w| w.at == walk.at) {
            same.executing |= walk.executing;
        } else if let Some(free) = self.walks.get_mut(self.len) {
            *free = walk;
            self.len += 1;
        } else {
            while self.step(&mut walk) {}
        }
    }

    /// Brings every walk to its first stop at or after `at`.
    fn advance(&mut self, at: usize) {
        let walks = self.walks;
        for mut walk in walks.into_iter().take(std::mem::take(&mut self.len)) {
            let mut going = true;
            while going && walk.at < at {
                going = self.step(&mut walk);
            }
            if going {
                self.push(walk);
            }
        }
    }

    /// Reads one attribute, or one byte between attributes. Returns whether the
    /// tag goes on.
    fn step(&mut self, walk: &mut TagWalk) -> bool {
        let src = self.src;
        match src.get(walk.at) {
            None => return false,
            Some(b'>') => {
                if walk.executing {
                    self.found |= Signal::EXECUTING_TAG;
                }
                return false;
            }
            // Blanks separate attributes and so does '/', which is why
            // "<svg/onload=alert(1)" works.
            Some(&c) if !is_alpha(c) => {
                walk.at += 1;
                return true;
            }
            Some(_) => {}
        }
        let (attr, end) = word(src, walk.at);
        walk.at = skip(src, end, is_space);
        // A bare word is not an attribute: the text after an unclosed tag name
        // is full of words.
        if src.get(walk.at) != Some(&b'=') {
            return true;
        }
        if std::mem::take(&mut walk.executing) {
            self.found |= Signal::EXECUTING_TAG;
        }
        let value = skip(src, walk.at + 1, is_space);
        let attr = attr.bytes();
        if is_event_handler(attr) {
            self.found |= Signal::EVENT_HANDLER;
        }
        if is_uri_attr(attr) && matches_scheme(src, value) {
            self.found |= Signal::SCHEME_IN_ATTRIBUTE;
        }
        if attr == b"style" && value < self.expression_end() {
            self.found |= Signal::STYLE_EXPRESSION;
        }
        // The value is stepped over, so its content is not read as attributes.
        walk.at = self.value_end(value);
        true
    }

    fn value_end(&mut self, i: usize) -> usize {
        let src = self.src;
        match src.get(i) {
            None => i,
            Some(b'"') => (self.double.find(src, i + 1) + 1).min(src.len()),
            Some(b'\'') => (self.single.find(src, i + 1) + 1).min(src.len()),
            Some(_) => {
                if i < self.bare.start || i > self.bare.end {
                    let unread = match src.get(i..self.bare.start) {
                        Some(gap) => gap,
                        None => from(src, i),
                    };
                    let end = i + unread
                        .iter()
                        .take_while(|&&c| !is_space(c) && c != b'>')
                        .count();
                    self.bare = i..if end == self.bare.start && end > i {
                        self.bare.end
                    } else {
                        end
                    };
                }
                self.bare.end
            }
        }
    }

    fn expression_end(&mut self) -> usize {
        *self.expression_end.get_or_insert_with(|| {
            self.src
                .windows(10)
                .rposition(|w| w.eq_ignore_ascii_case(b"expression"))
                .map_or(0, |i| i + 1)
        })
    }
}

/// Where the next of some byte is, remembered so that asking again from further
/// along does not read the same stretch again.
struct NextByte {
    byte: u8,
    known: Option<(usize, usize)>,
}

impl NextByte {
    const fn new(byte: u8) -> Self {
        Self { byte, known: None }
    }

    /// The first at or after `i`, or the length of `src`.
    fn find(&mut self, src: &[u8], i: usize) -> usize {
        let position = |s: &[u8]| s.iter().position(|&c| c == self.byte);
        match self.known {
            Some((start, at)) if i <= at => {
                if let Some(gap) = src.get(i..start) {
                    if let Some(k) = position(gap) {
                        return i + k;
                    }
                    self.known = Some((i, at));
                }
                at
            }
            _ => {
                let at = position(from(src, i)).map_or(src.len(), |k| i + k);
                self.known = Some((i, at));
                at
            }
        }
    }
}

/// Looks for a handler assigned a call: `onerror=alert(`.
fn scan_handler(src: &[u8]) -> Signal {
    let mut i = 0;
    while let Some(&c) = src.get(i) {
        if !is_alpha(c) {
            i += 1;
            continue;
        }
        let inside_word = i
            .checked_sub(1)
            .and_then(|b| src.get(b))
            .is_some_and(|&b| b == b'.' || is_name(b));
        let (attr, end) = word(src, i);
        i = end;
        if inside_word {
            // The byte after the word is passed over with it.
            i += 1;
            continue;
        }
        if !is_event_handler(attr.bytes()) {
            continue;
        }
        let eq = skip(src, end, is_space);
        if src.get(eq) != Some(&b'=') {
            continue;
        }
        let name = skip(src, eq + 1, is_space);
        let call = skip(src, name, is_name);
        if call > name && src.get(call) == Some(&b'(') {
            return Signal::HANDLER_ASSIGNMENT;
        }
    }
    Signal::NONE
}

/// How many attributes are followed after a quote that closes one.
const MAX_BREAKOUT_ATTRS: usize = 16;

/// Looks for a quote that closes an attribute and another attribute after it.
fn scan_breakout(src: &[u8]) -> Signal {
    // An unquoted value runs to the next blank, over any quotes in it, and each
    // of those is then tried as a breakout of its own. They all arrive at that
    // same blank, so where it is, and that the walk going on from there found
    // nothing, are remembered.
    let mut blank: Option<(usize, usize)> = None;
    let mut dead_end: Option<(usize, usize)> = None;

    for (i, _) in src
        .iter()
        .enumerate()
        .filter(|&(_, &c)| c == b'"' || c == b'\'')
    {
        // Blanks and '/' separate attributes. So does "/**/", where the browser
        // reads the '*'s as an attribute's name.
        let mut slashed = false;
        let start = skip(src, i + 1, |c| {
            slashed |= c == b'/';
            is_space(c) || c == b'/' || c == b'*' && slashed
        });
        if !src.get(start).is_some_and(|&c| is_alpha(c)) {
            continue;
        }
        // Browsers recover from a missing separator, but taking every word after
        // a quote for an attribute would take `set "FOO=bar"` for a tag.
        if start == i + 1 && !starts_known_attr(src, start) {
            continue;
        }

        let mut at = start;
        let mut landed = false;
        for step in 0..MAX_BREAKOUT_ATTRS {
            let (attr, end) = word(src, at);
            let attr = attr.bytes();
            let next = skip(src, end, |c| is_space(c) || c == b'/');
            if src.get(next) != Some(&b'=') {
                if !is_boolean_attr(attr) || !src.get(next).is_some_and(|&c| is_alpha(c)) {
                    break;
                }
                at = next;
                continue;
            }
            if is_event_handler(attr) {
                return Signal::ATTRIBUTE_BREAKOUT | Signal::EVENT_HANDLER;
            }
            if is_uri_attr(attr) {
                return if matches_scheme(src, next + 1) {
                    Signal::ATTRIBUTE_BREAKOUT | Signal::SCHEME_IN_ATTRIBUTE
                } else {
                    Signal::ATTRIBUTE_BREAKOUT
                };
            }
            // Anything else with a value is padding, and is stepped over.
            let value = next + 1;
            let end = match src.get(value) {
                Some(&q @ (b'"' | b'\'')) => skip(src, value + 1, |c| c != q) + 1,
                _ if landed => skip(src, value, |c| !is_space(c)),
                _ => {
                    landed = true;
                    let known = blank.filter(|(start, end)| (start..=end).contains(&&value));
                    let (_, end) = *blank.insert(
                        known.unwrap_or_else(|| (value, skip(src, value, |c| !is_space(c)))),
                    );
                    if dead_end.is_some_and(|(at, from)| at == end && step >= from) {
                        break;
                    }
                    dead_end = Some((end, step));
                    end
                }
            };
            at = skip(src, end, |c| is_space(c) || c == b'/');
            if at == end || !src.get(at).is_some_and(|&c| is_alpha(c)) {
                break;
            }
        }
    }
    Signal::NONE
}

/// Whether an attribute HTML defines is assigned at `i`.
fn starts_known_attr(src: &[u8], i: usize) -> bool {
    let (attr, end) = word(src, i);
    let attr = attr.bytes();
    src.get(end) == Some(&b'=')
        && (is_event_handler(attr)
            || is_uri_attr(attr)
            || is_boolean_attr(attr)
            || matches!(
                attr,
                b"style"
                    | b"class"
                    | b"id"
                    | b"type"
                    | b"name"
                    | b"value"
                    | b"title"
                    | b"alt"
                    | b"width"
                    | b"height"
            ))
}

/// Whether a scheme that runs code is at `i`, read as a browser reads it: past a
/// quote, without control characters, and through character references.
fn matches_scheme(src: &[u8], i: usize) -> bool {
    let i = i + usize::from(matches!(src.get(i), Some(b'"' | b'\'')));
    match src.get(i) {
        Some(&c) if c >= 0x21 && c != b'&' => SCHEMES
            .iter()
            .any(|s| s.first() == Some(&(c | 0x20)) && matches_one_scheme(src, i, s)),
        _ => SCHEMES.iter().any(|s| matches_one_scheme(src, i, s)),
    }
}

fn matches_one_scheme(src: &[u8], mut i: usize, scheme: &[u8]) -> bool {
    for &want in scheme {
        loop {
            let (c, next) = match src.get(i) {
                None => return false,
                Some(b'&') => match char_ref(src, i) {
                    Some(r) => r,
                    None => return false,
                },
                Some(&c) => (u32::from(c), i + 1),
            };
            i = next;
            if c < 0x21 {
                continue;
            }
            if u8::try_from(c).is_ok_and(|c| c.is_ascii() && c.to_ascii_lowercase() == want) {
                break;
            }
            return false;
        }
    }
    true
}

/// The character reference at `i`, which is a `&`, and where it ends.
fn char_ref(src: &[u8], i: usize) -> Option<(u32, usize)> {
    let semicolon = |at: usize| at + usize::from(src.get(at) == Some(&b';'));
    if let Some(digits) = from(src, i + 1).strip_prefix(b"#") {
        let hex = matches!(digits.first(), Some(b'x' | b'X'));
        let start = i + 2 + usize::from(hex);
        let radix = if hex { 16 } else { 10 };
        let mut value = 0;
        let mut at = start;
        while let Some(d) = src.get(at).and_then(|&c| char::from(c).to_digit(radix)) {
            value = value * radix + d;
            if value > 0x10_ffff {
                return None;
            }
            at += 1;
        }
        return (at > start).then(|| (value, semicolon(at)));
    }
    [
        (&b"newline"[..], b'\n'),
        (b"tab", b'\t'),
        (b"colon", b':'),
        (b"sol", b'/'),
    ]
    .into_iter()
    .find(|(name, _)| starts_with(from(src, i + 1), name))
    .map(|(name, c)| (u32::from(c), semicolon(i + 1 + name.len())))
}

/// Looks for injection into the page's own script: the string or call it opened
/// is closed, something is called, and the rest is made to parse again, by
/// commenting it out or by opening the string again. Code quoted in text closes
/// and calls too, but never has to survive what follows it.
fn scan_script_breakout(src: &[u8]) -> Signal {
    // Every byte of a run of closing brackets starts the same run over again, so
    // where the run ends and what follows it are worked out once per run.
    let mut run_end = 0;
    let mut last_separator = None;
    let mut tail = Tail::new(src);
    for (i, &c) in src.iter().enumerate() {
        let call = match c {
            b';' if i > 0 => skip(src, i + 1, is_space),
            b'"' | b'\'' | b')' | b'}' => {
                if i + 1 > run_end {
                    run_end = i + 1;
                    while let Some(&c) = src.get(run_end) {
                        match c {
                            b'-' | b'+' | b';' | b',' | b'|' | b'&' | b')' | b'}' => {
                                last_separator = Some(run_end);
                            }
                            _ if is_space(c) => {}
                            _ => break,
                        }
                        run_end += 1;
                    }
                }
                if last_separator.is_none_or(|s| s <= i) {
                    continue;
                }
                run_end
            }
            _ => continue,
        };
        if src.get(call).is_some_and(|&c| is_alpha(c)) && tail.is_balanced(call, c) {
            return Signal::SCRIPT_BREAKOUT;
        }
    }
    Signal::NONE
}

/// Answers what follows an injected call.
struct Tail<'a> {
    src: &'a [u8],
    /// The last call looked at, and where its parenthesis is.
    call: Option<(usize, Option<usize>)>,
    /// One past the last comment opener, once looked for.
    comments_end: Option<usize>,
    next_comment: usize,
    single: NextByte,
    double: NextByte,
}

impl<'a> Tail<'a> {
    const fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            call: None,
            comments_end: None,
            next_comment: 0,
            single: NextByte::new(b'\''),
            double: NextByte::new(b'"'),
        }
    }

    /// Whether a call starts at `start` and what follows keeps the script
    /// parseable, given what was closed before it.
    fn is_balanced(&mut self, start: usize, closed: u8) -> bool {
        let src = self.src;
        let paren = match self.call {
            Some((at, paren)) if at == start => paren,
            _ => {
                let end = skip(src, start, |c| is_name(c) || c == b'.');
                let paren = (src.get(end) == Some(&b'(')).then_some(end);
                self.call = Some((start, paren));
                paren
            }
        };
        let Some(i) = paren else { return false };

        let comments_end = *self.comments_end.get_or_insert_with(|| {
            src.array_windows()
                .rposition(|&p| opens_comment(p))
                .map_or(0, |i| i + 1)
        });
        let commented = i < comments_end;
        let quote = match closed {
            b'"' => self.double.find(src, i),
            b'\'' => self.single.find(src, i),
            _ => return commented,
        };
        if commented {
            // The next comment, not merely some comment: a quote before it
            // decides.
            self.next_comment = self.next_comment.max(i);
            while !from(src, self.next_comment)
                .first_chunk()
                .is_none_or(|&p| opens_comment(p))
            {
                self.next_comment += 1;
            }
            if self.next_comment < quote {
                return true;
            }
        }
        // Opening the string again only counts when it was put back the way it
        // was found: after an operator, an assignment or an opening bracket. A
        // quote that simply appears later is somebody quoting twice.
        quote < src.len()
            && quote
                .checked_sub(1)
                .and_then(|b| src.get(b))
                .is_some_and(|c| matches!(c, b'-' | b'+' | b',' | b'=' | b'(' | b'{'))
    }
}

const fn opens_comment(pair: [u8; 2]) -> bool {
    matches!(pair, [b'/', b'/' | b'*'])
}
