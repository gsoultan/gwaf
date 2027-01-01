// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! SQL injection, found by reading a value as SQL.
//!
//! What convicts is the shape a payload makes, not the words it uses: a boolean
//! connector joined to a comparison of two constants, a separator followed by a
//! statement, a comment that discards the rest. "The union selected a leader"
//! has the words and makes none of the shapes.
//!
//! A value usually lands inside a quoted literal, and gwaf does not know which
//! kind, so it is read as if it started in each and the worst reading wins.

mod token;

use std::borrow::Cow;

use self::token::{Context, Kind, MAX_TOKENS, Name, OS_ACCESS, Token, is_space, tokenize};
use super::{Detector, Lower, Verdict, literals};
use crate::types::Span;

signals! {
    /// What a value does as SQL.
    Signal:
    /// Two constants compared, which only forces a condition.
    TAUTOLOGY = 0, "tautology", 3;
    /// A boolean connector joined to a tautology.
    BOOLEAN_INJECTION = 1, "boolean_injection", 5;
    /// `UNION` followed by `SELECT` and something to select.
    UNION_SELECT = 2, "union_select", 5;
    /// A separator followed by a statement.
    STACKED_QUERY = 3, "stacked_query", 5;
    /// A call that only makes sense as proof or as theft.
    DANGER_FUNCTION = 4, "danger_function", 5;
    /// A trailing comment. Text has those too.
    COMMENT_TERMINATOR = 5, "comment_terminator", 2;
    /// The value only makes sense having closed a quote.
    QUOTE_BREAK = 6, "quote_break", 1;
    /// A comment between two keywords, which only hides them.
    COMMENT_SPLIT = 7, "comment_split", 4;
    /// A quote closed and the rest discarded, with nothing between: `admin'--`.
    TERMINATED_QUOTE_BREAK = 8, "terminated_quote_break", 5;
    /// A connector quoted on both sides: `a'or'b`.
    QUOTED_CONNECTOR = 9, "quoted_connector", 5;
    /// A nested query where a condition belongs.
    SUBQUERY = 10, "subquery", 5;
}

/// How many passes one value gets. A value of more tokens than one pass reads is
/// read in overlapping passes, so padding does not push an attack out of sight.
const MAX_PASSES: usize = 16;
const OVERLAP: usize = 16;

/// Finds SQL injection.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sqli;

impl Detector for Sqli {
    type Signals = Signal;
    const NAME: &'static str = "detect_sqli";
    const WINDOW: usize = usize::MAX;
    const COST: u64 = 6;

    fn analyze(&self, value: &[u8]) -> Verdict<Signal> {
        // No value has more tokens than bytes, and most values are short.
        const SHORT: usize = 48;
        if value.len() <= SHORT {
            analyze_with(&mut [Token::default(); SHORT], value)
        } else {
            analyze_with(&mut [Token::default(); MAX_TOKENS], value)
        }
    }

    fn literals(&self, _: i32) -> Vec<Cow<'static, [u8]>> {
        /// Access functions whose names are ordinary words. They are found when
        /// something else in the value already is.
        const COMMON: [&str; 4] = ["edit", "readfile", "writefile", "xmltype"];
        let mut out = literals([[
            "=",
            "<",
            ">",
            "like",
            "'",
            "\"",
            "`",
            "--",
            "#",
            "/*",
            ";",
            "union",
            "select",
            "insert",
            "update",
            "delete",
            "drop",
            "sleep",
            "benchmark",
            "load_file",
            "pg_sleep",
            "waitfor",
            "extractvalue",
            "updatexml",
            "xp_cmdshell",
            "||",
        ]
        .as_slice()]);
        out.extend(
            OS_ACCESS
                .iter()
                .filter(|f| !COMMON.contains(f))
                .map(|f| Cow::Borrowed(f.as_bytes())),
        );
        out
    }
}

fn analyze_with<'a>(tokens: &mut [Token<'a>], value: &'a [u8]) -> Verdict<Signal> {
    let mut best = Verdict::default();
    for ctx in Context::ALL {
        if ctx.quote().is_some_and(|q| !value.contains(&q)) {
            continue;
        }
        let mut off = 0;
        for _ in 0..MAX_PASSES {
            let Some(rest) = value.get(off..).filter(|r| !r.is_empty()) else {
                break;
            };
            let n = tokenize(tokens, rest, ctx);
            let read = tokens.get(..n).unwrap_or_default();
            if read.is_empty() {
                break;
            }
            let signals = scan(read, ctx, rest.len());
            let score = signals.score();
            if score > best.score {
                best = Verdict {
                    signals,
                    score,
                    span: Span::new(off, rest.len()),
                };
            }
            if n < MAX_TOKENS {
                break;
            }
            match read.get(n - OVERLAP) {
                Some(t) if t.off > 0 => off += t.off,
                _ => break,
            }
        }
    }
    if has_welded_connector(value) {
        best.signals |= Signal::QUOTED_CONNECTOR;
        best.score += Signal::QUOTED_CONNECTOR.score();
        if best.span == Span::default() {
            best.span = Span::new(0, value.len());
        }
    }
    best
}

/// Whether a quoted connector is joined to something on both sides: `a'or'b`.
fn has_welded_connector(v: &[u8]) -> bool {
    // The quotes in order, each with the one after it.
    let mut open: Option<usize> = None;
    for (i, _) in v.iter().enumerate().filter(|&(_, &c)| is_quote(c)) {
        let Some(start) = open.replace(i) else {
            continue;
        };
        let (Some(before), Some(&after)) =
            (start.checked_sub(1).and_then(|b| v.get(b)), v.get(i + 1))
        else {
            continue;
        };
        let apart = |c: u8| is_space(c) || is_quote(c);
        if !apart(*before) && !apart(after) && v.get(start + 1..i).is_some_and(is_boolean_connector)
        {
            return true;
        }
    }
    false
}

const fn is_quote(c: u8) -> bool {
    matches!(c, b'\'' | b'"' | b'`')
}

fn is_boolean_connector(w: &[u8]) -> bool {
    matches!(
        Lower::of(w).bytes(),
        b"||" | b"&&" | b"or" | b"and" | b"xor"
    )
}

/// The tokens of one reading, by position. Past the end there is nothing, which
/// is no kind of token.
#[derive(Clone, Copy)]
struct Tokens<'t, 'a>(&'t [Token<'a>]);

impl<'t, 'a> Tokens<'t, 'a> {
    fn at(self, i: usize) -> Option<&'t Token<'a>> {
        self.0.get(i)
    }

    fn is(self, i: usize, kind: Kind) -> bool {
        self.at(i).is_some_and(|t| t.kind == kind)
    }

    fn is_keyword(self, i: usize, name: Name) -> bool {
        self.at(i)
            .is_some_and(|t| t.kind == Kind::Keyword && t.word.name == name)
    }

    fn named(self, i: usize, name: Name) -> bool {
        self.at(i).is_some_and(|t| t.word.name == name)
    }

    fn is_string(self, i: usize) -> bool {
        self.is(i, Kind::String) || self.is(i, Kind::Unterminated)
    }

    /// The first position from `i` that is not a comment.
    fn past_comments(self, mut i: usize) -> usize {
        while self.is(i, Kind::Comment) {
            i += 1;
        }
        i
    }
}

fn scan(tokens: &[Token<'_>], ctx: Context, value_len: usize) -> Signal {
    let toks = Tokens(tokens);
    let mut found = Signal::NONE;
    if ctx != Context::Bare {
        found |= Signal::QUOTE_BREAK;
    }
    if has_subquery(toks) || has_case(tokens) {
        found |= Signal::SUBQUERY;
    }
    for (i, t) in tokens.iter().enumerate() {
        // COPY ... TO PROGRAM '...' runs a command.
        if matches!(t.word.name, Name::To | Name::From) {
            let j = toks.past_comments(i + 1);
            if toks.named(j, Name::Program) && toks.is_string(toks.past_comments(j + 1)) {
                found |= Signal::DANGER_FUNCTION;
            }
        }
        match t.kind {
            Kind::Keyword => {
                found |= keyword(toks, i, t.word.name);
                if is_danger_call(toks, i, t) {
                    found |= Signal::DANGER_FUNCTION;
                }
            }
            Kind::Ident if is_danger_call(toks, i, t) => found |= Signal::DANGER_FUNCTION,
            Kind::Semi => {
                let next = toks.at(toks.past_comments(i + 1));
                if next.is_some_and(|n| n.kind == Kind::Keyword && n.word.is_dml()) {
                    found |= Signal::STACKED_QUERY;
                }
            }
            Kind::Comment if t.off + t.text.len() >= value_len => {
                found |= Signal::COMMENT_TERMINATOR;
                if ctx != Context::Bare && i == 0 && is_empty_comment(t.text) {
                    found |= Signal::TERMINATED_QUOTE_BREAK;
                }
            }
            Kind::Logic => {
                let j = toks.past_comments(i + 1);
                if is_tautology(toks, j) {
                    found |= Signal::BOOLEAN_INJECTION | Signal::TAUTOLOGY;
                    if j > i + 1 {
                        found |= Signal::COMMENT_SPLIT;
                    }
                }
            }
            _ => {}
        }
        if is_tautology(toks, i) {
            found |= Signal::TAUTOLOGY;
        }
    }
    found
}

/// What a keyword and what follows it amount to.
fn keyword(toks: Tokens<'_, '_>, i: usize, name: Name) -> Signal {
    let j = toks.past_comments(i + 1);
    match name {
        Name::Union => {
            let mut select = j;
            let mut split = j > i + 1;
            if toks.is_keyword(j, Name::All) || toks.is_keyword(j, Name::Distinct) {
                select = toks.past_comments(j + 1);
                split |= select > j + 1;
            }
            if !toks.is_keyword(select, Name::Select) || !selects_something(toks, select + 1) {
                Signal::NONE
            } else if split {
                Signal::UNION_SELECT | Signal::COMMENT_SPLIT
            } else {
                Signal::UNION_SELECT
            }
        }
        Name::Waitfor if toks.is_keyword(j, Name::Delay) => Signal::DANGER_FUNCTION,
        Name::Into
            if toks.is_keyword(j, Name::Outfile) && toks.is_string(toks.past_comments(j + 1)) =>
        {
            Signal::DANGER_FUNCTION
        }
        Name::Procedure
            if toks.named(j, Name::Analyse) && toks.is(toks.past_comments(j + 1), Kind::LParen) =>
        {
            Signal::DANGER_FUNCTION
        }
        _ => Signal::NONE,
    }
}

/// Whether the word at `i` is called and should never be: `f(` or `pkg.f(`.
fn is_danger_call(toks: Tokens<'_, '_>, i: usize, t: &Token<'_>) -> bool {
    if toks.is(i + 1, Kind::LParen) {
        return t.word.is_os_access() || t.word.is_danger() && is_attached(toks, i);
    }
    t.word.is_os_access()
        && toks.is(i + 1, Kind::Dot)
        && (toks.is(i + 2, Kind::Ident) || toks.is(i + 2, Kind::Keyword))
        && toks.is(i + 3, Kind::LParen)
}

/// Whether the word at `i` is part of an expression. Prose and source code call
/// `char(` and `substring(` too, but nothing there joins it to a condition.
fn is_attached(toks: Tokens<'_, '_>, i: usize) -> bool {
    let before = (0..i).rev().find(|&j| !toks.is(j, Kind::Comment));
    let Some(j) = before else { return false };
    match toks.at(j).map(|t| t.kind) {
        Some(Kind::Operator) => !is_query_assignment(toks, j),
        Some(Kind::Logic | Kind::Keyword | Kind::Semi | Kind::Comma | Kind::LParen) => true,
        _ => false,
    }
}

/// Whether the operator at `j` is the `=` of a query string: `?name=` or
/// `&name=`, or the same at the start of the value.
fn is_query_assignment(toks: Tokens<'_, '_>, j: usize) -> bool {
    let Some(name) = j.checked_sub(1) else {
        return false;
    };
    if toks.at(j).is_none_or(|t| t.text != b"=")
        || !(toks.is(name, Kind::Ident) || toks.is(name, Kind::Keyword))
    {
        return false;
    }
    match name.checked_sub(1) {
        None => true,
        Some(sep) => toks.at(sep).is_some_and(|t| matches!(t.text, b"&" | b"?")),
    }
}

/// Whether two constants are compared at `i`.
fn is_tautology(toks: Tokens<'_, '_>, i: usize) -> bool {
    if !is_constant(toks, i) {
        return false;
    }
    let j = toks.past_comments(i + 1);
    toks.at(j).is_some_and(is_comparison) && is_constant(toks, toks.past_comments(j + 1))
}

fn is_constant(toks: Tokens<'_, '_>, i: usize) -> bool {
    toks.is(i, Kind::Number) || toks.is_string(i) || toks.is_keyword(i, Name::Null)
}

fn is_comparison(t: &Token<'_>) -> bool {
    match t.kind {
        Kind::Keyword => t.word.name == Name::Like,
        Kind::Operator => matches!(
            t.text,
            b"=" | b"==" | b"<" | b">" | b"<=" | b">=" | b"<>" | b"!=" | b"<=>"
        ),
        _ => false,
    }
}

/// Whether what follows `SELECT` could be a list of columns. Three plain words
/// in a row are a sentence.
fn selects_something(toks: Tokens<'_, '_>, i: usize) -> bool {
    !(i..i + 3).all(|k| {
        toks.at(k).is_some_and(|t| match t.kind {
            Kind::Ident => true,
            Kind::Keyword => !matches!(
                t.word.name,
                Name::From | Name::Into | Name::Null | Name::Values | Name::Procedure
            ),
            _ => false,
        })
    })
}

/// Whether the comment says nothing, as one that only discards does.
fn is_empty_comment(text: &[u8]) -> bool {
    let body = match text {
        [b'-', b'-', body @ ..] | [b'#', body @ ..] => body,
        [b'/', b'*', body @ ..] => body.strip_suffix(b"*/").unwrap_or(body),
        _ => return false,
    };
    body.iter()
        .all(|c| matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
}

/// Whether `CASE WHEN ... THEN` appears.
fn has_case(tokens: &[Token<'_>]) -> bool {
    let mut words = tokens
        .iter()
        .filter(|t| matches!(t.kind, Kind::Ident | Kind::Keyword | Kind::Logic))
        .map(|t| t.word.name);
    [Name::Case, Name::When, Name::Then]
        .into_iter()
        .all(|want| words.any(|w| w == want))
}

/// Whether a connector is followed by a parenthesised query.
fn has_subquery(toks: Tokens<'_, '_>) -> bool {
    (0..toks.0.len()).any(|i| {
        if !toks.at(i).is_some_and(is_subquery_connector) {
            return false;
        }
        let Some(mut k) = (i + 1..=i + 4).find(|&j| toks.is(j, Kind::LParen)) else {
            return false;
        };
        while toks.is(k, Kind::LParen) {
            k += 1;
        }
        toks.is_keyword(k, Name::Select) && selects_something(toks, k + 1) && has_body(toks, k + 1)
    })
}

fn is_subquery_connector(t: &Token<'_>) -> bool {
    match t.kind {
        Kind::Logic => true,
        Kind::Keyword => matches!(
            t.word.name,
            Name::In | Name::Not | Name::Exists | Name::Where | Name::Having
        ),
        Kind::Operator => matches!(t.text, b"=" | b"<" | b">" | b"<=" | b">=" | b"<>" | b"!="),
        _ => false,
    }
}

fn has_body(toks: Tokens<'_, '_>, mut i: usize) -> bool {
    if toks.is_keyword(i, Name::All) || toks.is_keyword(i, Name::Distinct) {
        i += 1;
    }
    toks.at(i).is_some_and(|t| t.kind != Kind::RParen)
}
