// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! LDAP injection, found by reading a value as part of a search filter.
//!
//! A value inside a filter cannot contain a bare parenthesis, so one that closes
//! a clause and opens another is rewriting the filter.

use std::borrow::Cow;

use super::{Detector, Marks, Verdict, from, head, literals, skip};

signals! {
    /// What a value does in a filter.
    Signal:
    /// More parentheses on one side than the other.
    UNBALANCED_PAREN = 0, "unbalanced_paren", 2;
    /// One clause closed and another opened.
    INJECTED_CLAUSE = 1, "injected_clause", 3;
    /// A clause that matches everything.
    ALWAYS_TRUE_FILTER = 2, "always_true_filter", 1;
    /// A NUL at the end, which cuts off the rest of the filter.
    NULL_BYTE = 3, "null_byte", 5;
    /// A NUL right after a closed clause, which does too.
    EMBEDDED_NULL = 4, "embedded_null", 3;
}

/// Finds LDAP injection.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ldapi;

impl Detector for Ldapi {
    type Signals = Signal;
    const NAME: &'static str = "detect_ldapi";
    const WINDOW: usize = 8 << 10;
    const COST: u64 = 2;

    fn analyze(&self, value: &[u8]) -> Verdict<Signal> {
        let src = head(value, Self::WINDOW);
        let mut marks = Marks::default();
        let mut nul_run_end = 0;
        let (mut depth, mut lowest) = (0i32, 0i32);
        for (i, &c) in src.iter().enumerate() {
            let next = src.get(i + 1);
            let before = i.checked_sub(1).and_then(|b| src.get(b));
            match c {
                b'(' => {
                    depth += 1;
                    if next.is_some_and(|&c| is_logical(c)) && opens_filter_list(src, i + 1) {
                        marks.mark(Signal::INJECTED_CLAUSE, i, 2);
                    }
                }
                b')' => {
                    depth -= 1;
                    lowest = lowest.min(depth);
                    if next == Some(&b'(') && opens_filter(src, i + 2) {
                        marks.mark(Signal::INJECTED_CLAUSE, i, 2);
                    }
                    if before == Some(&b'*') {
                        marks.mark(Signal::ALWAYS_TRUE_FILTER, i - 1, 2);
                    }
                }
                0 | b'\\' => {
                    let len = match c {
                        0 => 1,
                        _ if from(src, i).starts_with(b"\\00") => 3,
                        _ => continue,
                    };
                    nul_run_end = end_of_nuls(src, nul_run_end.max(i + len));
                    if nul_run_end == src.len() {
                        marks.mark(Signal::NULL_BYTE, i, len);
                    } else if before == Some(&b')') {
                        // Anywhere else the filter that is left is malformed,
                        // and the directory refuses it. Uploads are full of NULs.
                        marks.mark(Signal::EMBEDDED_NULL, i, len);
                    }
                }
                b'=' if next == Some(&b'*') => marks.mark(Signal::ALWAYS_TRUE_FILTER, i, 2),
                _ => {}
            }
        }
        if depth != 0 || lowest < 0 {
            marks.mark(Signal::UNBALANCED_PAREN, 0, src.len());
        }
        marks.verdict()
    }

    fn literals(&self, _: i32) -> Vec<Cow<'static, [u8]>> {
        literals([[")(", "(|", "(&", "(!", "\0", "\\00"].as_slice()])
    }
}

/// Where a run of NULs, escaped or not, and blanks ends.
fn end_of_nuls(src: &[u8], mut i: usize) -> usize {
    loop {
        match from(src, i) {
            [0 | b' ' | b'\t' | b'\r' | b'\n', ..] => i += 1,
            [b'\\', b'0', b'0', ..] => i += 3,
            _ => return i,
        }
    }
}

const fn is_logical(c: u8) -> bool {
    matches!(c, b'&' | b'|' | b'!')
}

const fn is_blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t')
}

/// Whether the operator at `i` starts a list of filters.
fn opens_filter_list(src: &[u8], i: usize) -> bool {
    match src.get(skip(src, i + 1, is_blank)) {
        // Cut off right after the operator, which only an injection into a
        // longer filter is.
        None => i.checked_sub(2).and_then(|b| src.get(b)) == Some(&b')'),
        Some(b'(') => true,
        Some(b')') => src.get(i) != Some(&b'!'),
        Some(_) => false,
    }
}

/// Whether what follows a `(` at `i` is a filter.
fn opens_filter(src: &[u8], i: usize) -> bool {
    let start = skip(src, i, is_blank);
    match src.get(start) {
        None => return false,
        Some(&c) if is_logical(c) => return opens_filter_list(src, start),
        Some(b'(') => return true,
        Some(_) => {}
    }
    let end = skip(src, start, |c| {
        c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b';' | b'_')
    });
    end > start
        && matches!(
            from(src, skip(src, end, is_blank)),
            [b'=' | b':', ..] | [b'~' | b'>' | b'<', b'=', ..]
        )
}
