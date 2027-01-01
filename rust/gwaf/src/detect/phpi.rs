// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! PHP code injection, found by reading a value as PHP.

use std::borrow::Cow;
use std::sync::LazyLock;

use super::{Detector, Verdict, Words, from, head, is_word, literals, skip, starts_with};
use crate::text::is_space;
use crate::types::Span;

signals! {
    /// What a value does as PHP.
    Signal:
    /// `<?php` or `<?=`.
    OPEN_TAG = 0, "open_tag", 5;
    /// A stream wrapper that runs or reveals something.
    STREAM_WRAPPER = 1, "stream_wrapper", 5;
    /// A call to whatever function the data names.
    VARIABLE_FUNCTION = 2, "variable_function", 5;
    /// A request array.
    SUPERGLOBAL = 3, "superglobal", 3;
    /// A dangerous function called.
    DANGER_CALL = 4, "danger_call", 4;
    /// A setting that loosens the interpreter.
    CONFIG_DIRECTIVE = 5, "config_directive", 5;
    /// `?>`.
    CLOSE_TAG = 6, "close_tag", 1;
    /// A dangerous call that is a whole statement.
    DANGER_STATEMENT = 7, "danger_statement", 5;
    /// A command in backticks, inside PHP.
    SHELL_EXEC = 8, "shell_exec", 4;
    /// `$$name` read but not called. Generated passwords contain it.
    VARIABLE_VARIABLE = 9, "variable_variable", 2;
}

const DANGER_CALLS: [&str; 20] = [
    "system",
    "exec",
    "passthru",
    "shell_exec",
    "popen",
    "proc_open",
    "eval",
    "assert",
    "create_function",
    "preg_replace",
    "call_user_func",
    "call_user_func_array",
    "include",
    "include_once",
    "require",
    "require_once",
    "file_get_contents",
    "fpassthru",
    "readfile",
    "pcntl_exec",
];

const CONFIG_DIRECTIVES: [&str; 7] = [
    "allow_url_include",
    "allow_url_fopen",
    "auto_prepend_file",
    "auto_append_file",
    "open_basedir",
    "disable_functions",
    "safe_mode",
];

static WORDS: LazyLock<Words<4>> = LazyLock::new(|| {
    Words::new([
        &[
            "php://",
            "data://",
            "expect://",
            "zip://",
            "phar://",
            "glob://",
            "ogg://",
            "rar://",
            "compress.zlib://",
            "compress.bzip2://",
        ],
        &[
            "$_get",
            "$_post",
            "$_request",
            "$_cookie",
            "$_files",
            "$_server",
            "$_env",
            "$_session",
            "$globals",
        ],
        &CONFIG_DIRECTIVES,
        &DANGER_CALLS,
    ])
});

/// Finds PHP code injection.
#[derive(Debug, Clone, Copy, Default)]
pub struct Phpi;

impl Detector for Phpi {
    type Signals = Signal;
    const NAME: &'static str = "detect_phpi";
    const WINDOW: usize = 8192;
    const COST: u64 = 14;

    fn analyze(&self, value: &[u8]) -> Verdict<Signal> {
        let src = head(value, Self::WINDOW);
        let mut signals = scan_tags(src) | scan_variables(src) | scan_words(src);
        // Outside PHP a pair of backticks is Markdown.
        if signals.contains(Signal::OPEN_TAG) && has_backtick_command(src) {
            signals |= Signal::SHELL_EXEC;
        }
        Verdict {
            signals,
            score: signals.score(),
            span: Span::new(0, value.len()),
        }
    }

    fn literals(&self, _: i32) -> Vec<Cow<'static, [u8]>> {
        literals([
            ["<?", "$$", "$_", "$globals", "://"].as_slice(),
            &DANGER_CALLS,
            &CONFIG_DIRECTIVES,
        ])
    }
}

fn scan_tags(src: &[u8]) -> Signal {
    let mut found = Signal::NONE;
    for (i, pair) in src.array_windows().enumerate() {
        match pair {
            b"?>" => found |= Signal::CLOSE_TAG,
            b"<?" => {
                let rest = from(src, i + 2);
                if rest.first() == Some(&b'=') || starts_with(rest, b"php") {
                    found |= Signal::OPEN_TAG;
                }
            }
            _ => {}
        }
    }
    found
}

fn scan_variables(src: &[u8]) -> Signal {
    let mut found = Signal::NONE;
    // Where the next ']' is. Subscripts that never close would each search the
    // rest of the value for it.
    let mut bracket = 0;
    let mut i = 0;
    while let Some(rest) = src.get(i..).filter(|r| !r.is_empty()) {
        match rest {
            [b'$', b'$', ..] => {
                let (end, signal) = variable_variable(src, i + 1);
                found |= signal;
                i = end;
                continue;
            }
            // Only a request array is a target the attacker chooses. "$f(" is
            // every price and every shell variable on the internet.
            [b'$', b'_', ..] => {}
            [b'$', ..] if starts_with(rest, b"$globals") => {}
            _ => {
                i += 1;
                continue;
            }
        }
        i += 1;
        let mut end = skip(src, i, is_word);
        // One subscript is stepped over, so "$_GET[0](" is a call.
        if src.get(end) == Some(&b'[') {
            bracket = skip(src, bracket.max(end), |c| c != b']');
            end = bracket + 1;
        }
        if src.get(end) == Some(&b'(') {
            found |= Signal::VARIABLE_FUNCTION;
        }
    }
    found
}

/// Reads `$$name` or `$${...}` from its second `$`. Calling through one runs
/// whatever function the data names; reading one runs nothing.
fn variable_variable(src: &[u8], i: usize) -> (usize, Signal) {
    let start = skip(src, i, |c| c == b'$');
    let end = if src.get(start) == Some(&b'{') {
        (skip(src, start, |c| c != b'}') + 1).min(src.len())
    } else {
        skip(src, start, |c| is_word(c) || c >= 0x80)
    };
    if end == start {
        (end, Signal::NONE)
    } else if src.get(skip(src, end, is_space)) == Some(&b'(') {
        (end, Signal::VARIABLE_FUNCTION)
    } else {
        (end, Signal::VARIABLE_VARIABLE)
    }
}

fn scan_words(src: &[u8]) -> Signal {
    let mut found = Signal::NONE;
    // One bit for each name whose call has been found. The first call of each is
    // the one looked into.
    let mut called = 0u32;
    WORDS.each(src, |list, word, end| match list {
        0 => found |= Signal::STREAM_WRAPPER,
        1 => found |= Signal::SUPERGLOBAL,
        2 => found |= Signal::CONFIG_DIRECTIVE,
        _ => {
            let name = DANGER_CALLS.get(word).map_or(0, |n| n.len());
            let before = (end - name).checked_sub(1).and_then(|b| src.get(b));
            if called & 1 << word != 0 || before.is_some_and(|&c| is_word(c)) {
                return;
            }
            let open = skip(src, end, is_space);
            if src.get(open) == Some(&b'(') {
                called |= 1 << word;
                found |= Signal::DANGER_CALL;
                if is_statement(src, open) {
                    found |= Signal::DANGER_STATEMENT;
                }
            }
        }
    });
    found
}

/// Whether the call whose parenthesis is at `open` has arguments and is ended by
/// `;`. Documentation names functions; code ends statements.
fn is_statement(src: &[u8], open: usize) -> bool {
    let mut depth = 0;
    let mut i = open;
    while let Some(&c) = src.get(i) {
        match c {
            b'\'' | b'"' => {
                i += 1;
                while let Some(&inner) = src.get(i).filter(|&&inner| inner != c) {
                    i += 1 + usize::from(inner == b'\\');
                }
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return i > open + 1 && src.get(skip(src, i + 1, is_space)) == Some(&b';');
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Whether a line has something between its first two backticks.
fn has_backtick_command(src: &[u8]) -> bool {
    let mut open = None;
    for (i, c) in src.iter().enumerate() {
        match (c, open) {
            (b'\n', _) => open = None,
            (b'`', None) => open = Some(i),
            (b'`', Some(start)) => return i > start + 1,
            _ => {}
        }
    }
    false
}
