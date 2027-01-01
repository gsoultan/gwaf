// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Rules about values that a browser, a spreadsheet or a header parser would act
//! on.

use crate::op::Func;
use crate::rulesets::test;
use crate::text::{contains_fold, occurrences, positions, strip_prefix_fold};

/// A script URI that calls something. The scheme alone is what every article
/// about this attack contains.
pub(super) fn script_uri() -> Func {
    const SCHEMES: [&str; 4] = ["javascript:", "vbscript:", "livescript:", "mocha:"];
    const DOCUMENT: &str = "data:text/html";
    let f = |v: &[u8]| {
        // A URI starts at the first letter of one of these, so nowhere else is
        // worth reading from.
        let starts_one = |c: u8| matches!(c | 0x20, b'd' | b'j' | b'v' | b'l' | b'm');
        positions(v, starts_one).any(|i| {
            let here = v.get(i..).unwrap_or_default();
            strip_ignoring(here, DOCUMENT).is_some()
                || SCHEMES
                    .iter()
                    .filter_map(|s| strip_ignoring(here, s))
                    .any(calls_something)
        })
    };
    test(
        "script_uri",
        f,
        &[
            "javascript",
            "vbscript",
            "livescript",
            "mocha:",
            "text/html",
        ],
    )
}

/// Browsers skip blanks and control characters inside a scheme.
const fn is_ignored(c: u8) -> bool {
    c <= b' ' || c == 0x7f
}

fn skip_ignored(mut v: &[u8]) -> &[u8] {
    while let [c, rest @ ..] = v
        && is_ignored(*c)
    {
        v = rest;
    }
    v
}

fn strip_ignoring<'a>(mut v: &'a [u8], prefix: &str) -> Option<&'a [u8]> {
    for want in prefix.bytes() {
        let (c, rest) = skip_ignored(v).split_first()?;
        if c.to_ascii_lowercase() != want {
            return None;
        }
        v = rest;
    }
    Some(v)
}

fn calls_something(script: &[u8]) -> bool {
    let mut script = skip_ignored(script);
    while let [b'/', rest @ ..] = script {
        script = skip_ignored(rest);
    }
    let name = script
        .iter()
        .take_while(|&&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$' | b'.'))
        .count();
    let after = skip_ignored(script.get(name..).unwrap_or_default());
    name > 0 && matches!(after, [b'(' | b'`' | b'=', ..])
}

/// A spreadsheet formula that leaves the spreadsheet. Flagging every value that
/// starts with '=', '+', '-' or '@' would flag -5, +1 555 and @handle.
pub(super) fn formula_injection() -> Func {
    const ANYWHERE: [&str; 12] = [
        "cmd|",
        "msexcel|",
        "=hyperlink(",
        "=webservice(",
        "=importxml(",
        "=importdata(",
        "=importhtml(",
        "=dde(",
        "=rtd(",
        "|'/c ",
        "!a0",
        "'!a1",
    ];
    const IN_FORMULA: [&str; 5] = ["powershell", "cmd/c", "cmd /c", "=exec(", "=shell("];
    let f = |v: &[u8]| {
        let mut start = v;
        while let [b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'', rest @ ..] = start {
            start = rest;
        }
        contains_fold(v, &ANYWHERE)
            || (matches!(start, [b'=' | b'+' | b'-' | b'@', ..]) && contains_fold(v, &IN_FORMULA))
    };
    test(
        "formula_injection",
        f,
        &[
            "cmd|",
            "msexcel|",
            "hyperlink(",
            "webservice(",
            "importxml(",
            "importdata(",
            "importhtml(",
            "dde(",
            "rtd(",
            "powershell",
            "cmd/c",
            "cmd /c",
            "exec(",
            "shell(",
            "!a0",
            "!a1",
        ],
    )
}

/// A line break followed by a header. A line break alone is in every text area.
pub(super) fn crlf_header_injection() -> Func {
    let f = |v: &[u8]| {
        v.split(|c| matches!(c, b'\r' | b'\n')).skip(1).any(|line| {
            let blanks = line.iter().take_while(|c| matches!(c, b' ' | b'\t'));
            let line = line.get(blanks.count()..).unwrap_or_default();
            let name = line.iter().take_while(|c| matches!(c, b'a'..=b'z' | b'-'));
            let name = name.count();
            name > 0 && line.get(name) == Some(&b':')
        })
    };
    // Worth splitting a response or a request for.
    test(
        "crlf_header_injection",
        f,
        &[
            "\nset-cookie:",
            "\rset-cookie:",
            "\nlocation:",
            "\rlocation:",
            "\ncontent-type:",
            "\rcontent-type:",
            "\ncontent-length:",
            "\rcontent-length:",
            "\nrefresh:",
            "\nlink:",
            "\ntransfer-encoding:",
            "\rtransfer-encoding:",
            "\ncontent-encoding:",
            "\rcontent-encoding:",
            "\nauthorization:",
            "\rauthorization:",
            "\nwww-authenticate:",
            "\nhost:",
            "\rhost:",
            "\nx-forwarded-for:",
            "\nx-forwarded-host:",
            "\nx-forwarded-proto:",
        ],
    )
}

/// JavaScript that was put into a script or an attribute. A call to `alert` is in
/// every text about it, so it takes a sign of having broken in as well.
pub(super) fn js_context_injection() -> Func {
    const ENOUGH: [&str; 7] = [
        "import('data:",
        "import(\"data:",
        "import(`data:",
        "alert`",
        "confirm`",
        "prompt`",
        "eval`",
    ];
    const SECRETS: [&str; 3] = ["document.cookie", "localstorage.", "sessionstorage."];
    const SENDERS: [&str; 6] = [
        "fetch(",
        "xmlhttprequest",
        "sendbeacon(",
        "new image",
        ".src=",
        "location=",
    ];
    const DIALOGS: [&str; 3] = ["alert(", "confirm(", "prompt("];
    let f = |v: &[u8]| {
        contains_fold(v, &ENOUGH)
            || (contains_fold(v, &SECRETS) && contains_fold(v, &SENDERS))
            || DIALOGS
                .iter()
                .flat_map(|d| occurrences(v, d.as_bytes()))
                .any(|(at, argument)| {
                    shows_identity(argument) || broke_in(v.get(..at).unwrap_or_default())
                })
    };
    let literals = [&DIALOGS[..], &ENOUGH, &SECRETS].concat();
    test("js_context_injection", f, &literals)
}

/// Whether a dialog is given the page's domain or cookie, give or take a quote.
fn shows_identity(argument: &[u8]) -> bool {
    ["document.domain", "document.cookie"].iter().any(|id| {
        (0..=2).any(|skip| {
            argument
                .get(skip..)
                .is_some_and(|a| strip_prefix_fold(a, id.as_bytes()).is_some())
        })
    })
}

/// Whether what comes before a call ends something else first: a statement, a
/// block, a call, or the name of an event handler.
fn broke_in(mut before: &[u8]) -> bool {
    while let [head @ .., b' ' | b'\t' | b'\n' | b'\r'] = before {
        before = head;
    }
    match before {
        [.., b'}' | b')'] => true,
        // "&quot;alert(1)" is escaped, so it broke nothing.
        [head @ .., b';'] => !ends_with_character_reference(head),
        [head @ .., b'='] => ends_with_event_handler(head),
        _ => false,
    }
}

/// Whether `v` ends with what an HTML character reference has before its ';'.
fn ends_with_character_reference(v: &[u8]) -> bool {
    const LONGEST: usize = 34;
    let v = v.get(v.len().saturating_sub(LONGEST)..).unwrap_or(v);
    let start = v
        .iter()
        .rposition(|c| matches!(c, b'&' | b';' | b' ' | b'<' | b'>'));
    match start.and_then(|at| v.get(at..)) {
        Some([b'&', b'#', b'x' | b'X', hex @ ..]) if !hex.is_empty() => {
            hex.iter().all(u8::is_ascii_hexdigit)
        }
        Some([b'&', b'#', digits @ ..]) => {
            !digits.is_empty() && digits.iter().all(u8::is_ascii_digit)
        }
        Some([b'&', name @ ..]) => !name.is_empty() && name.iter().all(u8::is_ascii_alphanumeric),
        _ => false,
    }
}

fn ends_with_event_handler(v: &[u8]) -> bool {
    let len = v
        .iter()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric())
        .count();
    let (before, name) = v
        .split_at_checked(v.len().saturating_sub(len))
        .unwrap_or_default();
    let event = strip_prefix_fold(name, b"on").unwrap_or_default();
    (2..=38).contains(&event.len())
        && event.iter().all(u8::is_ascii_alphabetic)
        && matches!(
            before,
            [] | [
                ..,
                b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b'/' | b';' | b'<' | b'(' | b'&'
            ]
        )
}
