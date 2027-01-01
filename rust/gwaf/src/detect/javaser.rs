// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Java code execution: serialized objects, `${jndi:...}` lookups and
//! expressions that reach the runtime.

use std::borrow::Cow;
use std::sync::LazyLock;

use super::{Detector, Verdict, Words, from, head, literals, skip};
use crate::text::find_fold;
use crate::types::Span;

signals! {
    /// What a value does in a Java application.
    Signal:
    /// The header of a serialized object, raw or in base64.
    SERIALIZED_STREAM = 0, "serialized_stream", 5;
    /// An interpolation inside another, which only hides its name.
    NESTED_INTERPOLATION = 1, "nested_interpolation", 5;
    /// An interpolation that reaches the network.
    LOOKUP_SCHEME = 2, "lookup_scheme", 5;
    /// A path through a class loader.
    CLASS_LOADER_PATH = 3, "class_loader_path", 5;
    /// A call chain that starts a process.
    PROCESS_SPAWN = 4, "process_spawn", 5;
    /// A Java type used inside an expression.
    TYPE_INVOCATION = 5, "type_invocation", 4;
    /// A script engine being looked up.
    SCRIPT_ENGINE = 6, "script_engine", 2;
    /// An interpolation. Ordinary templates have them too.
    INTERPOLATION = 7, "interpolation", 1;
}

static WORDS: LazyLock<Words<5>> = LazyLock::new(|| {
    Words::new([
        &[
            "class.module.classloader",
            "class.classloader",
            "getclassloader",
            "class.forname",
            "forname(",
            "defineclass(",
        ],
        &["getruntime()", "processbuilder("],
        &["@java.lang.", "t(java.lang."],
        &["scriptenginemanager", "getenginebyname", "javax.script"],
        &["ro0ab"],
    ])
});

/// Finds Java code execution.
#[derive(Debug, Clone, Copy, Default)]
pub struct Javaser;

impl Detector for Javaser {
    type Signals = Signal;
    const NAME: &'static str = "detect_javaser";
    const WINDOW: usize = 8192;
    const COST: u64 = 12;

    fn analyze(&self, value: &[u8]) -> Verdict<Signal> {
        let src = head(value, Self::WINDOW);
        let mut signals = scan_interpolation(src);
        let [loader, spawn, types, engine, encoded] = WORDS.lists_in(src);
        for (hit, signal) in [
            (loader, Signal::CLASS_LOADER_PATH),
            (spawn, Signal::PROCESS_SPAWN),
            (types, Signal::TYPE_INVOCATION),
            (engine, Signal::SCRIPT_ENGINE),
            // The base64 form is how the stream survives a JSON field or a
            // cookie.
            (
                encoded || has_serialized_header(src),
                Signal::SERIALIZED_STREAM,
            ),
        ] {
            if hit {
                signals |= signal;
            }
        }
        Verdict {
            signals,
            score: signals.score(),
            span: Span::new(0, value.len()),
        }
    }

    fn literals(&self, _: i32) -> Vec<Cow<'static, [u8]>> {
        let mut out = literals([[
            "${",
            "ro0ab",
            "classloader",
            "forname",
            "getruntime",
            "processbuilder",
            "javax.script",
            "scriptengine",
            "@java.lang.",
            "defineclass",
        ]
        .as_slice()]);
        out.insert(1, Cow::Borrowed(b"\xac\xed"));
        out
    }
}

/// The stream's magic and version, anywhere: it is usually inside something.
fn has_serialized_header(src: &[u8]) -> bool {
    src.array_windows()
        .any(|w: &[u8; 4]| matches!(w, [0xac, 0xed, 0, _]))
}

/// Reads `${...}`.
///
/// Interpolations left open all run to the end of the value, so no body is read
/// more than once however many there are.
fn scan_interpolation(src: &[u8]) -> Signal {
    let mut found = Signal::NONE;
    let mut outer_end = 0;
    let mut open = false;
    for (i, pair) in src.array_windows().enumerate() {
        match pair {
            b"${" => {}
            [b'}', _] => {
                open = false;
                continue;
            }
            _ => continue,
        }
        found |= Signal::INTERPOLATION;
        // Nothing has closed since the last one opened, so this is inside it.
        if std::mem::replace(&mut open, true) {
            found |= Signal::NESTED_INTERPOLATION;
        }
        let colon = skip(src, i + 2, |c| super::is_word(c) || c == b'-');
        if src.get(colon) == Some(&b':') && src.get(i + 2..colon).is_some_and(is_lookup_scheme) {
            found |= Signal::LOOKUP_SCHEME;
        }
        // What a nested body holds its outer one holds too.
        if i < outer_end {
            continue;
        }
        outer_end = end_of_interpolation(src, i + 2);
        let body = src.get(i + 2..outer_end).unwrap_or_default();
        if (body.contains(&b'@') || find_fold(body, b"t(").is_some())
            && (find_fold(body, b"java.").is_some() || find_fold(body, b"javax.").is_some())
        {
            found |= Signal::TYPE_INVOCATION;
        }
    }
    found
}

/// Where the interpolation whose body starts at `i` closes.
fn end_of_interpolation(src: &[u8], mut i: usize) -> usize {
    let mut depth = 1;
    while depth > 0 {
        match from(src, i) {
            [] => break,
            [b'$', b'{', ..] => {
                depth += 1;
                i += 1;
            }
            [b'}', ..] => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    i
}

fn is_lookup_scheme(name: &[u8]) -> bool {
    const SCHEMES: [&[u8]; 9] = [
        b"jndi", b"ldap", b"ldaps", b"rmi", b"dns", b"iiop", b"corba", b"nis", b"nds",
    ];
    SCHEMES.iter().any(|s| name.eq_ignore_ascii_case(s))
}
