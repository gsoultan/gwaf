// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Template injection, found by reading what is inside a template's delimiters.
//!
//! `{{ name }}` is what templates are for. An expression that reaches a
//! language's internals, or that only proves it was evaluated, is not.

use std::borrow::Cow;
use std::sync::LazyLock;

use super::{Detector, Marks, Verdict, Words, from, head, is_word, skip, starts_with};
use crate::text::{find_fold, is_space};

signals! {
    /// What an expression does in a template.
    Signal:
    /// Python's object internals.
    PYTHON_INTERNALS = 0, "python_internals", 5;
    /// The application's own objects.
    APP_OBJECT = 1, "app_object", 5;
    /// A class of the Java or .NET runtime.
    JVM_CLASS_ACCESS = 2, "jvm_class_access", 5;
    /// Ruby reaching files or processes.
    RUBY_EXECUTION = 3, "ruby_execution", 5;
    /// A directive that runs something.
    DIRECTIVE_EXECUTION = 4, "directive_execution", 5;
    /// Arithmetic on constants, which only proves evaluation: `{{7*7}}`.
    ARITHMETIC_PROBE = 5, "arithmetic_probe", 5;
    /// A template expression. Ordinary on its own.
    TEMPLATE_CONTEXT = 6, "template_context", 0;
}

/// How an expression opens, how it closes, and whether opening one is already
/// running something. With no closing mark it ends with the line.
struct Delimiter {
    open: &'static str,
    close: &'static str,
    runs: bool,
    any_case: bool,
}

const fn expression(open: &'static str, close: &'static str) -> Delimiter {
    Delimiter {
        open,
        close,
        runs: false,
        any_case: false,
    }
}

const fn directive(open: &'static str) -> Delimiter {
    Delimiter {
        runs: true,
        ..expression(open, "")
    }
}

/// A macro of the HFS file server.
const fn hfs_macro(open: &'static str) -> Delimiter {
    Delimiter {
        runs: true,
        any_case: true,
        ..expression(open, ".}")
    }
}

const DELIMITERS: [Delimiter; 23] = [
    expression("{{", "}}"),
    expression("${", "}"),
    expression("#{", "}"),
    expression("<%", "%>"),
    expression("{%", "%}"),
    expression("#set", ""),
    directive("{php}"),
    directive("{system"),
    expression("<#", ">"),
    expression("@{", "}"),
    expression("[#", "]"),
    expression("[=", "]"),
    expression("*{", "}"),
    expression("@(", ")"),
    directive("#evaluate"),
    directive("#parse"),
    directive("#include"),
    directive("{math"),
    directive("{eval"),
    hfs_macro("{.exec|"),
    hfs_macro("{.save|"),
    hfs_macro("{.append|"),
    hfs_macro("{.load|"),
];

static WORDS: LazyLock<Words<4>> = LazyLock::new(|| {
    Words::new([
        &[
            "__class__",
            "__mro__",
            "__subclasses__",
            "__globals__",
            "__builtins__",
            "__import__",
            "__init__",
            "__base__",
            "__bases__",
            "__code__",
            "__reduce__",
            "__dict__",
            "__getattribute__",
            "__loader__",
        ],
        &[
            "java.lang",
            "getruntime",
            "processbuilder",
            "classloader",
            "forname",
            "freemarker.template.utility",
            "javax.script",
            "scriptengine",
            "getdeclaredmethod",
            "loadclass",
            "getclass",
            "system.diagnostics",
            "system.reflection",
            "system.io",
            "system.net.webclient",
            "system.activator",
            "system.appdomain",
            "processstartinfo",
            "process.start",
            "assembly.load",
            "gettype(",
            "createinstance",
        ],
        &[
            "io.popen",
            "kernel.",
            "file.read",
            "file.open",
            "%x(",
            "system(",
            "exec(",
            "spawn(",
            "open3.",
        ],
        &[
            "getruntime",
            "$rt.",
            "scriptutil",
            "{php}",
            "{system",
            "_self.env",
            "registerundefinedfiltercallback",
            "registerundefinedfunctioncallback",
            "getfilter(",
        ],
    ])
});

/// Finds template injection.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ssti;

impl Detector for Ssti {
    type Signals = Signal;
    const NAME: &'static str = "detect_ssti";
    const WINDOW: usize = 64 << 10;
    const COST: u64 = 6;

    fn analyze(&self, value: &[u8]) -> Verdict<Signal> {
        let src = head(value, Self::WINDOW);
        let mut marks = Marks::default();
        let mut i = 0;
        while let Some(rest) = src.get(i..).filter(|r| !r.is_empty()) {
            let Some(d) = delimiter(rest) else {
                i += 1;
                continue;
            };
            let body = from(rest, d.open.len());
            let body = body.get(..end_of_expression(body, d)).unwrap_or(body);
            let start = i + d.open.len();
            let end = start + body.len();
            marks.mark(Signal::TEMPLATE_CONTEXT, i, 1);
            if d.runs {
                marks.mark(Signal::DIRECTIVE_EXECUTION, i, end - i);
            }
            let found = scan_expression(body);
            if found != Signal::NONE {
                marks.mark(found, start, body.len());
            }
            i = end;
        }
        marks.verdict()
    }

    fn literals(&self, _: i32) -> Vec<Cow<'static, [u8]>> {
        DELIMITERS
            .iter()
            .map(|d| Cow::Borrowed(d.open.as_bytes()))
            .collect()
    }
}

fn delimiter(rest: &[u8]) -> Option<&'static Delimiter> {
    // Every byte of every value comes through here.
    if !matches!(
        rest.first(),
        Some(b'{' | b'$' | b'#' | b'<' | b'@' | b'[' | b'*')
    ) {
        return None;
    }
    DELIMITERS.iter().find(|d| {
        let open = d.open.as_bytes();
        if d.any_case {
            starts_with(rest, open)
        } else {
            rest.starts_with(open)
        }
    })
}

/// How long the expression at the start of `body` is.
fn end_of_expression(body: &[u8], d: &Delimiter) -> usize {
    match d.close.as_bytes() {
        [] => skip(body, 0, |c| c != b'\n'),
        &[c] => skip(body, 0, |b| b != c),
        &[a, b] => body
            .array_windows()
            .position(|w| *w == [a, b])
            .unwrap_or(body.len()),
        close => find_fold(body, close).unwrap_or(body.len()),
    }
}

fn scan_expression(expr: &[u8]) -> Signal {
    let [python, runtime, ruby, directive] = WORDS.lists_in(expr);
    let command = expr.iter().filter(|&&c| c == b'`').nth(1).is_some();
    [
        (python, Signal::PYTHON_INTERNALS),
        (runtime || has_type_call(expr), Signal::JVM_CLASS_ACCESS),
        (ruby || command, Signal::RUBY_EXECUTION),
        (directive, Signal::DIRECTIVE_EXECUTION),
        (has_app_object(expr), Signal::APP_OBJECT),
        (has_arithmetic(expr), Signal::ARITHMETIC_PROBE),
    ]
    .into_iter()
    .filter(|&(hit, _)| hit)
    .fold(Signal::NONE, |found, (_, signal)| found | signal)
}

/// Whether the Spring type operator is called: `T(java.lang.Runtime)`.
fn has_type_call(expr: &[u8]) -> bool {
    expr.array_windows()
        .enumerate()
        .any(|(i, pair)| matches!(pair, [b'T' | b't', b'(']) && !follows_word(expr, i))
}

fn follows_word(src: &[u8], i: usize) -> bool {
    i.checked_sub(1)
        .and_then(|b| src.get(b))
        .is_some_and(|&c| is_word(c))
}

/// Whether something is read from one of the application's own objects.
fn has_app_object(expr: &[u8]) -> bool {
    const OBJECTS: [&str; 9] = [
        "config",
        "request",
        "url_for",
        "get_flashed_messages",
        "lipsum",
        "cycler",
        "joiner",
        "namespace",
        "application",
    ];
    (0..expr.len())
        .filter(|&i| !follows_word(expr, i))
        .any(|i| {
            OBJECTS.iter().any(|name| {
                starts_with(from(expr, i), name.as_bytes())
                    && matches!(
                        expr.get(skip(expr, i + name.len(), is_space)),
                        Some(b'.' | b'[' | b'(')
                    )
            })
        })
}

/// Whether two numbers written out are combined.
fn has_arithmetic(expr: &[u8]) -> bool {
    let is_digit = |c: u8| c.is_ascii_digit();
    let mut i = 0;
    while let Some(&c) = expr.get(i) {
        let dotted = i.checked_sub(1).and_then(|b| expr.get(b)) == Some(&b'.');
        if !is_digit(c) || dotted || follows_word(expr, i) {
            i += 1;
            continue;
        }
        i = skip(expr, i, is_digit);
        let operator = skip(expr, i, is_space);
        if matches!(expr.get(operator), Some(b'*' | b'+' | b'-' | b'/'))
            && expr
                .get(skip(expr, operator + 1, is_space))
                .is_some_and(u8::is_ascii_digit)
        {
            return true;
        }
    }
    false
}
