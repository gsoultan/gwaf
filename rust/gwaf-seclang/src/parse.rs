// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Splits `SecLang` into directives, and those into their parts.

use crate::{Error, Source};

/// One directive.
#[derive(Debug)]
pub(crate) struct Directive<'a> {
    pub(crate) name: String,
    pub(crate) args: Vec<String>,
    pub(crate) file: &'a str,
    pub(crate) line: usize,
}

impl Directive<'_> {
    pub(crate) fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    pub(crate) fn arg(&self, i: usize) -> &str {
        self.args.get(i).map_or("", String::as_str)
    }
}

pub(crate) fn directives<'a>(source: &Source<'a>) -> Result<Vec<Directive<'a>>, Error> {
    let text = String::from_utf8_lossy(source.data);
    let mut out = Vec::new();
    let mut lines = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .enumerate()
        .peekable();
    while let Some((i, line)) = lines.next() {
        let mut joined = String::new();
        let mut line = line;
        while let Some(start) = line.trim_end_matches([' ', '\t']).strip_suffix('\\') {
            let Some((_, next)) = lines.next() else {
                break;
            };
            joined.push_str(start);
            joined.push(' ');
            line = next.trim_start_matches([' ', '\t']);
        }
        joined.push_str(line);
        let mut args = split_args(&joined).map_err(|quote| Error::Syntax {
            file: source.name.to_owned(),
            line: i + 1,
            quote,
        })?;
        if !args.is_empty() {
            out.push(Directive {
                name: args.remove(0),
                args,
                file: source.name,
                line: i + 1,
            });
        }
    }
    Ok(out)
}

/// Splits a line into arguments at spaces outside of quotes. The error is a
/// quote that is not closed.
fn split_args(line: &str) -> Result<Vec<String>, char> {
    let mut args = Vec::new();
    let mut arg: Option<String> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => args.extend(arg.take()),
            '#' if arg.is_none() => break,
            '"' | '\'' => {
                let arg = arg.get_or_insert_default();
                loop {
                    match chars.next().ok_or(c)? {
                        // What is escaped is for the operator to see, as `\.` in
                        // a pattern is. Only the quote is meant for here.
                        '\\' => match chars.next() {
                            Some(next) if next == c => arg.push(next),
                            Some(next) => arg.extend(['\\', next]),
                            None => return Err(c),
                        },
                        next if next == c => break,
                        next => arg.push(next),
                    }
                }
            }
            c => arg.get_or_insert_default().push(c),
        }
    }
    args.extend(arg);
    Ok(args)
}

/// An action of a rule, such as `id:942100`.
#[derive(Debug, Clone)]
pub(crate) struct Action {
    pub(crate) name: String,
    pub(crate) value: String,
}

/// Splits `id:1,msg:'a, b',deny` at the commas outside of quotes.
pub(crate) fn actions(list: &str) -> Vec<Action> {
    let mut quote = None;
    let mut is_escaped = false;
    let parts = list.split(|c| {
        if is_escaped {
            is_escaped = false;
            return false;
        }
        match (quote, c) {
            (Some(_), '\\') => is_escaped = true,
            (Some(q), c) if c == q => quote = None,
            (None, '\'' | '"') => quote = Some(c),
            (None, ',') => return true,
            _ => {}
        }
        false
    });
    let parts = parts.map(str::trim).filter(|p| !p.is_empty());
    parts
        .map(|part| {
            let (name, value) = part.split_once(':').unwrap_or((part, ""));
            let value = value.trim();
            let inner = |q| value.strip_prefix(q)?.strip_suffix(q);
            Action {
                name: name.trim().to_owned(),
                value: inner('\'').or(inner('"')).unwrap_or(value).to_owned(),
            }
        })
        .collect()
}

pub(crate) fn has(actions: &[Action], name: &str) -> bool {
    actions.iter().any(|a| a.name.eq_ignore_ascii_case(name))
}

/// The value of an action. The last one counts, so that a rule's own comes
/// before a default.
pub(crate) fn value<'a>(actions: &'a [Action], name: &str) -> Option<&'a str> {
    let named = |a: &&Action| a.name.eq_ignore_ascii_case(name);
    actions.iter().rev().find(named).map(|a| a.value.as_str())
}

/// The rule's ID, or zero.
pub(crate) fn id(actions: &[Action]) -> u32 {
    let ids = actions.iter().filter(|a| a.name.eq_ignore_ascii_case("id"));
    ids.filter_map(|a| number(&a.value)).next().unwrap_or(0)
}

/// A number, without the sign `str::parse` would accept.
pub(crate) fn number(s: &str) -> Option<u32> {
    s.parse().ok().filter(|_| !s.starts_with('+'))
}

/// An operator as written: `!@rx ^a`.
pub(crate) struct Operator<'a> {
    pub(crate) name: String,
    pub(crate) arg: &'a str,
    pub(crate) is_negated: bool,
}

pub(crate) fn operator(s: &str) -> Operator<'_> {
    let s = s.trim();
    let (s, is_negated) = match s.strip_prefix('!') {
        Some(rest) => (rest.trim(), true),
        None => (s, false),
    };
    let Some(named) = s.strip_prefix('@') else {
        return Operator {
            name: "rx".into(),
            arg: s,
            is_negated,
        };
    };
    let (name, arg) = named.split_once(' ').unwrap_or((named, ""));
    Operator {
        name: name.trim().to_ascii_lowercase(),
        arg: arg.trim(),
        is_negated,
    }
}

/// Splits `ARGS|!ARGS:id` at the bars outside of brackets.
pub(crate) fn variables(list: &str) -> impl Iterator<Item = &str> {
    let mut depth = 0i64;
    let parts = list.split(move |c| {
        depth += i64::from(c == '[') - i64::from(c == ']');
        c == '|' && depth <= 0
    });
    parts.map(str::trim).filter(|v| !v.is_empty())
}
