// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Rules that read a value by the name of its parameter: where a redirect leads,
//! what a server is asked to fetch, and which class a document asks for.

use std::borrow::Cow;

use crate::body::is_dotnet_stream;
use crate::cost;
use crate::op::{ContainsAny, contains_any};
use crate::rule::{EvalContext, Operator};
use crate::text::{is_space, is_word, strip_prefix_fold};
use crate::transform::Transform;
use crate::types::{Span, TargetKind};

/// Longer names are not looked at.
const LONGEST_NAME: usize = 64;

/// Whether the value belongs to a parameter called one of `names`, or whose name
/// has it as a part: `user_redirect_url` counts as `redirect_url`.
pub(super) fn matches_parameter(ctx: &EvalContext<'_>, names: &[&str]) -> bool {
    let key = ctx.key;
    if ctx.target == TargetKind::ArgNames || key.is_empty() || key.len() > LONGEST_NAME {
        return false;
    }
    let key = match key {
        [_, .., b'[', b']'] => key.strip_suffix(b"[]").unwrap_or(key),
        _ => key,
    };
    let is_name = |k: &[u8]| names.iter().any(|n| k.eq_ignore_ascii_case(n.as_bytes()));
    let separates = |c: &u8| matches!(c, b'_' | b'-');
    is_name(key)
        || key.iter().enumerate().any(|(i, c)| {
            let rest = key.get(i + 1..).unwrap_or_default();
            separates(c) && (is_name(rest) || rest.split(separates).next().is_some_and(is_name))
        })
}

/// A URL to another host, in a parameter that says where to go or what to fetch.
///
/// It needs to be told which hosts are the application's own. The Host header
/// does not say: the client writes it.
#[derive(Debug)]
pub(super) enum OffOrigin {
    Navigation,
    Fetch,
}

const NAVIGATION: [&str; 27] = [
    "redirect",
    "redirect_to",
    "redirecturl",
    "redirect_url",
    "redirect_uri",
    "redirection",
    "redirectionurl",
    "redir",
    "return",
    "return_url",
    "returnurl",
    "return_to",
    "returnto",
    "next",
    "next_url",
    "continue",
    "goto",
    "destination",
    "dest",
    "target_url",
    "forward",
    "forwardurl",
    "checkout_url",
    "success_url",
    "cancel_url",
    "login_redirect",
    "logout_redirect",
];

const FETCH: [&str; 20] = [
    "url",
    "uri",
    "link",
    "fetch",
    "load",
    "proxy",
    "feed",
    "endpoint",
    "api_url",
    "source_url",
    "remote",
    "remote_url",
    "webhook",
    "image_url",
    "img_url",
    "avatar_url",
    "media_url",
    "file_url",
    "download_url",
    "import_url",
];

impl Operator for OffOrigin {
    fn name(&self) -> Cow<'_, str> {
        match self {
            Self::Navigation => "off_origin_navigation_url".into(),
            Self::Fetch => "off_origin_fetch_url".into(),
        }
    }

    fn eval(&self, ctx: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        let names = match self {
            Self::Navigation => &NAVIGATION[..],
            Self::Fetch => &FETCH,
        };
        let leads_away = !ctx.origins.is_empty()
            && matches_parameter(ctx, names)
            && host_of(value).is_some_and(|host| !is_ours(host, ctx.origins));
        leads_away.then(|| Span::new(0, value.len()))
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        ["//", r"/\", r"\/", r"\\"]
            .iter()
            .map(|l| Cow::Borrowed(l.as_bytes()))
            .collect()
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH * 2
    }
}

/// The host of an absolute URL, or of one that leaves the scheme out. Browsers
/// read a backslash as a slash.
fn host_of(mut v: &[u8]) -> Option<&[u8]> {
    while let [c, rest @ ..] = v
        && is_space(*c)
    {
        v = rest;
    }
    let scheme = v
        .iter()
        .take_while(|&&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        .count();
    let after_slashes = match v.get(scheme..) {
        Some([b':', b'/' | b'\\', b'/' | b'\\', rest @ ..]) => rest,
        _ => match v {
            [b'/' | b'\\', b'/' | b'\\', rest @ ..] => rest,
            _ => return None,
        },
    };
    let authority = after_slashes
        .split(|c| matches!(c, b'/' | b'\\' | b'?' | b'#'))
        .next()?;
    let host = authority.rsplit(|&c| c == b'@').next()?;
    (!host.is_empty()).then_some(host)
}

fn is_ours(host: &[u8], origins: &[String]) -> bool {
    let end = host.iter().rposition(|c| matches!(c, b':' | b']'));
    let host = match end {
        Some(at) if host.get(at) == Some(&b':') => host.get(..at).unwrap_or(host),
        _ => host,
    };
    origins.iter().any(|ours| {
        let (sub, domain) = host
            .split_at_checked(host.len().saturating_sub(ours.len()))
            .unwrap_or_default();
        domain.eq_ignore_ascii_case(ours.as_bytes()) && matches!(sub, [] | [_, .., b'.'])
    })
}

/// A whole SQL statement in a parameter that is run as one.
#[derive(Debug)]
pub(super) struct SqlSink;

const STATEMENTS: [&str; 13] = [
    "select", "insert", "update", "delete", "drop", "create", "alter", "truncate", "copy", "with",
    "merge", "grant", "exec",
];

impl Operator for SqlSink {
    fn name(&self) -> Cow<'_, str> {
        "sql_sink_statement".into()
    }

    fn eval(&self, ctx: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        const PARAMETERS: [&str; 11] = [
            "sql",
            "sqlquery",
            "sql_query",
            "rawsql",
            "raw_sql",
            "sqlstring",
            "stmt",
            "statement",
            "sqlstatement",
            "sql_statement",
            "querysql",
        ];
        if !matches_parameter(ctx, &PARAMETERS) {
            return None;
        }
        let mut statement = value;
        while let [c, rest @ ..] = statement
            && (is_space(*c) || *c == b'(')
        {
            statement = rest;
        }
        STATEMENTS
            .iter()
            .filter_map(|s| strip_prefix_fold(statement, s.as_bytes()))
            .any(|rest| !rest.first().is_some_and(|&c| is_word(c)))
            .then(|| Span::new(0, value.len()))
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        STATEMENTS
            .iter()
            .map(|s| Cow::Borrowed(s.as_bytes()))
            .collect()
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH
    }
}

/// Addresses, in any spelling `inet_aton` takes.
#[derive(Debug)]
pub(super) struct Addresses {
    written: ContainsAny,
    literals: Vec<String>,
}

pub(super) fn addresses(needles: &[&str]) -> Addresses {
    let literals = needles.iter().map(|&n| n.to_owned());
    Addresses {
        written: contains_any(needles),
        literals: literals
            .chain(needles.iter().flat_map(|n| spellings(n)))
            .collect(),
    }
}

/// What the other spellings of a dotted quad start with.
fn spellings(quad: &str) -> Vec<String> {
    let Ok(address) = quad.parse::<std::net::Ipv4Addr>() else {
        return Vec::new();
    };
    let [first, ..] = address.octets();
    let all = address.to_bits();
    vec![
        format!("{first}."),
        format!("0x{first:x}"),
        format!("0{first:o}."),
        format!("{all}"),
        format!("0x{all:x}"),
        format!("0{all:o}"),
    ]
}

impl Operator for Addresses {
    fn name(&self) -> Cow<'_, str> {
        "address_contains".into()
    }

    fn eval(&self, ctx: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        self.written.eval(ctx, value).or_else(|| {
            let found = ctx.with_scratch(|dotted| {
                Transform::NumericHost.apply(value, dotted)
                    && self.written.eval(ctx, dotted).is_some()
            });
            // Where it is in the rewritten value says nothing about this one.
            found.then(|| Span::new(0, value.len()))
        })
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        self.literals
            .iter()
            .map(|l| Cow::Borrowed(l.as_bytes()))
            .collect()
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH * 3
    }
}

/// An object stream of .NET's BinaryFormatter.
#[derive(Debug)]
pub(super) struct DotnetStream;

impl Operator for DotnetStream {
    fn name(&self) -> Cow<'_, str> {
        "dotnet_serialized_stream".into()
    }

    fn eval(&self, _: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        is_dotnet_stream(value).then(|| Span::new(0, value.len().min(32)))
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        vec![Cow::Borrowed(b"\x00\x01\x00\x00\x00\xff\xff\xff\xff")]
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH
    }
}

/// A document that names the PHP class to build, under a key made for that.
#[derive(Debug)]
pub(super) struct TypeMarker;

/// The last part of a key such as `items[0].__class`.
fn last_segment(key: &[u8]) -> &[u8] {
    if key.len() > LONGEST_NAME {
        return &[];
    }
    key.rsplit(|c| matches!(c, b'.' | b'[' | b']'))
        .next()
        .unwrap_or(key)
}

fn is_one_of(key: &[u8], names: &[&str]) -> bool {
    names.iter().any(|n| key.eq_ignore_ascii_case(n.as_bytes()))
}

impl Operator for TypeMarker {
    fn name(&self) -> Cow<'_, str> {
        "type_marker".into()
    }

    fn eval(&self, ctx: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        const KEYS: [&str; 9] = [
            "__class",
            "@class",
            "javaclass",
            "py/object",
            "rb/object",
            "__type",
            "class",
            "@type",
            "$type",
        ];
        let is_marker = ctx.target != TargetKind::ArgNames
            && is_one_of(last_segment(ctx.key), &KEYS)
            && class_name(value).is_some_and(|n| n.contains(&b'\\') && !n.contains(&b':'));
        is_marker.then(|| Span::new(0, value.len()))
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        vec![Cow::Borrowed(b"\\")]
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH * 2
    }
}

/// The same for jsonpickle and Ruby's Oj. Their class names have dots, as host
/// names do, so the value cannot start the search and the key does.
#[derive(Debug)]
pub(super) struct TypeMarkerDotted;

const DOTTED_KEYS: [&str; 2] = ["py/object", "rb/object"];

impl Operator for TypeMarkerDotted {
    fn name(&self) -> Cow<'_, str> {
        "type_marker_dotted".into()
    }

    fn eval(&self, ctx: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        let leaf = last_segment(value);
        if !is_one_of(leaf, &DOTTED_KEYS) {
            return None;
        }
        let same_leaf = |(key, _): &(&[u8], &[u8])| last_segment(key).eq_ignore_ascii_case(leaf);
        let class = ctx
            .sibling(value)
            .or_else(|| ctx.siblings().find(same_leaf).map(|(_, class)| class))?;
        class_name(class).map(|_| Span::new(0, value.len()))
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        DOTTED_KEYS
            .iter()
            .map(|k| Cow::Borrowed(k.as_bytes()))
            .collect()
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH * 2
    }
}

/// The class `v` names, without the assembly .NET adds after a comma, if it is a
/// name of at least two parts separated by '.', '\' or '::'.
fn class_name(v: &[u8]) -> Option<&[u8]> {
    const LONGEST: usize = 256;
    if v.len() > LONGEST {
        return None;
    }
    let name = v.split(|&c| c == b',').next()?;
    let mut rest = name;
    let mut parts = 0;
    loop {
        let end = rest
            .iter()
            .position(|c| matches!(c, b'.' | b'\\' | b':'))
            .unwrap_or(rest.len());
        let (part, after) = rest.split_at_checked(end)?;
        let (first, others) = part.split_first()?;
        let is_identifier = (first.is_ascii_alphabetic() || *first == b'_')
            && others
                .iter()
                .all(|&c| is_word(c) || matches!(c, b'$' | b'-'));
        if !is_identifier {
            return None;
        }
        parts += 1;
        rest = match after {
            [] => return (parts >= 2).then_some(name),
            [b':', b':', rest @ ..] => rest,
            [b':', ..] => return None,
            [_, rest @ ..] => rest,
        };
    }
}
