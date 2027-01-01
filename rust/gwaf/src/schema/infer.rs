// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Learns what an API accepts from the requests it gets.
//!
//! What comes out is a draft for a person to read: it knows only what was sent
//! while it watched. Nothing that was sent is kept, only what all the values of a
//! parameter have in common, so a draft cannot give away a password.
//!
//! ```
//! use gwaf::schema::infer::{Learner, Limits};
//!
//! let mut learner = Learner::new(Limits { min_samples: 2, ..Limits::default() });
//! for id in ["17", "18"] {
//!     learner.observe("GET", &format!("/orders/{id}"), [("page", id)]);
//! }
//! let draft = learner.draft();
//! assert_eq!(draft[0].path, "/orders/{id}");
//! assert_eq!(draft[0].query[0].kind, gwaf::schema::Kind::Integer);
//! ```

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt::Write as _;

use super::{Field, Format, Kind, Operation};

/// How much is learned. Every limit is needed, since the requests it learns from
/// can be made by anyone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// How many routes are kept.
    pub max_operations: usize,
    /// How many parameters of a route are kept.
    pub max_fields: usize,
    /// How long a path or the name of a parameter may be.
    pub max_name_length: usize,
    /// How often a route or a parameter must be seen to be in the draft.
    pub min_samples: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_operations: 256,
            max_fields: 32,
            max_name_length: 128,
            min_samples: 20,
        }
    }
}

/// How much was learned from and how much was not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    /// Requests that were learned from.
    pub observed: u64,
    /// Requests that were not, for their path or method or because there were
    /// too many routes.
    pub dropped_operations: u64,
    /// Parameters that were not, for their name or because there were too many.
    pub dropped_fields: u64,
}

/// Learns from requests. To share one between threads put it in a `Mutex`.
#[derive(Debug)]
pub struct Learner {
    limits: Limits,
    /// By path and then method, which is the order of a draft.
    routes: BTreeMap<(String, String), Route>,
    stats: Stats,
}

#[derive(Debug, Default)]
struct Route {
    seen: u64,
    fields: BTreeMap<String, Shape>,
}

/// What the values of a parameter have in common.
#[derive(Debug)]
struct Shape {
    seen: u64,
    longest: usize,
    /// For each of [`KINDS`] whether every value so far was one.
    fits: [bool; KINDS.len()],
}

/// What values are tried as, the narrowest first.
const KINDS: [Kind; 6] = [
    Kind::Integer,
    Kind::Number,
    Kind::Boolean,
    Kind::String(Format::Uuid),
    Kind::String(Format::DateTime),
    Kind::String(Format::Date),
];

const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

impl Learner {
    /// A learner that has seen nothing.
    #[must_use]
    pub const fn new(limits: Limits) -> Self {
        Self {
            limits,
            routes: BTreeMap::new(),
            stats: Stats {
                observed: 0,
                dropped_operations: 0,
                dropped_fields: 0,
            },
        }
    }

    /// Learns from a request: its path without the query, and the names and
    /// values of its parameters as the application reads them.
    pub fn observe<'a>(
        &mut self,
        method: &str,
        path: &str,
        query: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) {
        let method = METHODS.iter().find(|m| m.eq_ignore_ascii_case(method));
        let path = template(path).filter(|p| p.len() <= self.limits.max_name_length);
        let (Some(method), Some(path)) = (method, path) else {
            self.stats.dropped_operations += 1;
            return;
        };
        let has_room = self.routes.len() < self.limits.max_operations;
        let route = match self.routes.entry((path, (*method).into())) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) if has_room => e.insert(Route::default()),
            Entry::Vacant(_) => {
                self.stats.dropped_operations += 1;
                return;
            }
        };
        route.seen += 1;
        self.stats.observed += 1;
        for (name, value) in query {
            if !route.observe(name, value, &self.limits) {
                self.stats.dropped_fields += 1;
            }
        }
    }

    /// How much was learned from so far.
    #[must_use]
    pub const fn stats(&self) -> Stats {
        self.stats
    }

    /// What was learned. Nothing in it is required and no route is strict,
    /// because not having seen something does not mean that it is wrong.
    #[must_use]
    pub fn draft(&self) -> Vec<Operation> {
        let min = self.limits.min_samples;
        let routes = self.routes.iter().filter(|(_, route)| route.seen >= min);
        routes
            .map(|((path, method), route)| Operation {
                method: method.clone(),
                path: path.clone(),
                query: route
                    .fields
                    .iter()
                    .filter(|(_, shape)| shape.seen >= min)
                    .map(|(name, shape)| shape.field(name))
                    .collect(),
                ..Operation::default()
            })
            .collect()
    }
}

impl Route {
    /// Returns false when the parameter is not kept.
    fn observe(&mut self, name: &str, value: &str, limits: &Limits) -> bool {
        if !self.fields.contains_key(name) {
            let is_usable =
                !name.is_empty() && name.len() <= limits.max_name_length && is_printable(name);
            if !is_usable || self.fields.len() >= limits.max_fields {
                return false;
            }
            let new = Shape {
                seen: 0,
                longest: 0,
                fits: [true; KINDS.len()],
            };
            self.fields.insert(name.into(), new);
        }
        if let Some(shape) = self.fields.get_mut(name) {
            shape.seen += 1;
            shape.longest = shape.longest.max(value.len());
            for (fits, kind) in shape.fits.iter_mut().zip(KINDS) {
                *fits = *fits && is(kind, value);
            }
        }
        true
    }
}

impl Shape {
    fn field(&self, name: &str) -> Field {
        let fitting = self.fits.iter().zip(KINDS).find(|(fits, _)| **fits);
        let kind = fitting.map_or(Kind::String(Format::Any), |(_, kind)| kind);
        let mut field = Field::new(name, kind);
        if matches!(field.kind, Kind::String(_)) {
            // At least twice the longest, for the values not seen yet.
            field.max_length = (2 * self.longest).next_power_of_two().max(64);
        }
        field
    }
}

fn is(kind: Kind, value: &str) -> bool {
    Field::new("", kind).check(value.as_bytes()).is_none()
}

/// Turns a path into that of its route: `/orders/17` into `/orders/{id}`.
///
/// Returns nothing for a path that cannot be one, such as with more than 16
/// segments or with characters that have to be encoded.
#[must_use]
pub fn template(path: &str) -> Option<String> {
    let rest = path.strip_prefix('/').filter(|p| is_printable(p))?;
    if rest.split('/').count() > 16 {
        return None;
    }
    let mut out = String::with_capacity(path.len());
    let mut ids = 0;
    for segment in rest.split('/') {
        out.push('/');
        if !is_identifier(segment) {
            out.push_str(segment);
            continue;
        }
        ids += 1;
        out.push_str("{id");
        if ids > 1 {
            let _ = write!(out, "{ids}");
        }
        out.push('}');
    }
    Some(out)
}

/// Whether a segment looks like it names one thing of many. Hexadecimal digits
/// count from 16 on, since `cafe` and `added` are words.
fn is_identifier(segment: &str) -> bool {
    is(Kind::Integer, segment)
        || is(Kind::String(Format::Uuid), segment)
        || segment.len() >= 16 && is(Kind::String(Format::Hex), segment)
}

fn is_printable(s: &str) -> bool {
    s.bytes().all(|c| c.is_ascii_graphic())
}

/// Writes routes as an `OpenAPI` document, in JSON.
#[must_use]
pub fn to_openapi(title: &str, operations: &[Operation]) -> String {
    let mut paths: BTreeMap<&str, BTreeMap<String, &Operation>> = BTreeMap::new();
    for op in operations {
        let methods = paths.entry(&op.path).or_default();
        methods.insert(op.method.to_ascii_lowercase(), op);
    }
    let mut out = Json::default();
    out.object(|out| {
        out.text("openapi", "3.0.3");
        out.key("info").object(|out| {
            out.text("title", title);
            out.text("version", "draft");
        });
        out.key("paths").object(|out| {
            for (path, methods) in paths {
                out.key(path).object(|out| {
                    for (method, op) in methods {
                        out.key(&method).object(|out| write_operation(out, op));
                    }
                });
            }
        });
    });
    out.text.push('\n');
    out.text
}

fn write_operation(out: &mut Json, op: &Operation) {
    let named = |s: &str| {
        let name = s.strip_prefix('{')?.strip_suffix('}')?;
        (!name.is_empty()).then(|| name.to_owned())
    };
    let in_path: Vec<String> = op.path.split('/').filter_map(named).collect();
    if !in_path.is_empty() || !op.query.is_empty() {
        out.key("parameters").array(|out| {
            for name in &in_path {
                out.item().object(|out| {
                    out.text("name", name);
                    out.text("in", "path");
                    out.key("required").text.push_str("true");
                    out.key("schema").object(|out| out.text("type", "string"));
                });
            }
            for field in &op.query {
                out.item().object(|out| {
                    out.text("name", &field.name);
                    out.text("in", "query");
                    out.key("schema").object(|out| write_schema(out, field));
                });
            }
        });
    }
    out.key("responses").object(|out| {
        out.key("default")
            .object(|out| out.text("description", "Not described by this draft."));
    });
}

fn write_schema(out: &mut Json, field: &Field) {
    let (name, format) = match &field.kind {
        Kind::Unknown => ("", Format::Any),
        Kind::Integer => ("integer", Format::Any),
        Kind::Number => ("number", Format::Any),
        Kind::Boolean => ("boolean", Format::Any),
        Kind::Array => ("array", Format::Any),
        Kind::Object => ("object", Format::Any),
        Kind::Enum(_) => ("string", Format::Any),
        Kind::String(format) => ("string", *format),
    };
    if !name.is_empty() {
        out.text("type", name);
    }
    if let Some(format) = format.name() {
        out.text("format", format);
    }
    if let Kind::Enum(values) = &field.kind {
        out.key("enum").array(|out| {
            for value in values {
                out.item().string(value);
            }
        });
    }
    if field.max_length > 0 {
        let _ = write!(out.key("maxLength").text, "{}", field.max_length);
    }
}

/// Writes JSON, two spaces for each level.
#[derive(Default)]
struct Json {
    text: String,
    depth: usize,
    /// Whether the object or list being written has something in it.
    has_items: bool,
}

impl Json {
    /// Starts the next item of a list, or an entry.
    fn item(&mut self) -> &mut Self {
        if self.has_items {
            self.text.push(',');
        }
        self.has_items = true;
        self.line();
        self
    }

    fn key(&mut self, key: &str) -> &mut Self {
        self.item().string(key);
        self.text.push_str(": ");
        self
    }

    fn text(&mut self, key: &str, value: &str) {
        self.key(key).string(value);
    }

    fn object(&mut self, fill: impl FnOnce(&mut Self)) {
        self.within(['{', '}'], fill);
    }

    fn array(&mut self, fill: impl FnOnce(&mut Self)) {
        self.within(['[', ']'], fill);
    }

    fn within(&mut self, [open, close]: [char; 2], fill: impl FnOnce(&mut Self)) {
        self.text.push(open);
        self.depth += 1;
        self.has_items = false;
        fill(self);
        self.depth -= 1;
        if self.has_items {
            self.line();
        }
        self.has_items = true;
        self.text.push(close);
    }

    fn line(&mut self) {
        self.text.push('\n');
        self.text.extend(std::iter::repeat_n("  ", self.depth));
    }

    /// Markup is escaped as well, since a page may show the document.
    fn string(&mut self, s: &str) {
        self.text.push('"');
        for c in s.chars() {
            match c {
                '"' | '\\' => self.text.extend(['\\', c]),
                '\0'..='\x1f' | '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                    let _ = write!(self.text, "\\u{:04x}", u32::from(c));
                }
                _ => self.text.push(c),
            }
        }
        self.text.push('"');
    }
}
