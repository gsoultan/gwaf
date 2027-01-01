// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! What an API accepts, for refusing what it does not.
//!
//! A value that had to be an integer and is one cannot hold an attack, so a
//! schema also saves the work of looking for one.

pub mod grpc;
pub mod infer;

use std::collections::HashMap;
use std::fmt;

/// What a field holds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Kind {
    /// Anything. Nothing is checked.
    #[default]
    Unknown,
    /// Text in this format.
    String(Format),
    /// A whole number.
    Integer,
    /// A number.
    Number,
    /// `true`, `false`, `1` or `0`.
    Boolean,
    /// One of these values.
    Enum(Vec<String>),
    /// A list. Its items are fields of their own.
    Array,
    /// An object. Its members are fields of their own.
    Object,
}

/// How text is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Format {
    /// Any way at all.
    #[default]
    Any,
    /// A UUID with its hyphens.
    Uuid,
    /// An RFC 3339 date and time.
    DateTime,
    /// A date, as `2026-10-05`.
    Date,
    /// An email address.
    Email,
    /// Hexadecimal digits.
    Hex,
    /// Base64 in either alphabet.
    Base64,
    /// An IPv4 address.
    Ipv4,
}

impl Format {
    /// The format an `OpenAPI` document calls `name`.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "" | "none" => Self::Any,
            "uuid" | "guid" => Self::Uuid,
            "date-time" | "datetime" => Self::DateTime,
            "date" => Self::Date,
            "email" | "idn-email" => Self::Email,
            "hex" | "hexadecimal" => Self::Hex,
            "base64" | "byte" => Self::Base64,
            "ipv4" => Self::Ipv4,
            _ => return None,
        })
    }

    /// What an `OpenAPI` document calls it, if it is anything in particular.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::Any => return None,
            Self::Uuid => "uuid",
            Self::DateTime => "date-time",
            Self::Date => "date",
            Self::Email => "email",
            Self::Hex => "hex",
            Self::Base64 => "base64",
            Self::Ipv4 => "ipv4",
        })
    }

    fn matches(self, v: &[u8]) -> bool {
        match self {
            Self::Any => true,
            Self::Uuid => is_uuid(v),
            Self::DateTime => is_date_time(v),
            Self::Date => is_date(v),
            Self::Email => is_email(v),
            Self::Hex => !v.is_empty() && v.iter().all(u8::is_ascii_hexdigit),
            Self::Base64 => is_base64(v),
            Self::Ipv4 => is_ipv4(v),
        }
    }
}

/// One field of a request.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Field {
    /// Its name, which for a nested field is its whole path. An empty name
    /// stands for every field that is not named.
    pub name: String,
    /// What it holds.
    pub kind: Kind,
    /// Whether a request without it is refused. Only for fields of a body, and
    /// not for one that may hold other fields: those arrive as the fields inside
    /// them, and an empty one looks like a missing one.
    pub required: bool,
    /// Whether `null` is accepted, whatever else the field holds.
    pub nullable: bool,
    /// The most characters it may have, or zero for any number.
    pub max_length: usize,
    /// The least a number may be.
    pub min: Option<f64>,
    /// The most a number may be.
    pub max: Option<f64>,
}

impl Field {
    /// A field that may be left out.
    pub fn new(name: impl Into<String>, kind: Kind) -> Self {
        Self {
            name: name.into(),
            kind,
            ..Self::default()
        }
    }

    /// Whether a value that is valid for this field cannot spell an attack, so
    /// that no rule has to look at it.
    #[must_use]
    pub const fn is_inert(&self) -> bool {
        match &self.kind {
            Kind::Integer | Kind::Number | Kind::Boolean => true,
            // The values are the API's own.
            Kind::Enum(values) => !values.is_empty(),
            // An email or base64 value is free enough to carry something.
            Kind::String(f) => matches!(
                f,
                Format::Uuid | Format::DateTime | Format::Date | Format::Hex | Format::Ipv4
            ),
            Kind::Unknown | Kind::Array | Kind::Object => false,
        }
    }

    /// How `value` breaks this field's rules, if it does.
    #[must_use]
    pub fn check(&self, value: &[u8]) -> Option<Violation> {
        if self.nullable && value == b"null" {
            return None;
        }
        // Counting is left for values long enough in bytes to need it.
        if self.max_length > 0
            && value.len() > self.max_length
            && characters(value) > self.max_length
        {
            return Some(Violation::Length);
        }
        let (valid, otherwise) = match &self.kind {
            Kind::Integer => (is_integer(value), Violation::Type),
            Kind::Number => (is_number(value), Violation::Type),
            Kind::Boolean => (
                ["true", "false", "TRUE", "FALSE", "True", "False", "1", "0"]
                    .iter()
                    .any(|b| b.as_bytes() == value),
                Violation::Type,
            ),
            Kind::Enum(values) => (
                values.iter().any(|v| v.as_bytes() == value),
                Violation::Enum,
            ),
            Kind::String(format) => (format.matches(value), Violation::Format),
            Kind::Unknown | Kind::Array | Kind::Object => return None,
        };
        if !valid {
            return Some(otherwise);
        }
        let numeric = matches!(self.kind, Kind::Integer | Kind::Number);
        (numeric && !self.in_range(value)).then_some(Violation::Range)
    }

    /// Whether a request can be refused for leaving this field out.
    pub(crate) const fn is_due(&self) -> bool {
        self.required && !self.may_hold_fields()
    }

    const fn may_hold_fields(&self) -> bool {
        matches!(self.kind, Kind::Unknown | Kind::Array | Kind::Object)
    }

    fn in_range(&self, value: &[u8]) -> bool {
        if self.min.is_none() && self.max.is_none() {
            return true;
        }
        plain_number(value)
            .is_some_and(|n| self.min.is_none_or(|min| n >= min) && self.max.is_none_or(|m| n <= m))
    }
}

/// How a request falls outside a schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Violation {
    /// It is not of the field's type.
    Type,
    /// It is not one of the values allowed.
    Enum,
    /// It is not written in the field's format.
    Format,
    /// It is too long.
    Length,
    /// The schema has no such field, or no such route.
    Undeclared,
    /// A required field is missing.
    Missing,
    /// The number is too small or too large.
    Range,
    /// There is a body where there should be none.
    Body,
}

impl Violation {
    /// The name used in reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Type => "type_mismatch",
            Self::Enum => "not_in_enum",
            Self::Format => "format_mismatch",
            Self::Length => "too_long",
            Self::Undeclared => "undeclared_parameter",
            Self::Missing => "missing_required_parameter",
            Self::Range => "out_of_range",
            Self::Body => "unexpected_body",
        }
    }
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// One route and what it accepts.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Operation {
    /// The method, or empty for all of them.
    pub method: String,
    /// The path. `{name}` stands for one segment and `*` for all that follow.
    pub path: String,
    /// The query parameters.
    pub query: Vec<Field>,
    /// The fields of the body.
    pub body: Vec<Field>,
    /// Whether a field that is not listed is refused.
    pub strict: bool,
    /// Whether a body is refused.
    pub no_body: bool,
    /// Whether the body may be left out even if it has required fields.
    pub optional_body: bool,
}

impl Operation {
    fn matches(&self, method: &[u8], path: &[u8]) -> bool {
        if !self.method.is_empty() && self.method.as_bytes() != method {
            return false;
        }
        let mut template = self.path.as_bytes();
        let mut path = path;
        while !template.is_empty() && !path.is_empty() {
            let (want, template_rest) = segment(template);
            let (got, path_rest) = segment(path);
            match want {
                b"*" => return true,
                [b'{', .., b'}'] if got.is_empty() => return false,
                [b'{', .., b'}'] => {}
                _ if want != got => return false,
                _ => {}
            }
            (template, path) = (template_rest, path_rest);
        }
        template == path
    }
}

/// Splits off a path's first segment.
fn segment(path: &[u8]) -> (&[u8], &[u8]) {
    let path = path.strip_prefix(b"/").unwrap_or(path);
    path.split_at(path.iter().position(|&c| c == b'/').unwrap_or(path.len()))
}

/// The place in `fields` of the one called `name`, or of the one that stands for
/// all others.
pub(crate) fn find(fields: &[Field], name: &[u8]) -> Option<usize> {
    fields
        .iter()
        .position(|f| f.name.as_bytes() == name)
        .or_else(|| fields.iter().rposition(|f| f.name.is_empty()))
}

/// Whether `name` is a value inside a field whose contents the schema does not
/// describe: `address.city` where `address` is an object and nothing is listed
/// under it.
pub(crate) fn is_within(fields: &[Field], name: &[u8]) -> bool {
    let holder = fields
        .iter()
        .filter(|f| contains(&f.name, name))
        .max_by_key(|f| f.name.len());
    holder.is_some_and(|h| {
        h.may_hold_fields() && !fields.iter().any(|f| contains(&h.name, f.name.as_bytes()))
    })
}

/// Whether `inner` is the path of a value inside `outer`.
fn contains(outer: &str, inner: &[u8]) -> bool {
    !outer.is_empty()
        && inner
            .strip_prefix(outer.as_bytes())
            .is_some_and(|rest| matches!(rest, [b'.' | b'[', ..]))
}

/// The routes of an API.
#[derive(Debug, Clone, Default)]
pub struct Schema {
    operations: Vec<Operation>,
    closed: bool,
    /// The routes without templates: by path, and then the few methods of each.
    literal: HashMap<Box<[u8]>, Vec<u32>>,
    templated: Vec<u32>,
}

/// Why a schema cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SchemaError {
    /// An operation, counted from zero, has no path.
    NoPath(usize),
    /// An enum has no values, so nothing could be valid.
    EmptyEnum {
        /// The path of the operation.
        path: String,
        /// The field.
        field: String,
    },
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPath(i) => write!(f, "operation {i} has no path"),
            Self::EmptyEnum { path, field } => {
                write!(f, "{path}: field {field:?} is an enum with no values")
            }
        }
    }
}

impl std::error::Error for SchemaError {}

impl Schema {
    /// A schema of these routes. A request for any other is not checked, unless
    /// the schema is [closed](Self::closed).
    pub fn new(operations: Vec<Operation>) -> Result<Self, SchemaError> {
        let mut schema = Self {
            operations,
            ..Self::default()
        };
        for (i, op) in schema.operations.iter().enumerate() {
            if op.path.is_empty() {
                return Err(SchemaError::NoPath(i));
            }
            let empty = |f: &&Field| matches!(&f.kind, Kind::Enum(values) if values.is_empty());
            if let Some(field) = op.query.iter().chain(&op.body).find(empty) {
                return Err(SchemaError::EmptyEnum {
                    path: op.path.clone(),
                    field: field.name.clone(),
                });
            }
            if op.path.contains(['{', '*']) {
                schema.templated.push(i as u32);
            } else {
                let routes = schema.literal.entry(op.path.as_bytes().into());
                routes.or_default().push(i as u32);
            }
        }
        Ok(schema)
    }

    /// Says that these are all the routes there are, so that a request for
    /// another is refused.
    #[must_use]
    pub const fn closed(mut self) -> Self {
        self.closed = true;
        self
    }

    /// Whether requests for other routes are refused.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// The routes.
    #[must_use]
    pub fn operations(&self) -> &[Operation] {
        &self.operations
    }

    pub(crate) fn lookup(&self, method: &[u8], path: &[u8]) -> Option<u32> {
        let operation = |i: u32| self.operations.get(i as usize);
        let routes = self.literal.get(path).map_or(&[][..], |r| r);
        let literal = |method: &[u8]| {
            // Of two for the same route the later one counts.
            let of = |&&i: &&u32| operation(i).is_some_and(|op| op.method.as_bytes() == method);
            routes.iter().rev().find(of).copied()
        };
        literal(method).or_else(|| literal(b"")).or_else(|| {
            self.templated
                .iter()
                .copied()
                .find(|&i| operation(i).is_some_and(|op| op.matches(method, path)))
        })
    }

    pub(crate) fn operation(&self, i: u32) -> Option<&Operation> {
        self.operations.get(i as usize)
    }
}

/// What the description of an API says.
#[derive(Debug, Clone, PartialEq, Default)]
#[non_exhaustive]
pub struct Api {
    /// The routes, for changing or combining before they become a [`Schema`].
    pub operations: Vec<Operation>,
    /// How many parameters and fields have something to check.
    pub fields: usize,
    /// How many of those cannot hold an attack once they are valid, so that no
    /// rule has to look at them.
    pub inert: usize,
    /// What could not be used, and why.
    pub skipped: Vec<String>,
}

impl Api {
    /// The schema of these routes.
    pub fn schema(self) -> Result<Schema, SchemaError> {
        Schema::new(self.operations)
    }
}

impl fmt::Display for Api {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} operations, {} fields ({} provably inert)",
            self.operations.len(),
            self.fields,
            self.inert
        )?;
        if !self.skipped.is_empty() {
            f.write_str("\nnot usable as a constraint:")?;
        }
        self.skipped
            .iter()
            .try_for_each(|reason| write!(f, "\n  {reason}"))
    }
}

/// How many characters `v` has, a byte that is not UTF-8 counting as one.
fn characters(v: &[u8]) -> usize {
    v.utf8_chunks()
        .map(|c| c.valid().chars().count() + c.invalid().len())
        .sum()
}

fn is_digits(v: &[u8]) -> bool {
    !v.is_empty() && v.iter().all(u8::is_ascii_digit)
}

fn without_sign(v: &[u8]) -> &[u8] {
    match v {
        [b'+' | b'-', rest @ ..] => rest,
        _ => v,
    }
}

fn is_integer(v: &[u8]) -> bool {
    is_digits(without_sign(v))
}

fn is_number(v: &[u8]) -> bool {
    let v = without_sign(v);
    let (mantissa, exponent) = match v.iter().position(|c| matches!(c, b'e' | b'E')) {
        Some(i) => (v.get(..i), v.get(i + 1..)),
        None => (Some(v), None),
    };
    let mut dots = 0;
    let mut digits = 0;
    let plain = mantissa.unwrap_or_default().iter().all(|c| {
        dots += usize::from(*c == b'.');
        digits += usize::from(c.is_ascii_digit());
        matches!(c, b'.' | b'0'..=b'9')
    });
    plain && dots <= 1 && digits > 0 && exponent.is_none_or(|e| is_digits(without_sign(e)))
}

/// Reads a number for comparing with a limit. One in a form that could be read
/// differently elsewhere, or with more digits than a float holds, is not read,
/// and a field with a limit refuses it.
fn plain_number(v: &[u8]) -> Option<f64> {
    let digits = v.iter().filter(|c| c.is_ascii_digit()).count();
    if digits > 17 || v.iter().any(|c| matches!(c, b'e' | b'E')) {
        return None;
    }
    std::str::from_utf8(v).ok()?.parse().ok()
}

fn is_uuid(v: &[u8]) -> bool {
    v.len() == 36
        && v.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn is_date(v: &[u8]) -> bool {
    is_shaped(v, b"0000-00-00")
}

/// Whether `v` has digits where `shape` does and is the same elsewhere.
fn is_shaped(v: &[u8], shape: &[u8]) -> bool {
    v.len() == shape.len()
        && v.iter().zip(shape).all(|(c, s)| match s {
            b'0' => c.is_ascii_digit(),
            _ => c == s,
        })
}

/// RFC 3339 also allows a space between date and time. That is left out, since a
/// value with a space in it can be read as two things.
fn is_date_time(v: &[u8]) -> bool {
    let Some((head, rest)) = v.split_first_chunk::<19>() else {
        return false;
    };
    let (date, time) = head.split_at(10);
    let [b'T' | b't', time @ ..] = time else {
        return false;
    };
    let zone = match rest {
        [b'.', fraction @ ..] => {
            let digits = fraction.iter().take_while(|c| c.is_ascii_digit()).count();
            if digits == 0 {
                return false;
            }
            fraction.get(digits..).unwrap_or_default()
        }
        _ => rest,
    };
    is_date(date)
        && is_shaped(time, b"00:00:00")
        && match zone {
            b"Z" | b"z" => true,
            [b'+' | b'-', offset @ ..] => is_shaped(offset, b"00:00"),
            _ => false,
        }
}

fn is_email(v: &[u8]) -> bool {
    let mut parts = v.split(|&c| c == b'@');
    let (Some(user), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let plain = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b'+');
    v.len() <= 254
        && !user.is_empty()
        && domain.len() >= 3
        && domain
            .iter()
            .position(|&c| c == b'.')
            .is_some_and(|i| i > 0)
        && user.iter().chain(domain).all(plain)
}

fn is_base64(v: &[u8]) -> bool {
    let body = match v {
        [b @ .., b'=', b'='] | [b @ .., b'='] => b,
        _ => v,
    };
    !v.is_empty()
        && body
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"+/-_".contains(c))
}

fn is_ipv4(v: &[u8]) -> bool {
    let mut parts = 0;
    v.split(|&c| c == b'.').all(|part| {
        parts += 1;
        part.len() <= 3
            && is_digits(part)
            && part.iter().fold(0, |n, c| n * 10 + u32::from(c - b'0')) <= 255
    }) && parts == 4
}
