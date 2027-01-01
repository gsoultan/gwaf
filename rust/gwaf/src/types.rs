// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The vocabulary rules are written in.

use std::borrow::Cow;
use std::fmt;

/// When a rule runs. Each phase sees everything the earlier ones did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Phase {
    /// The request line and headers are known.
    RequestHeaders = 1,
    /// The request body is known.
    RequestBody,
    /// The response status and headers are known.
    ResponseHeaders,
    /// The response body is known.
    ResponseBody,
    /// The exchange is over.
    Logging,
}

impl Phase {
    /// Every phase in order.
    pub const ALL: [Self; 5] = [
        Self::RequestHeaders,
        Self::RequestBody,
        Self::ResponseHeaders,
        Self::ResponseBody,
        Self::Logging,
    ];

    pub(crate) const fn index(self) -> usize {
        self as usize - 1
    }

    /// The name used in reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RequestHeaders => "request_headers",
            Self::RequestBody => "request_body",
            Self::ResponseHeaders => "response_headers",
            Self::ResponseBody => "response_body",
            Self::Logging => "logging",
        }
    }
}

/// How bad a match is. It sets what a scoring rule adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Severity {
    /// Worth recording.
    #[default]
    Notice,
    /// Suspicious.
    Warning,
    /// An attack that may not succeed.
    Error,
    /// An attack that would.
    Critical,
}

impl Severity {
    /// The name used in reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Notice => "notice",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }

    /// What a match adds to the anomaly score.
    #[must_use]
    pub const fn score(self) -> i32 {
        match self {
            Self::Notice => 2,
            Self::Warning => 3,
            Self::Error => 4,
            Self::Critical => 5,
        }
    }
}

/// How sure a match is to be an attack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Confidence {
    /// A hint. Useful beside others.
    #[default]
    Heuristic,
    /// Up to 5% of matches on benign traffic.
    Low,
    /// Up to 1%.
    Medium,
    /// Up to 0.1%.
    High,
    /// Up to 0.01%.
    Certain,
}

impl Confidence {
    /// Every level, lowest first.
    pub const ALL: [Self; 5] = [
        Self::Heuristic,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Certain,
    ];

    /// The name used in reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Heuristic => "heuristic",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Certain => "certain",
        }
    }

    /// The most benign requests a rule at this level may match.
    #[must_use]
    pub const fn max_false_positive_rate(self) -> f64 {
        match self {
            Self::Heuristic => 1.0,
            Self::Low => 0.05,
            Self::Medium => 0.01,
            Self::High => 0.001,
            Self::Certain => 0.0001,
        }
    }

    /// The level that corresponds to a Core Rule Set paranoia level.
    #[must_use]
    pub const fn from_paranoia_level(level: i32) -> Self {
        match level {
            ..=1 => Self::High,
            2 => Self::Medium,
            3 => Self::Low,
            4.. => Self::Heuristic,
        }
    }
}

/// Identifies a rule. Zero is not a valid ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct RuleId(pub u32);

impl RuleId {
    /// The first ID an embedder may use for its own rules.
    pub const USER_MIN: Self = Self(1_000_000);

    /// Who the ID belongs to.
    #[must_use]
    pub const fn namespace(self) -> Namespace {
        match self.0 {
            0 => Namespace::Invalid,
            1..=99_999 => Namespace::Core,
            100_000..=899_999 => Namespace::Bundle,
            900_000..=999_999 => Namespace::Crs,
            1_000_000.. => Namespace::User,
        }
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The ranges rule IDs are divided into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Namespace {
    /// Not an ID.
    Invalid,
    /// gwaf's own rules.
    Core,
    /// Optional rule bundles.
    Bundle,
    /// Converted Core Rule Set rules.
    Crs,
    /// The embedder's rules.
    User,
}

impl Namespace {
    /// The name used in reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Core => "core",
            Self::Bundle => "bundle",
            Self::Crs => "crs",
            Self::User => "user",
        }
    }
}

/// Where something lies in a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Span {
    /// The first byte.
    pub off: u32,
    /// How many bytes.
    pub len: u32,
}

impl Span {
    /// Builds a span. Offsets past 4 GiB cannot occur: every buffer is bounded
    /// far below that.
    #[must_use]
    pub const fn new(off: usize, len: usize) -> Self {
        Self {
            off: off as u32,
            len: len as u32,
        }
    }

    /// The bytes this span covers, or none when it does not fit in `buf`.
    #[must_use]
    pub fn of(self, buf: &[u8]) -> &[u8] {
        let off = self.off as usize;
        buf.get(off..off + self.len as usize).unwrap_or_default()
    }

    /// The offset just past the last byte.
    #[must_use]
    pub const fn end(self) -> usize {
        self.off as usize + self.len as usize
    }
}

/// A part of the exchange that rules can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TargetKind {
    /// The request method.
    RequestMethod = 1,
    /// The request target as sent, with its query.
    RequestUri,
    /// The request target without its query.
    RequestPath,
    /// The protocol version.
    RequestProtocol,
    /// Method, target and protocol together.
    RequestLine,
    /// Request header values, by name.
    RequestHeaders,
    /// Request header names.
    RequestHeaderNames,
    /// Every query and body argument, by name.
    Args,
    /// The names of every argument.
    ArgNames,
    /// Query arguments only.
    ArgsGet,
    /// Body arguments only.
    ArgsPost,
    /// A body that has no structure to split it by.
    RequestBody,
    /// Cookie values, by name.
    RequestCookies,
    /// Cookie names.
    RequestCookieNames,
    /// The client's address.
    RemoteAddr,
    /// The response status.
    ResponseStatus,
    /// Response header values, by name.
    ResponseHeaders,
    /// Response header names.
    ResponseHeaderNames,
    /// The response body.
    ResponseBody,
    /// Every argument value run together, for attacks split between them.
    ArgsJoined,
    /// A value the embedder supplies.
    Resolved,
    /// The names of uploaded files.
    FileNames,
}

impl TargetKind {
    /// Every kind, in numeric order.
    pub const ALL: [Self; 22] = [
        Self::RequestMethod,
        Self::RequestUri,
        Self::RequestPath,
        Self::RequestProtocol,
        Self::RequestLine,
        Self::RequestHeaders,
        Self::RequestHeaderNames,
        Self::Args,
        Self::ArgNames,
        Self::ArgsGet,
        Self::ArgsPost,
        Self::RequestBody,
        Self::RequestCookies,
        Self::RequestCookieNames,
        Self::RemoteAddr,
        Self::ResponseStatus,
        Self::ResponseHeaders,
        Self::ResponseHeaderNames,
        Self::ResponseBody,
        Self::ArgsJoined,
        Self::Resolved,
        Self::FileNames,
    ];

    /// The name rules and reports use.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RequestMethod => "REQUEST_METHOD",
            Self::RequestUri => "REQUEST_URI",
            Self::RequestPath => "REQUEST_PATH",
            Self::RequestProtocol => "REQUEST_PROTOCOL",
            Self::RequestLine => "REQUEST_LINE",
            Self::RequestHeaders => "REQUEST_HEADERS",
            Self::RequestHeaderNames => "REQUEST_HEADER_NAMES",
            Self::Args => "ARGS",
            Self::ArgNames => "ARGS_NAMES",
            Self::ArgsGet => "ARGS_GET",
            Self::ArgsPost => "ARGS_POST",
            Self::RequestBody => "REQUEST_BODY",
            Self::RequestCookies => "REQUEST_COOKIES",
            Self::RequestCookieNames => "REQUEST_COOKIE_NAMES",
            Self::RemoteAddr => "REMOTE_ADDR",
            Self::ResponseStatus => "RESPONSE_STATUS",
            Self::ResponseHeaders => "RESPONSE_HEADERS",
            Self::ResponseHeaderNames => "RESPONSE_HEADER_NAMES",
            Self::ResponseBody => "RESPONSE_BODY",
            Self::ArgsJoined => "ARGS_JOINED",
            Self::Resolved => "RESOLVED",
            Self::FileNames => "FILES_NAMES",
        }
    }

    /// This kind's place in a set of kinds.
    pub(crate) const fn bit(self) -> u64 {
        1 << self as u8
    }

    /// The first phase in which the kind has a value.
    #[must_use]
    pub const fn phase(self) -> Phase {
        match self {
            Self::ArgsPost | Self::RequestBody | Self::FileNames | Self::ArgsJoined => {
                Phase::RequestBody
            }
            Self::ResponseStatus | Self::ResponseHeaders | Self::ResponseHeaderNames => {
                Phase::ResponseHeaders
            }
            Self::ResponseBody => Phase::ResponseBody,
            _ => Phase::RequestHeaders,
        }
    }

    const fn folds_key_case(self) -> bool {
        matches!(
            self,
            Self::RequestHeaders
                | Self::RequestHeaderNames
                | Self::ResponseHeaders
                | Self::ResponseHeaderNames
                | Self::RequestCookies
                | Self::RequestCookieNames
        )
    }
}

impl fmt::Display for TargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What a rule reads: a kind, and for a keyed kind optionally one key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    /// The part of the exchange.
    pub kind: TargetKind,
    /// The key, or empty for all of them.
    pub name: Cow<'static, str>,
}

impl Target {
    /// Every value of `kind`.
    #[must_use]
    pub const fn all(kind: TargetKind) -> Self {
        Self {
            kind,
            name: Cow::Borrowed(""),
        }
    }

    /// The values of `kind` under one key.
    #[must_use]
    pub fn named(kind: TargetKind, name: impl Into<Cow<'static, str>>) -> Self {
        Self {
            kind,
            name: name.into(),
        }
    }

    /// Whether a value under `key` is one this target reads.
    #[must_use]
    pub fn matches(&self, kind: TargetKind, key: &[u8]) -> bool {
        let name = self.name.as_bytes();
        self.kind == kind
            && (name.is_empty()
                || if kind == TargetKind::Resolved {
                    // "geo" reads "geo" and everything under it, as "geo.country".
                    key.strip_prefix(name)
                        .is_some_and(|rest| matches!(rest, [] | [b'.', ..]))
                } else if kind.folds_key_case() {
                    name.eq_ignore_ascii_case(key)
                } else {
                    name == key
                })
    }
}

impl From<TargetKind> for Target {
    fn from(kind: TargetKind) -> Self {
        Self::all(kind)
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.name())?;
        if self.name.is_empty() {
            Ok(())
        } else {
            write!(f, ":{}", self.name)
        }
    }
}
