// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Writes decisions down, one line of JSON for each.
//!
//! ```
//! use gwaf::audit::{Record, Request};
//! use gwaf::{Severity, Waf};
//!
//! let waf = Waf::builder().build()?;
//! let mut tx = waf.transaction();
//! tx.set_request_line("GET", "/search?q=1'+or+'1'='1", "HTTP/1.1");
//! let decision = tx.process_request_headers();
//!
//! let request = Request {
//!     method: b"GET",
//!     path: b"/search",
//!     client_ip: "192.0.2.1",
//!     route: "/search",
//! };
//! let line = Record::new(&decision, request).to_string();
//! assert!(line.contains(r#""blocked":true,"status":403,"reason":"rule""#));
//! # Ok::<(), gwaf::BuildError>(())
//! ```
//!
//! A record says enough to answer why something was blocked and what to do about
//! it. Of the request it holds what matched and what the request was for, each
//! cut to a length, so that a client cannot fill a disk with one.

use std::fmt::{self, Write as _};
use std::io;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::decision::Decision;
use crate::readings::Reading;
use crate::types::Severity;

/// The most of what matched that is written, before escaping.
const MATCHED_LIMIT: usize = 256;
/// The most of a name.
const NAME_LIMIT: usize = 256;
/// The most of a path. Long ones are ordinary.
const PATH_LIMIT: usize = 2048;

/// The request a decision is about. What is empty is left out.
#[derive(Debug, Clone, Copy, Default)]
pub struct Request<'a> {
    /// The method.
    pub method: &'a [u8],
    /// The path.
    pub path: &'a [u8],
    /// Where it came from.
    pub client_ip: &'a str,
    /// What the application calls the place it went to.
    pub route: &'a str,
}

/// A decision to write down. It is written as JSON by its [`Display`](fmt::Display).
#[derive(Debug, Clone, Copy)]
pub struct Record<'a> {
    /// When it was made.
    pub time: SystemTime,
    /// The decision.
    pub decision: &'a Decision,
    /// What it is about.
    pub request: Request<'a>,
}

impl<'a> Record<'a> {
    /// A record of a decision made now.
    #[must_use]
    pub fn new(decision: &'a Decision, request: Request<'a>) -> Self {
        Self {
            time: SystemTime::now(),
            decision,
            request,
        }
    }
}

impl fmt::Display for Record<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (d, request) = (self.decision, &self.request);
        write!(f, r#"{{"time":"{}""#, Timestamp(self.time))?;
        write!(f, r#","blocked":{}"#, d.is_blocked())?;
        if d.status() != 0 {
            write!(f, r#","status":{}"#, d.status())?;
        }
        write!(f, r#","reason":"{}""#, d.reason().name())?;
        write!(f, r#","score":{}"#, d.score())?;
        if let Some(finding) = d.finding() {
            let rule = finding.rule();
            let (severity, confidence) = (rule.severity.name(), rule.confidence.name());
            let (target, key) = (finding.target(), finding.key());
            write!(f, r#","rule_id":{}"#, rule.id)?;
            text(f, "message", rule.msg.as_bytes(), usize::MAX)?;
            write!(f, r#","severity":"{severity}","confidence":"{confidence}""#)?;
            write!(f, r#","target":"{target}""#)?;
            text(f, "key", key, NAME_LIMIT)?;
            if finding.reading() != Reading::VERBATIM {
                write!(f, r#","interpretation":"{}""#, finding.reading())?;
            }
            let matched = finding.matched();
            let matched = matched.get(..MATCHED_LIMIT).unwrap_or(matched);
            text(f, "matched_bytes", matched, usize::MAX)?;
            for (i, t) in rule.transforms.iter().enumerate() {
                let before = if i == 0 {
                    r#","transform_chain":["#
                } else {
                    ","
                };
                write!(f, r#"{before}"{}""#, t.name())?;
            }
            if !rule.transforms.is_empty() {
                f.write_char(']')?;
            }
            let id = rule.derived_from.unwrap_or(rule.id);
            write!(f, r#","suggested_exception":{{"rule_id":{id}"#)?;
            text(f, "path", finding.path(), PATH_LIMIT)?;
            write!(f, r#","target":"{target}""#)?;
            text(f, "key", key, NAME_LIMIT)?;
            f.write_char('}')?;
        }
        text(f, "method", request.method, NAME_LIMIT)?;
        text(f, "path", request.path, PATH_LIMIT)?;
        text(f, "client_ip", request.client_ip.as_bytes(), NAME_LIMIT)?;
        text(f, "route", request.route.as_bytes(), PATH_LIMIT)?;
        f.write_char('}')
    }
}

/// Writes a field unless it is empty.
fn text(f: &mut fmt::Formatter<'_>, name: &str, value: &[u8], limit: usize) -> fmt::Result {
    if value.is_empty() {
        return Ok(());
    }
    write!(f, r#","{name}":""#)?;
    escape(f, value, limit)?;
    f.write_char('"')
}

/// Writes text for between two quotes, and says so if there is more of it than
/// `limit` bytes. What counts is what is written, as one byte can become six.
fn escape(f: &mut fmt::Formatter<'_>, value: &[u8], limit: usize) -> fmt::Result {
    let mut left = limit;
    for chunk in value.utf8_chunks() {
        // U+FFFD stands for each byte that is not text.
        let bad = chunk.invalid().iter().map(|_| char::REPLACEMENT_CHARACTER);
        for c in chunk.valid().chars().chain(bad) {
            let short = match c {
                '"' | '\\' => Some(c),
                '\n' => Some('n'),
                '\r' => Some('r'),
                '\t' => Some('t'),
                '\u{8}' => Some('b'),
                '\u{c}' => Some('f'),
                _ => None,
            };
            // Markup is escaped as well, since a page may show the log.
            let is_escaped = c < ' ' || matches!(c, '<' | '>' | '&' | '\u{2028}' | '\u{2029}');
            let len = match short {
                Some(_) => 2,
                None if is_escaped => 6,
                None => c.len_utf8(),
            };
            let Some(rest) = left.checked_sub(len) else {
                return f.write_str("…(truncated)");
            };
            left = rest;
            match short {
                Some(short) => write!(f, "\\{short}")?,
                None if is_escaped => write!(f, "\\u{:04x}", u32::from(c))?,
                None => f.write_char(c)?,
            }
        }
    }
    Ok(())
}

/// A time as RFC 3339 has it, in UTC.
struct Timestamp(SystemTime);

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let since = self.0.duration_since(UNIX_EPOCH).unwrap_or_default();
        let (days, second) = (since.as_secs() / 86_400, since.as_secs() % 86_400);
        // Years are taken to start in March, which puts the leap day last, and
        // are counted in eras of 400, all of which have the same length.
        let days = days + 719_468;
        let (era, day) = (days / 146_097, days % 146_097);
        let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
        let day = day - (365 * year + year / 4 - year / 100);
        let month = (5 * day + 2) / 153;
        let day = day - (153 * month + 2) / 5 + 1;
        let month = if month < 10 { month + 3 } else { month - 9 };
        let year = era * 400 + year + u64::from(month <= 2);
        let (hour, minute, second) = (second / 3600, second / 60 % 60, second % 60);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
        )?;
        let (mut fraction, mut width) = (since.subsec_nanos(), 9);
        if fraction > 0 {
            while fraction.is_multiple_of(10) {
                fraction /= 10;
                width -= 1;
            }
            write!(f, ".{fraction:0width$}")?;
        }
        f.write_char('Z')
    }
}

/// Writes records to a file, a socket or anything else, one in a line.
///
/// It may be shared by threads. Each line is written with one call, so lines do
/// not mix, and a `W` that blocks holds up the requests that are recorded.
#[derive(Debug)]
pub struct Log<W> {
    inner: Mutex<(W, String)>,
    /// Leave out requests no rule had anything to say about.
    pub only_findings: bool,
    /// Leave out what rules of a lower severity found.
    pub min_severity: Severity,
}

impl<W: io::Write> Log<W> {
    /// A log of every decision it is given.
    pub const fn new(writer: W) -> Self {
        Self {
            inner: Mutex::new((writer, String::new())),
            only_findings: false,
            min_severity: Severity::Notice,
        }
    }

    /// Writes a record, unless it is one to leave out.
    pub fn write(&self, record: &Record<'_>) -> io::Result<()> {
        let d = record.decision;
        let is_left_out = match d.finding() {
            Some(finding) => finding.rule().severity < self.min_severity,
            None => self.only_findings && !d.is_blocked(),
        };
        if is_left_out {
            return Ok(());
        }
        // The line is written anew each time, so what a panic left is no harm.
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let (writer, line) = &mut *inner;
        line.clear();
        // Writing to a string does not fail.
        let _ = writeln!(line, "{record}");
        writer.write_all(line.as_bytes())
    }

    /// Returns what it writes to.
    pub fn into_inner(self) -> W {
        let inner = self.inner.into_inner();
        inner.unwrap_or_else(PoisonError::into_inner).0
    }
}
