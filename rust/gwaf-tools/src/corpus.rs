// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Requests known to be harmless, to measure rules with.

use std::fmt;

use gwaf::{TargetKind, Transaction};

use crate::json::{self, Value};

/// A request as an application would see it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    /// What reports call it.
    pub name: String,
    /// The method. Empty is `GET`.
    pub method: String,
    /// The path and query. Empty is `/`.
    pub target: String,
    /// The headers.
    pub headers: Vec<(String, String)>,
    /// Arguments besides those of the query.
    pub args: Vec<(String, String)>,
    /// The body.
    pub body: String,
}

impl Request {
    /// The method, or the default.
    #[must_use]
    pub fn method(&self) -> &str {
        if self.method.is_empty() {
            "GET"
        } else {
            &self.method
        }
    }

    /// The path and the query.
    #[must_use]
    pub fn split_target(&self) -> (&str, &str) {
        let (path, query) = self.target.split_once('?').unwrap_or((&self.target, ""));
        (if path.is_empty() { "/" } else { path }, query)
    }

    /// Hands over all but the body.
    pub(crate) fn apply(&self, tx: &mut Transaction) {
        let target = if self.target.is_empty() {
            "/"
        } else {
            &self.target
        };
        tx.set_request_line(self.method(), target, "HTTP/1.1");
        tx.set_remote_addr("192.0.2.1");
        for (name, value) in &self.headers {
            tx.add_request_header(name, value);
        }
        for (name, value) in &self.args {
            tx.add_argument(name, value);
        }
    }

    /// The values that rules of each kind would be given, as far as they can be
    /// told without reading the body.
    pub(crate) fn values(&self) -> Vec<(TargetKind, String)> {
        use TargetKind as T;
        let path = self.target.split('?').next().unwrap_or_default();
        let line = format!("{} {}", self.method, self.target);
        let mut out = vec![
            (T::RequestUri, self.target.clone()),
            (T::RequestPath, path.to_owned()),
            (T::RequestMethod, self.method.clone()),
            (T::RequestLine, line.trim().to_owned()),
            (T::RequestBody, self.body.clone()),
        ];
        for (name, value) in &self.args {
            out.push((T::ArgNames, name.clone()));
            for kind in [T::Args, T::ArgsGet, T::ArgsPost, T::ArgsJoined] {
                out.push((kind, value.clone()));
            }
        }
        for (name, value) in &self.headers {
            out.push((T::RequestHeaderNames, name.clone()));
            out.push((T::RequestHeaders, value.clone()));
        }
        out.retain(|(_, value)| !value.is_empty());
        out
    }
}

/// What is wrong with a corpus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusError {
    /// The line, from 1.
    pub line: usize,
    /// What is wrong with it.
    pub what: String,
}

impl fmt::Display for CorpusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.what)
    }
}

impl std::error::Error for CorpusError {}

/// Reads requests, each a JSON object on a line of its own with the fields of
/// [`Request`]. Empty lines and those that start with `#` are left out.
///
/// A field of another name is an error, because a request without what was meant
/// to be in it would be counted as one that no rule matches.
pub fn load(text: &[u8]) -> Result<Vec<Request>, CorpusError> {
    let mut out = Vec::new();
    for (i, line) in text.split(|c| *c == b'\n').enumerate() {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let request = request(&String::from_utf8_lossy(line));
        let mut request = request.map_err(|what| CorpusError { line: i + 1, what })?;
        if request.name.is_empty() {
            request.name = format!("line {}", i + 1);
        }
        out.push(request);
    }
    Ok(out)
}

fn request(line: &str) -> Result<Request, String> {
    let mut out = Request::default();
    for (name, value) in json::object(line)? {
        match (name.as_str(), value) {
            ("name", Value::Text(v)) => out.name = v,
            ("method", Value::Text(v)) => out.method = v,
            ("target", Value::Text(v)) => out.target = v,
            ("body", Value::Text(v)) => out.body = v,
            ("headers", Value::Object(v)) => out.headers = v,
            ("args", Value::Object(v)) => out.args = v,
            _ => return Err(format!("the field {name:?} is unknown or of another type")),
        }
    }
    Ok(out)
}
