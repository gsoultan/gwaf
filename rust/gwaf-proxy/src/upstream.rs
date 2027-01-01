// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Forwards a request and carries the answer back, a piece at a time.

use std::cell::RefCell;
use std::fmt;
use std::io::Write as _;
use std::time::{Duration, Instant};

use kinetio_http::client::{ClientConn, ClientError, ConnError, ConnResponse};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::tls::ClientConfig;
use kinetio_http::{HeaderList, Method, Request, Response, Service, StatusCode, time};

use crate::log::Log;
use crate::options::{Options, Target};

/// Connections kept by each core, and for how long.
const KEEP: usize = 64;
const KEEP_FOR: Duration = Duration::from_secs(30);
/// A server may close an idle connection just as a request is written to it. Then
/// nobody knows whether it was carried out, so one that must not be carried out
/// twice only goes to a connection that was in use until now.
const FRESH: Duration = Duration::from_secs(1);

/// The most of a body that is read at once.
const PIECE: usize = 64 * 1024;

/// Headers that concern one connection, or that this proxy sets itself. What a
/// client says about its own address would otherwise be believed.
const NOT_FORWARDED: [&str; 17] = [
    "connection",
    "content-length",
    "expect",
    "forwarded",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "date",
];

/// The service that hands every request to the upstream.
pub(crate) struct Upstream {
    target: Target,
    tls: Option<ClientConfig>,
    idle: RefCell<Vec<(ClientConn, Instant)>>,
    /// Whether the client reached this proxy over TLS.
    secure: bool,
    /// Whether responses are inspected, and so must be ones gwaf can read.
    readable: bool,
    read_timeout: Duration,
    timeout: Duration,
    log: Log,
}

/// Why there is no answer from the upstream.
enum Failure {
    Upstream(ClientError),
    /// The client did not send what it announced.
    Client(StatusCode),
}

impl From<ConnError> for Failure {
    fn from(e: ConnError) -> Self {
        Self::Upstream(e.error)
    }
}

impl From<ClientError> for Failure {
    fn from(e: ClientError) -> Self {
        Self::Upstream(e)
    }
}

/// How the body of a request is passed on.
#[derive(Clone, Copy, PartialEq)]
enum Sending {
    Nothing,
    Length(u64),
    Chunks,
}

impl Upstream {
    pub(crate) fn new(options: &Options, tls: Option<ClientConfig>, log: Log) -> Self {
        Self {
            target: options.upstream.clone(),
            tls,
            idle: RefCell::new(Vec::new()),
            secure: options.tls.is_some(),
            readable: options.inspect > 0,
            read_timeout: options.read_timeout,
            timeout: options.upstream_timeout,
            log,
        }
    }

    /// Writes the head of the request for the upstream.
    fn head(&self, req: &Request<'_>, sending: Sending) -> Vec<u8> {
        let mut out = Vec::with_capacity(1024);
        let base = match req.target() {
            "*" => "",
            _ => self.target.base.as_str(),
        };
        let (method, target) = (req.method().as_str(), req.target());
        // Writing to a `Vec` cannot fail.
        let _ = write!(out, "{method} {base}{target} HTTP/1.1\r\n");
        let _ = write!(out, "host: {}\r\n", self.target.authority);
        for header in req.headers().iter() {
            let for_gwaf = self.readable && header.name.eq_ignore_ascii_case("accept-encoding");
            if is_forwarded(req, header.name) && !for_gwaf {
                out.extend_from_slice(header.name.as_bytes());
                out.extend_from_slice(b": ");
                out.extend_from_slice(header.value);
                out.extend_from_slice(b"\r\n");
            }
        }
        if let Some(peer) = req.peer() {
            let _ = write!(out, "x-forwarded-for: {}\r\n", peer.ip().to_canonical());
        }
        if let Some(host) = req.header("host") {
            let _ = write!(out, "x-forwarded-host: {host}\r\n");
        }
        let scheme = if self.secure { "https" } else { "http" };
        let _ = write!(out, "x-forwarded-proto: {scheme}\r\n");
        let _ = match sending {
            Sending::Nothing if req.method() == Method::Post || req.method() == Method::Put => {
                write!(out, "content-length: 0\r\n")
            }
            Sending::Nothing => Ok(()),
            Sending::Length(n) => write!(out, "content-length: {n}\r\n"),
            Sending::Chunks => write!(out, "transfer-encoding: chunked\r\n"),
        };
        out.extend_from_slice(b"\r\n");
        out
    }

    /// A connection that was used within `age`, or a new one.
    async fn connection(&self, age: Duration) -> Result<ClientConn, Failure> {
        let kept = {
            let mut idle = self.idle.borrow_mut();
            idle.retain(|(_, since)| since.elapsed() < KEEP_FOR);
            idle.pop_if(|(_, since)| since.elapsed() < age)
        };
        if let Some((conn, _)) = kept {
            return Ok(conn);
        }
        let Target { host, port, .. } = &self.target;
        let conn = ClientConn::connect(host, *port, self.tls.as_ref(), self.timeout).await;
        conn.map_err(Failure::Upstream)
    }

    fn keep(&self, conn: ClientConn) {
        let mut idle = self.idle.borrow_mut();
        if conn.is_reusable() && idle.len() < KEEP {
            idle.push((conn, Instant::now()));
        }
    }

    /// Waits for the upstream, but not for ever.
    async fn within<T, E: Into<Failure>>(
        &self,
        step: impl Future<Output = Result<T, E>>,
    ) -> Result<T, Failure> {
        match time::timeout(self.timeout, step).await {
            Ok(done) => done.map_err(Into::into),
            Err(_) => Err(Failure::Upstream(ClientError::TimedOut)),
        }
    }

    async fn next(&self, body: &mut BodyReader, piece: &mut Vec<u8>) -> Result<usize, Failure> {
        piece.clear();
        match time::timeout(self.read_timeout, body.read(piece)).await {
            Ok(Ok(n)) => Ok(n),
            Ok(Err(_)) => Err(Failure::Client(StatusCode::BAD_REQUEST)),
            Err(_) => Err(Failure::Client(StatusCode::REQUEST_TIMEOUT)),
        }
    }

    /// Sends the request and reads the head of the answer.
    async fn exchange(
        &self,
        req: &Request<'_>,
        mut body: BodyReader,
        answer: &mut Answer,
    ) -> Result<(ClientConn, ConnResponse), Failure> {
        let mut piece = Vec::new();
        // The body of a HEAD request means nothing, so it stays here.
        let sending =
            if req.method() == Method::Head || self.next(&mut body, &mut piece).await? == 0 {
                Sending::Nothing
            } else {
                let length = req.header("content-length").and_then(|n| n.parse().ok());
                length.map_or(Sending::Chunks, Sending::Length)
            };
        let mut head = self.head(req, sending);

        if sending == Sending::Nothing {
            let is_head = req.method() == Method::Head;
            let repeatable = !matches!(req.method(), Method::Post | Method::Patch);
            let mut age = if repeatable { KEEP_FOR } else { FRESH };
            loop {
                let mut conn = self.connection(age).await?;
                let on_header = |name: &str, value: &str| answer.header(name, value);
                match time::timeout(self.timeout, conn.start(&mut head, is_head, on_header)).await {
                    Ok(Ok(response)) => return Ok((conn, response)),
                    Ok(Err(e)) if e.stale && repeatable && !age.is_zero() => age = Duration::ZERO,
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => return Err(Failure::Upstream(ClientError::TimedOut)),
                }
            }
        }

        let mut conn = self.connection(FRESH).await?;
        let length = match sending {
            Sending::Length(n) => Some(n),
            _ => None,
        };
        self.within(conn.send_head(&mut head, length)).await?;
        loop {
            // It may have answered without waiting for the rest.
            match self.within(conn.send_body(&mut piece)).await {
                Ok(()) => {}
                Err(Failure::Upstream(ClientError::Io(_))) => break,
                Err(failure) => return Err(failure),
            }
            if self.next(&mut body, &mut piece).await? == 0 {
                break;
            }
        }
        let respond = conn.respond(|name, value| answer.header(name, value));
        let response = self.within(respond).await?;
        Ok((conn, response))
    }
}

/// The headers of an answer that go on to the client.
#[derive(Default)]
struct Answer {
    headers: HeaderList,
    /// What the upstream names as its own connection's.
    dropped: Vec<String>,
    length: Option<u64>,
}

impl Answer {
    fn header(&mut self, name: &str, value: &str) {
        if name.eq_ignore_ascii_case("content-length") {
            self.length = value.trim().parse().ok();
        } else if name.eq_ignore_ascii_case("connection") {
            let names = value.split(',').map(|n| n.trim().to_ascii_lowercase());
            self.dropped.extend(names);
        } else if !is_connections(name) {
            let _ = self.headers.insert(name.to_owned(), value.to_owned());
        }
    }

    fn into_headers(self) -> HeaderList {
        if self.dropped.is_empty() {
            return self.headers;
        }
        let mut kept = HeaderList::new();
        for (name, value) in self.headers.iter() {
            if !self.dropped.iter().any(|d| name.eq_ignore_ascii_case(d)) {
                let _ = kept.insert(name.to_owned(), value.to_owned());
            }
        }
        kept
    }
}

/// Whether a header of an answer is about the connection and not about the answer.
fn is_connections(name: &str) -> bool {
    [
        "keep-alive",
        "proxy-connection",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ]
    .iter()
    .any(|own| name.eq_ignore_ascii_case(own))
}

fn is_forwarded(req: &Request<'_>, name: &str) -> bool {
    let named = |list: &[u8]| {
        list.split(|&b| b == b',')
            .any(|n| n.trim_ascii().eq_ignore_ascii_case(name.as_bytes()))
    };
    !NOT_FORWARDED
        .iter()
        .any(|own| name.eq_ignore_ascii_case(own))
        && !req
            .headers()
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("connection") && named(h.value))
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Upstream(e) => e.fmt(f),
            Self::Client(_) => f.write_str("the client did not send the whole request"),
        }
    }
}

impl Service for Upstream {
    /// Never asked: every request is streamed.
    async fn call(&self, _: Request<'_>) -> Response {
        Response::new(StatusCode::NOT_IMPLEMENTED)
    }

    fn is_stream(&self, _: &Request<'_>) -> bool {
        true
    }

    async fn call_stream(&self, req: Request<'_>, body: BodyReader, mut to: ResponseWriter) {
        let mut answer = Answer::default();
        let (mut conn, response) = match self.exchange(&req, body, &mut answer).await {
            Ok(done) => done,
            Err(failure) => {
                let error = failure.to_string();
                self.log
                    .warn("upstream error", &[("path", req.path()), ("err", &error)]);
                let status = match failure {
                    Failure::Upstream(_) => StatusCode::BAD_GATEWAY,
                    Failure::Client(status) => status,
                };
                return to.respond(status, HeaderList::new());
            }
        };
        let length = answer.length;
        let headers = answer.into_headers();
        if response.status.is_bodyless() {
            to.respond(response.status, headers);
            return self.keep(conn);
        }
        match length {
            Some(length) => to.send_sized_head(response.status, headers, length),
            None => to.send_head(response.status, headers),
        }
        if req.method() == Method::Head {
            to.finish(None);
            return self.keep(conn);
        }
        let mut piece = Vec::with_capacity(PIECE);
        loop {
            match self.within(conn.read_body(&mut piece)).await {
                Ok(0) => break,
                Ok(_) => {}
                // What was sent must not look like all of it.
                Err(failure) => {
                    let error = failure.to_string();
                    self.log
                        .warn("upstream error", &[("path", req.path()), ("err", &error)]);
                    return to.abort();
                }
            }
            if to.write_vec(&mut piece).await.is_err() {
                return;
            }
            piece.clear();
            piece.reserve(PIECE);
        }
        to.finish(None);
        self.keep(conn);
    }
}
