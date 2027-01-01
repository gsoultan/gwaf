// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The command line.

use std::time::Duration;

use kinetio_http::StatusCode;
use kinetio_http::codec::h1::Url;

use crate::args::Args;

/// What `-help` prints.
pub const USAGE: &str = "\
Usage: gwaf-proxy -upstream <url> [options]

  -upstream <url>            where to forward to, such as http://127.0.0.1:9000
  -listen <address>          where to listen (default :8080)
  -detect-only               log what would be refused, and refuse nothing
  -fail-open                 forward what could not be inspected in full
  -block-status <n>          the status of a refusal (default 403)
  -response-inspection <n>   hold up to n bytes of each response and search them
                             for leaks (default 0: never hold one)
  -health-path <path>        answer this path with 200 without asking anyone
  -tls-cert, -tls-key <file> serve HTTPS
  -log-json                  log JSON instead of text
  -v                         log every decision, and name the rule to the client
  -read-timeout <time>       for a whole request, or a part of a long one (15s)
  -upstream-timeout <time>   for each answer of the upstream (30s)
";

/// What the proxy is to do.
#[derive(Debug, Clone)]
pub struct Options {
    pub(crate) listen: String,
    pub(crate) upstream: Target,
    pub(crate) detect_only: bool,
    pub(crate) fail_open: bool,
    pub(crate) block_status: u16,
    pub(crate) inspect: usize,
    pub(crate) health_path: Option<String>,
    pub(crate) tls: Option<(String, String)>,
    pub(crate) json: bool,
    pub(crate) verbose: bool,
    pub(crate) read_timeout: Duration,
    pub(crate) upstream_timeout: Duration,
}

/// The server behind the proxy.
#[derive(Debug, Clone)]
pub(crate) struct Target {
    pub(crate) secure: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    /// Host and port as they were written, for the `Host` header.
    pub(crate) authority: String,
    /// What goes in front of every path, without a slash at its end.
    pub(crate) base: String,
}

impl Target {
    fn parse(text: &str) -> Result<Self, String> {
        let wrong = || format!("-upstream {text} is not an http or https URL without a query");
        let url = Url::parse(text).ok_or_else(wrong)?;
        let (_, rest) = text.split_once("://").ok_or_else(wrong)?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if url.target.contains('?') {
            return Err(wrong());
        }
        Ok(Self {
            secure: url.secure,
            host: url.host.to_owned(),
            port: url.port,
            authority: authority.to_owned(),
            base: url.target.trim_end_matches('/').to_owned(),
        })
    }
}

impl Options {
    /// Reads the command line.
    ///
    /// # Errors
    ///
    /// When an option is unknown or its value makes no sense, or there is nowhere
    /// to forward to.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        const VALUES: [&str; 9] = [
            "listen",
            "upstream",
            "block-status",
            "response-inspection",
            "health-path",
            "tls-cert",
            "tls-key",
            "read-timeout",
            "upstream-timeout",
        ];
        const FLAGS: [&str; 4] = ["detect-only", "fail-open", "log-json", "v"];
        let args = Args::parse(args, &VALUES, &FLAGS)?;
        if let Some(extra) = args.rest.first() {
            return Err(format!("unexpected argument {extra}"));
        }
        let tls = match (args.get("tls-cert"), args.get("tls-key")) {
            (Some(cert), Some(key)) => Some((cert.to_owned(), key.to_owned())),
            (None, None) => None,
            _ => return Err("-tls-cert and -tls-key must be set together".into()),
        };
        let block_status = args.number("block-status", 403)?;
        if block_status < 200 || StatusCode::from_u16(block_status).is_none() {
            return Err(format!(
                "-block-status {block_status} is not a final status"
            ));
        }
        Ok(Self {
            listen: args.get("listen").unwrap_or(":8080").to_owned(),
            upstream: Target::parse(args.get("upstream").ok_or("-upstream is required")?)?,
            detect_only: args.has("detect-only"),
            fail_open: args.has("fail-open"),
            block_status,
            inspect: args.number("response-inspection", 0)?,
            health_path: args.get("health-path").map(str::to_owned),
            tls,
            json: args.has("log-json"),
            verbose: args.has("v"),
            read_timeout: time(&args, "read-timeout", 15)?,
            upstream_timeout: time(&args, "upstream-timeout", 30)?,
        })
    }
}

/// Reads `500ms`, `30s` or `2m`.
fn time(args: &Args, name: &str, default: u64) -> Result<Duration, String> {
    let Some(text) = args.get(name) else {
        return Ok(Duration::from_secs(default));
    };
    let units = [("ms", 1), ("s", 1000), ("m", 60_000)];
    let millis = units.iter().find_map(|(unit, millis)| {
        let n: u64 = text.strip_suffix(unit)?.parse().ok()?;
        n.checked_mul(*millis)
    });
    match millis {
        Some(1..) => Ok(Duration::from_millis(millis.unwrap_or_default())),
        _ => Err(format!(
            "-{name} {text} is not a time such as 500ms, 30s or 2m"
        )),
    }
}
