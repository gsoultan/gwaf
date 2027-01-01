// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! A reverse proxy with gwaf in it, for trying gwaf without writing a program and
//! as an example of how little one needs.
//!
//! It is glue. It has no rules, no configuration file, no plugins and no metrics,
//! and if it ever needs one of them then the library lacks something.

#![forbid(unsafe_code)]

#[path = "../../gwaf-tools/src/args.rs"]
mod args;
mod log;
mod options;
mod upstream;

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use gwaf::{Decision, FailMode, Mode, Waf};
use gwaf_http::Firewall;
use kinetio::signal::{self, Signal};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::tls::ClientConfig;
use kinetio_http::{Config, Request, Response, Server, Service, ServiceExt, Shutdown, StatusCode};

use crate::log::Log;
use crate::upstream::Upstream;

pub use crate::options::{Options, USAGE};

const SIGNALS: [Signal; 2] = [Signal::Interrupt, Signal::Terminate];

/// Serves until the process is asked to stop, and then lets the requests in flight
/// finish.
///
/// # Errors
///
/// When the firewall cannot be built, a certificate cannot be used, or the address
/// cannot be listened on.
pub fn run(options: &Options) -> Result<(), String> {
    let log = Log { json: options.json };
    // Before any other thread starts, since those inherit it.
    signal::block(&SIGNALS).map_err(|e| format!("taking over the signals: {e}"))?;
    let shutdown = Shutdown::new();
    let asked = shutdown.clone();
    std::thread::spawn(move || {
        let waited = kinetio::try_block_on(async { signal::Signals::new(&SIGNALS)?.recv().await });
        match waited.and_then(|signal| signal) {
            Ok(signal) => log.info("shutting down", &[("signal", &format!("{signal:?}"))]),
            Err(e) => log.warn("cannot wait for signals", &[("err", &e.to_string())]),
        }
        asked.shutdown();
    });
    serve(options, shutdown, |address| {
        let mode = if options.detect_only {
            "DETECT-ONLY"
        } else {
            "BLOCKING"
        };
        let fields = [
            ("listen", address.to_string()),
            ("upstream", options.upstream.authority.clone()),
            ("mode", mode.to_owned()),
            (
                "fail",
                if options.fail_open { "open" } else { "closed" }.to_owned(),
            ),
            ("tls", options.tls.is_some().to_string()),
        ];
        log.info(
            "gwaf-proxy starting",
            &fields.each_ref().map(|(k, v)| (*k, v.as_str())),
        );
    })
}

/// Serves until `shutdown`. `started` gets the address.
///
/// # Errors
///
/// As [`run`].
#[doc(hidden)]
pub fn serve(
    options: &Options,
    shutdown: Shutdown,
    started: impl FnOnce(SocketAddr),
) -> Result<(), String> {
    let log = Log { json: options.json };
    let mut waf = Waf::builder().block_status(options.block_status);
    if options.detect_only {
        waf = waf.mode(Mode::DetectionOnly);
    }
    if options.fail_open {
        waf = waf.fail_mode(FailMode::Open);
    }
    let waf = waf
        .build()
        .map_err(|e| format!("building the firewall: {e}"))?;
    let tls = client_tls(options)?;

    let mut config = Config::default();
    config.request_timeout = options.read_timeout;
    config.shutdown_grace = Duration::from_secs(20);
    let address = address(&options.listen)?;
    let failed = |e: io::Error| format!("listening on {address}: {e}");
    let server = Server::bind(address).map_err(failed)?;
    let server = with_tls(server.config(config).with_shutdown(shutdown), options)?;
    started(address);
    let service = |_core| Front {
        health: options.health_path.clone(),
        inner: Upstream::new(options, tls.clone(), log).layer(firewall(&waf, options, log)),
    };
    server.serve(service).map_err(failed)
}

fn firewall(waf: &Waf, options: &Options, log: Log) -> Firewall {
    let (status, verbose) = (options.block_status, options.verbose);
    let firewall = Firewall::new(waf)
        .body_timeout(options.read_timeout)
        .on_decision(move |req, decision| report(log, verbose, req, decision))
        .on_block(move |_, decision| {
            let status = StatusCode::from_u16(decision.status())
                .or_else(|| StatusCode::from_u16(status))
                .unwrap_or(StatusCode::FORBIDDEN);
            let refusal = Response::text("Forbidden\n").status(status);
            if verbose {
                return refusal.header("x-gwaf-rule", rule(decision));
            }
            refusal
        });
    if options.inspect > 0 {
        firewall.inspect_responses(options.inspect)
    } else {
        firewall
    }
}

/// Refusals always reach the log. The rest does only when asked for, since that is
/// a line for every request.
fn report(log: Log, verbose: bool, req: &Request<'_>, decision: &Decision) {
    let (method, path) = (("method", req.method().as_str()), ("path", req.path()));
    if !decision.is_blocked() {
        if verbose {
            let score = decision.score().to_string();
            log.info("allowed", &[method, path, ("score", &score)]);
        }
        return;
    }
    let remote = req.peer().map(|p| p.ip().to_canonical().to_string());
    let found = decision.finding().map(|f| f.rule());
    log.warn(
        "blocked",
        &[
            method,
            path,
            ("remote", remote.as_deref().unwrap_or_default()),
            ("rule", &rule(decision)),
            ("reason", decision.reason().name()),
            (
                "why",
                found.map_or_else(|| decision.detail().unwrap_or_default(), |r| &r.msg),
            ),
            ("severity", found.map_or("none", |r| r.severity.name())),
        ],
    );
}

fn rule(decision: &Decision) -> String {
    decision
        .finding()
        .map_or_else(|| "0".to_owned(), |f| f.rule().id.to_string())
}

/// Answers the health check itself, so that it neither counts as traffic nor
/// depends on the upstream.
struct Front<S> {
    health: Option<String>,
    inner: S,
}

impl<S: Service> Service for Front<S> {
    async fn call(&self, req: Request<'_>) -> Response {
        if self.is_health(&req) {
            return Response::text("ok\n");
        }
        self.inner.call(req).await
    }

    fn is_stream(&self, req: &Request<'_>) -> bool {
        !self.is_health(req) && self.inner.is_stream(req)
    }

    async fn call_stream(&self, req: Request<'_>, body: BodyReader, response: ResponseWriter) {
        self.inner.call_stream(req, body, response).await;
    }
}

impl<S> Front<S> {
    fn is_health(&self, req: &Request<'_>) -> bool {
        self.health.as_deref() == Some(req.path())
    }
}

/// Reads `host:port`. Without a host it is every address of the machine, of both
/// kinds where there are both.
fn address(listen: &str) -> Result<SocketAddr, String> {
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, ToSocketAddrs};
    let wrong = |e: &dyn std::fmt::Display| format!("-listen {listen}: {e}");
    let Some(port) = listen.strip_prefix(':') else {
        let mut found = listen.to_socket_addrs().map_err(|e| wrong(&e))?;
        return found.next().ok_or_else(|| wrong(&"no such address"));
    };
    let port = port.parse().map_err(|e| wrong(&e))?;
    let has_ipv6 = TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0)).is_ok();
    Ok(if has_ipv6 {
        (Ipv6Addr::UNSPECIFIED, port).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, port).into()
    })
}

#[cfg(feature = "tls")]
fn client_tls(options: &Options) -> Result<Option<ClientConfig>, String> {
    if !options.upstream.secure {
        return Ok(None);
    }
    let config = ClientConfig::system().and_then(|c| c.alpn(&[b"http/1.1"]));
    config
        .map(Some)
        .map_err(|e| format!("the certificates of this machine: {e}"))
}

#[cfg(feature = "tls")]
fn with_tls(server: Server, options: &Options) -> Result<Server, String> {
    let Some((cert, key)) = &options.tls else {
        return Ok(server);
    };
    let read = |path: &String| std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"));
    let config = kinetio_http::tls::ServerConfig::from_pem(&read(cert)?, &read(key)?)
        .and_then(|c| c.alpn(&[b"h2", b"http/1.1"]))
        .map_err(|e| format!("{cert} and {key}: {e}"))?;
    Ok(server.with_tls(std::sync::Arc::new(config)))
}

#[cfg(not(feature = "tls"))]
const NO_TLS: &str = "this gwaf-proxy was built without TLS";

#[cfg(not(feature = "tls"))]
fn client_tls(options: &Options) -> Result<Option<ClientConfig>, String> {
    if options.upstream.secure {
        return Err(NO_TLS.into());
    }
    Ok(None)
}

#[cfg(not(feature = "tls"))]
fn with_tls(server: Server, options: &Options) -> Result<Server, String> {
    if options.tls.is_some() {
        return Err(NO_TLS.into());
    }
    Ok(server)
}
