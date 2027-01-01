// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The service that stands in front of the other one.

use std::io::Write as _;
use std::net::SocketAddr;

use gwaf::{Decision, Transaction};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{HeaderList, Request, Response, Service, StatusCode, Version};

use crate::Firewall;

/// The service that [`Firewall`] makes of another.
#[derive(Debug)]
pub struct FirewallService<S> {
    pub(crate) inner: S,
    pub(crate) firewall: Firewall,
}

impl<S: Service> Service for FirewallService<S> {
    fn is_stream(&self, req: &Request<'_>) -> bool {
        self.inner.is_stream(req)
    }

    async fn call(&self, req: Request<'_>) -> Response {
        let firewall = &self.firewall;
        let mut tx = match firewall.open(&req) {
            Ok(tx) => tx,
            Err(refusal) => return refusal,
        };
        if let Err(refusal) = firewall.judge_body(&mut tx, &req, req.body()) {
            return refusal;
        }
        let Some(limit) = firewall.response_limit else {
            firewall.report(&req, &tx.decision());
            drop(tx);
            return self.inner.call(req).await;
        };
        let response = self.inner.call(req).await;
        let mut decision = judge_head(&mut tx, response.status_code(), response.headers());
        let body = response.body_ref().as_bytes();
        if !decision.is_blocked() && body.len() <= limit {
            decision = judge_response_body(&mut tx, body);
        }
        firewall.report(&req, &decision);
        if decision.is_blocked() {
            return firewall.refuse(&req, &decision);
        }
        response
    }

    async fn call_stream(&self, req: Request<'_>, body: BodyReader, response: ResponseWriter) {
        crate::streamed::serve(self, req, body, response).await;
    }
}

impl Firewall {
    /// Inspects what came before the body. The error is the refusal.
    pub(crate) fn open(&self, req: &Request<'_>) -> Result<Transaction, Response> {
        let mut tx = self.waf.transaction();
        tx.set_request_line(req.method().as_str(), req.target(), version(req));
        if let Some(peer) = req.peer() {
            set_peer(&mut tx, peer);
        }
        for header in req.headers().iter() {
            tx.add_request_header(header.name, header.value);
        }
        // Before the phase runs, so that an endpoint nobody declared is seen
        // even when the request is refused for something else.
        if let Some(f) = &self.on_undeclared_route
            && tx.is_undeclared_route()
        {
            f(req);
        }
        let decision = tx.process_request_headers();
        self.settle(req, &decision)?;
        Ok(tx)
    }

    /// Inspects the body, of which one byte past the limit is enough: that is how
    /// the firewall knows that there is more than it reads.
    pub(crate) fn judge_body(
        &self,
        tx: &mut Transaction,
        req: &Request<'_>,
        body: &[u8],
    ) -> Result<(), Response> {
        let most = self.waf.limits().body.saturating_add(1);
        if !body.is_empty() {
            tx.set_request_body(body.get(..most).unwrap_or(body));
        }
        let decision = tx.process_request_body();
        self.settle(req, &decision)
    }

    fn settle(&self, req: &Request<'_>, decision: &Decision) -> Result<(), Response> {
        if !decision.is_blocked() {
            return Ok(());
        }
        self.report(req, decision);
        Err(self.refuse(req, decision))
    }
}

const fn version(req: &Request<'_>) -> &'static str {
    match req.version() {
        Version::Http10 => "HTTP/1.0",
        Version::Http11 => "HTTP/1.1",
        Version::Http2 => "HTTP/2.0",
        _ => "HTTP/3.0",
    }
}

/// Writes the address as text without allocating. Port numbers say nothing
/// about a client, and an IPv4 client of an IPv6 socket is still an IPv4 one.
fn set_peer(tx: &mut Transaction, peer: SocketAddr) {
    let mut text = [0u8; 64];
    let mut rest = &mut text[..];
    let _ = write!(rest, "{}", peer.ip().to_canonical());
    let used = 64 - rest.len();
    tx.set_remote_addr(text.get(..used).unwrap_or_default());
}

pub(crate) fn judge_head(
    tx: &mut Transaction,
    status: StatusCode,
    headers: &HeaderList,
) -> Decision {
    tx.set_response_status(status.as_u16());
    for (name, value) in headers.iter() {
        tx.add_response_header(name, value);
    }
    tx.process_response_headers()
}

pub(crate) fn judge_response_body(tx: &mut Transaction, body: &[u8]) -> Decision {
    if body.is_empty() {
        return tx.decision();
    }
    let decision = tx.write_response_body(body);
    if decision.is_blocked() {
        return decision;
    }
    tx.process_response_body()
}
