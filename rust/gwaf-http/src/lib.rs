// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Puts [`gwaf`] in front of a [`kinetio_http`] service.
//!
//! ```no_run
//! use gwaf_http::Firewall;
//! use kinetio_http::{Request, Router, Server, ServiceExt, routing::get};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let waf = gwaf::Waf::builder().build()?;
//! Server::bind("127.0.0.1:8080")?.serve(|_core| {
//!     Router::new()
//!         .route("/", get(async |_: Request<'_>| "hello"))
//!         .layer(Firewall::new(&waf))
//! })?;
//! # Ok(())
//! # }
//! ```
//!
//! A refused request never reaches the service. Everything else reaches it
//! unchanged, whatever the size of its body: the firewall reads a body up to the
//! limit of the [`Waf`] and the service still gets all of it.
//!
//! A service that streams is held to the same rule, so it sees a request body
//! only once that has been inspected. Where that cannot work, as for a call whose
//! two sides talk in turn, name the route with [`Firewall::live`].

#![forbid(unsafe_code)]

mod service;
mod streamed;

use std::fmt;
use std::rc::Rc;
use std::time::Duration;

use gwaf::{Decision, Waf};
use kinetio_http::{Layer, Request, Response, StatusCode};

pub use service::FirewallService;

type OnBlock = dyn Fn(&Request<'_>, &Decision) -> Response;
type OnDecision = dyn Fn(&Request<'_>, &Decision);
type OnRequest = dyn Fn(&Request<'_>);
type IsLive = dyn Fn(&Request<'_>) -> bool;

/// A layer that lets a [`Waf`] judge every request before the service sees it.
///
/// It belongs to one core, like the service it wraps. The [`Waf`] in it is
/// shared by all cores.
#[derive(Clone)]
#[must_use]
pub struct Firewall {
    waf: Waf,
    on_block: Option<Rc<OnBlock>>,
    on_decision: Option<Rc<OnDecision>>,
    on_undeclared_route: Option<Rc<OnRequest>>,
    live: Option<Rc<IsLive>>,
    response_limit: Option<usize>,
    body_timeout: Duration,
}

impl fmt::Debug for Firewall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Firewall")
            .field("waf", &self.waf)
            .field("response_limit", &self.response_limit)
            .finish_non_exhaustive()
    }
}

impl Firewall {
    /// A firewall that asks `waf`, and inspects requests only.
    pub fn new(waf: &Waf) -> Self {
        Self {
            waf: waf.clone(),
            on_block: None,
            on_decision: None,
            on_undeclared_route: None,
            live: None,
            response_limit: None,
            body_timeout: Duration::from_secs(30),
        }
    }

    /// Sets the answer to a refused request.
    ///
    /// The default is the status of the decision and the word `Forbidden`. It does
    /// not say why: naming the rule tells an attacker which one to work around.
    pub fn on_block(mut self, f: impl Fn(&Request<'_>, &Decision) -> Response + 'static) -> Self {
        self.on_block = Some(Rc::new(f));
        self
    }

    /// Calls `f` once for every request, refused or not, with the final decision.
    /// It runs while the client waits.
    pub fn on_decision(mut self, f: impl Fn(&Request<'_>, &Decision) + 'static) -> Self {
        self.on_decision = Some(Rc::new(f));
        self
    }

    /// Calls `f` for every request that fits no operation of the schema, refused
    /// or not. The body has not arrived by then.
    pub fn on_undeclared_route(mut self, f: impl Fn(&Request<'_>) + 'static) -> Self {
        self.on_undeclared_route = Some(Rc::new(f));
        self
    }

    /// Inspects responses too, for what should never leave: a private key, a
    /// stack trace, a database error.
    ///
    /// This holds a response until it is complete, which is why it is off unless
    /// asked for. Of a body longer than `max_bytes`, or than the limit of the
    /// [`Waf`], only the headers are inspected and the body passes as it comes. So
    /// do event streams, gRPC and [`live`](Self::live) routes.
    pub fn inspect_responses(mut self, max_bytes: usize) -> Self {
        self.response_limit = Some(max_bytes.min(self.waf.limits().body));
        self
    }

    /// Names the streamed requests whose bodies pass as they come, in both
    /// directions. Their headers are still inspected; **their bodies are not**.
    ///
    /// Needed where the service answers before the request is complete, such as a
    /// two-way gRPC call: without it each side would wait for the other.
    pub fn live(mut self, f: impl Fn(&Request<'_>) -> bool + 'static) -> Self {
        self.live = Some(Rc::new(f));
        self
    }

    /// How long a streamed request may take to send the part of its body that is
    /// inspected. Later it gets a `408`. The default is 30 seconds; requests that
    /// are not streamed have the limit of the server.
    pub const fn body_timeout(mut self, limit: Duration) -> Self {
        self.body_timeout = limit;
        self
    }

    fn refuse(&self, req: &Request<'_>, decision: &Decision) -> Response {
        match &self.on_block {
            Some(f) => f(req, decision),
            None => Response::text("Forbidden\n")
                .status(StatusCode::from_u16(decision.status()).unwrap_or(StatusCode::FORBIDDEN)),
        }
    }

    fn report(&self, req: &Request<'_>, decision: &Decision) {
        if let Some(f) = &self.on_decision {
            f(req, decision);
        }
    }

    fn is_live(&self, req: &Request<'_>) -> bool {
        self.live.as_ref().is_some_and(|f| f(req))
    }
}

impl<S> Layer<S> for Firewall {
    type Service = FirewallService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        FirewallService {
            inner,
            firewall: self.clone(),
        }
    }
}
