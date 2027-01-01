// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Streamed exchanges.
//!
//! The service reads and writes the ends it is given, so wherever something has
//! been read ahead of it, or has to be read after it, it gets the ends of a second
//! exchange and the bytes are carried between the two. All of it runs in the one
//! task of the request.

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use gwaf::Transaction;
use kinetio_http::stream::{BodyReader, Reset, ResponseWriter};
use kinetio_http::{HeaderList, Method, Request, Response, Service, StatusCode, Version, time};
use kinetio_http_core::pool;
use kinetio_http_service::stream::{Head, Transport, exchange};

use crate::Firewall;
use crate::service::{FirewallService, judge_head, judge_response_body};

/// Request body bytes handed to the service and not yet read by it.
const WINDOW: usize = 64 * 1024;

/// What the service is to get as the body.
enum Incoming {
    /// What is left to read, as it comes.
    Rest(BodyReader),
    /// What was read already, and then the rest.
    Held(Start, BodyReader),
    /// The messages of a WebSocket, once there is one.
    Switched(BodyReader),
}

pub(crate) async fn serve<S: Service>(
    service: &FirewallService<S>,
    req: Request<'_>,
    mut body: BodyReader,
    response: ResponseWriter,
) {
    let FirewallService { inner, firewall } = service;
    let mut tx = match firewall.open(&req) {
        Ok(tx) => tx,
        Err(refusal) => return answer(refusal, response).await,
    };
    let live = firewall.is_live(&req);
    let mut start = Start::default();
    let upgrade = upgrade(&req);
    if !live && upgrade.is_none() {
        let most = firewall.waf.limits().body.saturating_add(1);
        match time::timeout(firewall.body_timeout, start.read(&mut body, most)).await {
            Ok(Ok(())) => {}
            // The client is gone, and with it whoever would read an answer.
            Ok(Err(Reset)) => return firewall.report(&req, &tx.decision()),
            Err(_) => {
                firewall.report(&req, &tx.decision());
                return response.respond(StatusCode::REQUEST_TIMEOUT, HeaderList::new());
            }
        }
    }
    if let Err(refusal) = firewall.judge_body(&mut tx, &req, &start.held.0) {
        return answer(refusal, response).await;
    }
    let incoming = match upgrade {
        _ if live => Incoming::Rest(body),
        Some(Upgrade::WebSocket) => Incoming::Switched(body),
        Some(Upgrade::Other) => Incoming::Held(Start::empty(), body),
        None if start.held.0.is_empty() => Incoming::Rest(body),
        None => Incoming::Held(start, body),
    };

    let inspect = match firewall.response_limit {
        Some(limit) => Some((tx, (!live).then_some(limit))),
        None => {
            firewall.report(&req, &tx.decision());
            None
        }
    };
    let (reader, writer, ends) = exchange();
    match (inspect, incoming) {
        (None, Incoming::Rest(body)) => inner.call_stream(req, body, response).await,
        (None, Incoming::Held(start, body)) => {
            let handler = inner.call_stream(req, reader, response);
            alongside(&ends, handler, hand_on(start, body, &ends)).await;
        }
        (inspect, incoming) => {
            let switched = Cell::new(None);
            let (reader, carry) = match incoming {
                Incoming::Rest(body) => (body, None),
                Incoming::Held(start, body) => (reader, Some((start, body, false))),
                Incoming::Switched(body) => (reader, Some((Start::default(), body, true))),
            };
            let carry = async {
                let Some((start, body, wait)) = carry else {
                    return;
                };
                if wait && !agreed(&switched, firewall.body_timeout).await {
                    return ends.end();
                }
                hand_on(start, body, &ends).await;
            };
            let handler = inner.call_stream(req, reader, writer);
            let reply = reply(firewall, &req, inspect, &switched, &ends, response);
            alongside(&ends, both(handler, reply), carry).await;
        }
    }
}

/// A request to go on in another protocol.
enum Upgrade {
    WebSocket,
    Other,
}

/// Whether what follows the head is not a body.
///
/// kinetio-http hands a service everything that comes after such a request, and a
/// client can send the header with any request. Bytes that no one has inspected
/// would then reach a service that takes them for its body, so they wait until it
/// has agreed to switch. For protocols other than WebSocket they never come.
fn upgrade(req: &Request<'_>) -> Option<Upgrade> {
    let protocol = req.headers().get("upgrade")?;
    let length = req.headers().get("content-length").unwrap_or_default();
    if req.version() != Version::Http11
        || req.headers().get("transfer-encoding").is_some()
        || length.iter().any(|&digit| digit != b'0')
    {
        return None;
    }
    Some(if protocol.eq_ignore_ascii_case(b"websocket") {
        Upgrade::WebSocket
    } else {
        Upgrade::Other
    })
}

/// Waits for the service to say whether it switches. One that reads first would
/// wait for what is withheld until it answers, so after `limit` it gets an end.
async fn agreed(switched: &Cell<Option<bool>>, limit: Duration) -> bool {
    let answer = async {
        loop {
            match switched.get() {
                Some(answer) => return answer,
                None => woken().await,
            }
        }
    };
    time::timeout(limit, answer).await.unwrap_or(false)
}

/// A buffer that goes back to the pool of the server, also when the client leaves
/// half way and the task is dropped.
struct Buffer(Vec<u8>);

impl Default for Buffer {
    fn default() -> Self {
        Self(pool::take())
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        pool::give(std::mem::take(&mut self.0));
    }
}

/// The start of a request body: as much as is inspected.
#[derive(Default)]
struct Start {
    held: Buffer,
    ended: bool,
}

impl Start {
    fn empty() -> Self {
        Self {
            ended: true,
            ..Self::default()
        }
    }

    async fn read(&mut self, body: &mut BodyReader, most: usize) -> Result<(), Reset> {
        while self.held.0.len() < most {
            if body.read(&mut self.held.0).await? == 0 {
                self.ended = true;
                break;
            }
        }
        Ok(())
    }
}

/// Gives the service the start of the body, and then the rest as it arrives, no
/// faster than the service reads.
async fn hand_on(start: Start, mut body: BodyReader, to: &Transport) {
    let Start {
        held: mut next,
        mut ended,
    } = start;
    let mut unread = 0usize;
    loop {
        if !next.0.is_empty() {
            unread += next.0.len();
            to.deliver(|into| {
                if into.is_empty() {
                    std::mem::swap(into, &mut next.0);
                } else {
                    into.append(&mut next.0);
                }
            });
        }
        if ended {
            return to.end();
        }
        loop {
            unread = unread.saturating_sub(to.take_consumed());
            if unread < WINDOW {
                break;
            }
            woken().await;
        }
        match body.read(&mut next.0).await {
            Ok(0) => ended = true,
            Ok(_) => {}
            Err(Reset) => return to.close(),
        }
    }
}

/// Carries the response to the client, once it has been inspected if it is to be.
async fn reply(
    firewall: &Firewall,
    req: &Request<'_>,
    inspect: Option<(Transaction, Option<usize>)>,
    switched: &Cell<Option<bool>>,
    from: &Transport,
    mut to: ResponseWriter,
) {
    if req.method() == Method::Head {
        from.set_bodyless();
    }
    let head = loop {
        if from.is_aborted() {
            if let Some((tx, _)) = &inspect {
                firewall.report(req, &tx.decision());
            }
            return to.abort();
        }
        match from.take_head() {
            Some(head) => break head,
            None => woken().await,
        }
    };
    let mut buffer = Buffer::default();
    let data = &mut buffer.0;
    let mut end = None;
    if let Some((mut tx, limit)) = inspect {
        let mut decision = judge_head(&mut tx, head.status, &head.headers);
        if let Some(limit) = limit
            && !decision.is_blocked()
            && is_held(&head, from.announced_length(), limit)
        {
            end = hold(from, data, limit).await;
            if end.is_some() {
                decision = judge_response_body(&mut tx, data);
            }
        }
        firewall.report(req, &decision);
        if decision.is_blocked() {
            // What the service still writes has nowhere to go.
            from.close();
            return answer(firewall.refuse(req, &decision), to).await;
        }
    }
    if head.end {
        return to.respond(head.status, head.headers);
    }
    switched.set(Some(head.status == StatusCode::SWITCHING_PROTOCOLS));
    match from.announced_length() {
        Some(length) => to.send_sized_head(head.status, head.headers, length),
        None => to.send_head(head.status, head.headers),
    }
    loop {
        if end.is_none() {
            from.outbound(|out| {
                if data.is_empty() {
                    std::mem::swap(data, out);
                } else {
                    data.append(out);
                }
            });
            end = from.take_finish();
        }
        if !data.is_empty() && to.write_vec(data).await.is_err() {
            return from.close();
        }
        if let Some(trailers) = end.take() {
            return to.finish(trailers);
        }
        if from.is_aborted() {
            return to.abort();
        }
        woken().await;
    }
}

/// Whether the body is to be held until it is complete. An event has to arrive
/// when it happens, and a body known to be too long will not be inspected anyway.
fn is_held(head: &Head, announced: Option<u64>, limit: usize) -> bool {
    let kind = head.headers.get("content-type").unwrap_or_default();
    let starts = |with: &str| {
        kind.as_bytes()
            .get(..with.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(with.as_bytes()))
    };
    let declared = head.headers.get("content-length");
    let length = announced.or_else(|| declared.and_then(|n| n.parse().ok()));
    !head.end
        && head.status != StatusCode::SWITCHING_PROTOCOLS
        && !starts("text/event-stream")
        && !starts("application/grpc")
        && length.is_none_or(|n| n <= limit as u64)
}

/// Collects the body. Returns how it ends, or nothing when it is over `limit` or
/// the service gave up on it.
async fn hold(from: &Transport, data: &mut Vec<u8>, limit: usize) -> Option<Option<HeaderList>> {
    loop {
        from.outbound(|out| data.append(out));
        if data.len() > limit || from.is_aborted() {
            return None;
        }
        let end = from.take_finish();
        if end.is_some() {
            return end;
        }
        woken().await;
    }
}

async fn answer(response: Response, mut to: ResponseWriter) {
    let (status, headers, body) = response.into_parts();
    if body.is_empty() {
        return to.respond(status, headers);
    }
    to.send_head(status, headers);
    if to.write(body.as_bytes()).await.is_ok() {
        to.finish(None);
    }
    body.recycle();
}

/// Waits until the task is woken, which is when either end has moved.
async fn woken() {
    let mut first = true;
    poll_fn(|_| {
        if std::mem::take(&mut first) {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
}

/// Runs `main` to its end, and `helper` for as long as that takes.
async fn alongside(
    ends: &Transport,
    main: impl Future<Output = ()>,
    helper: impl Future<Output = ()>,
) {
    let (mut main, mut helper) = (pin!(main), pin!(helper));
    let mut helped = false;
    poll_fn(|cx| {
        ends.set_waker(Some(cx.waker().clone()));
        helped = helped || helper.as_mut().poll(cx).is_ready();
        main.as_mut().poll(cx)
    })
    .await;
}

async fn both(a: impl Future<Output = ()>, b: impl Future<Output = ()>) {
    let (mut a, mut b) = (pin!(a), pin!(b));
    let (mut a_done, mut b_done) = (false, false);
    poll_fn(|cx| {
        a_done = a_done || a.as_mut().poll(cx).is_ready();
        b_done = b_done || b.as_mut().poll(cx).is_ready();
        if a_done && b_done {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}
