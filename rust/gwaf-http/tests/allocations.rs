// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! A firewall that allocates for every request is a way to make a server work.

#![allow(
    unsafe_code,
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};

use common::{Server, request};
use gwaf::Waf;
use gwaf_http::Firewall;
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{HeaderList, Request, Response, Service, ServiceExt, StatusCode};

thread_local! {
    /// Set on the thread of the server, so that the client does not count.
    static COUNTED: Cell<bool> = const { Cell::new(false) };
}

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

struct Counting;

fn count() {
    if COUNTED.try_with(Cell::get).unwrap_or(false) {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
    }
}

// SAFETY: every call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: the contract of the caller.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the contract of the caller.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        count();
        // SAFETY: the contract of the caller.
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

struct App;

impl Service for App {
    async fn call(&self, _: Request<'_>) -> Response {
        Response::text("fine")
    }

    fn is_stream(&self, req: &Request<'_>) -> bool {
        req.path().starts_with("/stream")
    }

    async fn call_stream(&self, _: Request<'_>, _: BodyReader, mut out: ResponseWriter) {
        out.send_head(StatusCode::OK, HeaderList::new());
        let _ = out.write(b"fine").await;
        out.finish(None);
    }
}

/// Allocations for each of 500 requests, once 100 have been answered.
fn measure(inspect: bool, message: &[u8]) -> f64 {
    let server = Server::start(move || {
        COUNTED.with(|counted| counted.set(true));
        let firewall = Firewall::new(&Waf::builder().build().unwrap());
        App.layer(if inspect {
            firewall.inspect_responses(10_000)
        } else {
            firewall
        })
    });
    let mut client = server.connect();
    let mut round = |times: u32| {
        let before = ALLOCATIONS.load(Ordering::Relaxed);
        for _ in 0..times {
            client.send(message);
            assert_eq!(client.reply(false).status, 200);
        }
        ALLOCATIONS.load(Ordering::Relaxed) - before
    };
    assert!(round(100) > 0, "nothing is counted");
    round(500) as f64 / 500.0
}

#[test]
fn a_request_allocates_nothing() {
    let agent = (
        "User-Agent",
        "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101",
    );
    let json = ("Content-Type", "application/json");
    let body = br#"{"name":"Alice","items":[{"id":1,"qty":3}],"note":"leave at the door"}"#;
    for inspect in [false, true] {
        for target in ["/orders/12?sort=asc&page=2", "/stream?sort=asc&page=2"] {
            let get = request("GET", target, &[agent], b"");
            let post = request("POST", target, &[agent, json], body);
            for message in [get, post] {
                let each = measure(inspect, &message);
                assert_eq!(each, 0.0, "{target}, inspect: {inspect}");
            }
        }
    }
}
