// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! What the firewall does with responses, when asked to inspect them and when
//! not.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{KEY, Server};
use gwaf::{Confidence, Phase, Rule, Severity, TargetKind, Waf, op};
use gwaf_http::Firewall;
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{HeaderList, Request, Response, Service, ServiceExt, StatusCode, time, ws};

const LIMIT: usize = 1000;

/// Each path is a way to answer.
struct App {
    streamed: bool,
    /// What became of the handler of a response that was cut off.
    log: Arc<Mutex<Vec<&'static str>>>,
}

fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderList {
    let mut list = HeaderList::new();
    for (name, value) in pairs {
        list.insert(*name, *value).unwrap();
    }
    list
}

impl Service for App {
    async fn call(&self, req: Request<'_>) -> Response {
        let response = Response::text("").header("set-cookie", "session=abc");
        match req.path() {
            "/leak" => response.body(KEY),
            "/leak-in-header" => response.header("x-secret", "leaked").body("fine"),
            "/large-leak" => response.body(format!("{KEY}{}", "x".repeat(LIMIT))),
            "/created" => response.status(StatusCode::CREATED).body("made"),
            "/empty" => Response::new(StatusCode::NO_CONTENT),
            path => response.body("x".repeat(path.trim_start_matches('/').parse().unwrap())),
        }
    }

    fn is_stream(&self, _: &Request<'_>) -> bool {
        self.streamed
    }

    async fn call_stream(&self, req: Request<'_>, body: BodyReader, mut out: ResponseWriter) {
        let cookie = headers(&[("set-cookie", "session=abc")]);
        match req.path() {
            "/events" | "/live" => {
                let kind = match req.path() {
                    "/events" => "text/event-stream; charset=utf-8",
                    _ => "text/plain",
                };
                out.send_head(StatusCode::OK, headers(&[("content-type", kind)]));
                out.write(b"first").await.unwrap();
                // Long enough for a firewall that waits for the end to fail.
                time::sleep(Duration::from_millis(300)).await;
                out.write(b"second").await.unwrap();
                out.finish(None);
            }
            "/endless-leak" => {
                out.send_head(StatusCode::OK, headers(&[("x-secret", "leaked")]));
                while out.write(&[b'x'; 1000]).await.is_ok() {
                    time::sleep(Duration::from_millis(1)).await;
                }
                self.log.lock().unwrap().push("stopped");
            }
            "/trailers" => {
                out.send_head(StatusCode::OK, HeaderList::new());
                out.write(b"data").await.unwrap();
                out.finish(Some(headers(&[("x-sum", "42")])));
            }
            "/sized" => {
                out.send_sized_head(StatusCode::OK, cookie, 5000);
                for _ in 0..5 {
                    if out.write(&[b'x'; 1000]).await.is_err() {
                        return;
                    }
                }
                out.finish(None);
            }
            "/abort" => {
                out.send_sized_head(StatusCode::OK, cookie, 5000);
                out.write(b"x").await.unwrap();
                out.abort();
            }
            "/abort-held" => {
                out.send_head(StatusCode::OK, cookie);
                out.write(b"x").await.unwrap();
                time::sleep(Duration::from_millis(5)).await;
                out.abort();
            }
            "/panic" => panic!("a fault in the service"),
            "/ws" => {
                let mut socket = ws::accept(&req, body, out).unwrap();
                while let Ok(Some(message)) = socket.recv().await {
                    socket.send(&message).await.unwrap();
                }
            }
            _ => {
                let (status, mut list, data) = self.call(req).await.into_parts();
                if data.is_empty() {
                    return out.respond(status, list);
                }
                list.append(HeaderList::new());
                out.send_head(status, list);
                // In pieces, as a page generator does.
                for piece in data.as_bytes().chunks(700) {
                    if out.write(piece).await.is_err() {
                        return;
                    }
                    time::sleep(Duration::from_millis(1)).await;
                }
                out.finish(None);
            }
        }
    }
}

fn server(
    streamed: bool,
    layer: impl Fn(Firewall) -> Firewall + Send + 'static,
) -> (Server, Arc<Mutex<Vec<&'static str>>>) {
    let mut rule = Rule::new(
        900_002,
        Phase::ResponseHeaders,
        TargetKind::ResponseHeaders,
        op::contains("leaked"),
    );
    rule.severity = Severity::Critical;
    rule.confidence = Confidence::Certain;
    let waf = Waf::builder().rules([rule]).build().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
    let server = Server::start(move || {
        let app = App {
            streamed,
            log: log.clone(),
        };
        app.layer(layer(Firewall::new(&waf)).on_decision(move |_, decision| {
            let what = if decision.is_blocked() {
                "blocked"
            } else {
                "passed"
            };
            log.lock().unwrap().push(what);
        }))
    });
    (server, seen)
}

fn inspected(streamed: bool) -> (Server, Arc<Mutex<Vec<&'static str>>>) {
    server(streamed, |f| f.inspect_responses(LIMIT))
}

#[test]
fn a_leak_is_replaced_by_the_block_response() {
    for streamed in [false, true] {
        let (server, log) = inspected(streamed);
        for path in ["/leak", "/leak-in-header"] {
            let reply = server.get(path);
            assert_eq!((reply.status, reply.text().as_str()), (403, "Forbidden\n"));
            // It belonged to the response that was refused.
            assert_eq!(reply.header("set-cookie"), None);
        }
        assert_eq!(*log.lock().unwrap(), ["blocked", "blocked"]);
    }
}

#[test]
fn nothing_is_inspected_unless_asked_for() {
    for streamed in [false, true] {
        let (server, _) = server(streamed, |f| f);
        let reply = server.get("/leak");
        assert_eq!((reply.status, reply.text().as_str()), (200, KEY));
        assert_eq!(server.get("/leak-in-header").status, 200);
    }
}

#[test]
fn other_responses_arrive_as_they_were_sent() {
    for streamed in [false, true] {
        for inspect in [false, true] {
            let (server, _) = server(streamed, move |f| {
                if inspect {
                    f.inspect_responses(LIMIT)
                } else {
                    f
                }
            });
            let reply = server.get("/created");
            assert_eq!((reply.status, reply.text().as_str()), (201, "made"));
            assert_eq!(reply.header("set-cookie"), Some("session=abc"));
            assert_eq!(server.get("/empty").status, 204);
            for size in [0, 1, LIMIT - 1, LIMIT, LIMIT + 1, 70_000] {
                let reply = server.get(&format!("/{size}"));
                assert!(reply.whole && reply.body.len() == size, "{size}");
            }
            // Too long to hold, and refusing it would refuse every download.
            assert_eq!(server.get("/large-leak").status, 200);
            let mut client = server.connect();
            client
                .send(b"HEAD /1000 HTTP/1.1\r\nHost: a\r\n\r\nGET /5 HTTP/1.1\r\nHost: a\r\n\r\n");
            assert_eq!(client.reply(true).status, 200);
            assert_eq!(client.reply(false).text(), "xxxxx");
        }
    }
}

#[test]
fn what_was_held_goes_out_with_its_length() {
    let (server, _) = inspected(true);
    assert_eq!(server.get("/900").header("content-length"), Some("900"));
}

#[test]
fn a_response_keeps_its_announced_length_and_its_trailers() {
    for inspect in [false, true] {
        let (server, _) = server(true, move |f| {
            if inspect {
                f.inspect_responses(LIMIT)
            } else {
                f
            }
        });
        let reply = server.get("/sized");
        assert_eq!(reply.header("content-length"), Some("5000"));
        assert!(reply.whole && reply.body.len() == 5000);
        let reply = server.send("HEAD", "/sized", &[], b"");
        assert_eq!(reply.header("content-length"), Some("5000"));
        let reply = server.get("/trailers");
        assert_eq!(
            (reply.text().as_str(), reply.trailers.as_str()),
            ("data", "x-sum: 42\r\n")
        );
    }
}

/// An event has to arrive when it happens.
#[test]
fn live_responses_are_not_held() {
    let (server, log) = server(true, |f| {
        f.inspect_responses(LIMIT).live(|req| req.path() == "/live")
    });
    for path in ["/events", "/live"] {
        let mut client = server.connect();
        client.send(format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes());
        client.head();
        let start = std::time::Instant::now();
        assert_eq!(client.chunk().unwrap().unwrap(), b"first");
        assert_eq!(client.chunk().unwrap().unwrap(), b"second");
        assert!(
            start.elapsed() > Duration::from_millis(150),
            "both came at once"
        );
    }
    assert_eq!(log.lock().unwrap().len(), 2);
}

/// A refused response must not keep its service at work for ever.
#[test]
fn the_service_of_a_refused_stream_is_told_to_stop() {
    let (server, log) = inspected(true);
    assert_eq!(server.get("/endless-leak").status, 403);
    for _ in 0..1000 {
        if log.lock().unwrap().len() == 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*log.lock().unwrap(), ["blocked", "stopped"]);
}

/// A response that broke off must not look complete.
#[test]
fn a_failure_of_the_service_stays_one() {
    for inspect in [false, true] {
        let (server, _) = server(true, move |f| {
            if inspect {
                f.inspect_responses(LIMIT)
            } else {
                f
            }
        });
        let reply = server.get("/abort");
        assert!(!reply.whole || reply.status == 500, "{reply:?}");
        let reply = server.get("/abort-held");
        assert!(!reply.whole || reply.status == 500, "{reply:?}");
        assert_eq!(server.get("/panic").status, 500);
        assert_eq!(server.get("/5").text(), "xxxxx");
    }
}

#[test]
fn a_websocket_works() {
    for inspect in [false, true] {
        let (server, log) = server(true, move |f| {
            if inspect {
                f.inspect_responses(LIMIT)
            } else {
                f
            }
        });
        let mut client = server.connect();
        client.send(
            b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: WebSocket\r\n\
              Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        );
        assert_eq!(client.head().status, 101);
        for word in ["one", "two"] {
            // A masked text frame, with a mask of zeros.
            let mut frame = vec![0x81, 0x80 | word.len() as u8, 0, 0, 0, 0];
            frame.extend_from_slice(word.as_bytes());
            client.send(&frame);
            let mut want = vec![0x81, word.len() as u8];
            want.extend_from_slice(word.as_bytes());
            assert_eq!(client.take(want.len()).unwrap(), want);
        }
        assert_eq!(*log.lock().unwrap(), ["passed"]);
    }
}
