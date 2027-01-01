// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! A server on a thread of its own, and a blocking client that shows what came
//! over the wire.

#![allow(
    dead_code,
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice
)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use kinetio_http::{Config, Service, Shutdown, serve_on};

pub const KEY: &str = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n";

pub struct Server {
    pub addr: SocketAddr,
    shutdown: Shutdown,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    pub fn start<S: Service + 'static>(make: impl FnOnce() -> S + Send + 'static) -> Self {
        let shutdown = Shutdown::new();
        let handle = shutdown.clone();
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            kinetio::Runtime::new().unwrap().block_on(async move {
                let listener = kinetio::net::TcpListener::bind("127.0.0.1:0").unwrap();
                tx.send(listener.local_addr().unwrap()).unwrap();
                let mut config = Config::default();
                config.max_body_size = 16 << 20;
                config.shutdown_grace = Duration::from_millis(200);
                serve_on(listener, make(), config, Some(handle))
                    .await
                    .unwrap();
            });
        });
        Self {
            addr: rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            shutdown,
            thread: Some(thread),
        }
    }

    pub fn connect(&self) -> Client {
        Client::connect(self.addr)
    }

    pub fn send(&self, method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        let mut client = self.connect();
        client.send(&request(method, target, headers, body));
        client.reply(method == "HEAD")
    }

    pub fn get(&self, target: &str) -> Reply {
        self.send("GET", target, &[], b"")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shutdown.shutdown();
        let thread = self.thread.take().unwrap();
        if thread.join().is_err() && !std::thread::panicking() {
            panic!("the server failed");
        }
    }
}

pub fn request(method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("{method} {target} HTTP/1.1\r\n");
    if !headers.iter().any(|(name, _)| *name == "Host") {
        out += "Host: api.example.com\r\n";
    }
    for (name, value) in headers {
        out += &format!("{name}: {value}\r\n");
    }
    if !body.is_empty() {
        out += &format!("Content-Length: {}\r\n", body.len());
    }
    out += "\r\n";
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub head: String,
    pub body: Vec<u8>,
    pub trailers: String,
    /// Whether the response ended as its head said.
    pub whole: bool,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub struct Client {
    pub stream: TcpStream,
    pending: Vec<u8>,
}

impl Client {
    pub fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        let limit = Some(Duration::from_secs(10));
        stream.set_read_timeout(limit).unwrap();
        stream.set_nodelay(true).unwrap();
        Self {
            stream,
            pending: Vec::new(),
        }
    }

    pub fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).unwrap();
    }

    fn fill(&mut self) -> bool {
        let mut chunk = [0u8; 65536];
        match self.stream.read(&mut chunk) {
            Ok(0) => false,
            Ok(n) => {
                self.pending.extend_from_slice(&chunk[..n]);
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => false,
            Err(e) => panic!("no answer: {e}"),
        }
    }

    /// Waits until `n` bytes are here and takes them.
    pub fn take(&mut self, n: usize) -> Option<Vec<u8>> {
        while self.pending.len() < n {
            if !self.fill() {
                return None;
            }
        }
        Some(self.pending.drain(..n).collect())
    }

    fn until(&mut self, end: &str) -> Option<String> {
        let mut from = 0;
        loop {
            let found = self.pending[from..]
                .windows(end.len())
                .position(|w| w == end.as_bytes());
            if let Some(at) = found {
                let text = self.take(from + at + end.len()).unwrap();
                return Some(String::from_utf8(text).unwrap());
            }
            from = self.pending.len().saturating_sub(end.len());
            if !self.fill() {
                return None;
            }
        }
    }

    pub fn head(&mut self) -> Reply {
        let head = self.until("\r\n\r\n").expect("the server did not answer");
        Reply {
            status: head[9..12].parse().unwrap(),
            head,
            body: Vec::new(),
            trailers: String::new(),
            whole: true,
        }
    }

    /// The next chunk, or the trailers after the last.
    pub fn chunk(&mut self) -> Option<Result<Vec<u8>, String>> {
        let line = self.until("\r\n")?;
        let n = usize::from_str_radix(line.trim(), 16).unwrap();
        if n > 0 {
            let chunk = self.take(n)?;
            self.take(2)?;
            return Some(Ok(chunk));
        }
        let mut trailers = String::new();
        loop {
            let line = self.until("\r\n")?;
            if line == "\r\n" {
                return Some(Err(trailers));
            }
            trailers += &line;
        }
    }

    pub fn reply(&mut self, head_only: bool) -> Reply {
        let mut reply = self.head();
        if head_only {
            return reply;
        }
        if reply.header("transfer-encoding").is_some() {
            loop {
                match self.chunk() {
                    Some(Ok(chunk)) => reply.body.extend(chunk),
                    Some(Err(trailers)) => {
                        reply.trailers = trailers;
                        return reply;
                    }
                    None => {
                        reply.whole = false;
                        return reply;
                    }
                }
            }
        }
        let n: usize = reply
            .header("content-length")
            .map_or(0, |v| v.parse().unwrap());
        match self.take(n) {
            Some(body) => reply.body = body,
            None => reply.whole = false,
        }
        reply
    }
}
