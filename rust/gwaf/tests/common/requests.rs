// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Puts recorded requests through a firewall and compares what it reads, matches
//! and decides with the recording.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use gwaf::audit::{Log, Record, Request};
use gwaf::{Decision, Reason, Resolver, Transaction, Waf};

use crate::common::{number, unhex};

/// Where a configuration's operators and [`compare`] write what happens.
pub type Out = Arc<Mutex<String>>;

/// How often each kind of value was read, rule matched and decision made.
pub struct Counts(BTreeMap<String, usize>);

impl Counts {
    /// Fails unless `what` was recorded more than `least` times. That both sides
    /// agree means something only where both had something to say.
    pub fn more_than(&self, least: usize, what: &str) {
        let n = self.0.get(what).copied().unwrap_or_default();
        assert!(n > least, "{what}: recorded {n} times");
    }
}

/// Compares every request of `text`. `configure` makes the firewall of a
/// configuration, or nothing to leave its requests out.
pub fn compare(text: &str, configure: impl Fn(&str, &Out) -> Option<Waf>) -> Counts {
    let out = Out::default();
    let mut wafs = BTreeMap::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut damaged = 0;
    let mut wrong: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for record in text.split("\nr ").skip(1) {
        let config = record.split_once(' ').unwrap().0;
        let waf = wafs
            .entry(config)
            .or_insert_with(|| configure(config, &out));
        let Some(waf) = waf else { continue };
        out.lock().unwrap().clear();
        run(waf, record, &out, config.starts_with("values"));
        let is_answer = |l: &&str| l.starts_with(['v', 'm', 'd', 'j']);
        let want: Vec<&str> = record.lines().skip(1).filter(is_answer).collect();
        for line in &want {
            let f: Vec<&str> = line.split(' ').collect();
            let what = match f[0] {
                "v" => format!("value of {}", f[1]),
                "m" => format!("match of {}", number(f[1])),
                "j" => "record".into(),
                _ => format!("{} {}", f[2], f[3]),
            };
            *counts.entry(what).or_default() += 1;
        }
        // Go names the package an error comes from.
        let prefix = hex(b"not structured: body: ");
        let without = hex(b"not structured: ");
        let want: Vec<String> = want.iter().map(|l| l.replace(&prefix, &without)).collect();
        let want: Vec<&str> = want.iter().map(String::as_str).collect();
        let got = out.lock().unwrap();
        let got: Vec<&str> = got.lines().collect();
        // What is kept of a damaged body, and what the damage is called, is up to
        // how it is decompressed. Both must find it, and decide the same.
        let verdict = |lines: &[&str]| {
            let last = lines.iter().rfind(|l| l.starts_with('d'))?;
            last.split(' ').nth(2).map(str::to_owned)
        };
        if want.iter().any(|l| l.contains(" undecidable ")) && verdict(&got) == verdict(&want) {
            damaged += 1;
            continue;
        }
        if got != want {
            let at = got.iter().zip(&want).take_while(|(a, b)| a == b).count();
            let asked: String = record
                .lines()
                .enumerate()
                .filter(|(i, l)| *i == 0 || !is_answer(l))
                .fold(String::new(), |s, (_, l)| s + "  " + &readable(l) + "\n");
            wrong.entry(config).or_default().push(format!(
                "{asked}  go  {}\n  us  {}",
                want.get(at).map_or("-".into(), |l| readable(l)),
                got.get(at).map_or("-".into(), |l| readable(l)),
            ));
        }
    }
    let mut message = String::new();
    for (config, all) in &mut wrong {
        all.sort_by_key(String::len);
        let _ = writeln!(message, "{config} differs on {} requests", all.len());
        for w in all.iter().take(3) {
            let _ = writeln!(message, "{w}");
        }
    }
    assert!(message.is_empty(), "{message}");

    assert!(damaged < text.matches("\nr ").count() / 20, "{damaged}");
    Counts(counts)
}

#[derive(Debug)]
struct Geo;

impl Resolver for Geo {
    fn name(&self) -> &str {
        "geo"
    }

    fn resolve(&self, emit: &mut dyn FnMut(&str, &[u8])) {
        emit("country", b"XX");
        emit("", b"PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==");
    }
}

/// Puts a recorded request through `waf` and writes down what comes of it.
fn run(waf: &Waf, record: &str, out: &Out, values: bool) {
    let lines = |kind: &'static str| {
        record.lines().filter_map(move |l| {
            let (k, rest) = l.split_once(' ')?;
            (k == kind).then_some(rest)
        })
    };
    let pairs = |kind| {
        lines(kind).map(|l| {
            let (name, value) = l.split_once(' ').unwrap();
            (unhex(name), unhex(value))
        })
    };
    let head: Vec<&str> = record.lines().next().unwrap().split(' ').collect();

    let mut tx = waf.transaction();
    tx.set_remote_addr("192.0.2.1");
    if values {
        tx.add_resolver(Arc::new(Geo));
    }
    tx.set_request_line(unhex(head[1]), unhex(head[2]), unhex(head[3]));
    for (name, value) in pairs("h") {
        tx.add_request_header(name, value);
    }
    let (method, path) = (unhex(head[1]), unhex(head[2]));
    let request = Request {
        method: &method,
        path: &path,
        client_ip: "192.0.2.1",
        route: "<&\u{2028}\u{1}\u{8}\u{7f}>",
    };
    let times = lines("j").map(|l| l.split_once(' ').unwrap().0.parse().unwrap());
    let mut log = times.map(|nanos| (nanos, request));
    let d = tx.process_request_headers();
    describe(out, &tx, 1, &d, &mut log);
    if let Some(body) = lines("b").next() {
        tx.set_request_body(unhex(body));
    }
    let d = tx.process_request_body();
    describe(out, &tx, 2, &d, &mut log);
    let Some(status) = lines("s").next() else {
        return;
    };
    tx.set_response_status(status.parse().unwrap());
    for (name, value) in pairs("p") {
        tx.add_response_header(name, value);
    }
    let d = tx.process_response_headers();
    describe(out, &tx, 3, &d, &mut log);
    for chunk in lines("c") {
        tx.write_response_body(unhex(chunk));
    }
    let d = tx.process_response_body();
    describe(out, &tx, 4, &d, &mut log);
}

fn describe<'a>(
    out: &Out,
    tx: &Transaction,
    phase: u32,
    d: &Decision,
    log: &mut impl Iterator<Item = (u64, Request<'a>)>,
) {
    let mut out = out.lock().unwrap();
    for m in tx.matches() {
        writeln!(
            out,
            "m {} {} {} {} {} {} {}",
            m.rule.id,
            m.target as u8,
            hex(m.key),
            m.span.off,
            m.span.len,
            m.reading.to_string().replace(' ', "_"),
            m.score
        )
        .unwrap();
    }
    // Go does not say what an accepting rule matched.
    let is_accepted = d.reason() == Reason::Rule && d.status() == 0;
    let f = d.finding();
    let matched = f.filter(|_| !is_accepted);
    let (violation, at) = tx
        .schema_violation()
        .map_or(("none", ""), |(v, at)| (v.name(), at));
    writeln!(
        out,
        "d {phase} {} {} {} {} {} {} {} {} {} {} {} {violation} {}",
        d.verdict().name(),
        d.reason().name(),
        d.status(),
        d.score(),
        f.map_or(0, |f| f.rule().id.0),
        d.rules_evaluated(),
        tx.fuel_spent(),
        hex(matched.map_or(&[], |f| f.key())),
        hex(f.map_or(&[], |f| f.path())),
        hex(matched.map_or(&[], |f| f.matched())),
        hex(d.detail().unwrap_or_default().as_bytes()),
        hex(at.as_bytes())
    )
    .unwrap();
    if is_accepted || !d.is_blocked() && f.is_none() {
        return;
    }
    let (nanos, request) = log.next().unwrap_or_default();
    let record = Record {
        time: UNIX_EPOCH + Duration::from_nanos(nanos),
        decision: d,
        request,
    };
    let log = Log::new(Vec::new());
    log.write(&record).unwrap();
    writeln!(out, "j {nanos} {}", hex(&log.into_inner())).unwrap();
}

pub fn hex(b: &[u8]) -> String {
    if b.is_empty() {
        return "-".into();
    }
    b.iter().fold(String::new(), |mut s, c| {
        let _ = write!(s, "{c:02x}");
        s
    })
}

/// A line with its hexadecimal fields as text.
fn readable(line: &str) -> String {
    let show = |f: &str| {
        let is_hex =
            f.len() > 3 && f.len().is_multiple_of(2) && f.bytes().all(|c| c.is_ascii_hexdigit());
        if is_hex {
            format!("'{}'", unhex(f).escape_ascii())
        } else {
            f.into()
        }
    };
    line.split(' ').map(show).collect::<Vec<_>>().join(" ")
}
