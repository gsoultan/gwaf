// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Once their memory has grown to fit, neither the prefilter nor a whole
//! transaction in which nothing is found may allocate.

#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{golden_lines, parse_phases, read, unhex, values};
use gwaf::detect::{Detector as _, shelli::Shelli, sqli::Sqli, ssti::Ssti, xss::Xss};
use gwaf::testing::Scratch;
use gwaf::{
    Action, Confidence, Decision, Exhausted, FuelMeter, Phase, Rule, TargetKind, Transform, Waf,
    cost,
};

struct Counting;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is passed to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the caller's promises are the ones `System` needs.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as above.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: as above.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

// The only test in this file: another one running beside it would be counted too.
#[test]
fn the_warm_path_does_not_allocate() {
    let text = golden_lines();
    let phases = parse_phases(&mut text.lines().enumerate().peekable());
    let values: Vec<_> = ["benign", "evasion", "mutated"]
        .into_iter()
        .flat_map(|set| values(&text, set).take(20_000))
        .collect();
    assert!(values.len() > 20_000);

    let mut scratch = Scratch::default();
    let mut candidates = 0;
    let mut pass = || {
        let before = ALLOCATIONS.load(Ordering::Relaxed);
        for v in &values {
            for p in &phases {
                let mut meter = FuelMeter::new(cost::DEFAULT_LIMIT);
                let done: Result<(), Exhausted> = p.prefilter.run(
                    v,
                    &mut meter,
                    &mut scratch,
                    |_| true,
                    |_, _, c, _| {
                        candidates += c.iter().count();
                        Ok(())
                    },
                );
                done.unwrap();
            }
        }
        ALLOCATIONS.load(Ordering::Relaxed) - before
    };
    // The first pass grows the scratch memory, which also shows the counter works.
    assert!(pass() > 0);
    assert_eq!(pass(), 0);
    assert!(candidates > 0);

    whole_requests();
}

struct Request {
    line: [Vec<u8>; 3],
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Vec<u8>,
}

fn whole_requests() {
    use TargetKind as T;
    let request = [
        T::RequestLine,
        T::RequestHeaders,
        T::RequestCookies,
        T::Args,
        T::ArgNames,
        T::ArgsGet,
        T::ArgsPost,
        T::ArgsJoined,
        T::RequestBody,
        T::FileNames,
    ];
    let mut rules = Vec::new();
    let mut add = |op: std::sync::Arc<dyn gwaf::Operator>| {
        for (phase, targets) in [
            (Phase::RequestHeaders, &request[..6]),
            (Phase::RequestBody, &request[..]),
            (Phase::ResponseBody, &[T::ResponseStatus, T::ResponseBody]),
        ] {
            let id = 1_000_001 + rules.len() as u32;
            rules.push(Rule {
                targets: targets.iter().map(|&t| t.into()).collect(),
                transforms: vec![Transform::UrlDecode, Transform::Lowercase],
                actions: vec![Action::Block],
                confidence: Confidence::Certain,
                op: std::sync::Arc::clone(&op),
                ..Rule::new(id, phase, T::Args, Sqli.operator())
            });
        }
    };
    add(std::sync::Arc::new(Sqli.operator()));
    add(std::sync::Arc::new(Xss.operator()));
    add(std::sync::Arc::new(Shelli.operator()));
    add(std::sync::Arc::new(Ssti.operator()));
    let waf = Waf::builder().rules(rules).build().unwrap();

    let text = read("decisions.txt", "gwaf-golden-decisions 1\n");
    let mut requests: Vec<Request> = text
        .split("\nr ")
        .skip(1)
        .map(|record| {
            let fields = |kind: char| {
                let lines = record.lines().filter(move |l| l.starts_with(kind));
                lines.map(|l| l.split(' ').skip(1).map(unhex).collect::<Vec<_>>())
            };
            let head: Vec<&str> = record.lines().next().unwrap().split(' ').collect();
            Request {
                line: [1, 2, 3].map(|i| unhex(head[i])),
                headers: fields('h').map(|f| (f[0].clone(), f[1].clone())).collect(),
                body: fields('b').next().map(|f| f[0].clone()).unwrap_or_default(),
            }
        })
        .collect();
    requests.retain(|r| run(&waf, r).iter().all(is_clean));
    let with_body = requests.iter().filter(|r| !r.body.is_empty()).count();
    assert!(with_body > 2_000, "{with_body} of {}", requests.len());

    let pass = || {
        let before = ALLOCATIONS.load(Ordering::Relaxed);
        for r in &requests {
            assert!(run(&waf, r).iter().all(is_clean));
        }
        ALLOCATIONS.load(Ordering::Relaxed) - before
    };
    pass();
    assert_eq!(pass(), 0);
}

fn is_clean(d: &Decision) -> bool {
    d.reason() == gwaf::Reason::NoMatch
}

fn run(waf: &Waf, r: &Request) -> [Decision; 3] {
    let mut tx = waf.transaction();
    let [method, target, protocol] = &r.line;
    tx.set_request_line(method, target, protocol);
    for (name, value) in &r.headers {
        tx.add_request_header(name, value);
    }
    let headers = tx.process_request_headers();
    tx.set_request_body(&r.body);
    let body = tx.process_request_body();
    tx.set_response_status(200);
    tx.add_response_header("Content-Length", "9");
    tx.write_response_body("some ");
    tx.write_response_body("page");
    [headers, body, tx.process_response_body()]
}
