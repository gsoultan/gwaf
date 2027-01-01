// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Holds the schemas read from gRPC descriptors and learned from traffic to those
//! of the Go library.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice
)]

mod common;

use std::fmt::Write as _;

use common::schemas::{describe, hex};
use common::{number, read, unhex};
use gwaf::Waf;
use gwaf::schema::infer::{Learner, Limits, to_openapi};
use gwaf::schema::{Schema, grpc};

fn text(hex: &str) -> String {
    String::from_utf8(unhex(hex)).unwrap()
}

#[test]
fn descriptors_mean_the_same() {
    let recording = read("grpc.txt", "gwaf-golden-grpc 1\n");
    let (mut read, mut errors) = (0, 0);
    for case in recording.split("\nD ").skip(1) {
        let (head, want) = case.split_once('\n').unwrap();
        let head: Vec<_> = head.split(' ').collect();
        let options = grpc::Options {
            strict: head[0] == "true",
            assume_no_body: head[1] == "true",
            max_depth: number(head[2]),
        };
        let mut got = String::new();
        match grpc::parse(&unhex(head[3]), options) {
            Err(_) => got.push_str("error"),
            Ok(api) => {
                describe(&mut got, &api.operations);
                let (fields, inert) = (api.fields, api.inert);
                writeln!(got, "r {} {fields} {inert}", api.operations.len()).unwrap();
                for reason in api.skipped {
                    writeln!(got, "s {reason}").unwrap();
                }
            }
        }
        if want.trim_end() == "error" {
            // Go also looks at the parts that say nothing about requests.
            errors += 1;
            continue;
        }
        read += 1;
        let lines = got.trim_end().lines().zip(want.lines());
        let different: Vec<_> = lines.filter(|(got, want)| got != want).take(3).collect();
        assert_eq!(different, [], "{options:?} {}", head[3]);
        assert_eq!(got.lines().count(), want.trim_end().lines().count());
    }
    assert!(read > 3000 && errors > 50, "{read} read, {errors} errors");
}

#[test]
fn a_draft_is_the_same() {
    let recording = read("infer.txt", "gwaf-golden-infer 1\n");
    let mut drafted = 0;
    for case in recording.split("\nL ").skip(1) {
        let (head, rest) = case.split_once('\n').unwrap();
        let head: Vec<_> = head.split(' ').map(number).collect();
        let mut learner = Learner::new(Limits {
            max_operations: head[0],
            max_fields: head[1],
            max_name_length: head[2],
            min_samples: head[3] as u64,
        });
        let is_request = |l: &&str| l.starts_with("r ");
        for line in rest.lines().take_while(is_request) {
            let f: Vec<_> = line.split(' ').skip(1).map(text).collect();
            let pairs = f[2..].chunks(2).map(|p| (&*p[0], &*p[1]));
            learner.observe(&f[0], &f[1], pairs);
        }
        let want: Vec<_> = rest.lines().skip_while(is_request).collect();
        let draft = learner.draft();
        drafted += draft.len();
        let mut got = String::new();
        describe(&mut got, &draft);
        let s = learner.stats();
        let (observed, routes, fields) = (s.observed, s.dropped_operations, s.dropped_fields);
        writeln!(got, "s {observed} {routes} {fields}").unwrap();
        let document = to_openapi("a <b> & \"c\" é", &draft);
        assert_eq!(document, text(&want.last().unwrap()[2..]));
        writeln!(got, "d {}", hex(document)).unwrap();
        assert_eq!(got.trim_end(), want.join("\n"), "{rest}");
    }
    assert!(drafted > 500, "only {drafted} routes drafted");
}

/// A field of a message that holds bytes.
fn bytes(number: u8, value: &[u8]) -> Vec<u8> {
    let length = value.len();
    let length = [length as u8 | 0x80, (length >> 7) as u8];
    [&[number << 3 | 2], &length[..], value].concat()
}

fn numeric(number: u8, value: u8) -> Vec<u8> {
    vec![number << 3, value]
}

#[test]
fn calls_are_held_to_the_descriptor() {
    let field = |number, kind, more: Vec<u8>| {
        bytes(2, &[numeric(3, number), numeric(5, kind), more].concat())
    };
    let all = [
        bytes(1, b"All"),
        field(1, 9, vec![]),
        field(2, 5, numeric(4, 3)),
        field(3, 12, vec![]),
        field(4, 11, bytes(6, b".not.Here")),
        field(5, 5, vec![]),
    ];
    let method = |name: &[u8]| {
        bytes(
            2,
            &[bytes(1, name), bytes(2, &[b".", name].concat())].concat(),
        )
    };
    let service = [bytes(1, b"S"), method(b"All"), method(b"Empty")].concat();
    let file = [
        bytes(4, &all.concat()),
        bytes(4, &bytes(1, b"Empty")),
        bytes(6, &service),
    ];
    let options = grpc::Options {
        strict: true,
        assume_no_body: true,
        ..grpc::Options::default()
    };
    let api = grpc::parse(&bytes(1, &file.concat()), options).unwrap();
    let schema = Schema::new(api.operations).unwrap();
    let waf = Waf::builder().schema(schema).build().unwrap();

    let is_blocked = |method: &str, message: &[u8]| {
        let mut tx = waf.transaction();
        tx.set_request_line("POST", format!("/S/{method}"), "HTTP/2.0");
        tx.add_request_header("Content-Type", "application/grpc");
        tx.process_request_headers();
        tx.set_request_body([&[0, 0, 0, 0, message.len() as u8], message].concat());
        tx.process_request_body().is_blocked()
    };
    let inner = bytes(6, b"hello");
    for (name, method, message) in [
        ("text", "All", bytes(1, b"hello")),
        (
            "text that also reads as a message",
            "All",
            bytes(1, b"J 0123456789abcdefghijklmnopqrstuv"),
        ),
        ("numbers in one field", "All", bytes(2, b"\x01\x02\xac\x02")),
        ("a message in bytes", "All", bytes(3, &inner)),
        ("a message of an unknown type", "All", bytes(4, &inner)),
        ("an empty message", "Empty", vec![]),
    ] {
        assert!(!is_blocked(method, &message), "{name}");
    }
    for (name, method, message) in [
        ("text for a number", "All", bytes(5, b"hello")),
        ("an unknown field", "All", bytes(9, b"hello")),
        ("a field of a message without", "Empty", bytes(1, b"hello")),
        ("an attack", "All", bytes(1, b"1' OR 1=1--")),
    ] {
        assert!(is_blocked(method, &message), "{name}");
    }
}

#[test]
fn no_value_is_kept() {
    let mut learner = Learner::new(Limits {
        min_samples: 1,
        ..Limits::default()
    });
    learner.observe("GET", "/login", [("token", "hunter2hunter2")]);
    let all = format!("{learner:?} {}", to_openapi("", &learner.draft()));
    assert!(!all.contains("hunter2") && all.contains("token"), "{all}");
}
