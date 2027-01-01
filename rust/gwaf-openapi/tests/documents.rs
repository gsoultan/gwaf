// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Holds what is made of a document to what the Go library makes of it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice
)]

#[path = "../../gwaf/tests/common/mod.rs"]
mod common;

use std::fmt::Write as _;

use common::schemas::describe;
use common::{read, unhex};
use gwaf_openapi::{Error, Options, parse};

fn record(document: &[u8], options: Options) -> String {
    let api = match parse(document, options) {
        Ok(api) => api,
        Err(e) => {
            let name = match e {
                Error::NotOpenApi => "not_openapi",
                Error::UnsupportedVersion(_) => "version",
                Error::TooComplex => "complex",
                _ => "document",
            };
            return format!("error {name}\n");
        }
    };
    let mut out = String::new();
    describe(&mut out, &api.operations);
    let (operations, fields, inert) = (api.operations.len(), api.fields, api.inert);
    writeln!(out, "r {operations} {fields} {inert}").unwrap();
    for reason in &api.skipped {
        writeln!(out, "s {reason}").unwrap();
    }
    out
}

#[test]
fn documents_mean_the_same() {
    let text = read("openapi.txt", "gwaf-golden-openapi 1\n");
    let mut documents = 0;
    let mut wrong = 0;
    for case in text.split("\nD ").skip(1) {
        let (head, want) = case.split_once('\n').unwrap();
        let head: Vec<_> = head.split(' ').collect();
        let options = Options {
            strict: head[0] == "true",
            assume_no_body: head[1] == "true",
        };
        let document = unhex(head[2]);
        let got = record(&document, options);
        documents += 1;
        if got.trim_end() != want.trim_end() {
            wrong += 1;
            if wrong < 6 {
                let lines = got.lines().zip(want.lines());
                let diff = lines.filter(|(g, w)| g != w).take(3);
                let diff: Vec<_> = diff.collect();
                let text = String::from_utf8_lossy(&document);
                let text: String = text.chars().take(300).collect();
                println!(
                    "{options:?} {diff:#?}\n{text}\n{:?}\n",
                    parse(&document, options).err()
                );
            }
        }
    }
    assert_eq!(wrong, 0, "of {documents} documents");
    assert!(documents > 2000, "only {documents} documents");
}
