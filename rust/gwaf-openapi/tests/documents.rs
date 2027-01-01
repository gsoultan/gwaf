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

use common::read;
use gwaf::schema::{Field, Format, Kind};
use gwaf_openapi::{Error, Options, parse};

fn hex(s: impl AsRef<[u8]>) -> String {
    s.as_ref().iter().fold(String::new(), |mut out, b| {
        write!(out, "{b:02x}").unwrap();
        out
    })
}

fn unhex(s: &str) -> Vec<u8> {
    let digit = |i| u8::from_str_radix(&s[i..i + 2], 16).unwrap();
    (0..s.len()).step_by(2).map(digit).collect()
}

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
    for op in &api.operations {
        let (method, path) = (&op.method, hex(&op.path));
        let (strict, no_body, optional) = (op.strict, op.no_body, op.optional_body);
        writeln!(out, "o {method} {path} {strict} {no_body} {optional}").unwrap();
        for (place, fields) in [("q", &op.query), ("b", &op.body)] {
            for field in fields {
                write_field(&mut out, place, field);
            }
        }
    }
    let (operations, fields, inert) = (api.operations.len(), api.fields, api.inert);
    writeln!(out, "r {operations} {fields} {inert}").unwrap();
    for reason in &api.skipped {
        writeln!(out, "s {reason}").unwrap();
    }
    out
}

fn write_field(out: &mut String, place: &str, f: &Field) {
    let (kind, format) = match &f.kind {
        Kind::Unknown => ("unknown", ""),
        Kind::String(f) => ("string", format_name(*f)),
        Kind::Integer => ("integer", ""),
        Kind::Number => ("number", ""),
        Kind::Boolean => ("boolean", ""),
        Kind::Enum(_) => ("enum", ""),
        Kind::Array => ("array", ""),
        Kind::Object => ("object", ""),
    };
    let format = if format.is_empty() { "none" } else { format };
    let (name, required, nullable, max) = (hex(&f.name), f.required, f.nullable, f.max_length);
    write!(
        out,
        "{place} {name} {kind} {format} {required} {nullable} {max}"
    )
    .unwrap();
    if let Kind::Enum(values) = &f.kind {
        values
            .iter()
            .for_each(|v| write!(out, " {}", hex(v)).unwrap());
    }
    out.push('\n');
}

const fn format_name(f: Format) -> &'static str {
    match f {
        Format::Any => "none",
        Format::Uuid => "uuid",
        Format::DateTime => "date-time",
        Format::Date => "date",
        Format::Email => "email",
        Format::Hex => "hex",
        Format::Base64 => "base64",
        Format::Ipv4 => "ipv4",
    }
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
