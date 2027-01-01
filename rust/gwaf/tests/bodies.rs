// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Holds every body parser to what its Go original makes of the same bodies.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Instant;

use common::{read, unhex};
use gwaf::testing::body;

#[test]
fn every_body_is_taken_apart_as_go_does() {
    let text = read("bodies.txt", "gwaf-golden-bodies 1\n");
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut wrong: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for record in text.split("\nb ").skip(1) {
        let record = record.trim_end();
        let (head, want) = record.split_once('\n').unwrap_or((record, ""));
        let f: Vec<&str> = head.split(' ').collect();
        let (what, small, src) = (f[0], f[1] == "s", unhex(f[2]));
        *counts.entry(what).or_default() += 1;
        for line in want.lines() {
            let result = match line.split_once(' ') {
                Some(("error" | "too" | "not", _)) => line,
                Some((first, _)) => first,
                None => line,
            };
            *counts.entry(result).or_default() += 1;
        }
        let got = body(what, &src, small);
        // A body can be both damaged and too large, and which is noticed first
        // depends on how much is decompressed at a time. Either way it is refused.
        let refused = |r: &str| matches!(r, "corrupt" | "too large");
        let both_refuse = refused(want) && refused(got.trim_end());
        if got.trim_end() != want && !both_refuse {
            let show = |lines: &str| {
                lines
                    .lines()
                    .map(readable)
                    .collect::<Vec<_>>()
                    .join("\n      ")
            };
            wrong.entry(what).or_default().push(format!(
                "small={small} {}\n  go  {}\n  us  {}",
                src.escape_ascii(),
                show(want),
                show(&got)
            ));
        }
    }
    let mut message = String::new();
    for (what, all) in &mut wrong {
        all.sort_by_key(String::len);
        let _ = writeln!(message, "{what} differs on {} bodies", all.len());
        for w in all.iter().take(3) {
            let _ = writeln!(message, "{w}");
        }
    }
    assert!(message.is_empty(), "{message}");

    for what in [
        "form",
        "json",
        "xml",
        "multipart",
        "text",
        "protobuf",
        "grpc",
        "base64",
        "sniff",
        "header",
        "gzip",
        "zlib",
        "deflate",
        "name",
        "value",
        "file",
        "stream",
        "frame",
        "not framed",
        "decoded",
        "boundary",
        "inflated",
        "corrupt",
        "too large",
        "error malformed",
        "error nesting too deep",
        "error too many fields",
        "error field too large",
        "error multipart boundary missing",
    ] {
        let n = counts.get(what).copied().unwrap_or(0);
        assert!(n > 100, "{what}: only {n} recorded");
    }
}

fn readable(line: &str) -> String {
    line.split(' ')
        .map(|w| {
            if w.len() % 2 == 0 && w.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
                unhex(w).escape_ascii().to_string()
            } else {
                w.into()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// A parser reads the client's bytes before any fuel is charged for them, so
/// what it does with one that is all openings is the bound on it.
#[test]
fn a_hostile_body_takes_milliseconds() {
    const SIZE: usize = (256 << 10) - 64;
    let fill = |unit: &str| -> Vec<u8> { unit.bytes().cycle().take(SIZE).collect() };
    let mut inputs = Vec::new();
    for unit in [
        "a",
        "&",
        "a=b&",
        ";",
        "%",
        "[",
        "{\"a\":",
        "\"",
        "\\\\",
        "[[],",
        "0,",
        "<",
        "<a",
        "<!--",
        "<![CDATA[",
        "<!",
        "<?",
        "</",
        "--",
        "--X",
        "\n--",
        "--X\r\n",
        "--X\n\n\n",
        "\0",
        "printable\0",
        "a\0",
        "\n",
        "\r\n\r\n",
        "\n\x01a",
        "\n\n\n\n",
        ":",
        "=",
        " ",
    ] {
        inputs.push(fill(unit));
        for start in [
            "[\"",
            "<a ",
            "<a x='",
            "<![CDATA[",
            "--X\r\nContent-Disposition: name",
        ] {
            inputs.push([start.as_bytes(), &fill(unit)].concat());
        }
    }
    for what in [
        "form",
        "json",
        "xml",
        "multipart",
        "text",
        "protobuf",
        "grpc",
        "base64",
        "sniff",
        "header",
        "gzip",
        "zlib",
        "deflate",
    ] {
        for v in &inputs {
            let took = (0..3)
                .map(|_| {
                    let start = Instant::now();
                    std::hint::black_box(body(what, v, false));
                    start.elapsed()
                })
                .min()
                .unwrap();
            assert!(
                took.as_millis() < 60,
                "{what} took {took:?} for 256 KiB of {}",
                v[..40].escape_ascii()
            );
        }
    }
}
