// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Holds what is made of a file to what the Go library makes of it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    dead_code
)]

#[path = "../../gwaf/tests/common/mod.rs"]
mod common;

use std::fmt::Write as _;
use std::io;

use common::requests::hex;
use common::rules::{describe, without_spare_literals};
use common::{number, read, unhex};
use gwaf::{Confidence, EvalContext, TargetKind};
use gwaf_seclang::{Options, Source, parse};

const PHRASES: &[u8] = b"# a list\n\n  Union Select \r\nsleep(\n\xff\xfe\n#x\n/etc/passwd";

fn read_file(name: &str) -> io::Result<Vec<u8>> {
    match name {
        "missing" => Err(io::Error::other("not found")),
        "empty" => Ok(b"# nothing\n".to_vec()),
        _ => Ok(PHRASES.to_vec()),
    }
}

/// The record of an import. Operators are tried on the values in `want`.
fn record(sources: &[Source<'_>], options: &Options<'_>, want: &str) -> String {
    let Ok(imported) = parse(sources, options) else {
        return "error\n".into();
    };
    let mut out = String::new();
    let mut lines = want.lines().peekable();
    for rule in imported.rules() {
        writeln!(out, "R - {}", describe(rule)).unwrap();
        lines.next();
        while let Some(line) = lines.next_if(|l| l.starts_with("P ")) {
            let value = line.split(' ').nth(2).unwrap();
            let found = rule
                .op
                .eval(&EvalContext::new(TargetKind::Args), &unhex(value));
            let found = found.map_or("-".into(), |s| format!("{}:{}", s.off, s.len));
            writeln!(out, "P {} {value} {found}", rule.id).unwrap();
        }
    }
    for x in &imported.exceptions {
        let key = String::from_utf8(x.key.clone().unwrap_or_default()).unwrap();
        let (rule, target) = (x.rule.unwrap(), x.target.unwrap() as u8);
        let note = hex(x.note.as_bytes());
        writeln!(out, "X - {rule}  {target} {key} {note}").unwrap();
    }
    for s in &imported.skipped {
        let (file, line, rule, what) = (&s.file, s.line, s.rule.unwrap_or(0), &s.what);
        writeln!(out, "S {file} {line} {rule} {what}: {}", reason(&s.why)).unwrap();
    }
    let (directives, chains) = (imported.directives, imported.chains);
    writeln!(out, "r {directives} {chains} {}", imported.prefiltered()).unwrap();
    out
}

/// What is said differently here.
fn reason(why: &str) -> String {
    let why = why.replace("Options.DataFiles", "Options::read_file");
    let why = why.replace("rules.Exception matches", "an exception matches");
    let why = why.split("; set Options.MaxPatternBytes").next().unwrap();
    // What the error of the other expression engine is.
    why.split(" (").next().unwrap().to_owned()
}

fn expected(line: &str) -> String {
    match line.as_bytes()[0] {
        b'R' => without_spare_literals(line),
        b'S' => {
            let (rest, why) = line.rsplit_once(' ').unwrap();
            let (rest, what) = rest.rsplit_once(' ').unwrap();
            let text = |s| String::from_utf8(unhex(s)).unwrap();
            format!("{rest} {}: {}", text(what), reason(&text(why)))
        }
        _ => line.to_owned(),
    }
}

#[test]
fn files_mean_the_same() {
    let text = read("seclang.txt", "gwaf-golden-seclang 1\n");
    let (mut files, mut wrong) = (0, 0);
    for case in text.split("\nD ").skip(1) {
        let (head, want) = case.split_once('\n').unwrap();
        let head: Vec<_> = head.split(' ').collect();
        let levels = [
            Confidence::Heuristic,
            Confidence::Low,
            Confidence::Medium,
            Confidence::High,
            Confidence::Certain,
        ];
        let options = Options {
            prefix: u32::try_from(number(head[0])).unwrap(),
            max_pattern_len: number(head[2]),
            read_file: Some(&read_file),
            ..Options::new(levels[number(head[1]) - 1])
        };
        let sources = head[3].split(',').map(|s| s.split_once(':').unwrap());
        let sources: Vec<_> = sources.map(|(name, data)| (name, unhex(data))).collect();
        let sources: Vec<_> = sources
            .iter()
            .map(|(name, data)| Source { name, data })
            .collect();
        let got = record(&sources, &options, want);
        let want: Vec<_> = want.lines().map(expected).collect();
        let got: Vec<_> = got.lines().map(str::to_owned).collect();
        files += 1;
        if got != want {
            wrong += 1;
            if wrong <= 5 {
                let at = (0..).find(|i| got.get(*i) != want.get(*i)).unwrap();
                for s in sources.iter().take(2).filter(|s| s.data.len() < 2000) {
                    println!("---\n{}", String::from_utf8_lossy(s.data));
                }
                println!("got  {:?}\nwant {:?}", got.get(at), want.get(at));
            }
        }
    }
    assert!(files >= 20_000, "only {files} files");
    assert_eq!(wrong, 0, "of {files} files");
}
