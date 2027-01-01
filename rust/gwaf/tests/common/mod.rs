// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Reads the files `gwaf golden` writes.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

pub mod requests;
pub mod rules;
pub mod schemas;

use gwaf::Transform;
use gwaf::testing::{Prefilter, PrefilterBuilder};

/// The groups of one phase.
pub struct Phase {
    /// The number the file gives this phase's first group.
    pub first_group: usize,
    pub prefilter: Prefilter,
}

pub fn golden_lines() -> String {
    read("golden.txt", "gwaf-golden 1\n")
}

/// Reads a recording, which must start with `header`.
pub fn read(name: &str, header: &str) -> String {
    let dir = std::env::var("GWAF_GOLDEN")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../target").into());
    let path = format!("{dir}/{name}");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{path}: {e}. Run `make rust-golden` to record it."));
    assert!(
        text.starts_with(header),
        "{path} does not start with {header:?}"
    );
    text
}

/// Reads the header and leaves `lines` at the first set.
pub fn parse_phases<'a>(
    lines: &mut std::iter::Peekable<impl Iterator<Item = (usize, &'a str)>>,
) -> Vec<Phase> {
    struct Group {
        phase: usize,
        chain: Vec<Transform>,
        rules: Vec<Vec<Vec<u8>>>,
    }
    let mut groups: Vec<Group> = Vec::new();
    while let Some((_, line)) = lines.next_if(|(_, l)| !l.starts_with("set ")) {
        let f: Vec<&str> = line.split(' ').collect();
        match f[0] {
            "group" => {
                assert_eq!(number(f[1]), groups.len());
                let chain = match f[3] {
                    "-" => Vec::new(),
                    list => list.split(',').map(|t| Transform::ALL[number(t)]).collect(),
                };
                groups.push(Group {
                    phase: number(f[2]),
                    chain,
                    rules: Vec::new(),
                });
            }
            "rule" => {
                let g = &mut groups[number(f[1])];
                assert_eq!(number(f[2]), g.rules.len());
                g.rules.push(f[5..].iter().map(|l| unhex(l)).collect());
            }
            _ => {}
        }
    }
    let mut first_group = 0;
    groups
        .chunk_by(|a, b| a.phase == b.phase)
        .map(|phase| {
            let mut b = PrefilterBuilder::default();
            for g in phase {
                b.group(&g.chain, &g.rules);
            }
            first_group += phase.len();
            Phase {
                first_group: first_group - phase.len(),
                prefilter: b.build(),
            }
        })
        .collect()
}

/// The values of one set.
pub fn values<'a>(text: &'a str, set: &str) -> impl Iterator<Item = Vec<u8>> + 'a {
    let header = format!("set {set}");
    text.lines()
        .skip_while(move |l| *l != header)
        .skip(1)
        .take_while(|l| !l.starts_with("set "))
        .filter_map(|l| l.strip_prefix("value "))
        .map(|l| unhex(l.split_once(' ').unwrap().1))
}

pub fn number(s: &str) -> usize {
    s.parse()
        .unwrap_or_else(|_| panic!("{s:?} is not a number"))
}

pub fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

pub fn fnv1a(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf2_9ce4_8422_2325, |h, &c| {
        (h ^ u64::from(c)).wrapping_mul(0x100_0000_01b3)
    })
}
