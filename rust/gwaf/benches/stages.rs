// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Measures the transforms and the prefilter on the benign corpus, doing the
//! same work as `BenchmarkStages` in `internal/golden`. Allocations are
//! counted by `tests/allocations.rs`, not here.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::hint::black_box;
use std::time::Instant;

use common::{golden_lines, parse_phases, values};
use gwaf::testing::Scratch;
use gwaf::{Exhausted, FuelMeter, cost};

fn main() {
    let text = golden_lines();
    let phases = parse_phases(&mut text.lines().enumerate().peekable());
    let prefilter = &phases[0].prefilter;
    let values: Vec<Vec<u8>> = values(&text, "benign").collect();
    let bytes: usize = values.iter().map(Vec::len).sum();
    let memory: usize = phases.iter().map(|p| p.prefilter.memory()).sum();

    let mut scratch = Scratch::default();
    let mut round = || {
        for v in &values {
            let mut meter = FuelMeter::new(cost::DEFAULT_LIMIT);
            let done: Result<(), Exhausted> = prefilter.run(
                v,
                &mut meter,
                &mut scratch,
                |_| true,
                |_, out, candidates, _| {
                    black_box((out, candidates));
                    Ok(())
                },
            );
            done.unwrap();
        }
    };
    round();
    let mut times: Vec<u128> = (0..60)
        .map(|_| {
            let start = Instant::now();
            round();
            start.elapsed().as_nanos()
        })
        .collect();
    times.sort_unstable();
    let median = times[times.len() / 2] as f64;
    println!(
        "values {}  bytes {bytes}  prefilters {} KiB",
        values.len(),
        memory >> 10
    );
    println!(
        "median {:.1} ns/value  {:.1} MB/s  fastest {:.1} ns/value",
        median / values.len() as f64,
        bytes as f64 * 1e3 / median,
        times[0] as f64 / values.len() as f64,
    );
}
