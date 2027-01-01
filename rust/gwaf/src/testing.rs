// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The engine's parts, for this repository's tests and benchmarks to hold
//! against the Go engine one at a time. Nothing here is stable.

pub use crate::prefilter::{Candidates, Prefilter, PrefilterBuilder, Scratch, Transformed};
use crate::readings::Readings;

/// Every reading of `src` after the value itself, with the number of its kind.
#[must_use]
pub fn readings(src: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut r = Readings::default();
    r.build(src);
    r.iter(src)
        .skip(1)
        .map(|(kind, bytes)| (kind.bits(), bytes.to_vec()))
        .collect()
}
