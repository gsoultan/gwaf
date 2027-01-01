// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Once their memory has grown to fit, patterns allocate nothing, and what they
//! keep is bounded.

#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../gwaf/tests/common/mod.rs"]
mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{golden_lines, values};
use gwaf::{EvalContext, TargetKind};
use gwaf_patterns::{leaks, signatures};

struct Counting;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static IN_USE: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is passed to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        IN_USE.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's promises are the ones `System` needs.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        IN_USE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: as above.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

// The only test in this file: another one running beside it would be counted too.
#[test]
fn warm_patterns_do_not_allocate() {
    let text = golden_lines();
    let values: Vec<_> = ["benign", "evasion", "mutated"]
        .into_iter()
        .flat_map(|set| values(&text, set).take(20_000))
        .collect();
    assert!(values.len() > 20_000);
    let in_use = || IN_USE.load(Ordering::Relaxed);

    let before = in_use();
    let rules = [leaks::rules().unwrap(), signatures::rules().unwrap()].concat();
    let compiled = in_use() - before;

    let context = EvalContext::new(TargetKind::Args);
    let mut matches = 0;
    let mut pass = || {
        let before = ALLOCATIONS.load(Ordering::Relaxed);
        for v in &values {
            matches += rules
                .iter()
                .filter(|r| r.op.eval(&context, v).is_some())
                .count();
        }
        ALLOCATIONS.load(Ordering::Relaxed) - before
    };
    // The first pass grows the memory, which also shows the counter works.
    assert!(pass() > 0);
    assert_eq!(pass(), 0);
    assert!(matches > 1_000, "{matches}");

    let kept = in_use() - before - compiled;
    assert!(compiled < (2 << 20), "{compiled}");
    assert!(kept < (2 << 20), "{kept}");
}
