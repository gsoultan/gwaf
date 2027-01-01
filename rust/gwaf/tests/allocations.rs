// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Once its scratch memory has grown to fit, the prefilter must not allocate.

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

use common::{golden_lines, parse_phases, values};
use gwaf::testing::Scratch;
use gwaf::{Exhausted, FuelMeter, cost};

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
}
