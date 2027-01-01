// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Compiles the most deeply nested patterns there can be on a small stack.

#![allow(clippy::unwrap_used)]

use gwaf_patterns::Pattern;

#[test]
fn deep_patterns_do_not_overflow_the_stack() {
    let compile = || {
        for depth in [30, 300, 480, 990, 5000] {
            let groups = |open: &str, close: &str| open.repeat(depth) + &close.repeat(depth);
            let is_valid = Pattern::new(&groups("(", ")")).is_ok();
            assert_eq!(is_valid, depth <= 990, "{depth} groups");
            let is_valid = Pattern::new(&groups("(?:a|b", ")")).is_ok();
            assert_eq!(is_valid, depth <= 480, "{depth} choices");
        }
        Pattern::new("a{0,1000}").unwrap();
    };
    let small = std::thread::Builder::new().stack_size(512 << 10);
    small.spawn(compile).unwrap().join().unwrap();
}
