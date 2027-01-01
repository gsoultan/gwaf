// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

use crate::text::{any, any_pair};

const fn is_separator(c: u8) -> bool {
    matches!(c, b'/' | b'\\')
}

pub(super) fn normalize_path(src: &[u8], dst: &mut Vec<u8>) -> bool {
    if !any(src, |c| matches!(c, b'\\' | b'.')) && !any_pair(src, |a, b| a == b'/' && b == b'/') {
        return false;
    }

    let absolute = src.first().is_some_and(|&c| is_separator(c));
    if absolute {
        dst.push(b'/');
    }
    // What ".." can never remove: the root of an absolute path, or the leading
    // "../" run of a relative one. Without it "../../x" would become "x".
    let mut base = dst.len();

    for segment in src.split(|&c| is_separator(c)) {
        match segment {
            b"" | b"." => {}
            b".." if dst.len() > base => {
                // Everything after base is "segment/" repeated, so removing one
                // means cutting back to the separator before it.
                let kept = dst
                    .get(base..dst.len() - 1)
                    .and_then(|s| s.iter().rposition(|&c| c == b'/'))
                    .map_or(base, |i| base + i + 1);
                dst.truncate(kept);
            }
            // Above the root of an absolute path there is nowhere to go.
            b".." if absolute => {}
            b".." => {
                dst.extend_from_slice(b"../");
                base = dst.len();
            }
            name => {
                dst.extend_from_slice(name);
                dst.push(b'/');
            }
        }
    }

    if dst.len() > 1 && !src.last().is_some_and(|&c| is_separator(c)) {
        // Every segment was followed by a separator the input did not end with.
        dst.pop();
    }
    true
}
