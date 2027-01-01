// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

use crate::text::any_pair;

pub(super) fn replace_comments(src: &[u8], dst: &mut Vec<u8>) -> bool {
    if !any_pair(src, |a, b| a == b'/' && b == b'*') {
        return false;
    }
    let mut rest = src;
    while let [c, tail @ ..] = rest {
        if let [b'/', b'*', body @ ..] = rest {
            dst.push(b' ');
            // A comment nobody closed runs to the end, as it does in the
            // databases that accept one.
            let end = body.windows(2).position(|w| w == b"*/");
            rest = end.and_then(|i| body.get(i + 2..)).unwrap_or_default();
        } else {
            dst.push(*c);
            rest = tail;
        }
    }
    true
}

const fn is_marker(a: u8, b: u8) -> bool {
    matches!((a, b), (b'-', b'-') | (b'/', b'*') | (b'*', b'/'))
}

pub(super) fn remove_comments_char(src: &[u8], dst: &mut Vec<u8>) -> bool {
    if !src.contains(&b'#') && !any_pair(src, is_marker) {
        return false;
    }
    let mut rest = src;
    while let [c, tail @ ..] = rest {
        rest = match rest {
            [b'#', ..] => tail,
            [a, b, after @ ..] if is_marker(*a, *b) => after,
            _ => {
                dst.push(*c);
                tail
            }
        };
    }
    true
}
