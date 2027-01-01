// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

use crate::text::{any, any_pair, is_space};

pub(super) fn lowercase(src: &[u8], dst: &mut Vec<u8>) -> bool {
    if !any(src, |c| c.is_ascii_uppercase()) {
        return false;
    }
    dst.extend_from_slice(src);
    dst.make_ascii_lowercase();
    true
}

pub(super) fn remove_whitespace(src: &[u8], dst: &mut Vec<u8>) -> bool {
    if !any(src, is_space) {
        return false;
    }
    for word in src.split(|&c| is_space(c)) {
        dst.extend_from_slice(word);
    }
    true
}

pub(super) fn compress_whitespace(src: &[u8], dst: &mut Vec<u8>) -> bool {
    if !any(src, |c| is_space(c) && c != b' ') && !any_pair(src, |a, b| a == b' ' && b == b' ') {
        return false;
    }
    let mut in_space = false;
    for &c in src {
        let space = is_space(c);
        if !space {
            dst.push(c);
        } else if !in_space {
            dst.push(b' ');
        }
        in_space = space;
    }
    true
}

pub(super) fn cmd_line(src: &[u8], dst: &mut Vec<u8>) -> bool {
    for &c in src {
        let c = match c {
            b'\\' | b'"' | b'\'' | b'^' => continue,
            b',' | b';' => b' ',
            c if is_space(c) => b' ',
            c => c.to_ascii_lowercase(),
        };
        let after_space = dst.last() == Some(&b' ');
        if c == b' ' && (dst.is_empty() || after_space) {
            continue;
        }
        // "cat /etc/passwd" and "cat  /etc/passwd" both lose the space, so
        // inserting one cannot split a literal.
        if matches!(c, b'/' | b'(') && after_space {
            dst.pop();
        }
        dst.push(c);
    }
    if dst.last() == Some(&b' ') {
        dst.pop();
    }
    dst != src
}
