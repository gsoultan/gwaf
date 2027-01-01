// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

use crate::text::{any, unhex};

pub(super) fn url_decode(src: &[u8], dst: &mut Vec<u8>) -> bool {
    if !any(src, |c| matches!(c, b'%' | b'+')) {
        return false;
    }
    let mut rest = src;
    while let [c, tail @ ..] = rest {
        rest = tail;
        dst.push(match c {
            b'+' => b' ',
            b'%' => match tail {
                [h, l, after @ ..] => match (unhex(*h), unhex(*l)) {
                    (Some(h), Some(l)) => {
                        rest = after;
                        h << 4 | l
                    }
                    _ => b'%',
                },
                _ => b'%',
            },
            c => *c,
        });
    }
    true
}

/// Reads the `xHH` or `uHHHH` after a backslash. Anything short or malformed is
/// not an escape, and treating it as one would invent a value nobody sent.
fn numeric(after_backslash: &[u8]) -> Option<(u32, &[u8])> {
    let (width, digits) = match after_backslash {
        [b'x', d @ ..] => (2, d),
        [b'u', d @ ..] => (4, d),
        _ => return None,
    };
    let (digits, rest) = digits.split_at_checked(width)?;
    let mut v = 0;
    for &d in digits {
        v = v << 4 | u32::from(unhex(d)?);
    }
    Some((v, rest))
}

/// Writes a code point below U+10000 as UTF-8. Surrogates are written like any
/// other value: `char` would refuse them, and dropping one would hide bytes from
/// the rules.
fn push_code_point(dst: &mut Vec<u8>, v: u32) {
    match v {
        0..0x80 => dst.push(v as u8),
        0x80..0x800 => dst.extend_from_slice(&[0xc0 | (v >> 6) as u8, 0x80 | (v & 0x3f) as u8]),
        _ => dst.extend_from_slice(&[
            0xe0 | (v >> 12) as u8,
            0x80 | (v >> 6 & 0x3f) as u8,
            0x80 | (v & 0x3f) as u8,
        ]),
    }
}

pub(super) fn hex_escape_decode(src: &[u8], dst: &mut Vec<u8>) -> bool {
    if !src.contains(&b'\\') {
        return false;
    }
    let mut changed = false;
    let mut rest = src;
    while let [c, tail @ ..] = rest {
        rest = tail;
        if *c == b'\\'
            && let Some((v, after)) = numeric(tail)
        {
            push_code_point(dst, v);
            rest = after;
            changed = true;
        } else {
            dst.push(*c);
        }
    }
    changed
}

pub(super) fn escape_decode(src: &[u8], dst: &mut Vec<u8>) -> bool {
    if !src.contains(&b'\\') {
        return false;
    }
    let mut rest = src;
    while let [c, tail @ ..] = rest {
        rest = tail;
        let (b'\\', [e, after @ ..]) = (c, tail) else {
            dst.push(*c);
            continue;
        };
        match e {
            b'x' | b'u' => match numeric(tail) {
                Some((v, after)) => {
                    push_code_point(dst, v);
                    rest = after;
                }
                None => dst.push(b'\\'),
            },
            b'0'..=b'7' => {
                let mut v = 0u16;
                let digits = tail.iter().take(3).take_while(|d| matches!(d, b'0'..=b'7'));
                for &d in digits {
                    v = v * 8 + u16::from(d - b'0');
                    rest = rest.get(1..).unwrap_or_default();
                }
                dst.push(v.min(0xff) as u8);
            }
            _ => {
                // An escaped ordinary character is that character, which is how
                // "c\at" hides "cat".
                dst.push(match e {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'v' => 0x0b,
                    b'f' => 0x0c,
                    b'b' => 0x08,
                    other => *other,
                });
                rest = after;
            }
        }
    }
    true
}

pub(super) fn css_decode(src: &[u8], dst: &mut Vec<u8>) -> bool {
    if !src.contains(&b'\\') {
        return false;
    }
    let mut rest = src;
    while let [c, tail @ ..] = rest {
        rest = match (c, tail) {
            // A backslash before a newline continues the line: both go.
            (b'\\', [b'\r', b'\n', after @ ..] | [b'\n' | b'\r', after @ ..]) => after,
            (b'\\', [e, after @ ..]) if unhex(*e).is_none() => {
                dst.push(*e);
                after
            }
            (b'\\', [_, ..]) => {
                let mut v = 0u8;
                let mut after = tail;
                for &d in tail.iter().take(6) {
                    let Some(h) = unhex(d) else { break };
                    v = v << 4 | h;
                    after = after.get(1..).unwrap_or_default();
                }
                dst.push(v);
                // One whitespace after the digits is their delimiter.
                match after {
                    [b'\r', b'\n', after @ ..]
                    | [b' ' | b'\t' | b'\n' | 0x0c | b'\r', after @ ..] => after,
                    after => after,
                }
            }
            _ => {
                dst.push(*c);
                tail
            }
        };
    }
    true
}

pub(super) fn base64_decode(src: &[u8], dst: &mut Vec<u8>) -> bool {
    let mut bits = 0u32;
    let mut have = 0;
    for &c in src {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        bits = bits << 6 | u32::from(v);
        have += 6;
        if have >= 8 {
            have -= 8;
            dst.push((bits >> have) as u8);
        }
    }
    // Four characters make three bytes, so only nothing decodes to itself.
    !src.is_empty()
}
