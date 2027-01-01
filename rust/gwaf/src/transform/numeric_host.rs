// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! 169.254.169.254 is also 0xa9fea9fe, 0251.0376.0251.0376 and 169.16689662.
//! Listing the spellings in a rule is listing an infinite set, so the address is
//! decoded and the rule keeps one literal.

use crate::text::any;

/// The longest legal spelling fits; anything longer is not an address.
const MAX_TOKEN: usize = 24;

pub(super) fn numeric_host(src: &[u8], dst: &mut Vec<u8>) -> bool {
    // An address needs a digit, and a dot or the "x" of a hex marker.
    if !any(src, |c| matches!(c, b'.' | b'x' | b'X')) || !any(src, |c| c.is_ascii_digit()) {
        return false;
    }

    let mut changed = false;
    let mut before = None;
    let mut rest = src;
    while let [c, tail @ ..] = rest {
        if !c.is_ascii_digit() || !starts_token(before) {
            dst.push(*c);
            before = Some(*c);
            rest = tail;
            continue;
        }
        let end = rest
            .iter()
            .position(
                |c| !matches!(c, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' | b'.' | b'x' | b'X'),
            )
            .unwrap_or(rest.len());
        let (token, after) = rest.split_at_checked(end).unwrap_or((rest, &[]));
        match parse(token, in_host_position(before, after)) {
            Some(addr) => {
                let at = dst.len();
                push_dotted_quad(dst, addr);
                changed |= dst.get(at..) != Some(token);
            }
            None => dst.extend_from_slice(token),
        }
        before = token.last().copied();
        rest = after;
    }
    changed
}

/// Digits inside "v1.2.3" or "abc123" are not the start of an address.
const fn starts_token(before: Option<u8>) -> bool {
    matches!(
        before,
        None | Some(b'/' | b'@' | b':' | b'=' | b',' | b'[' | b'(' | b'"' | b'\'' | b' ' | b'\t')
    )
}

/// Whether a token sits where a host is written. In "//127.1" it does; in
/// "price 1.5" it is a price.
const fn in_host_position(before: Option<u8>, after: &[u8]) -> bool {
    match before {
        None => matches!(after, [] | [b'/' | b':', ..]),
        Some(c) => matches!(c, b'/' | b'@' | b':' | b'['),
    }
}

/// Reads one `inet_aton` spelling. A bare decimal integer is refused: any large
/// number would otherwise become a host nobody named.
fn parse(token: &[u8], is_host: bool) -> Option<u32> {
    if token.len() > MAX_TOKEN {
        return None;
    }
    let mut addr = 0u32;
    let mut saw_hex = false;
    let mut parts = token.split(|&c| c == b'.');
    let mut part = parts.next()?;
    // The bits the parts still to come have to fill.
    let mut bits = 32u32;
    loop {
        let (value, hex) = parse_part(part)?;
        saw_hex |= hex;
        let Some(next) = parts.next() else {
            // The last part fills every byte the earlier ones left.
            if bits < 32 && value >> bits != 0 {
                return None;
            }
            if bits == 32 && !saw_hex {
                return None;
            }
            // Short, decimal and small: an ordinary number unless it is where a
            // host goes.
            if bits > 8 && !saw_hex && value <= 0xff && !is_host {
                return None;
            }
            return Some(addr | value);
        };
        if value > 0xff || bits == 8 {
            return None;
        }
        bits -= 8;
        addr |= value << bits;
        part = next;
    }
}

/// One part: hexadecimal after "0x", octal after "0", decimal otherwise.
fn parse_part(s: &[u8]) -> Option<(u32, bool)> {
    let (digits, radix) = match s {
        [b'0', b'x' | b'X', d @ ..] => (d, 16),
        [b'0', d @ ..] if !d.is_empty() => (d, 8),
        d => (d, 10),
    };
    if digits.is_empty() {
        return None;
    }
    let mut v = 0u32;
    for &d in digits {
        v = v
            .checked_mul(radix)?
            .checked_add(char::from(d).to_digit(radix)?)?;
    }
    Some((v, radix == 16))
}

fn push_dotted_quad(dst: &mut Vec<u8>, addr: u32) {
    let mut first = true;
    for byte in addr.to_be_bytes() {
        if !first {
            dst.push(b'.');
        }
        first = false;
        if byte >= 100 {
            dst.push(b'0' + byte / 100);
        }
        if byte >= 10 {
            dst.push(b'0' + byte / 10 % 10);
        }
        dst.push(b'0' + byte % 10);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The longest token read is 24 bytes. One byte more is not an address.
    #[test]
    fn token_length_limit_is_exact() {
        let mut dst = Vec::new();
        assert!(!numeric_host(b"0000000000000000177.0.0.1", &mut dst));
        dst.clear();
        assert!(numeric_host(b"000000000000000177.0.0.1", &mut dst));
        assert_eq!(dst, b"127.0.0.1");
    }
}
