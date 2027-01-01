// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Byte helpers used across the crate.

/// Which bytes of a block satisfy `f`, as the lowest bit of each byte of the
/// result. Every byte is tested, with no early exit, and that is what lets the
/// compiler test them all with one vector instruction.
#[inline(always)]
fn matches(block: &[u8; 16], f: impl Fn(u8) -> bool) -> u128 {
    u128::from_le_bytes(block.map(|b| u8::from(f(b))))
}

/// Whether any byte satisfies `f`. The usual answer is no, which means reading
/// everything.
#[inline(always)]
pub(crate) fn any(src: &[u8], f: impl Fn(u8) -> bool) -> bool {
    let (blocks, rest) = src.as_chunks::<16>();
    blocks.iter().any(|block| matches(block, &f) != 0) || rest.iter().any(|&b| f(b))
}

/// Where the bytes that satisfy `f` are. Most blocks of most values have none,
/// and those are passed over whole.
#[inline(always)]
pub(crate) fn positions(src: &[u8], f: impl Fn(u8) -> bool + Copy) -> impl Iterator<Item = usize> {
    let (blocks, rest) = src.as_chunks::<16>();
    let tail = (blocks.len() * 16..).zip(rest);
    (0..)
        .step_by(16)
        .zip(blocks)
        .map(move |(start, block)| (start, matches(block, f)))
        .filter(|&(_, found)| found != 0)
        .flat_map(|(start, mut found)| {
            std::iter::from_fn(move || {
                let at = found.trailing_zeros() as usize / 8;
                found &= found.checked_sub(1)?;
                Some(start + at)
            })
        })
        .chain(tail.filter(move |&(_, &c)| f(c)).map(|(i, _)| i))
}

/// Whether two neighbouring bytes satisfy `f`.
#[inline(always)]
pub(crate) fn any_pair(src: &[u8], f: impl Fn(u8, u8) -> bool) -> bool {
    let Some(second) = src.get(1..) else {
        return false;
    };
    src.iter().zip(second).any(|(&a, &b)| f(a, b))
}

#[inline(always)]
pub(crate) const fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

#[inline(always)]
pub(crate) const fn is_alpha(c: u8) -> bool {
    c.is_ascii_alphabetic()
}

pub(crate) const fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

#[inline(always)]
pub(crate) const fn unhex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// The first place `needle`, already lower case, occurs in `haystack`, folding
/// ASCII case.
pub(crate) fn find_fold(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let Some((&first, rest)) = needle.split_first() else {
        return Some(0);
    };
    let last = haystack.len().checked_sub(needle.len())?;
    let starts = haystack.get(..=last)?;
    let upper = first.to_ascii_uppercase();
    positions(starts, |c| (c == first) | (c == upper)).find(|&i| {
        haystack
            .get(i + 1..i + needle.len())
            .is_some_and(|tail| tail.eq_ignore_ascii_case(rest))
    })
}

/// Every place `needle`, already lower case, occurs in `v`, folding ASCII case,
/// with what follows it.
pub(crate) fn occurrences<'a>(
    v: &'a [u8],
    needle: &'a [u8],
) -> impl Iterator<Item = (usize, &'a [u8])> {
    let mut from = 0;
    std::iter::from_fn(move || {
        let at = from + find_fold(v.get(from..)?, needle)?;
        from = at + 1;
        Some((at, v.get(at + needle.len()..)?))
    })
}

/// Whether `v` contains any of `needles`, already lower case, folding ASCII case.
pub(crate) fn contains_fold(v: &[u8], needles: &[&str]) -> bool {
    needles.iter().any(|n| find_fold(v, n.as_bytes()).is_some())
}

/// What follows `prefix` in `v`, if `v` starts with it, folding ASCII case.
pub(crate) fn strip_prefix_fold<'a>(v: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let (start, rest) = v.split_at_checked(prefix.len())?;
    start.eq_ignore_ascii_case(prefix).then_some(rest)
}

pub(crate) fn ends_with_any(v: &[u8], suffixes: &[&str]) -> bool {
    suffixes.iter().any(|s| v.ends_with(s.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whole blocks are passed over, so a byte has to be found wherever in a
    /// block it is, and in what is left after the last one.
    #[test]
    fn blocks_hide_no_byte() {
        for len in 0..50 {
            for i in 0..len {
                let mut v = vec![b'.'; len];
                for at in [i, (i * 7) % len] {
                    if let Some(c) = v.get_mut(at) {
                        *c = b'X';
                    }
                }
                let want: Vec<usize> = (0..len).filter(|&i| v.get(i) == Some(&b'X')).collect();
                assert_eq!(positions(&v, |c| c == b'X').collect::<Vec<_>>(), want);
                assert!(any(&v, |c| c == b'X'));
                assert!(!any(&v, |c| c == b'Y'));
                assert_eq!(find_fold(&v, b"x"), want.first().copied());
            }
        }
    }
}
