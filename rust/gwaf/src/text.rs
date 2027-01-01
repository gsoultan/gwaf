// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Byte helpers used across the crate.

/// Whether any byte satisfies `f`. Looking at a block at a time without leaving
/// early inside it is what lets the compiler use vector instructions, and the
/// usual answer is no, which means reading everything anyway.
#[inline(always)]
pub(crate) fn any(src: &[u8], f: impl Fn(u8) -> bool) -> bool {
    let (blocks, rest) = src.as_chunks::<16>();
    blocks
        .iter()
        .any(|block| block.iter().fold(false, |hit, &b| hit | f(b)))
        || rest.iter().any(|&b| f(b))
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
    starts
        .iter()
        .enumerate()
        .filter(|&(_, &c)| c == first || c == upper)
        .map(|(i, _)| i)
        .find(|&i| {
            haystack
                .get(i + 1..i + needle.len())
                .is_some_and(|tail| tail.eq_ignore_ascii_case(rest))
        })
}
