// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Sets of small integers kept as plain words, so that several groups' sets can
//! sit side by side in one allocation.

/// How many words hold the values below `n`.
pub(crate) const fn words_for(n: usize) -> usize {
    n.div_ceil(64)
}

/// Adds `i`. A value the set has no room for is ignored.
#[inline]
pub(crate) fn insert(words: &mut [u64], i: u32) {
    if let Some(w) = words.get_mut((i >> 6) as usize) {
        *w |= 1 << (i & 63);
    }
}

/// The members in ascending order.
pub(crate) fn iter(words: &[u64]) -> impl Iterator<Item = u32> + '_ {
    (0u32..).zip(words).flat_map(|(n, &word)| {
        let mut rest = word;
        core::iter::from_fn(move || {
            if rest == 0 {
                return None;
            }
            let bit = rest.trailing_zeros();
            rest &= rest - 1;
            Some(n * 64 + bit)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iterates_in_order_across_words() {
        let mut s = vec![0; words_for(200)];
        for i in [199, 0, 64, 63, 64, 999] {
            insert(&mut s, i);
        }
        assert_eq!(iter(&s).collect::<Vec<_>>(), [0, 63, 64, 199]);
    }
}
