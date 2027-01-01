// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Work metering.
//!
//! Work is counted in fuel rather than time. The same input always costs the
//! same, so running out of budget can be reproduced in a test, and the work one
//! request can cause is bounded whatever the request contains.

/// What each kind of work costs. The values are the Go engine's, so a limit
/// chosen for one means the same thing to the other.
pub mod cost {
    /// Scanning one byte for literals.
    pub const PER_BYTE_SCANNED: u64 = 1;
    /// Writing one byte of transformed output.
    pub const PER_BYTE_TRANSFORMED: u64 = 2;
    /// Starting one rule.
    pub const RULE_DISPATCH: u64 = 8;
    /// An operator that looks for literals.
    pub const LITERAL_MATCH: u64 = 4;
    /// Running a regular expression, for each byte.
    pub const REGEX_PER_BYTE: u64 = 10;
    /// An operator whose cost is not known.
    pub const CUSTOM_OPERATOR: u64 = 64;
    /// The ceiling used when an embedder does not choose one.
    pub const DEFAULT_LIMIT: u64 = 32_000_000;
}

/// The budget ran out, so evaluation must stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exhausted;

impl core::fmt::Display for Exhausted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the request used up its fuel limit")
    }
}

impl core::error::Error for Exhausted {}

/// Tracks the fuel one transaction has used.
#[derive(Debug, Clone)]
pub struct FuelMeter {
    remaining: u64,
    limit: u64,
    exhausted: bool,
}

impl FuelMeter {
    /// Creates a meter. A limit of zero means unmetered, which is for offline
    /// tools and never for serving traffic.
    #[must_use]
    pub const fn new(limit: u64) -> Self {
        Self {
            remaining: limit,
            limit,
            exhausted: false,
        }
    }

    /// Deducts `n`.
    ///
    /// Once exhausted a meter stays exhausted, even for a cost of zero. Carrying
    /// on after the budget ran out would give a verdict from part of the
    /// ruleset, which looks the same as a bypass.
    #[inline]
    pub fn spend(&mut self, n: u64) -> Result<(), Exhausted> {
        if self.exhausted {
            return Err(Exhausted);
        }
        if self.limit == 0 {
            return Ok(());
        }
        match self.remaining.checked_sub(n) {
            Some(left) => {
                self.remaining = left;
                Ok(())
            }
            None => {
                self.remaining = 0;
                self.exhausted = true;
                Err(Exhausted)
            }
        }
    }

    /// The fuel used so far, or zero when unmetered.
    #[must_use]
    pub const fn spent(&self) -> u64 {
        self.limit - self.remaining
    }

    /// Whether the budget has run out.
    #[must_use]
    pub const fn exhausted(&self) -> bool {
        self.exhausted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustion_is_permanent() {
        let mut m = FuelMeter::new(10);
        assert_eq!(m.spend(10), Ok(()));
        assert!(!m.exhausted());
        assert_eq!(m.spend(1), Err(Exhausted));
        assert_eq!(m.spend(0), Err(Exhausted));
        assert_eq!(m.spent(), 10);
    }

    #[test]
    fn zero_limit_is_unmetered() {
        let mut m = FuelMeter::new(0);
        assert_eq!(m.spend(u64::MAX), Ok(()));
        assert_eq!(m.spent(), 0);
    }
}
