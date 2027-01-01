// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

use crate::fuel::{Exhausted, FuelMeter, cost};
use crate::transform::Transform;

/// Applies transform chains to one value, reusing the part a chain shares with
/// the one before it.
///
/// Groups are sorted so that chains with a common prefix are neighbours. Each
/// depth keeps its own buffer, so a chain that extends the previous one costs
/// only its new steps.
#[derive(Debug, Default)]
pub(crate) struct Stages {
    /// The chain applied last, as far as it was applied.
    prev: Vec<Transform>,
    /// How many distinct forms of the value exist so far, the original included.
    forms: u32,
    depths: Vec<Depth>,
}

#[derive(Debug, Default)]
struct Depth {
    buf: Vec<u8>,
    /// Which depth's buffer holds the value after this step, or `None` while no
    /// step has changed the value and it is still the original.
    holder: Option<usize>,
    form: u32,
}

/// A value after a transform chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transformed<'a> {
    /// The bytes to match against.
    pub data: &'a [u8],
    /// Whether any transform altered the value.
    pub changed: bool,
}

impl Stages {
    /// Starts a new value, forgetting what was computed for the last one.
    pub(crate) fn reset(&mut self) {
        self.prev.clear();
        self.forms = 1;
    }

    /// The bytes held for reuse.
    pub(crate) fn retained(&self) -> usize {
        self.depths.iter().map(|d| d.buf.capacity()).sum()
    }

    /// Runs `chain` over `src`.
    ///
    /// `src` must be the same bytes on every call until [`reset`](Self::reset).
    /// Only output a transform actually produced is charged for.
    ///
    /// The number returned with the result names its form. Two results with the
    /// same number are the same bytes apart from ASCII case.
    pub(crate) fn apply<'a>(
        &'a mut self,
        src: &'a [u8],
        chain: &[Transform],
        meter: &mut FuelMeter,
    ) -> Result<(Transformed<'a>, u32), Exhausted> {
        if self.depths.len() < chain.len() {
            self.depths.resize_with(chain.len(), Depth::default);
        }
        let reuse = self
            .prev
            .iter()
            .zip(chain)
            .take_while(|(a, b)| a == b)
            .count();
        self.prev.truncate(reuse);

        let resumed = reuse.checked_sub(1).and_then(|i| self.depths.get(i));
        let (mut holder, mut form) = resumed.map_or((None, 0), |d| (d.holder, d.form));
        for (i, &t) in chain.iter().enumerate().skip(reuse) {
            let (done, rest) = self.depths.split_at_mut(i);
            let Some(depth) = rest.first_mut() else { break };
            let cur = holder
                .and_then(|h| done.get(h))
                .map_or(src, |d| d.buf.as_slice());
            if t.apply(cur, &mut depth.buf) {
                meter.spend(depth.buf.len() as u64 * cost::PER_BYTE_TRANSFORMED)?;
                // Several transforms report a change whenever they see a marker,
                // even if the bytes come out the same, as "1.0" does from
                // NormalizePath.
                if t != Transform::Lowercase && depth.buf != cur {
                    form = self.forms;
                    self.forms += 1;
                }
                holder = Some(i);
            }
            depth.holder = holder;
            depth.form = form;
            self.prev.push(t);
        }

        let out = match holder.and_then(|h| self.depths.get(h)) {
            Some(d) => Transformed {
                data: &d.buf,
                changed: true,
            },
            None => Transformed {
                data: src,
                changed: false,
            },
        };
        Ok((out, form))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Transform::{Lowercase, NormalizePath, RemoveWhitespace, UrlDecode};

    #[test]
    fn shared_prefix_is_charged_once() {
        let mut s = Stages::default();
        let mut m = FuelMeter::new(1000);
        let src = b"A%20B";
        let got = s.apply(src, &[UrlDecode, Lowercase], &mut m);
        assert_eq!(got.map(|(t, _)| t.data.to_vec()), Ok(b"a b".to_vec()));
        assert_eq!(m.spent(), 12);
        let got = s.apply(src, &[UrlDecode, Lowercase, RemoveWhitespace], &mut m);
        assert_eq!(got.map(|(t, _)| t.data.to_vec()), Ok(b"ab".to_vec()));
        assert_eq!(m.spent(), 16);
        // A shorter chain afterwards reads the middle step, not the last one.
        let got = s.apply(src, &[UrlDecode], &mut m);
        assert_eq!(got.map(|(t, _)| t.data.to_vec()), Ok(b"A B".to_vec()));
        assert_eq!(m.spent(), 16);
    }

    #[test]
    fn an_unchanged_step_passes_the_earlier_value_on() {
        let mut s = Stages::default();
        let mut m = FuelMeter::new(1000);
        let got = s.apply(
            b"A B",
            &[Lowercase, NormalizePath, RemoveWhitespace],
            &mut m,
        );
        assert_eq!(got.map(|(t, _)| t.data.to_vec()), Ok(b"ab".to_vec()));
    }

    #[test]
    fn reset_forgets_the_previous_value() {
        let mut s = Stages::default();
        let mut m = FuelMeter::new(1000);
        assert!(s.apply(b"ONE", &[Lowercase], &mut m).is_ok());
        s.reset();
        let got = s.apply(b"TWO", &[Lowercase], &mut m);
        assert_eq!(got.map(|(t, _)| t.data.to_vec()), Ok(b"two".to_vec()));
    }
}
