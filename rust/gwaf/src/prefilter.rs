// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Decides which rules a value is worth evaluating against.
//!
//! Rules are grouped by transform chain, and the Go engine gives each group an
//! automaton and scans the value once per group. Most of those scans read the
//! same bytes: ordinary values have nothing to decode, and the automaton folds
//! case, so lowercasing never changes what it finds. Here one automaton holds
//! every group's literals and each distinct form of a value is scanned once.

use crate::automaton::{Automaton, Builder};
use crate::bits;
use crate::fuel::{Exhausted, FuelMeter, cost};
use crate::stages::Stages;
pub use crate::stages::Transformed;
use crate::transform::Transform;

/// Collects the groups of one phase and builds a [`Prefilter`].
///
/// Add groups in the order they should be visited. Chains that share a prefix
/// share its work when they are neighbours.
#[derive(Debug, Default)]
pub struct PrefilterBuilder {
    literals: Builder,
    groups: Vec<Group>,
    words: usize,
}

#[derive(Debug)]
struct Group {
    chain: Box<[Transform]>,
    /// This group's part of a scan's result.
    words: (usize, usize),
    has_literals: bool,
}

impl PrefilterBuilder {
    /// Adds a group whose rules are numbered by their place in `rules`, each
    /// given as the literals that make it a candidate.
    pub fn group<R, L>(&mut self, chain: &[Transform], rules: R)
    where
        R: IntoIterator<Item = L>,
        L: IntoIterator<Item: AsRef<[u8]>>,
    {
        let first = self.words;
        let mut count = 0;
        let mut has_literals = false;
        for literals in rules {
            for l in literals {
                // Groups start on a word so that a result splits without shifting.
                self.literals.add(l.as_ref(), (first * 64 + count) as u32);
                has_literals |= !l.as_ref().is_empty();
            }
            count += 1;
        }
        self.words += bits::words_for(count);
        self.groups.push(Group {
            chain: chain.into(),
            words: (first, self.words),
            has_literals,
        });
    }

    /// Builds the prefilter.
    #[must_use]
    pub fn build(self) -> Prefilter {
        Prefilter {
            automaton: self.literals.build(),
            groups: self.groups,
            words: self.words,
        }
    }
}

/// The prefilter of one phase. It never changes once built, so threads share it.
#[derive(Debug)]
pub struct Prefilter {
    automaton: Automaton,
    groups: Vec<Group>,
    words: usize,
}

/// Memory reused from one value to the next. One thread uses it at a time.
#[derive(Debug, Default)]
pub struct Scratch {
    stages: Stages,
    /// One scan's result after another, each as wide as the whole phase.
    results: Vec<u64>,
    /// Which form of the value each result is for, and whether it holds a rule.
    /// Most hold none, and then a large ruleset's result is not read through.
    forms: Vec<(u32, bool)>,
}

impl Scratch {
    /// The bytes held for reuse.
    pub(crate) fn retained(&self) -> usize {
        self.stages.retained()
            + self.results.capacity() * 8
            + self.forms.capacity() * size_of::<(u32, bool)>()
    }
}

/// The rules of one group that a value could match.
#[derive(Debug, Clone, Copy)]
pub struct Candidates<'a>(&'a [u64]);

impl<'a> Candidates<'a> {
    /// The rules in ascending order.
    pub fn iter(self) -> impl Iterator<Item = u32> + 'a {
        bits::iter(self.0)
    }

    /// Whether no rule could match.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.0.iter().all(|&w| w == 0)
    }
}

impl Prefilter {
    /// Visits each group that `wants` accepts, in order, with the transformed value and the rules it could match.
    ///
    /// Every group is charged for its scan even when an earlier one already did
    /// it. A limit then bounds the same requests it bounds in the Go engine, and
    /// what a rule costs does not depend on which other rules are loaded.
    pub fn run<E: From<Exhausted>>(
        &self,
        value: &[u8],
        meter: &mut FuelMeter,
        scratch: &mut Scratch,
        wants: impl Fn(usize) -> bool,
        mut visit: impl FnMut(usize, Transformed<'_>, Candidates<'_>, &mut FuelMeter) -> Result<(), E>,
    ) -> Result<(), E> {
        let Scratch {
            stages,
            results,
            forms,
        } = scratch;
        stages.reset();
        forms.clear();
        for (i, group) in self.groups.iter().enumerate() {
            if !wants(i) {
                continue;
            }
            let (out, form) = stages.apply(value, &group.chain, meter)?;
            let mut found: &[u64] = &[];
            if group.has_literals {
                meter.spend(out.data.len() as u64 * cost::PER_BYTE_SCANNED)?;
                let result = self.scan_once(out.data, form, results, forms);
                found = result.get(group.words.0..group.words.1).unwrap_or_default();
            }
            visit(i, out, Candidates(found), meter)?;
        }
        Ok(())
    }

    fn scan_once<'s>(
        &self,
        data: &[u8],
        form: u32,
        results: &'s mut Vec<u64>,
        forms: &mut Vec<(u32, bool)>,
    ) -> &'s [u64] {
        let known = forms.iter().position(|&(f, _)| f == form);
        let n = known.unwrap_or(forms.len());
        let range = n * self.words..(n + 1) * self.words;
        if known.is_none() {
            let mut any = false;
            if results.len() < range.end {
                results.resize(range.end, 0);
            }
            if let Some(r) = results.get_mut(range.clone()) {
                r.fill(0);
                any = self.automaton.scan(data, r);
            }
            forms.push((form, any));
        }
        if !forms.get(n).is_some_and(|&(_, any)| any) {
            return &[];
        }
        results.get(range).unwrap_or_default()
    }

    /// The bytes this prefilter occupies.
    #[must_use]
    pub fn memory(&self) -> usize {
        size_of_val(self)
            + self.automaton.memory()
            + self
                .groups
                .iter()
                .map(|g| size_of_val(g) + size_of_val(&*g.chain))
                .sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Transform::{Lowercase, RemoveWhitespace};

    fn run(p: &Prefilter, value: &[u8], scratch: &mut Scratch) -> Vec<Vec<u32>> {
        let mut got = Vec::new();
        let mut meter = FuelMeter::new(cost::DEFAULT_LIMIT);
        let done: Result<(), Exhausted> = p.run(
            value,
            &mut meter,
            scratch,
            |_| true,
            |_, _, c, _| {
                got.push(c.iter().collect());
                Ok(())
            },
        );
        assert_eq!(done, Ok(()));
        got
    }

    /// Sharing one automaton must not leak one group's rules into another, nor
    /// one value's candidates into the next.
    #[test]
    fn groups_and_values_stay_apart() {
        let mut b = PrefilterBuilder::default();
        b.group(&[], (0..70).map(|i| [format!("r{i:02}")]));
        b.group(&[Lowercase], [["r00"], ["select"]]);
        b.group(&[Lowercase, RemoveWhitespace], [["select"], ["r69"]]);
        let p = b.build();
        let mut s = Scratch::default();
        assert_eq!(run(&p, b"R00 r69", &mut s), [vec![0, 69], vec![0], vec![1]]);
        assert_eq!(run(&p, b"SEL ECT", &mut s), [vec![], vec![], vec![0]]);
        assert_eq!(
            run(&p, b"", &mut s),
            [vec![], vec![], vec![]] as [Vec<u32>; 3]
        );
    }
}
