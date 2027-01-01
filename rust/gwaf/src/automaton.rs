// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Finds which literals occur in a value.
//!
//! Every rule names literals that must be present before it can match. One pass
//! over a value finds all of them at once, so a request that contains none never
//! reaches a rule. Matching folds ASCII case.
//!
//! The automaton is Aho-Corasick. The states nearest the root, where ordinary
//! traffic spends almost all its time, are rows of a table and cost one lookup
//! per byte. States past [`DENSE_BYTES`] keep only their own edges and fall back
//! through failure links, so a ruleset of any size has a bounded table.

use std::collections::{HashMap, VecDeque};

use crate::bits;

/// The most memory one automaton spends on table rows.
const DENSE_BYTES: usize = 1 << 19;

/// Marks a transition into a state that completes at least one literal, so the
/// scan loop learns that without touching the state.
const HIT: u32 = 1 << 31;

const ROOT: u32 = 0;

/// Collects literals and builds an [`Automaton`].
#[derive(Debug, Default)]
pub(crate) struct Builder {
    nodes: Vec<Node>,
}

#[derive(Debug, Default)]
struct Node {
    children: HashMap<u8, u32>,
    rules: Vec<u32>,
}

impl Builder {
    /// Adds a literal that makes `rule` a candidate. An empty literal is in
    /// every value and so narrows nothing; it is ignored.
    pub(crate) fn add(&mut self, literal: &[u8], rule: u32) {
        if literal.is_empty() {
            return;
        }
        if self.nodes.is_empty() {
            self.nodes.push(Node::default());
        }
        let mut at = ROOT;
        for b in literal.iter().map(u8::to_ascii_lowercase) {
            let fresh = self.nodes.len() as u32;
            let Some(node) = self.nodes.get_mut(at as usize) else {
                return;
            };
            at = *node.children.entry(b).or_insert(fresh);
            if at == fresh {
                self.nodes.push(Node::default());
            }
        }
        if let Some(node) = self.nodes.get_mut(at as usize)
            && !node.rules.contains(&rule)
        {
            node.rules.push(rule);
        }
    }

    /// Builds the automaton.
    #[must_use]
    pub(crate) fn build(self) -> Automaton {
        self.build_within(DENSE_BYTES)
    }

    fn build_within(mut self, dense_bytes: usize) -> Automaton {
        if self.nodes.is_empty() {
            self.nodes.push(Node::default());
        }

        // Bytes no literal contains all behave alike, so they share class 0.
        let mut classes = [0u8; 256];
        let mut count = 1usize;
        for b in 0..=255u8 {
            if !b.is_ascii_uppercase() && self.nodes.iter().any(|n| n.children.contains_key(&b)) {
                // At most 230 classes: upper case has none of its own.
                set(&mut classes, b as usize, count as u8);
                count += 1;
            }
        }
        for b in b'A'..=b'Z' {
            let c = at(&classes, b.to_ascii_lowercase() as usize);
            set(&mut classes, b as usize, c);
        }

        // Breadth first, so the states nearest the root get the lowest numbers
        // and therefore the table rows.
        let mut order = Vec::with_capacity(self.nodes.len());
        let mut number = vec![0u32; self.nodes.len()];
        let mut queue = VecDeque::from([ROOT]);
        while let Some(old) = queue.pop_front() {
            set(&mut number, old as usize, order.len() as u32);
            order.push(old);
            if let Some(n) = self.nodes.get(old as usize) {
                let mut kids: Vec<_> = n.children.iter().collect();
                kids.sort_unstable();
                queue.extend(kids.into_iter().map(|(_, &k)| k));
            }
        }

        let mut states: Vec<State> = Vec::with_capacity(order.len());
        let mut edges: Vec<(u8, u32)> = Vec::new();
        let mut outputs: Vec<u32> = Vec::new();
        for &old in &order {
            let first_edge = edges.len() as u32;
            let first_output = outputs.len() as u32;
            if let Some(n) = self.nodes.get(old as usize) {
                edges.extend(
                    n.children
                        .iter()
                        .map(|(&b, &k)| (at(&classes, b as usize), at(&number, k as usize))),
                );
                if let Some(mine) = edges.get_mut(first_edge as usize..) {
                    mine.sort_unstable();
                }
                outputs.extend(&n.rules);
            }
            states.push(State {
                edges: (first_edge, edges.len() as u32),
                outputs: (first_output, outputs.len() as u32),
                fail: ROOT,
                next_hit: ROOT,
            });
        }

        let dense = (dense_bytes / (count * size_of::<u32>())).clamp(1, states.len());
        let mut a = Automaton {
            classes,
            row: count as u32,
            dense: dense as u32,
            table: vec![ROOT; dense * count],
            states,
            edges,
            outputs,
        };
        a.link();
        a
    }
}

/// Finds which rules' literals occur in a value.
#[derive(Debug)]
pub(crate) struct Automaton {
    classes: [u8; 256],
    /// The length of a table row: how many byte classes there are.
    row: u32,
    /// States below this number have a row in `table`.
    dense: u32,
    /// Transitions. See [`Automaton::code`] for what an entry holds.
    table: Vec<u32>,
    states: Vec<State>,
    edges: Vec<(u8, u32)>,
    outputs: Vec<u32>,
}

#[derive(Debug, Clone, Copy)]
struct State {
    edges: (u32, u32),
    outputs: (u32, u32),
    fail: u32,
    /// The nearest state along the failure links that completes a literal.
    next_hit: u32,
}

impl Automaton {
    /// What the scan loop carries for state number `s`: where its row starts, so
    /// that a step is one addition and one load. A state without a row gets a
    /// number past the end of the table, which is how the loop tells them apart.
    fn code(&self, s: u32) -> u32 {
        if s < self.dense {
            s * self.row
        } else {
            self.table.len() as u32 + (s - self.dense)
        }
    }

    fn number(&self, code: u32) -> u32 {
        match code.checked_sub(self.table.len() as u32) {
            Some(past) => self.dense + past,
            None => code / self.row,
        }
    }

    /// Fills in failure links and table rows. A failure link always points to a
    /// shallower state, and states are numbered by depth, so one ascending pass
    /// sees every target finished.
    fn link(&mut self) {
        let row = self.row as usize;
        for s in 0..self.states.len() as u32 {
            let Some(state) = self.states.get(s as usize).copied() else {
                break;
            };
            let kids = slice(&self.edges, state.edges).to_vec();
            let mine = s as usize * row;

            if s < self.dense && s != ROOT {
                // Whatever this state has no edge for, its failure state answers.
                let theirs = state.fail as usize * row;
                self.table.copy_within(theirs..theirs + row, mine);
            }
            for (class, kid) in kids {
                let fail = if s == ROOT {
                    ROOT
                } else {
                    self.number(self.step(self.code(state.fail), class) & !HIT)
                };
                let fail_state = self.states.get(fail as usize).copied();
                let Some(k) = self.states.get_mut(kid as usize) else {
                    continue;
                };
                k.fail = fail;
                if let Some(f) = fail_state {
                    k.next_hit = if f.outputs.0 < f.outputs.1 {
                        fail
                    } else {
                        f.next_hit
                    };
                }
                let hit = k.outputs.0 < k.outputs.1 || k.next_hit != ROOT;
                let target = self.code(kid) | if hit { HIT } else { 0 };
                if s < self.dense {
                    set(&mut self.table, mine + class as usize, target);
                }
                for e in slice_mut(&mut self.edges, state.edges) {
                    if e.0 == class {
                        e.1 = target;
                    }
                }
            }
        }
    }

    #[inline(always)]
    fn step(&self, code: u32, class: u8) -> u32 {
        // The bounds check is also the test for a state that has no row.
        match self.table.get(code as usize + class as usize) {
            Some(&next) => next,
            None => self.step_sparse(self.number(code), class),
        }
    }

    #[inline(never)]
    fn step_sparse(&self, mut state: u32, class: u8) -> u32 {
        // Each link is strictly shallower, and the root always has a row.
        while state >= self.dense {
            let Some(s) = self.states.get(state as usize) else {
                return ROOT;
            };
            if let Some(e) = slice(&self.edges, s.edges).iter().find(|e| e.0 == class) {
                return e.1;
            }
            state = s.fail;
        }
        at(
            &self.table,
            state as usize * self.row as usize + class as usize,
        )
    }

    /// Adds every rule with a literal in `input` to `found`, and returns whether
    /// there was one.
    pub(crate) fn scan(&self, input: &[u8], found: &mut [u64]) -> bool {
        let mut code = ROOT;
        let mut any = false;
        for &b in input {
            let next = self.step(code, at(&self.classes, b as usize));
            code = next & !HIT;
            if next & HIT != 0 {
                self.record(self.number(code), found);
                any = true;
            }
        }
        any
    }

    #[inline(never)]
    fn record(&self, mut state: u32, found: &mut [u64]) {
        while state != ROOT {
            let Some(s) = self.states.get(state as usize) else {
                return;
            };
            for &r in slice(&self.outputs, s.outputs) {
                bits::insert(found, r);
            }
            state = s.next_hit;
        }
    }

    /// Calls `f` with each literal found, as what it was added for and where it
    /// ends, in order of where they end.
    pub(crate) fn each(&self, input: &[u8], mut f: impl FnMut(u32, usize)) {
        let mut code = ROOT;
        for (i, &b) in input.iter().enumerate() {
            let next = self.step(code, at(&self.classes, b as usize));
            code = next & !HIT;
            if next & HIT == 0 {
                continue;
            }
            let mut state = self.number(code);
            while let Some(s) = self.states.get(state as usize).filter(|_| state != ROOT) {
                for &r in slice(&self.outputs, s.outputs) {
                    f(r, i + 1);
                }
                state = s.next_hit;
            }
        }
    }

    /// The bytes this automaton occupies.
    #[must_use]
    pub(crate) fn memory(&self) -> usize {
        size_of_val(self)
            + size_of_val(self.table.as_slice())
            + size_of_val(self.states.as_slice())
            + size_of_val(self.edges.as_slice())
            + size_of_val(self.outputs.as_slice())
    }
}

// Every index below is in range by construction. These return a harmless default
// rather than panicking if that reasoning is ever wrong, and the golden test
// would notice the missing matches.

#[inline(always)]
fn at<T: Copy + Default>(s: &[T], i: usize) -> T {
    s.get(i).copied().unwrap_or_default()
}

#[inline(always)]
fn set<T>(s: &mut [T], i: usize, v: T) {
    if let Some(p) = s.get_mut(i) {
        *p = v;
    }
}

#[inline]
fn slice<T>(s: &[T], (from, to): (u32, u32)) -> &[T] {
    s.get(from as usize..to as usize).unwrap_or_default()
}

fn slice_mut<T>(s: &mut [T], (from, to): (u32, u32)) -> &mut [T] {
    s.get_mut(from as usize..to as usize).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORDS: [&str; 9] = [
        "he",
        "she",
        "his",
        "hers",
        "ushers",
        "S",
        "union select",
        "../",
        "\u{e9}",
    ];

    fn found(a: &Automaton, input: &[u8]) -> Vec<u32> {
        let mut s = [0];
        a.scan(input, &mut s);
        bits::iter(&s).collect()
    }

    fn build(dense_bytes: usize) -> Automaton {
        let mut b = Builder::default();
        for (i, w) in (0..).zip(WORDS) {
            b.add(w.as_bytes(), i);
        }
        b.build_within(dense_bytes)
    }

    #[test]
    fn finds_literals_inside_other_literals() {
        assert_eq!(found(&build(DENSE_BYTES), b"uSHErs"), [0, 1, 3, 4, 5]);
    }

    /// The table is an optimisation: a state must answer the same whether it has
    /// a row or only failure links. Checked against a plain substring search.
    #[test]
    fn sparse_and_dense_states_agree_with_substring_search() {
        let automata = [build(0), build(1500), build(DENSE_BYTES)];
        assert_eq!(
            automata
                .each_ref()
                .map(|a| a.dense as usize == a.states.len()),
            [false, false, true]
        );
        let alphabet = b"heSHrsui. /nolct\xc3\xa9x";
        let mut seed = 1u64;
        for _ in 0..20_000 {
            let input: Vec<u8> = (0..12)
                .map(|_| {
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    at(alphabet, (seed >> 33) as usize % alphabet.len())
                })
                .collect();
            let lower = input.to_ascii_lowercase();
            let want: Vec<u32> = (0..)
                .zip(WORDS)
                .filter(|(_, w)| {
                    let w = w.as_bytes().to_ascii_lowercase();
                    lower.windows(w.len()).any(|x| x == w)
                })
                .map(|(i, _)| i)
                .collect();
            for a in &automata {
                assert_eq!(found(a, &input), want, "{input:?}");
            }
        }
    }

    #[test]
    fn empty_literals_and_empty_automata_match_nothing() {
        let mut b = Builder::default();
        b.add(b"", 0);
        let a = b.build();
        assert!(found(&a, b"anything").is_empty());
    }
}
