// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Detectors that read a value the way the thing it attacks would.
//!
//! Each tokenizes a value and scores what its grammar means, so that `O'Brien`
//! and `' OR 1=1` are told apart by what they do rather than by what they
//! contain. None of them allocates, and each bounds its work by the length of
//! the value.

use std::borrow::Cow;
use std::fmt;

use crate::automaton::{Automaton, Builder};
use crate::cost;
use crate::rule::{EvalContext, Operator};
use crate::types::Span;

/// Declares a set of signals, each with its name and what it is worth.
macro_rules! signals {
    ($(#[$doc:meta])* $ty:ident: $($(#[$d:meta])* $name:ident = $bit:expr, $text:literal, $weight:expr;)+) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Default, Hash)]
        pub struct $ty(u32);

        impl $ty {
            $($(#[$d])* pub const $name: Self = Self(1 << $bit);)+

            /// No signal.
            pub const NONE: Self = Self(0);

            const ALL: &'static [(Self, &'static str, i32)] =
                &[$((Self::$name, $text, $weight)),+];

            /// Whether every signal of `other` is present.
            #[must_use]
            pub const fn contains(self, other: Self) -> bool {
                self.0 & other.0 == other.0
            }

            /// Whether any signal of `other` is present.
            #[must_use]
            pub const fn intersects(self, other: Self) -> bool {
                self.0 & other.0 != 0
            }

            /// The signals as a number, in the order they are declared.
            #[must_use]
            pub const fn bits(self) -> u32 {
                self.0
            }

            /// The names of the signals present.
            pub fn names(self) -> impl Iterator<Item = &'static str> {
                Self::ALL
                    .iter()
                    .filter(move |(s, ..)| self.contains(*s))
                    .map(|&(_, name, _)| name)
            }

            fn score(self) -> i32 {
                Self::ALL
                    .iter()
                    .filter(|(s, ..)| self.contains(*s))
                    .map(|&(.., weight)| weight)
                    .sum()
            }
        }

        impl crate::detect::Marks<$ty> {
            #[allow(dead_code)]
            fn mark(&mut self, signal: $ty, off: usize, len: usize) {
                self.signals |= signal;
                if self.span.is_none() && signal.score() > 0 {
                    self.span = Some(crate::types::Span::new(off, len));
                }
            }

            #[allow(dead_code)]
            fn verdict(self) -> crate::detect::Verdict<$ty> {
                crate::detect::Verdict {
                    signals: self.signals,
                    score: self.signals.score(),
                    span: self.span.unwrap_or_default(),
                }
            }
        }

        impl std::ops::BitOr for $ty {
            type Output = Self;
            fn bitor(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }
        }

        impl std::ops::BitOrAssign for $ty {
            fn bitor_assign(&mut self, other: Self) {
                self.0 |= other.0;
            }
        }

        impl std::fmt::Display for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let mut names = self.names();
                f.write_str(names.next().unwrap_or("none"))?;
                names.try_for_each(|n| write!(f, "+{n}"))
            }
        }

        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                std::fmt::Display::fmt(self, f)
            }
        }
    };
}

pub mod graphql;
pub mod javaser;
pub mod ldapi;
pub mod nosqli;
pub mod phpi;
pub mod promptinjection;
pub mod shelli;
pub mod sqli;
pub mod ssti;
pub mod xss;

/// The score at which a value counts as an attack.
///
/// A signal that convicts on its own is worth this much; the others need
/// company.
pub const THRESHOLD: i32 = 5;

/// What a detector made of a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Verdict<S> {
    /// What was found.
    pub signals: S,
    /// What that is worth altogether.
    pub score: i32,
    /// Where the first finding is.
    pub span: Span,
}

impl<S> Verdict<S> {
    /// Whether the value is an attack.
    #[must_use]
    pub const fn detected(&self) -> bool {
        self.score >= THRESHOLD
    }
}

/// Reads a value as one language would.
pub trait Detector: fmt::Debug + Send + Sync + 'static {
    /// What it reports.
    type Signals;

    /// The name used in reports.
    const NAME: &'static str;

    /// How much of a value it reads at once. A longer value is read in
    /// overlapping windows, so padding in front of an attack hides nothing.
    const WINDOW: usize;

    /// What one call costs, in literal comparisons.
    const COST: u64;

    /// Scores one window.
    fn analyze(&self, value: &[u8]) -> Verdict<Self::Signals>;

    /// The literals of which a value scoring `threshold` contains at least one.
    fn literals(&self, threshold: i32) -> Vec<Cow<'static, [u8]>>;

    /// The detector as a rule's test, matching at [`THRESHOLD`].
    fn operator(self) -> Detect<Self>
    where
        Self: Sized,
    {
        self.operator_at(THRESHOLD)
    }

    /// The detector as a rule's test, matching at a score of `threshold`. A
    /// lower one finds more and is wrong more often.
    fn operator_at(self, threshold: i32) -> Detect<Self>
    where
        Self: Sized,
    {
        Detect {
            detector: self,
            threshold,
        }
    }
}

/// A detector as a rule's test. See [`Detector::operator`].
#[derive(Debug, Clone)]
pub struct Detect<D> {
    detector: D,
    threshold: i32,
}

impl<D: Detector> Operator for Detect<D> {
    fn name(&self) -> Cow<'_, str> {
        D::NAME.into()
    }

    fn eval(&self, _: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        windows(value, D::WINDOW).find_map(|(off, window)| {
            let v = self.detector.analyze(window);
            (v.score >= self.threshold)
                .then(|| Span::new(off + v.span.off as usize, v.span.len as usize))
        })
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        self.detector.literals(self.threshold)
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH * D::COST
    }
}

/// Splits `src` into windows that overlap by an eighth, so an attack across the
/// edge of one is whole in the next.
fn windows(src: &[u8], window: usize) -> impl Iterator<Item = (usize, &[u8])> {
    let step = window - (window / 8).clamp(1 << 10, 4 << 10).min(window / 2);
    let mut next = Some(0);
    std::iter::from_fn(move || {
        let off = next?;
        let rest = src.get(off..)?;
        next = (rest.len() > window).then_some(off + step);
        Some((off, rest.get(..window).unwrap_or(rest)))
    })
}

/// The start of a value, as much of it as a detector reads.
fn head(value: &[u8], most: usize) -> &[u8] {
    value.get(..most).unwrap_or(value)
}

fn literals<'a>(lists: impl IntoIterator<Item = &'a [&'static str]>) -> Vec<Cow<'static, [u8]>> {
    lists
        .into_iter()
        .flatten()
        .map(|l| Cow::Borrowed(l.as_bytes()))
        .collect()
}

/// Lists of words looked for together, in any case, in one pass.
struct Words<const LISTS: usize> {
    automaton: Automaton,
    /// Where each list's words start among all of them, and where the last ends.
    starts: [u32; LISTS],
}

impl<const LISTS: usize> Words<LISTS> {
    fn new(lists: [&[&str]; LISTS]) -> Self {
        let mut builder = Builder::default();
        let mut next = 0;
        let starts = lists.map(|list| {
            let start = next;
            for word in list {
                builder.add(word.as_bytes(), next);
                next += 1;
            }
            start
        });
        Self {
            automaton: builder.build(),
            starts,
        }
    }

    /// Calls `f` with each word found: its list, its place in it, and where it
    /// ends. They come in order of where they end.
    fn each(&self, src: &[u8], mut f: impl FnMut(usize, usize, usize)) {
        self.automaton.each(src, |word, end| {
            let list = self.starts.iter().filter(|&&s| s <= word).count() - 1;
            let start = self.starts.get(list).copied().unwrap_or_default();
            f(list, (word - start) as usize, end);
        });
    }

    /// Which lists have a word in `src`.
    fn lists_in(&self, src: &[u8]) -> [bool; LISTS] {
        let mut found = [false; LISTS];
        self.each(src, |list, _, _| {
            if let Some(f) = found.get_mut(list) {
                *f = true;
            }
        });
        found
    }
}

/// Whether `src` starts with `prefix`, in any case.
fn starts_with(src: &[u8], prefix: &[u8]) -> bool {
    src.get(..prefix.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
}

/// The bytes of `src` from `i`, or none past the end.
#[inline]
fn from(src: &[u8], i: usize) -> &[u8] {
    src.get(i..).unwrap_or_default()
}

/// The first index at or after `i` whose byte does not satisfy `f`.
#[inline]
fn skip(src: &[u8], i: usize, mut f: impl FnMut(u8) -> bool) -> usize {
    i + from(src, i).iter().take_while(|&&c| f(c)).count()
}

const fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// A word in lower case. One longer than any the detectors know is empty.
struct Lower {
    buf: [u8; Self::MOST],
    len: usize,
}

impl Lower {
    const MOST: usize = 32;

    fn of(word: &[u8]) -> Self {
        let mut buf = [0; Self::MOST];
        let len = match buf.get_mut(..word.len()) {
            Some(b) => {
                b.copy_from_slice(word);
                b.make_ascii_lowercase();
                word.len()
            }
            None => 0,
        };
        Self { buf, len }
    }

    fn bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }
}

/// Collects signals, and where the first one worth anything was.
#[derive(Default)]
struct Marks<S> {
    signals: S,
    span: Option<Span>,
}
