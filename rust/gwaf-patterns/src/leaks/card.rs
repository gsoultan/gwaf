// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Payment card numbers.

use std::borrow::Cow;

use gwaf::{EvalContext, Operator, Span};

/// The most digits a card number has. A longer run is some other identifier, and
/// looking for a card inside it would find one by chance.
const MAX_DIGITS: usize = 19;
const MIN_DIGITS: usize = 13;

/// Matches a payment card number: a prefix some network issues, a length it
/// issues with that prefix, and a correct check digit. Spaces and hyphens between
/// digits are accepted.
///
/// Sixteen digits that start with a 4 are not enough, since order numbers look
/// like that too. Maestro cards are not found, because their prefixes cover most
/// national debit schemes and twelve digit numbers.
#[must_use]
pub const fn card_number() -> CardNumber {
    CardNumber(())
}

/// See [`card_number`].
#[derive(Debug, Clone, Copy)]
pub struct CardNumber(());

impl Operator for CardNumber {
    fn name(&self) -> Cow<'_, str> {
        "cardPAN".into()
    }

    fn eval(&self, _: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        let mut at = 0;
        while let Some(skipped) = value.get(at..)?.iter().position(u8::is_ascii_digit) {
            let start = at + skipped;
            let run = Run::read(value.get(start..)?);
            if run.is_card() {
                return Some(Span::new(start, run.len));
            }
            at = start + run.len;
        }
        None
    }
}

/// Digits with at most one separator between them.
struct Run {
    digits: [u8; MAX_DIGITS],
    /// How many there are, even if they do not fit.
    count: usize,
    /// The bytes they take up.
    len: usize,
}

impl Run {
    /// Reads the run `value` starts with.
    fn read(value: &[u8]) -> Self {
        let mut run = Self {
            digits: [0; MAX_DIGITS],
            count: 0,
            len: 0,
        };
        let mut is_separated = false;
        for (i, &c) in value.iter().enumerate() {
            if c.is_ascii_digit() {
                if let Some(digit) = run.digits.get_mut(run.count) {
                    *digit = c - b'0';
                }
                run.count += 1;
                run.len = i + 1;
                is_separated = false;
            } else if matches!(c, b' ' | b'-') && !is_separated {
                is_separated = true;
            } else {
                break;
            }
        }
        run
    }

    fn is_card(&self) -> bool {
        self.count >= MIN_DIGITS
            && self
                .digits
                .get(..self.count)
                .is_some_and(|digits| is_issued(digits) && has_check_digit(digits))
    }
}

/// Prefixes networks issue: the first and the last, which have equally many
/// digits, and the shortest and the longest number that starts with one.
const ISSUED: [(u32, u32, usize, usize); 16] = [
    (4, 4, 13, 13),             // Visa
    (4, 4, 16, 16),             // Visa
    (4, 4, 19, 19),             // Visa
    (51, 55, 16, 16),           // Mastercard
    (2221, 2720, 16, 16),       // Mastercard
    (34, 34, 15, 15),           // American Express
    (37, 37, 15, 15),           // American Express
    (6011, 6011, 16, 19),       // Discover
    (65, 65, 16, 19),           // Discover
    (644, 649, 16, 19),         // Discover
    (622_126, 622_925, 16, 19), // Discover and UnionPay
    (3528, 3589, 16, 19),       // JCB
    (36, 36, 14, 19),           // Diners Club
    (38, 39, 14, 19),           // Diners Club
    (300, 305, 14, 19),         // Diners Club
    (62, 62, 16, 19),           // UnionPay
];

fn is_issued(digits: &[u8]) -> bool {
    ISSUED.iter().any(|&(first, last, min, max)| {
        (min..=max).contains(&digits.len()) && {
            let len = first.ilog10() as usize + 1;
            let prefix = digits.iter().take(len);
            let prefix = prefix.fold(0, |n, &d| n * 10 + u32::from(d));
            (first..=last).contains(&prefix)
        }
    })
}

/// The Luhn check of ISO/IEC 7812.
fn has_check_digit(digits: &[u8]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| match (i % 2, u32::from(d)) {
            (0, d) => d,
            (_, d) if d > 4 => d * 2 - 9,
            (_, d) => d * 2,
        })
        .sum();
    sum.is_multiple_of(10)
}
