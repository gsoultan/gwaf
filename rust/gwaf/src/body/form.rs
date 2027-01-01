// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! URL-encoded forms.

use super::{Emit, Error, Kind, MAX_KEY_LEN, Parser};
use crate::text::unhex;

impl Parser {
    /// Reads a form, both with `&` as the only separator and with `;` as another.
    /// Applications differ, and `a=1;b=2` is one field to most and two to some.
    pub(crate) fn form(&mut self, src: &[u8], emit: &mut impl Emit) -> Result<(), Error> {
        if src.len() > self.limits.total {
            return Err(Error::TooLarge);
        }
        for pair in split(src, b'&') {
            self.pair(pair, emit)?;
            if pair.contains(&b';') {
                split(pair, b';').try_for_each(|sub| self.pair(sub, emit))?;
            }
        }
        Ok(())
    }

    fn pair(&mut self, pair: &[u8], emit: &mut impl Emit) -> Result<(), Error> {
        // "?debug" is a flag to some applications and a value to others.
        let (name, value) = match pair.iter().position(|&c| c == b'=') {
            Some(i) => pair.split_at(i),
            None => (pair, pair),
        };
        let value = value.strip_prefix(b"=").unwrap_or(value);
        if name.len() > MAX_KEY_LEN {
            return Err(Error::TooLarge);
        }
        self.path.clear();
        decode(name, &mut self.path);
        self.scratch.clear();
        decode(value, &mut self.scratch);
        if self.scratch.len() > self.limits.value_len {
            return Err(Error::TooLarge);
        }
        self.count()?;
        emit(&self.path, &self.path, Kind::Name);
        self.count()?;
        emit(&self.path, &self.scratch, Kind::Value);
        Ok(())
    }
}

/// The non-empty pieces of `src`.
fn split(src: &[u8], separator: u8) -> impl Iterator<Item = &[u8]> {
    src.split(move |&c| c == separator)
        .filter(|piece| !piece.is_empty())
}

fn decode(src: &[u8], dst: &mut Vec<u8>) {
    let mut rest = src;
    while let Some((&c, after)) = rest.split_first() {
        rest = after;
        dst.push(match (c, after) {
            (b'+', _) => b' ',
            (b'%', [hi, lo, tail @ ..]) => match (unhex(*hi), unhex(*lo)) {
                (Some(hi), Some(lo)) => {
                    rest = tail;
                    hi << 4 | lo
                }
                _ => c,
            },
            _ => c,
        });
    }
}
