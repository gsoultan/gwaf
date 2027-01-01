// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! JSON, read strictly.
//!
//! What a lenient parser would accept and this one does not is reported as
//! malformed, and the caller inspects such a body whole instead.

use super::{Emit, Error, Kind, MAX_DEPTH, MAX_KEY_LEN, Parser, from, push_number};
use crate::text::unhex;

impl Parser {
    pub(crate) fn json(&mut self, src: &[u8], emit: &mut impl Emit) -> Result<(), Error> {
        if src.len() > self.limits.total {
            return Err(Error::TooLarge);
        }
        let end = self.json_value(src, skip_space(src, 0), 0, emit)?;
        if skip_space(src, end) == src.len() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    /// Reads the value at `i` and returns where it ends.
    fn json_value(
        &mut self,
        src: &[u8],
        i: usize,
        depth: usize,
        emit: &mut impl Emit,
    ) -> Result<usize, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        let end = match src.get(i).ok_or(Error::Malformed)? {
            b'{' => return self.json_object(src, i + 1, depth, emit),
            b'[' => return self.json_array(src, i + 1, depth, emit),
            b'"' => {
                let (text, end) = self.json_string(src, i + 1)?;
                match text {
                    Some(text) => self.emit(emit, text, Kind::Value)?,
                    None => self.emit_scratch(emit, Kind::Value)?,
                }
                return Ok(end);
            }
            b't' | b'f' | b'n' => ["true", "false", "null"]
                .iter()
                .find(|l| from(src, i).starts_with(l.as_bytes()))
                .map(|l| i + l.len())
                .ok_or(Error::Malformed)?,
            _ => end_of_number(src, i).ok_or(Error::Malformed)?,
        };
        self.emit(emit, src.get(i..end).unwrap_or_default(), Kind::Value)?;
        Ok(end)
    }

    fn json_object(
        &mut self,
        src: &[u8],
        i: usize,
        depth: usize,
        emit: &mut impl Emit,
    ) -> Result<usize, Error> {
        let mut i = skip_space(src, i);
        if src.get(i) == Some(&b'}') {
            return Ok(i + 1);
        }
        let parent = self.path.len();
        loop {
            i = skip_space(src, i);
            if src.get(i) != Some(&b'"') {
                return Err(Error::Malformed);
            }
            let (key, end) = self.json_string(src, i + 1)?;
            if let Some(key) = key {
                self.emit(emit, key, Kind::Name)?;
                self.push(key)?;
            } else {
                self.emit_scratch(emit, Kind::Name)?;
                let key = std::mem::take(&mut self.scratch);
                let pushed = self.push(&key);
                self.scratch = key;
                pushed?;
            }
            i = skip_space(src, end);
            if src.get(i) != Some(&b':') {
                return Err(Error::Malformed);
            }
            i = self.json_value(src, skip_space(src, i + 1), depth + 1, emit)?;
            self.path.truncate(parent);
            i = skip_space(src, i);
            match src.get(i) {
                Some(b',') => i += 1,
                Some(b'}') => return Ok(i + 1),
                _ => return Err(Error::Malformed),
            }
        }
    }

    fn json_array(
        &mut self,
        src: &[u8],
        i: usize,
        depth: usize,
        emit: &mut impl Emit,
    ) -> Result<usize, Error> {
        let mut i = skip_space(src, i);
        if src.get(i) == Some(&b']') {
            return Ok(i + 1);
        }
        let parent = self.path.len();
        for index in 0.. {
            self.path.push(b'[');
            push_number(&mut self.path, index);
            self.path.push(b']');
            if self.path.len() > MAX_KEY_LEN {
                return Err(Error::TooLarge);
            }
            i = self.json_value(src, skip_space(src, i), depth + 1, emit)?;
            self.path.truncate(parent);
            i = skip_space(src, i);
            match src.get(i) {
                Some(b',') => i += 1,
                Some(b']') => return Ok(i + 1),
                _ => break,
            }
        }
        Err(Error::Malformed)
    }

    fn emit_scratch(&mut self, emit: &mut impl Emit, kind: Kind) -> Result<(), Error> {
        let text = std::mem::take(&mut self.scratch);
        let done = self.emit(emit, &text, kind);
        self.scratch = text;
        done
    }

    /// Reads the string that starts at `i`, just inside its quote, and returns
    /// where it ends. Without escapes it is a slice of the source. With them it
    /// is left in the scratch buffer.
    fn json_string<'s>(
        &mut self,
        src: &'s [u8],
        start: usize,
    ) -> Result<(Option<&'s [u8]>, usize), Error> {
        let mut i = start
            + from(src, start)
                .iter()
                .position(|&c| matches!(c, b'"' | b'\\' | ..0x20))
                .ok_or(Error::Malformed)?;
        let plain = src.get(start..i).unwrap_or_default();
        if src.get(i) == Some(&b'"') {
            return Ok((Some(plain), i + 1));
        }
        self.scratch.clear();
        self.scratch.extend_from_slice(plain);
        while self.scratch.len() <= self.limits.value_len {
            match src.get(i).ok_or(Error::Malformed)? {
                b'"' => return Ok((None, i + 1)),
                b'\\' => i = self.json_escape(src, i + 1)?,
                ..0x20 => return Err(Error::Malformed),
                &c => {
                    self.scratch.push(c);
                    i += 1;
                }
            }
        }
        // A value that is also malformed further on is malformed first.
        Err(if closes(src, i) {
            Error::TooLarge
        } else {
            Error::Malformed
        })
    }

    /// Decodes the escape whose letter is at `i`, and returns where it ends.
    fn json_escape(&mut self, src: &[u8], i: usize) -> Result<usize, Error> {
        let c = match src.get(i).ok_or(Error::Malformed)? {
            &c @ (b'"' | b'\\' | b'/') => c,
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'u' => {
                let (c, end) = unicode_escape(src, i + 1)?;
                self.scratch
                    .extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                return Ok(end);
            }
            _ => return Err(Error::Malformed),
        };
        self.scratch.push(c);
        Ok(i + 1)
    }
}

/// Whether the string that `i` is inside of ends, without a bare control
/// character before it does.
fn closes(src: &[u8], mut i: usize) -> bool {
    while let Some(&c) = src.get(i) {
        match c {
            b'"' => return true,
            b'\\' => i += 2,
            ..0x20 => return false,
            _ => i += 1,
        }
    }
    false
}

/// Half of a surrogate pair stands for the replacement character, which is what
/// most decoders make of it.
fn unicode_escape(src: &[u8], i: usize) -> Result<(char, usize), Error> {
    let high = hex4(src, i).ok_or(Error::Malformed)?;
    let end = i + 4;
    if (0xd800..0xdc00).contains(&high)
        && from(src, end).starts_with(b"\\u")
        && let Some(low @ 0xdc00..0xe000) = hex4(src, end + 2)
    {
        let c = 0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00);
        return Ok((
            char::from_u32(c).unwrap_or(char::REPLACEMENT_CHARACTER),
            end + 6,
        ));
    }
    Ok((
        char::from_u32(high).unwrap_or(char::REPLACEMENT_CHARACTER),
        end,
    ))
}

fn hex4(src: &[u8], i: usize) -> Option<u32> {
    src.get(i..i + 4)?
        .iter()
        .try_fold(0, |v, &c| Some(v << 4 | u32::from(unhex(c)?)))
}

fn end_of_number(src: &[u8], i: usize) -> Option<usize> {
    let digits = |i: usize| {
        let n = from(src, i)
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
        (n > 0).then_some(i + n)
    };
    let mut i = i + usize::from(src.get(i) == Some(&b'-'));
    i = if src.get(i) == Some(&b'0') {
        i + 1
    } else {
        digits(i)?
    };
    if src.get(i) == Some(&b'.') {
        i = digits(i + 1)?;
    }
    if matches!(src.get(i), Some(b'e' | b'E')) {
        let signed = matches!(src.get(i + 1), Some(b'+' | b'-'));
        i = digits(i + 1 + usize::from(signed))?;
    }
    Some(i)
}

fn skip_space(src: &[u8], i: usize) -> usize {
    i + from(src, i)
        .iter()
        .take_while(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
        .count()
}
