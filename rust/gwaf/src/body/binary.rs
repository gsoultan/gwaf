// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Binary content, and the text inside it.
//!
//! A detector for text finds things in binary data by chance: "$(" turns up once
//! in every 65,536 random positions. Skipping binary bodies would be worse, since
//! a file name in an archive reaches the application too. So the printable runs
//! are taken out and each is inspected by itself.

use super::{Emit, Error, Kind, Parser, from, push_number};

/// A shorter run is a coincidence rather than text.
const MIN_RUN: usize = 8;

/// The most runs taken from one value.
const MAX_RUNS: usize = 256;

/// The shortest text worth recovering from UTF-16 or UTF-32.
const MIN_WIDE: usize = 8;

/// How much of a value is read to tell what it is.
const SAMPLE: usize = 1024;

/// Whether a value is binary: it holds a NUL, or a third of it is control
/// characters. Bytes above 0x7f are text in one charset or another.
pub(crate) fn is_binary(data: &[u8]) -> bool {
    let sample = data.get(..SAMPLE).unwrap_or(data);
    let controls = sample.iter().filter(|&&c| is_control(c)).count();
    sample.contains(&0) || controls * 3 > sample.len()
}

const fn is_control(c: u8) -> bool {
    c.is_ascii_control() && !matches!(c, b'\t' | b'\n' | b'\r')
}

const fn is_printable(c: u8) -> bool {
    matches!(c, 0x20..0x7f)
}

impl Parser {
    /// Hands out the text in `data`, under `name` and where it was found.
    pub(crate) fn text_in(&mut self, name: &[u8], data: &[u8], emit: &mut impl Emit) {
        self.path.clear();
        self.path.extend_from_slice(name);
        self.runs(data, emit);
    }

    /// [`Self::text_in`] for the current path, which it leaves as it was.
    pub(super) fn runs(&mut self, data: &[u8], emit: &mut impl Emit) {
        // In UTF-16 every other byte of ASCII is a NUL, which leaves runs of one.
        // The application reads the text all the same.
        let mut wide = std::mem::take(&mut self.scratch);
        let data = if recover_wide(data, &mut wide) {
            &wide
        } else {
            data
        };

        let name = self.path.len();
        // The limit on fields ends this quietly: what it protects is the time
        // spent on one request, and a binary value has no structure to report.
        let _: Result<(), Error> = text_runs(data).take(MAX_RUNS).try_for_each(|(at, run)| {
            self.count()?;
            self.path.push(b'@');
            push_number(&mut self.path, at as u64);
            emit(&self.path, run, Kind::Text);
            self.path.truncate(name);
            Ok(())
        });
        self.scratch = wide;
    }
}

fn text_runs(data: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let mut i = 0;
    std::iter::from_fn(move || {
        loop {
            i += from(data, i).iter().position(|&c| is_printable(c))?;
            let start = i;
            let rest = from(data, i);
            let len = rest
                .iter()
                .position(|&c| !is_printable(c))
                .unwrap_or(rest.len());
            i += len;
            if len >= MIN_RUN {
                return Some((start, rest.get(..len)?));
            }
        }
    })
}

/// Drops the NULs from text whose characters are padded with them. Only real
/// UTF-16 and UTF-32 is half NULs or more and almost no other binary.
fn recover_wide(data: &[u8], dst: &mut Vec<u8>) -> bool {
    if data.len() < MIN_WIDE * 2 {
        return false;
    }
    let text = match data {
        [0xff, 0xfe, rest @ ..] | [0xfe, 0xff, rest @ ..] => rest,
        _ => data,
    };
    let sample = text.get(..SAMPLE).unwrap_or(text);
    let nuls = sample.iter().filter(|&&c| c == 0).count();
    let chars = sample
        .iter()
        .filter(|&&c| is_printable(c) || matches!(c, b'\t' | b'\n' | b'\r'))
        .count();
    let other = sample.len() - nuls - chars;
    if chars < MIN_WIDE || nuls < chars || other * 8 > sample.len() {
        return false;
    }
    dst.clear();
    dst.extend(text.iter().filter(|&&c| c != 0));
    true
}

/// A value this long in the base64 alphabet is taken for base64 whatever it
/// decodes to. Below it, the decoded text has to make sense.
const MIN_BASE64: usize = 64;

pub(crate) fn is_base64(data: &[u8]) -> bool {
    data.len() >= MIN_BASE64 && is_base64_alphabet(data)
}

/// Whether a whole body is base64, as gRPC-Web sends it.
pub(crate) fn is_base64_body(data: &[u8]) -> bool {
    data.len() >= 8 && is_base64_alphabet(data)
}

fn is_base64_alphabet(data: &[u8]) -> bool {
    let body = match data {
        [body @ .., b'=', b'='] | [body @ .., b'='] => body,
        _ => data,
    };
    !body.is_empty() && body.iter().all(|&c| sextet(c).is_some())
}

/// Decodes a short value, if it is base64 and decodes to nothing but text.
pub(crate) fn decode_base64_text(data: &[u8], dst: &mut Vec<u8>) -> bool {
    (24..MIN_BASE64).contains(&data.len())
        && data.len() % 4 != 1
        && is_base64_alphabet(data)
        && decode_base64(data, dst)
        && !dst.is_empty()
        && dst
            .iter()
            .all(|&c| is_printable(c) || matches!(c, b'\t' | b'\n' | b'\r'))
}

/// Decodes base64 in either alphabet, up to its padding.
pub(crate) fn decode_base64(data: &[u8], dst: &mut Vec<u8>) -> bool {
    dst.clear();
    dst.reserve(data.len() / 4 * 3 + 3);
    let (mut acc, mut bits) = (0u32, 0);
    for &c in data.iter().take_while(|&&c| c != b'=') {
        let Some(v) = sextet(c) else { return false };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            dst.push((acc >> bits) as u8);
        }
    }
    true
}

const fn sextet(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// The start of a Java or .NET object stream, which is what identifies it. Its
/// bytes are not printable, so the runs alone would not show what they are from.
pub(crate) fn serialized_stream_header(data: &[u8]) -> Option<&[u8]> {
    (data.starts_with(&[0xac, 0xed, 0x00, 0x05]) || is_dotnet_stream(data))
        .then(|| data.get(..64).unwrap_or(data))
}

/// A `BinaryFormatter` stream, or one inside an `ObjectStateFormatter` token,
/// whose length takes one to five bytes.
pub(crate) fn is_dotnet_stream(data: &[u8]) -> bool {
    const HEADER: [u8; 17] = [
        0x00, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];
    data.starts_with(&HEADER)
        || data.starts_with(&[0xff, 0x01, 0x32])
            && (3..=8).any(|i| from(data, i).starts_with(&HEADER))
}
