// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Takes request bodies apart into the fields an application reads.
//!
//! Every parser works over a body already in memory, hands out slices of it or
//! of memory it reuses, and bounds its depth, its field count and the length of
//! what it hands out.

mod binary;
mod content;
mod form;
mod grpc;
mod inflate;
mod json;
mod multipart;
mod xml;

use std::fmt;

pub(crate) use binary::{decode_base64, decode_base64_text, is_base64, is_base64_body, is_binary};
pub(crate) use binary::{is_dotnet_stream, serialized_stream_header};
pub(crate) use content::{Content, Encoding, sniff_gzip, sniff_json, sniff_xml};
pub(crate) use grpc::{frames, is_grpc_framed, varint};
pub(crate) use inflate::{Error as InflateError, decompress};
pub(crate) use multipart::{boundary, sniff_boundary};

/// Why a body could not be read to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    Malformed,
    TooDeep,
    TooManyFields,
    TooLarge,
    NoBoundary,
    TooManyParts,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed",
            Self::TooDeep => "nesting too deep",
            Self::TooManyFields => "too many fields",
            Self::TooLarge => "field too large",
            Self::NoBoundary => "multipart boundary missing",
            Self::TooManyParts => "too many multipart parts",
        })
    }
}

/// What a parser may produce.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) fields: usize,
    pub(crate) value_len: usize,
    pub(crate) total: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            fields: 1024,
            value_len: 64 << 10,
            total: 1 << 20,
        }
    }
}

/// How deep a document may nest. It is also how deep the parsers recurse.
const MAX_DEPTH: usize = 32;

/// How long a field's path may be.
const MAX_KEY_LEN: usize = 256;

/// What a parser hands out beside a field's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The name of a member, whose path is that of what it belongs to.
    Name,
    /// A field's value.
    Value,
    /// Text found inside a binary value.
    Text,
    /// The name of an uploaded file.
    FileName,
    /// A header of one part of a multipart body, whose path is its name.
    PartHeader,
}

/// Called with each thing found: its path, its bytes and what it is.
pub(crate) trait Emit: FnMut(&[u8], &[u8], Kind) {}
impl<F: FnMut(&[u8], &[u8], Kind)> Emit for F {}

/// Parses bodies, reusing its memory from one to the next.
#[derive(Debug, Default)]
pub(crate) struct Parser {
    limits: Limits,
    /// The path of the field being read.
    path: Vec<u8>,
    /// The value being decoded.
    scratch: Vec<u8>,
    /// A decoded file name.
    file_name: Vec<u8>,
    /// Where the path ends for each XML element that is open.
    open: Vec<u32>,
    fields: usize,
}

impl Parser {
    pub(crate) fn reset(&mut self, limits: Limits) {
        self.limits = limits;
        self.path.clear();
        self.scratch.clear();
        self.file_name.clear();
        self.open.clear();
        self.fields = 0;
    }

    /// The bytes held for reuse.
    pub(crate) fn retained(&self) -> usize {
        self.path.capacity()
            + self.scratch.capacity()
            + self.file_name.capacity()
            + self.open.capacity() * 4
    }

    const fn count(&mut self) -> Result<(), Error> {
        self.fields += 1;
        if self.fields > self.limits.fields {
            Err(Error::TooManyFields)
        } else {
            Ok(())
        }
    }

    /// Hands out a value under the current path.
    fn emit(&mut self, emit: &mut impl Emit, value: &[u8], kind: Kind) -> Result<(), Error> {
        self.count()?;
        if value.len() > self.limits.value_len {
            return Err(Error::TooLarge);
        }
        emit(&self.path, value, kind);
        Ok(())
    }

    /// Extends the path with a member name.
    fn push(&mut self, name: &[u8]) -> Result<(), Error> {
        if !self.path.is_empty() {
            self.path.push(b'.');
        }
        self.path.extend_from_slice(name);
        if self.path.len() > MAX_KEY_LEN {
            return Err(Error::TooLarge);
        }
        Ok(())
    }
}

/// Appends `n` in decimal.
pub(crate) fn push_number(dst: &mut Vec<u8>, mut n: u64) {
    let start = dst.len();
    loop {
        dst.push(b'0' + (n % 10) as u8);
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if let Some(digits) = dst.get_mut(start..) {
        digits.reverse();
    }
}

/// The header types these parsers compare are ASCII, in any case, and may have
/// blanks around them.
fn trim_blanks(s: &[u8]) -> &[u8] {
    let blank = |c: &u8| matches!(c, b' ' | b'\t');
    let start = s.iter().position(|c| !blank(c)).unwrap_or(s.len());
    let end = s.iter().rposition(|c| !blank(c)).map_or(start, |i| i + 1);
    s.get(start..end).unwrap_or_default()
}

fn from(src: &[u8], i: usize) -> &[u8] {
    src.get(i..).unwrap_or_default()
}
