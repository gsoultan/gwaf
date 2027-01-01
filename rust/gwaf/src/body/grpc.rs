// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! gRPC framing and the protobuf messages inside it.
//!
//! There is no schema here, so a field is known by its number, and one that
//! reads as text and as a message is treated as both.

use super::{Emit, Error, Kind, Parser, from, push_number};

const MAX_FRAMES: usize = 256;
const HEADER: usize = 5;
const MAX_FRAME_LEN: usize = 64 << 20;

const MAX_PROTO_DEPTH: usize = 16;
const MAX_PROTO_FIELDS: usize = 1024;

/// One message as framed.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Frame<'a> {
    pub(crate) compressed: bool,
    pub(crate) payload: &'a [u8],
}

/// Whether the whole of `data` is gRPC frames.
pub(crate) fn is_grpc_framed(data: &[u8]) -> bool {
    let mut read = 0;
    let mut count = 0;
    for frame in frames(data) {
        read += HEADER + frame.payload.len();
        count += 1;
    }
    count > 0 && read == data.len()
}

/// The frames `data` starts with, as many as are followed.
pub(crate) fn frames(data: &[u8]) -> impl Iterator<Item = Frame<'_>> {
    let mut rest = data;
    std::iter::from_fn(move || {
        let (&[flag @ 0..=1, len @ ..], after) = rest.split_first_chunk::<HEADER>()? else {
            return None;
        };
        let len = u32::from_be_bytes(len) as usize;
        let payload = after.get(..len).filter(|_| len <= MAX_FRAME_LEN)?;
        rest = from(after, len);
        Some(Frame {
            compressed: flag == 1,
            payload,
        })
    })
    .take(MAX_FRAMES)
}

/// What a protobuf field holds.
enum Field<'a> {
    Number,
    Bytes(u64, &'a [u8]),
}

/// Reads one field and returns it with what follows.
fn field(data: &[u8]) -> Option<(Field<'_>, &[u8])> {
    let (key, rest) = varint(data)?;
    let number = key >> 3;
    if number == 0 {
        return None;
    }
    match key & 7 {
        0 => Some((Field::Number, varint(rest)?.1)),
        1 => Some((Field::Number, rest.get(8..)?)),
        5 => Some((Field::Number, rest.get(4..)?)),
        2 => {
            let (len, rest) = varint(rest)?;
            let (value, rest) = rest.split_at_checked(usize::try_from(len).ok()?)?;
            Some((Field::Bytes(number, value), rest))
        }
        _ => None,
    }
}

pub(crate) fn varint(data: &[u8]) -> Option<(u64, &[u8])> {
    let mut v = 0;
    for (i, &c) in data.iter().take(10).enumerate() {
        v |= u64::from(c & 0x7f) << (7 * i);
        if c & 0x80 == 0 {
            return Some((v, from(data, i + 1)));
        }
    }
    None
}

/// Whether all of `data` reads as the fields of one message.
fn is_message(data: &[u8]) -> bool {
    let mut rest = data;
    let mut fields = 0;
    while !rest.is_empty() {
        let Some((_, after)) = field(rest) else {
            return false;
        };
        rest = after;
        fields += 1;
        if fields > MAX_PROTO_FIELDS {
            return false;
        }
    }
    fields > 0
}

impl Parser {
    /// Hands out the fields of a message that hold bytes, or returns false when
    /// it is not one.
    pub(crate) fn protobuf(&mut self, data: &[u8], emit: &mut impl Emit) -> bool {
        if !is_message(data) {
            return false;
        }
        self.path.clear();
        // Past the limit on fields the rest is left, as in binary data.
        let _: Result<(), Error> = self.message(data, 0, emit);
        true
    }

    fn message(&mut self, data: &[u8], depth: usize, emit: &mut impl Emit) -> Result<(), Error> {
        let parent = self.path.len();
        let mut rest = data;
        while let Some((field, after)) = field(rest) {
            rest = after;
            let Field::Bytes(number, value) = field else {
                continue;
            };
            self.count()?;
            if parent > 0 {
                self.path.push(b'.');
            }
            push_number(&mut self.path, number);
            let nested = depth < MAX_PROTO_DEPTH && is_message(value);
            if nested {
                self.message(value, depth + 1, emit)?;
            }
            // Short text often reads as a message by accident, so it is text as
            // well. Binary that reads as a message is one.
            if !nested || !super::is_binary(value) {
                emit(&self.path, value, Kind::Value);
            }
            self.path.truncate(parent);
        }
        Ok(())
    }
}
