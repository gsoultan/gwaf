// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Decompression of gzip, zlib and raw DEFLATE (RFC 1950, 1951 and 1952).
//!
//! Written here because the core takes no dependencies. Every length and every
//! distance comes from the client, so each is checked before it is used, and
//! the output never passes the limit it is given.

use super::Encoding;
use super::from;

/// Why a body could not be decompressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    Unsupported,
    Corrupt,
    TooLarge,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "unsupported",
            Self::Corrupt => "corrupt",
            Self::TooLarge => "decompressed size exceeds the limit",
        })
    }
}

/// Undoes `encoding`, replacing what `dst` holds, up to `limit` bytes.
pub(crate) fn decompress(
    data: &[u8],
    encoding: Encoding,
    limit: usize,
    dst: &mut Vec<u8>,
) -> Result<(), Error> {
    dst.clear();
    match encoding {
        Encoding::Gzip => gzip(data, limit, dst),
        Encoding::Zlib => zlib(zlib_header(data).ok_or(Error::Corrupt)?, limit, dst),
        // The name means zlib and some clients send raw DEFLATE under it.
        Encoding::Deflate => match zlib_header(data) {
            Some(body) => zlib(body, limit, dst),
            None => inflate(data, limit, dst).map(|_| ()),
        },
        Encoding::None | Encoding::Brotli | Encoding::Unknown => Err(Error::Unsupported),
    }
}

/// A gzip file is one or more members, whose contents follow one another.
fn gzip(data: &[u8], limit: usize, dst: &mut Vec<u8>) -> Result<(), Error> {
    let mut rest = data;
    loop {
        let body = gzip_header(rest).ok_or(Error::Corrupt)?;
        let start = dst.len();
        let used = inflate(body, limit, dst)?;
        let trailer = from(body, used);
        let member = from(dst, start);
        let (Some(&crc), Some(&len)) = (
            trailer.first_chunk::<4>(),
            from(trailer, 4).first_chunk::<4>(),
        ) else {
            return Err(Error::Corrupt);
        };
        if u32::from_le_bytes(crc) != crc32(member)
            || u32::from_le_bytes(len) != member.len() as u32
        {
            return Err(Error::Corrupt);
        }
        rest = from(trailer, 8);
        if rest.is_empty() {
            return Ok(());
        }
    }
}

/// Skips a member's header and returns what follows it.
fn gzip_header(data: &[u8]) -> Option<&[u8]> {
    const CRC: u8 = 1 << 1;
    const EXTRA: u8 = 1 << 2;
    const NAME: u8 = 1 << 3;
    const COMMENT: u8 = 1 << 4;
    /// Go's reader gives up on a longer name or comment.
    const MAX_TEXT: usize = 512;

    let [0x1f, 0x8b, 8, flags, ..] = *data else {
        return None;
    };
    let mut i = 10;
    data.get(..i)?;
    if flags & EXTRA != 0 {
        let len = from(data, i).first_chunk::<2>()?;
        i += 2 + usize::from(u16::from_le_bytes(*len));
        data.get(..i)?;
    }
    for text in [NAME, COMMENT] {
        if flags & text != 0 {
            i += 1 + from(data, i).iter().take(MAX_TEXT).position(|&c| c == 0)?;
        }
    }
    if flags & CRC != 0 {
        let crc = from(data, i).first_chunk::<2>()?;
        if u16::from_le_bytes(*crc) != crc32(data.get(..i)?) as u16 {
            return None;
        }
        i += 2;
    }
    Some(from(data, i))
}

fn zlib_header(data: &[u8]) -> Option<&[u8]> {
    const DICTIONARY: u8 = 1 << 5;
    match *data {
        [cmf, flags, ref rest @ ..]
            if cmf & 0x0f == 8
                && cmf >> 4 <= 7
                && u16::from_be_bytes([cmf, flags]).is_multiple_of(31)
                && flags & DICTIONARY == 0 =>
        {
            Some(rest)
        }
        _ => None,
    }
}

fn zlib(body: &[u8], limit: usize, dst: &mut Vec<u8>) -> Result<(), Error> {
    let used = inflate(body, limit, dst)?;
    let sum = from(body, used).first_chunk::<4>().ok_or(Error::Corrupt)?;
    if u32::from_be_bytes(*sum) == adler32(dst) {
        Ok(())
    } else {
        Err(Error::Corrupt)
    }
}

/// Bits, least significant first.
struct Bits<'a> {
    src: &'a [u8],
    next: usize,
    held: u64,
    count: u32,
}

impl Bits<'_> {
    /// Tops the held bits up to at least 48, or to all that are left.
    fn fill(&mut self) {
        while self.count <= 56 {
            let Some(&b) = self.src.get(self.next) else {
                return;
            };
            self.held |= u64::from(b) << self.count;
            self.count += 8;
            self.next += 1;
        }
    }

    const fn drop(&mut self, n: u32) -> Result<(), Error> {
        if n > self.count {
            return Err(Error::Corrupt);
        }
        self.held >>= n;
        self.count -= n;
        Ok(())
    }

    /// Takes up to 16 bits.
    fn take(&mut self, n: u32) -> Result<usize, Error> {
        if self.count < n {
            self.fill();
        }
        let v = self.held & ((1 << n) - 1);
        self.drop(n)?;
        Ok(v as usize)
    }

    /// Goes back to the first byte none of whose bits were taken.
    const fn align(&mut self) -> usize {
        let at = self.next - (self.count / 8) as usize;
        self.held = 0;
        self.count = 0;
        self.next = at;
        at
    }
}

/// The longest code DEFLATE has.
const MAX_BITS: usize = 15;

/// Codes up to this long are looked up in one step.
const FAST_BITS: u32 = 9;

/// A Huffman code.
struct Code {
    /// For each next `FAST_BITS` bits, the symbol and its length, or zero when
    /// the code is longer or there is none.
    fast: [u16; 1 << FAST_BITS],
    /// How many codes there are of each length.
    counts: [u16; MAX_BITS + 1],
    /// The symbols in order of their codes.
    symbols: [u16; 288],
}

impl Code {
    const EMPTY: Self = Self {
        fast: [0; 1 << FAST_BITS],
        counts: [0; MAX_BITS + 1],
        symbols: [0; 288],
    };

    /// Builds the code from the length of each symbol. A code that leaves
    /// sequences of bits without a meaning is refused, except for one that has a
    /// single symbol or none.
    fn build(&mut self, lengths: &[u8]) -> Result<(), Error> {
        *self = Self::EMPTY;
        for &len in lengths {
            *at(&mut self.counts, usize::from(len))? += 1;
        }
        self.counts[0] = 0;

        // The first code and the first place among the symbols of each length.
        let mut firsts = [(0u32, 0u16); MAX_BITS + 1];
        let (mut code, mut place) = (0u32, 0u16);
        let mut longest = 0;
        for ((len, &count), first) in self.counts.iter().enumerate().zip(&mut firsts) {
            if len > 0 {
                code <<= 1;
            }
            *first = (code, place);
            code += u32::from(count);
            place += count;
            if code > 1 << len {
                return Err(Error::Corrupt);
            }
            if count > 0 {
                longest = len;
            }
        }
        let used: u32 = self.counts.iter().map(|&c| u32::from(c)).sum();
        let complete = code == 1 << MAX_BITS;
        if !(complete || used == 0 || used == 1 && longest == 1) {
            return Err(Error::Corrupt);
        }

        for (symbol, &len) in (0u16..).zip(lengths) {
            if len == 0 {
                continue;
            }
            let (code, place) = at(&mut firsts, usize::from(len))?;
            *at(&mut self.symbols, usize::from(*place))? = symbol;
            let len = u32::from(len);
            if len <= FAST_BITS {
                let start = (code.reverse_bits() >> (32 - len)) as usize;
                for slot in self.fast.iter_mut().skip(start).step_by(1 << len) {
                    *slot = symbol << 4 | len as u16;
                }
            }
            *code += 1;
            *place += 1;
        }
        Ok(())
    }

    fn read(&self, bits: &mut Bits<'_>) -> Result<usize, Error> {
        if bits.count < MAX_BITS as u32 {
            bits.fill();
        }
        let low = (bits.held & ((1 << FAST_BITS) - 1)) as usize;
        let entry = self.fast.get(low).copied().unwrap_or_default();
        if entry != 0 {
            bits.drop(u32::from(entry & 15))?;
            return Ok(usize::from(entry >> 4));
        }
        // One bit at a time, as the codes of one length are consecutive numbers.
        let (mut code, mut first, mut place) = (0i32, 0i32, 0i32);
        for (len, &count) in (1..).zip(self.counts.iter().skip(1)) {
            code |= (bits.held >> (len - 1) & 1) as i32;
            let count = i32::from(count);
            if code - first < count {
                bits.drop(len)?;
                let symbol = self.symbols.get((place + code - first) as usize);
                return symbol.map(|&s| usize::from(s)).ok_or(Error::Corrupt);
            }
            place += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(Error::Corrupt)
    }
}

fn at<T>(slice: &mut [T], i: usize) -> Result<&mut T, Error> {
    slice.get_mut(i).ok_or(Error::Corrupt)
}

/// Decompresses one DEFLATE stream onto the end of `dst`, and returns how much
/// of `src` it took. Nothing before the stream's start can be referred to.
fn inflate(src: &[u8], limit: usize, dst: &mut Vec<u8>) -> Result<usize, Error> {
    let mut bits = Bits {
        src,
        next: 0,
        held: 0,
        count: 0,
    };
    let start = dst.len();
    let mut literals = Code::EMPTY;
    let mut distances = Code::EMPTY;
    loop {
        let last = bits.take(1)? == 1;
        match bits.take(2)? {
            0 => {
                let i = bits.align();
                let &[a, b, c, d] = from(src, i).first_chunk::<4>().ok_or(Error::Corrupt)?;
                let len = u16::from_le_bytes([a, b]);
                if len != !u16::from_le_bytes([c, d]) {
                    return Err(Error::Corrupt);
                }
                let end = i + 4 + usize::from(len);
                let block = src.get(i + 4..end).ok_or(Error::Corrupt)?;
                if dst.len() + block.len() > limit {
                    return Err(Error::TooLarge);
                }
                dst.extend_from_slice(block);
                bits.next = end;
            }
            1 => {
                let mut lengths = [8; 288];
                lengths[144..256].fill(9);
                lengths[256..280].fill(7);
                literals.build(&lengths)?;
                distances.build(&[5; 32])?;
                block(&mut bits, &literals, &distances, start, limit, dst)?;
            }
            2 => {
                read_codes(&mut bits, &mut literals, &mut distances)?;
                block(&mut bits, &literals, &distances, start, limit, dst)?;
            }
            _ => return Err(Error::Corrupt),
        }
        if last {
            return Ok(bits.align());
        }
    }
}

/// Reads the two codes a block brings with it, which are themselves coded.
fn read_codes(bits: &mut Bits<'_>, literals: &mut Code, distances: &mut Code) -> Result<(), Error> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let literal_count = bits.take(5)? + 257;
    let distance_count = bits.take(5)? + 1;
    if literal_count > 286 || distance_count > 30 {
        return Err(Error::Corrupt);
    }
    let count = bits.take(4)? + 4;
    let mut lengths = [0u8; 19];
    for &i in ORDER.iter().take(count) {
        *at(&mut lengths, i)? = bits.take(3)? as u8;
    }
    literals.build(&lengths)?;

    let mut lengths = [0u8; 286 + 30];
    let lengths = lengths
        .get_mut(..literal_count + distance_count)
        .ok_or(Error::Corrupt)?;
    let mut i = 0;
    while i < lengths.len() {
        let (value, times) = match literals.read(bits)? {
            16 => {
                let previous = i.checked_sub(1).and_then(|k| lengths.get(k));
                (*previous.ok_or(Error::Corrupt)?, 3 + bits.take(2)?)
            }
            17 => (0, 3 + bits.take(3)?),
            18 => (0, 11 + bits.take(7)?),
            len => (len as u8, 1),
        };
        lengths
            .get_mut(i..i + times)
            .ok_or(Error::Corrupt)?
            .fill(value);
        i += times;
    }
    let (literal_lengths, distance_lengths) = lengths
        .split_at_checked(literal_count)
        .ok_or(Error::Corrupt)?;
    literals.build(literal_lengths)?;
    distances.build(distance_lengths)
}

/// The shortest length, and how many bits are added to it, for each symbol from
/// 257 on.
const LENGTHS: [(u16, u8); 29] = [
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 1),
    (13, 1),
    (15, 1),
    (17, 1),
    (19, 2),
    (23, 2),
    (27, 2),
    (31, 2),
    (35, 3),
    (43, 3),
    (51, 3),
    (59, 3),
    (67, 4),
    (83, 4),
    (99, 4),
    (115, 4),
    (131, 5),
    (163, 5),
    (195, 5),
    (227, 5),
    (258, 0),
];

fn block(
    bits: &mut Bits<'_>,
    literals: &Code,
    distances: &Code,
    start: usize,
    limit: usize,
    dst: &mut Vec<u8>,
) -> Result<(), Error> {
    loop {
        let symbol = literals.read(bits)?;
        if symbol == 256 {
            return Ok(());
        }
        if symbol < 256 {
            if dst.len() >= limit {
                return Err(Error::TooLarge);
            }
            dst.push(symbol as u8);
            continue;
        }
        let &(base, extra) = LENGTHS.get(symbol - 257).ok_or(Error::Corrupt)?;
        let len = usize::from(base) + bits.take(u32::from(extra))?;

        let symbol = distances.read(bits)?;
        let distance = match symbol {
            0..4 => symbol + 1,
            4..30 => {
                let extra = (symbol / 2 - 1) as u32;
                ((2 + symbol % 2) << extra) + bits.take(extra)? + 1
            }
            _ => return Err(Error::Corrupt),
        };
        if distance > dst.len() - start {
            return Err(Error::Corrupt);
        }
        if dst.len() + len > limit {
            return Err(Error::TooLarge);
        }
        repeat(dst, distance, len);
    }
}

/// Appends `len` bytes from `distance` back. When the distance is the shorter,
/// what was just appended is part of what is copied.
fn repeat(dst: &mut Vec<u8>, distance: usize, len: usize) {
    let from = dst.len() - distance;
    let mut left = len;
    while left > 0 {
        let n = left.min(dst.len() - from);
        dst.extend_from_within(from..from + n);
        left -= n;
    }
}

fn crc32(data: &[u8]) -> u32 {
    /// What each byte does to the sum, from zero to seven bytes before the end.
    static TABLES: [[u32; 256]; 8] = crc_tables();
    let [t0, t1, t2, t3, t4, t5, t6, t7] = &TABLES;
    let of = |t: &[u32; 256], v: u32| t.get((v & 0xff) as usize).copied().unwrap_or_default();
    let (chunks, rest) = data.as_chunks::<8>();
    let mut crc = !0;
    for &[a, b, c, d, e, f, g, h] in chunks {
        let x = crc ^ u32::from_le_bytes([a, b, c, d]);
        let y = u32::from_le_bytes([e, f, g, h]);
        crc = of(t7, x)
            ^ of(t6, x >> 8)
            ^ of(t5, x >> 16)
            ^ of(t4, x >> 24)
            ^ of(t3, y)
            ^ of(t2, y >> 8)
            ^ of(t1, y >> 16)
            ^ of(t0, y >> 24);
    }
    for &b in rest {
        crc = of(t0, crc ^ u32::from(b)) ^ crc >> 8;
    }
    !crc
}

#[allow(clippy::indexing_slicing)] // Evaluated by the compiler.
const fn crc_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 {
                0xedb8_8320 ^ crc >> 1
            } else {
                crc >> 1
            };
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1;
    while t < 8 {
        let mut i = 0;
        while i < 256 {
            let previous = tables[t - 1][i];
            tables[t][i] = previous >> 8 ^ tables[0][(previous & 0xff) as usize];
            i += 1;
        }
        t += 1;
    }
    tables
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut b) = (1, 0);
    // The most bytes after which the sums still fit in 32 bits.
    for chunk in data.chunks(5552) {
        for &c in chunk {
            a += u32::from(c);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    b << 16 | a
}
