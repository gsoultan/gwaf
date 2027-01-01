// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Works out what a body is, from its headers and from how it starts.

use super::{from, trim_blanks};
use crate::text::is_word;

/// The formats a body is taken apart as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Content {
    Unknown,
    Json,
    Form,
    Xml,
}

impl Content {
    /// The format a Content-Type names.
    pub(crate) fn of(content_type: &[u8]) -> Self {
        let media = media_type(content_type);
        let is = |names: &[&str]| {
            names
                .iter()
                .any(|n| media.eq_ignore_ascii_case(n.as_bytes()))
        };
        let ends = |suffix: &str| {
            media
                .len()
                .checked_sub(suffix.len())
                .is_some_and(|i| from(media, i).eq_ignore_ascii_case(suffix.as_bytes()))
        };
        if is(&["application/json", "text/json"]) || ends("+json") {
            Self::Json
        } else if is(&["application/x-www-form-urlencoded"]) {
            Self::Form
        } else if is(&["application/xml", "text/xml"]) || ends("+xml") {
            Self::Xml
        } else {
            Self::Unknown
        }
    }
}

/// A Content-Type without its parameters.
pub(super) fn media_type(content_type: &[u8]) -> &[u8] {
    trim_blanks(
        content_type
            .split(|&c| c == b';')
            .next()
            .unwrap_or_default(),
    )
}

/// How a body, or a message in it, is compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encoding {
    None,
    Gzip,
    Deflate,
    Zlib,
    Brotli,
    Unknown,
}

impl Encoding {
    /// The encoding a Content-Encoding names last, which is the one applied
    /// last and so the one to undo.
    pub(crate) fn of(header: &[u8]) -> Self {
        let last = trim_blanks(header.rsplit(|&c| c == b',').next().unwrap_or_default());
        let is = |name: &str| last.eq_ignore_ascii_case(name.as_bytes());
        if last.is_empty() || is("identity") {
            Self::None
        } else if is("gzip") || is("x-gzip") {
            Self::Gzip
        } else if is("deflate") {
            Self::Deflate
        } else if is("zlib") {
            Self::Zlib
        } else if is("br") || is("brotli") {
            Self::Brotli
        } else {
            Self::Unknown
        }
    }

    /// The encoding a grpc-encoding header names. gRPC never lists several.
    pub(crate) fn of_grpc(header: &[u8]) -> Self {
        let name = trim_blanks(header);
        let is = |n: &str| name.eq_ignore_ascii_case(n.as_bytes());
        if name.is_empty() || is("identity") {
            Self::None
        } else if is("gzip") {
            Self::Gzip
        } else if is("deflate") {
            Self::Deflate
        } else {
            Self::Unknown
        }
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Zlib => "zlib",
            Self::Brotli => "br",
            Self::Unknown => "unknown",
        }
    }
}

/// Whether a body is gzip whatever its headers say. Some origins decompress on
/// the strength of these bytes alone.
pub(crate) const fn sniff_gzip(data: &[u8]) -> bool {
    matches!(data, [0x1f, 0x8b, 0x08, ..])
}

pub(crate) fn sniff_json(data: &[u8]) -> bool {
    data.iter()
        .find(|c| !is_xml_space(**c))
        .is_some_and(|c| matches!(c, b'{' | b'['))
}

/// Whether a body starts as an XML document does: with a declaration or a tag.
pub(crate) fn sniff_xml(data: &[u8]) -> bool {
    let start = data.iter().position(|&c| !is_xml_space(c));
    let Some([b'<', name @ ..]) = start.map(|i| from(data, i)) else {
        return false;
    };
    if name.starts_with(b"?xml") || name.starts_with(b"!DOCTYPE") {
        return true;
    }
    name.first()
        .is_some_and(|&c| is_word(c) && !c.is_ascii_digit() || c == b':')
        && name
            .iter()
            .take(64)
            .find(|&&c| !is_word(c) && !matches!(c, b':' | b'-' | b'.'))
            .is_some_and(|&c| matches!(c, b'>' | b'/') || is_xml_space(c))
}

pub(super) const fn is_xml_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}
