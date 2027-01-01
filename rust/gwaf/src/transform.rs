// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Value normalisation.
//!
//! A transform reports whether it changed anything, and when it did not the
//! caller keeps using the original bytes. Ordinary traffic is usually already
//! normal, so most values are never copied.

mod comments;
mod escape;
mod numeric_host;
mod path;
mod text;

/// A built-in normalisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Transform {
    /// Folds ASCII upper case to lower case. Unicode case folding can change a
    /// value's length, which would move the offsets matches are reported at.
    Lowercase,
    /// Removes ASCII whitespace.
    RemoveWhitespace,
    /// Replaces each run of ASCII whitespace with one space.
    CompressWhitespace,
    /// Decodes percent escapes, and `+` as a space. A malformed escape is kept
    /// as it is: guessing is how a firewall and an origin come to disagree.
    UrlDecode,
    /// Resolves `.` and `..` segments and repeated separators. A backslash is a
    /// separator, because Windows origins treat it as one.
    NormalizePath,
    /// Decodes backslash escapes as a JavaScript string literal does.
    EscapeDecode,
    /// Decodes CSS escapes, keeping the low byte of each code point.
    CssDecode,
    /// Removes shell quoting, tidies spacing and folds case, so `c^md` and
    /// `"c"md` both read as `cmd`.
    CmdLine,
    /// Replaces each `/* */` comment with one space. It is a space and not
    /// nothing because a comment separates tokens.
    ReplaceComments,
    /// Removes comment markers and keeps the text around them.
    RemoveCommentsChar,
    /// Decodes base64, skipping anything outside the alphabet. A strict decoder
    /// could be switched off with one stray byte.
    Base64Decode,
    /// Decodes only `\xHH` and `\uHHHH`. Used on paths, where a plain backslash
    /// is a separator and must survive.
    HexEscapeDecode,
    /// Rewrites an IPv4 address in any spelling `inet_aton` accepts as a dotted
    /// quad.
    NumericHost,
}

impl Transform {
    /// Every built-in transform.
    pub const ALL: [Self; 13] = [
        Self::Lowercase,
        Self::RemoveWhitespace,
        Self::CompressWhitespace,
        Self::UrlDecode,
        Self::NormalizePath,
        Self::EscapeDecode,
        Self::CssDecode,
        Self::CmdLine,
        Self::ReplaceComments,
        Self::RemoveCommentsChar,
        Self::Base64Decode,
        Self::HexEscapeDecode,
        Self::NumericHost,
    ];

    /// The name rules and explanations use.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Lowercase => "lowercase",
            Self::RemoveWhitespace => "remove_whitespace",
            Self::CompressWhitespace => "compress_whitespace",
            Self::UrlDecode => "url_decode",
            Self::NormalizePath => "normalize_path",
            Self::EscapeDecode => "escape_decode",
            Self::CssDecode => "css_decode",
            Self::CmdLine => "cmd_line",
            Self::ReplaceComments => "replace_comments",
            Self::RemoveCommentsChar => "remove_comments_char",
            Self::Base64Decode => "base64_decode",
            Self::HexEscapeDecode => "hex_escape_decode",
            Self::NumericHost => "numeric_host",
        }
    }

    /// The most bytes [`apply`](Self::apply) ever holds for an input of `n`.
    #[must_use]
    pub const fn max_output_len(self, n: usize) -> usize {
        match self {
            // The path is built with a trailing separator that is then removed.
            Self::NormalizePath => n + 1,
            // "1.1" is three bytes and can become fifteen.
            Self::NumericHost => n * 5 + 16,
            _ => n,
        }
    }

    /// Writes the normalised form of `src` to `dst` and returns true, or returns
    /// false when `src` is already in that form and `dst` holds nothing useful.
    ///
    /// `dst` is grown once at the start if it is too small and never again.
    #[must_use]
    pub fn apply(self, src: &[u8], dst: &mut Vec<u8>) -> bool {
        dst.clear();
        let run = match self {
            Self::Lowercase => text::lowercase,
            Self::RemoveWhitespace => text::remove_whitespace,
            Self::CompressWhitespace => text::compress_whitespace,
            Self::UrlDecode => escape::url_decode,
            Self::NormalizePath => path::normalize_path,
            Self::EscapeDecode => escape::escape_decode,
            Self::CssDecode => escape::css_decode,
            Self::CmdLine => text::cmd_line,
            Self::ReplaceComments => comments::replace_comments,
            Self::RemoveCommentsChar => comments::remove_comments_char,
            Self::Base64Decode => escape::base64_decode,
            Self::HexEscapeDecode => escape::hex_escape_decode,
            Self::NumericHost => numeric_host::numeric_host,
        };
        dst.reserve(self.max_output_len(src.len()));
        run(src, dst)
    }
}

/// Whether any byte satisfies `f`. Looking at a block at a time without leaving
/// early inside it is what lets the compiler use vector instructions, and the
/// usual answer is no, which means reading everything anyway.
#[inline(always)]
fn any(src: &[u8], f: impl Fn(u8) -> bool) -> bool {
    let (blocks, rest) = src.as_chunks::<16>();
    blocks
        .iter()
        .any(|block| block.iter().fold(false, |hit, &b| hit | f(b)))
        || rest.iter().any(|&b| f(b))
}

/// Whether two neighbouring bytes satisfy `f`.
#[inline(always)]
fn any_pair(src: &[u8], f: impl Fn(u8, u8) -> bool) -> bool {
    let Some(second) = src.get(1..) else {
        return false;
    };
    src.iter().zip(second).any(|(&a, &b)| f(a, b))
}

#[inline(always)]
const fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

#[inline(always)]
const fn unhex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}
