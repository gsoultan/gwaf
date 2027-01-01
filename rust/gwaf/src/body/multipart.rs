// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Multipart forms.

use super::content::media_type;
use super::{Emit, Error, Kind, MAX_KEY_LEN, Parser, from, is_binary, push_number};
use crate::text::{find_fold, is_space, unhex};

const MAX_PARTS: usize = 256;
const MAX_HEADERS: usize = 8 << 10;

/// How much of an uploaded file is inspected. What makes a file an attack is at
/// its start, and the rest is the application's own data.
const MAX_FILE: usize = 8 << 10;

/// What a part says about itself.
#[derive(Default)]
struct Part<'a> {
    name: &'a [u8],
    file_name: &'a [u8],
    /// The `filename*` form, still encoded.
    file_name_ext: Option<&'a [u8]>,
    content_type: &'a [u8],
    charset: &'a [u8],
}

impl Parser {
    pub(crate) fn multipart(
        &mut self,
        src: &[u8],
        boundary: &[u8],
        emit: &mut impl Emit,
    ) -> Result<(), Error> {
        if src.len() > self.limits.total {
            return Err(Error::TooLarge);
        }
        if boundary.is_empty() {
            return Err(Error::NoBoundary);
        }
        let mut i = delimiter(src, 0, boundary).ok_or(Error::NoBoundary)?;
        for index in 0..MAX_PARTS {
            i += 2 + boundary.len();
            if from(src, i).starts_with(b"--") {
                return Ok(());
            }
            i = end_of_line(src, i).ok_or(Error::Malformed)?;
            let next = delimiter(src, i, boundary).ok_or(Error::Malformed)?;
            let part = src.get(i..next).unwrap_or_default();
            self.part(trim_line_end(part), index, emit)?;
            i = next;
        }
        Err(Error::TooManyParts)
    }

    fn part(&mut self, part: &[u8], index: usize, emit: &mut impl Emit) -> Result<(), Error> {
        let (headers, content) = split_headers(part);
        if headers.len() > MAX_HEADERS {
            return Err(Error::TooLarge);
        }
        let part = Part::read(headers);
        for (header, value) in [
            ("content-type", part.content_type),
            ("charset", part.charset),
        ] {
            if !value.is_empty() {
                emit(header.as_bytes(), value, Kind::PartHeader);
            }
        }

        self.path.clear();
        if part.name.is_empty() {
            push_number(&mut self.path, index as u64);
            self.path.extend_from_slice(b".unnamed");
        } else {
            self.path.extend_from_slice(part.name);
        }
        let name = self.path.len();
        if name > MAX_KEY_LEN {
            return Err(Error::TooLarge);
        }
        self.count()?;
        emit(&self.path, &self.path, Kind::Name);

        self.path.extend_from_slice(b".filename");
        if !part.file_name.is_empty() {
            self.part_value(part.file_name, emit)?;
        }
        if let Some(encoded) = part.file_name_ext {
            let mut file_name = std::mem::take(&mut self.file_name);
            percent_decode(encoded, &mut file_name);
            let done = if file_name.is_empty() || file_name == part.file_name {
                Ok(())
            } else {
                self.part_value(&file_name, emit)
            };
            self.file_name = file_name;
            done?;
        }
        self.path.truncate(name);

        let most = if part.file_name.is_empty() {
            self.limits.value_len
        } else {
            self.limits.value_len.min(MAX_FILE)
        };
        self.part_value(content.get(..most).unwrap_or(content), emit)
    }

    fn part_value(&mut self, value: &[u8], emit: &mut impl Emit) -> Result<(), Error> {
        self.count()?;
        if self.path.ends_with(b".filename") {
            emit(&self.path, value, Kind::FileName);
        }
        if is_binary(value) {
            self.runs(value, emit);
        } else {
            emit(&self.path, value, Kind::Value);
        }
        Ok(())
    }
}

impl<'a> Part<'a> {
    fn read(headers: &'a [u8]) -> Self {
        let mut part = Self::default();
        for line in headers.split(|&c| c == b'\n') {
            let Some(colon) = line.iter().position(|&c| c == b':') else {
                continue;
            };
            let (name, value) = line.split_at(colon);
            let (name, value) = (trim(name), trim(from(value, 1)));
            if name.eq_ignore_ascii_case(b"content-disposition") {
                // Of several, the first is the one applications use.
                let first = |was: &'a [u8], param| match was {
                    [] => parameter(value, param).unwrap_or_default(),
                    _ => was,
                };
                part.name = first(part.name, b"name");
                part.file_name = first(part.file_name, b"filename");
                part.file_name_ext = part
                    .file_name_ext
                    .or_else(|| parameter(value, b"filename*").map(strip_charset))
                    .filter(|v| !v.is_empty());
            } else if name.eq_ignore_ascii_case(b"content-type") {
                part.content_type = trim(value.split(|&c| c == b';').next().unwrap_or_default());
                part.charset = parameter(value, b"charset").unwrap_or(part.charset);
            }
        }
        part
    }
}

/// Removes the `UTF-8'en'` that starts an extended parameter.
fn strip_charset(value: &[u8]) -> &[u8] {
    value.splitn(3, |&c| c == b'\'').nth(2).unwrap_or(value)
}

/// Splits a part at the empty line after its headers.
fn split_headers(part: &[u8]) -> (&[u8], &[u8]) {
    for end in [b"\r\n\r\n".as_slice(), b"\n\n"] {
        if let Some(i) = part.windows(end.len()).position(|w| w == end) {
            return (part.get(..i).unwrap_or_default(), from(part, i + end.len()));
        }
    }
    (part, &[])
}

/// The value of a header's parameter, without its quotes.
fn parameter<'a>(value: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let blank = |&c: &u8| matches!(c, b' ' | b'\t');
    let skip_blanks = |i: usize| i + from(value, i).iter().take_while(|c| blank(c)).count();
    let mut i = 0;
    while let Some(found) = find_fold(from(value, i), name).map(|k| i + k) {
        i = found + 1;
        let starts = found.checked_sub(1).and_then(|k| value.get(k));
        if starts.is_some_and(|c| *c != b';' && !blank(c)) {
            continue;
        }
        let equals = skip_blanks(found + name.len());
        if value.get(equals) != Some(&b'=') {
            continue;
        }
        let start = skip_blanks(equals + 1);
        let rest = match value.get(start)? {
            b'"' => return Some(quoted(from(value, start + 1))),
            _ => from(value, start),
        };
        return rest.split(|c| *c == b';' || blank(c)).next();
    }
    None
}

/// A quoted string up to its closing quote, with its escapes as they are.
fn quoted(rest: &[u8]) -> &[u8] {
    let mut i = 0;
    while let Some(&c) = rest.get(i) {
        match c {
            b'"' => return rest.get(..i).unwrap_or_default(),
            b'\\' if i + 1 < rest.len() => i += 2,
            _ => i += 1,
        }
    }
    rest
}

fn percent_decode(src: &[u8], dst: &mut Vec<u8>) {
    dst.clear();
    let mut rest = src;
    while let Some((&c, after)) = rest.split_first() {
        rest = after;
        if c == b'%'
            && let [hi, lo, tail @ ..] = after
            && let (Some(hi), Some(lo)) = (unhex(*hi), unhex(*lo))
        {
            dst.push(hi << 4 | lo);
            rest = tail;
        } else {
            dst.push(c);
        }
    }
}

/// The next delimiter at or after `i`. It only counts at the start of a line.
fn delimiter(src: &[u8], i: usize, boundary: &[u8]) -> Option<usize> {
    let is_delimiter = |at: usize| {
        from(src, at)
            .strip_prefix(b"--")
            .is_some_and(|rest| rest.starts_with(boundary))
    };
    let starts_line = i.checked_sub(1).is_none_or(|k| src.get(k) == Some(&b'\n'));
    if starts_line && is_delimiter(i) {
        return Some(i);
    }
    from(src, i)
        .iter()
        .enumerate()
        .filter(|&(_, &c)| c == b'\n')
        .map(|(k, _)| i + k + 1)
        .find(|&at| is_delimiter(at))
}

/// The start of the line after the one a delimiter is on.
fn end_of_line(src: &[u8], i: usize) -> Option<usize> {
    let blanks = from(src, i)
        .iter()
        .take_while(|c| matches!(c, b' ' | b'\t'))
        .count();
    let i = i + blanks;
    let i = i + usize::from(src.get(i) == Some(&b'\r'));
    match src.get(i) {
        Some(b'\n') => Some(i + 1),
        Some(_) => None,
        None => Some(src.len()),
    }
}

fn trim_line_end(part: &[u8]) -> &[u8] {
    match part {
        [part @ .., b'\r', b'\n'] | [part @ .., b'\n'] => part,
        _ => part,
    }
}

fn trim(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&c| !is_space(c)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|&c| !is_space(c))
        .map_or(start, |i| i + 1);
    s.get(start..end).unwrap_or_default()
}

/// The boundary of a multipart Content-Type. None when it is not multipart, and
/// empty when it is and names no boundary.
pub(crate) fn boundary(content_type: &[u8]) -> Option<&[u8]> {
    media_type(content_type)
        .get(..10)
        .filter(|m| m.eq_ignore_ascii_case(b"multipart/"))
        .map(|_| parameter(content_type, b"boundary").unwrap_or_default())
}

/// The boundary of a body that is multipart whatever its Content-Type says.
///
/// Some applications look for one themselves, so an attack can be sent as
/// `text/plain` and read as a form.
pub(crate) fn sniff_boundary(data: &[u8]) -> Option<&[u8]> {
    let line = data.strip_prefix(b"--")?;
    let end = line.iter().position(|c| matches!(c, b'\r' | b'\n'))?;
    let line = line.get(..end)?;
    let end = line.iter().rposition(|&c| c != b' ')? + 1;
    let boundary = line.get(..end)?;
    (boundary.len() <= 70
        && boundary
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"'()+_,-./:=?".contains(c))
        && find_fold(data.get(..4096).unwrap_or(data), b"content-disposition:").is_some())
    .then_some(boundary)
}
