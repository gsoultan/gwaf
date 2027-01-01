// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! XML, read leniently.
//!
//! Anything that looks like an element, an attribute or text is handed out.
//! Entities are not expanded: what one refers to is not in the request, and a
//! rule looks at the declaration itself.

use super::content::is_xml_space;
use super::{Emit, Error, Kind, MAX_DEPTH, MAX_KEY_LEN, Parser, from};

impl Parser {
    pub(crate) fn xml(&mut self, src: &[u8], emit: &mut impl Emit) -> Result<(), Error> {
        if src.len() > self.limits.total {
            return Err(Error::TooLarge);
        }
        let mut i = 0;
        while let Some(&c) = src.get(i) {
            let rest = from(src, i);
            if c != b'<' {
                let end = find(rest, b'<');
                let text = trim(rest.get(..end).unwrap_or_default());
                if !self.open.is_empty() && !text.is_empty() {
                    self.emit(emit, text, Kind::Value)?;
                }
                i += end;
            } else if rest.len() == 1 {
                break;
            } else if rest.starts_with(b"<!--") {
                i = past(src, i + 4, b"-->");
            } else if rest.starts_with(b"<![CDATA[") {
                let end = past(src, i + 9, b"]]>");
                let text = src.get(i + 9..end).unwrap_or_default();
                let text = text.strip_suffix(b"]]>").unwrap_or(text);
                if !self.open.is_empty() && !text.is_empty() {
                    self.emit(emit, text, Kind::Value)?;
                }
                i = end;
            } else if rest.starts_with(b"<!") {
                i = end_of_declaration(src, i + 2);
            } else if rest.starts_with(b"<?") {
                i = past(src, i + 2, b"?>");
            } else if rest.starts_with(b"</") {
                i = (i + 2 + find(from(src, i + 2), b'>') + 1).min(src.len());
                self.close();
            } else {
                i = self.element(src, i + 1, emit)?;
            }
        }
        Ok(())
    }

    fn close(&mut self) {
        if let Some(end) = self.open.pop() {
            self.path.truncate(end as usize);
        }
    }

    /// Reads the element whose name starts at `i`, and returns where its tag ends.
    fn element(&mut self, src: &[u8], i: usize, emit: &mut impl Emit) -> Result<usize, Error> {
        let (name, mut i) = word(src, i);
        if name.is_empty() {
            return Ok(i);
        }
        if name.len() > MAX_KEY_LEN {
            return Err(Error::TooLarge);
        }
        if self.open.len() >= MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        self.open.push(self.path.len() as u32);
        self.push(name)?;
        self.emit(emit, name, Kind::Name)?;

        let mut closed = false;
        loop {
            i = skip_space(src, i);
            match src.get(i) {
                None => break,
                Some(b'>') => {
                    i += 1;
                    break;
                }
                Some(b'/') => {
                    closed = true;
                    i += 1;
                }
                Some(b'<' | b'=') => i += 1,
                Some(_) => i = self.attribute(src, i, emit)?,
            }
        }
        if closed {
            self.close();
        }
        Ok(i)
    }

    fn attribute(&mut self, src: &[u8], i: usize, emit: &mut impl Emit) -> Result<usize, Error> {
        let (name, end) = word(src, i);
        if name.len() > MAX_KEY_LEN {
            return Err(Error::TooLarge);
        }
        self.emit(emit, name, Kind::Name)?;
        let i = skip_space(src, end);
        if src.get(i) != Some(&b'=') {
            return Ok(i);
        }
        let i = skip_space(src, i + 1);
        let (value, end) = match src.get(i) {
            Some(&quote @ (b'"' | b'\'')) => {
                let rest = from(src, i + 1);
                let len = find(rest, quote);
                let closing = usize::from(len < rest.len());
                (rest.get(..len), i + 1 + len + closing)
            }
            _ => {
                let rest = from(src, i);
                let len = rest
                    .iter()
                    .position(|&c| is_xml_space(c) || c == b'>')
                    .unwrap_or(rest.len());
                (rest.get(..len), i + len)
            }
        };
        let element = self.path.len();
        self.path.push(b'@');
        self.path.extend_from_slice(name);
        if self.path.len() > MAX_KEY_LEN {
            return Err(Error::TooLarge);
        }
        self.emit(emit, value.unwrap_or_default(), Kind::Value)?;
        self.path.truncate(element);
        Ok(end)
    }
}

/// The name that starts at `i` and where it ends.
fn word(src: &[u8], i: usize) -> (&[u8], usize) {
    let rest = from(src, i);
    let len = rest
        .iter()
        .position(|&c| is_xml_space(c) || matches!(c, b'>' | b'/' | b'=' | b'<'))
        .unwrap_or(rest.len());
    (rest.get(..len).unwrap_or_default(), i + len)
}

fn find(src: &[u8], c: u8) -> usize {
    src.iter().position(|&b| b == c).unwrap_or(src.len())
}

/// The index just past the next `pat`, or the end.
fn past(src: &[u8], i: usize, pat: &[u8]) -> usize {
    from(src, i)
        .windows(pat.len())
        .position(|w| w == pat)
        .map_or(src.len(), |k| i + k + pat.len())
}

/// The end of a DOCTYPE, whose subset in brackets holds declarations of its own.
fn end_of_declaration(src: &[u8], i: usize) -> usize {
    let mut depth = 0usize;
    for (k, c) in from(src, i).iter().enumerate() {
        match c {
            b'[' => depth += 1,
            b']' => depth = depth.saturating_sub(1),
            b'>' if depth == 0 => return i + k + 1,
            _ => {}
        }
    }
    src.len()
}

fn skip_space(src: &[u8], i: usize) -> usize {
    i + from(src, i)
        .iter()
        .take_while(|&&c| is_xml_space(c))
        .count()
}

fn trim(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&c| !is_xml_space(c)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|&c| !is_xml_space(c))
        .map_or(start, |i| i + 1);
    s.get(start..end).unwrap_or_default()
}
