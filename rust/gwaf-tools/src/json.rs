// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Reads the JSON a corpus is made of: objects that hold strings, and objects of
//! strings.

use std::iter::Peekable;
use std::str::Chars;

pub(crate) enum Value {
    Text(String),
    Object(Vec<(String, String)>),
}

/// Reads one object. The error says what is wrong.
pub(crate) fn object(line: &str) -> Result<Vec<(String, Value)>, &'static str> {
    let mut reader = Reader(line.chars().peekable());
    let object = reader.object(|r| {
        Ok(match r.next_token() {
            Some('{') => Value::Object(r.object(Reader::text)?),
            _ => Value::Text(r.text()?),
        })
    })?;
    match reader.next_token() {
        None => Ok(object),
        Some(_) => Err("there is more after the object"),
    }
}

struct Reader<'a>(Peekable<Chars<'a>>);

impl Reader<'_> {
    /// The next character that is not space, which is not taken.
    fn next_token(&mut self) -> Option<char> {
        while self.0.next_if(|c| " \t\r\n".contains(*c)).is_some() {}
        self.0.peek().copied()
    }

    fn take(&mut self, c: char) -> bool {
        self.next_token() == Some(c) && self.0.next().is_some()
    }

    fn object<T>(
        &mut self,
        value: impl Fn(&mut Self) -> Result<T, &'static str>,
    ) -> Result<Vec<(String, T)>, &'static str> {
        if !self.take('{') {
            return Err("an object is expected");
        }
        let mut out = Vec::new();
        if self.take('}') {
            return Ok(out);
        }
        loop {
            let name = self.text()?;
            if !self.take(':') {
                return Err("a colon is missing");
            }
            out.push((name, value(self)?));
            if self.take('}') {
                return Ok(out);
            }
            if !self.take(',') {
                return Err("a comma is missing");
            }
        }
    }

    fn text(&mut self) -> Result<String, &'static str> {
        if !self.take('"') {
            return Err("a string is expected");
        }
        let mut out = String::new();
        loop {
            match self.0.next().ok_or("a string is not closed")? {
                '"' => return Ok(out),
                '\\' => out.push(self.escaped()?),
                '\0'..' ' => return Err("a control character is not escaped"),
                c => out.push(c),
            }
        }
    }

    fn escaped(&mut self) -> Result<char, &'static str> {
        Ok(match self.0.next() {
            Some(c @ ('"' | '\\' | '/')) => c,
            Some('b') => '\u{8}',
            Some('f') => '\u{c}',
            Some('n') => '\n',
            Some('r') => '\r',
            Some('t') => '\t',
            Some('u') => {
                let unit = self.unit()?;
                if !(0xD800..0xDC00).contains(&unit) {
                    return Ok(char::from_u32(unit).unwrap_or(char::REPLACEMENT_CHARACTER));
                }
                // The first half of a pair that stands for one character.
                let second = match (self.0.next(), self.0.next()) {
                    (Some('\\'), Some('u')) => self.unit()?,
                    _ => return Err("half of a surrogate pair is missing"),
                };
                let pair = char::decode_utf16([unit, second].map(|u| u as u16));
                pair.map(Result::ok)
                    .next()
                    .flatten()
                    .ok_or("half of a surrogate pair is missing")?
            }
            _ => return Err("an escape is unknown"),
        })
    }

    fn unit(&mut self) -> Result<u32, &'static str> {
        (0..4).try_fold(0, |unit, _| {
            let digit = self.0.next().and_then(|c| c.to_digit(16));
            Ok(unit << 4 | digit.ok_or("an escape is incomplete")?)
        })
    }
}
