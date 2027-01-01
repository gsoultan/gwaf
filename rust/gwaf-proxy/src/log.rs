// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! One line for each event on standard error.

use std::fmt::Write as _;
use std::io::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

/// No more of a value is written. A client chooses most of them.
const MAX_VALUE: usize = 1024;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Log {
    pub(crate) json: bool,
}

impl Log {
    pub(crate) fn info(self, message: &str, fields: &[(&str, &str)]) {
        self.write("INFO", message, fields);
    }

    pub(crate) fn warn(self, message: &str, fields: &[(&str, &str)]) {
        self.write("WARN", message, fields);
    }

    fn write(self, level: &str, message: &str, fields: &[(&str, &str)]) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let mut line = self.line(
            now.unwrap_or_default().as_secs_f64(),
            level,
            message,
            fields,
        );
        line.push('\n');
        // One call, so that the lines of two cores do not mix. A proxy goes on
        // when nobody reads its log.
        let _ = std::io::stderr().write_all(line.as_bytes());
    }

    fn line(self, time: f64, level: &str, message: &str, fields: &[(&str, &str)]) -> String {
        let (mut line, between, equals) = if self.json {
            (format!("{{\"time\":{time:.3}"), ",", ":")
        } else {
            (format!("time={time:.3}"), " ", "=")
        };
        for (name, value) in [("level", level), ("msg", message)].iter().chain(fields) {
            line.push_str(between);
            if self.json {
                let _ = write!(line, "\"{name}\"");
            } else {
                line.push_str(name);
            }
            line.push_str(equals);
            quote(&mut line, value);
        }
        if self.json {
            line.push('}');
        }
        line
    }
}

/// Writes `value` as a JSON string. Without this a client could write lines of its
/// own into the log, or commands to the terminal of whoever reads it.
fn quote(line: &mut String, value: &str) {
    line.push('"');
    for (at, c) in value.char_indices() {
        if at >= MAX_VALUE {
            line.push('…');
            break;
        }
        match c {
            '"' | '\\' => {
                line.push('\\');
                line.push(c);
            }
            c if c.is_control() => {
                let _ = write!(line, "\\u{:04x}", u32::from(c));
            }
            c => line.push(c),
        }
    }
    line.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_cannot_write_lines_of_its_own() {
        let fields = [("path", "/a\"\n\u{1b}[2J\\"), ("rule", "1")];
        let text = Log { json: false }.line(1.5, "WARN", "blocked", &fields);
        let quoted = r#""/a\"\u000a\u001b[2J\\""#;
        let want = format!(r#"time=1.500 level="WARN" msg="blocked" path={quoted} rule="1""#);
        assert_eq!(text, want);
        let json = Log { json: true }.line(1.5, "WARN", "blocked", &fields);
        let want = format!(
            r#"{{"time":1.500,"level":"WARN","msg":"blocked","path":{quoted},"rule":"1"}}"#
        );
        assert_eq!(json, want);
    }

    #[test]
    fn a_long_value_is_cut() {
        let long = "é".repeat(1 << 20);
        let text = Log { json: false }.line(0.0, "INFO", "m", &[("path", &long)]);
        assert!(text.len() < 2 * MAX_VALUE && text.ends_with("é…\""));
    }
}
