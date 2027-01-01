// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Writes routes as the recordings do.

use std::fmt::Write as _;

use gwaf::schema::{Field, Kind, Operation};

pub fn describe(out: &mut String, operations: &[Operation]) {
    for op in operations {
        let (method, path) = (&op.method, hex(&op.path));
        let (strict, no_body, optional) = (op.strict, op.no_body, op.optional_body);
        writeln!(out, "o {method} {path} {strict} {no_body} {optional}").unwrap();
        for (place, fields) in [("q", &op.query), ("b", &op.body)] {
            for field in fields {
                write_field(out, place, field);
            }
        }
    }
}

fn write_field(out: &mut String, place: &str, f: &Field) {
    let (kind, format) = match &f.kind {
        Kind::Unknown => ("unknown", None),
        Kind::String(f) => ("string", f.name()),
        Kind::Integer => ("integer", None),
        Kind::Number => ("number", None),
        Kind::Boolean => ("boolean", None),
        Kind::Enum(_) => ("enum", None),
        Kind::Array => ("array", None),
        Kind::Object => ("object", None),
    };
    let format = format.unwrap_or("none");
    let (name, required, nullable, max) = (hex(&f.name), f.required, f.nullable, f.max_length);
    write!(
        out,
        "{place} {name} {kind} {format} {required} {nullable} {max}"
    )
    .unwrap();
    if let Kind::Enum(values) = &f.kind {
        values
            .iter()
            .for_each(|v| write!(out, " {}", hex(v)).unwrap());
    }
    out.push('\n');
}

pub fn hex(s: impl AsRef<[u8]>) -> String {
    s.as_ref().iter().fold(String::new(), |mut out, b| {
        write!(out, "{b:02x}").unwrap();
        out
    })
}
