// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The engine's parts, for this repository's tests and benchmarks to hold
//! against the Go engine one at a time. Nothing here is stable.

use std::fmt::Write as _;

use crate::body::{self, Content, Encoding, Kind, Limits, Parser};
pub use crate::prefilter::{Candidates, Prefilter, PrefilterBuilder, Scratch, Transformed};
use crate::readings::Readings;

/// Every reading of `src` after the value itself, with the number of its kind.
#[must_use]
pub fn readings(src: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut r = Readings::default();
    r.build(src);
    r.iter(src)
        .skip(1)
        .map(|(kind, bytes)| (kind.bits(), bytes.to_vec()))
        .collect()
}

/// What the body parser called `what` makes of `src`, as `gwaf golden` writes it.
#[must_use]
pub fn body(what: &str, src: &[u8], small: bool) -> String {
    let mut out = String::new();
    let limits = if small {
        Limits {
            fields: 9,
            value_len: 40,
            total: 300,
        }
    } else {
        Limits {
            fields: 1000,
            value_len: 2 << 20,
            total: 1 << 20,
        }
    };
    let mut parser = Parser::default();
    parser.reset(limits);
    let mut emit = |path: &[u8], value: &[u8], kind: Kind| {
        let kind = match kind {
            Kind::Name => "name",
            Kind::Value => "value",
            Kind::Text => "text",
            Kind::FileName => "file",
            Kind::PartHeader => "header",
        };
        let _ = writeln!(out, "{kind} {} {}", hex(path), hex(value));
    };
    let done = match what {
        "form" => parser.form(src, &mut emit),
        "json" => parser.json(src, &mut emit),
        "xml" => parser.xml(src, &mut emit),
        "multipart" => parser.multipart(src, b"X", &mut emit),
        "text" => {
            parser.text_in(b"body", src, &mut emit);
            out.insert_str(0, &format!("binary {}\n", u8::from(body::is_binary(src))));
            if let Some(header) = body::serialized_stream_header(src) {
                let _ = writeln!(out, "stream {}", header.len());
            }
            return out;
        }
        "protobuf" => {
            let parsed = parser.protobuf(src, &mut emit);
            let _ = writeln!(out, "message {}", u8::from(parsed));
            return out;
        }
        _ => return describe(what, src, small),
    };
    if let Err(e) = done {
        let _ = writeln!(out, "error {e}");
    }
    out
}

fn describe(what: &str, src: &[u8], small: bool) -> String {
    let mut out = String::new();
    let _ = match what {
        "grpc" => {
            if !body::is_grpc_framed(src) {
                return "not framed".into();
            }
            body::frames(src).try_for_each(|f| {
                let payload = if f.compressed { &[] } else { f.payload };
                writeln!(out, "frame {} {}", u8::from(f.compressed), hex(payload))
            })
        }
        "base64" => {
            let (long, whole) = (body::is_base64(src), body::is_base64_body(src));
            let _ = writeln!(out, "is {} {}", u8::from(long), u8::from(whole));
            let mut dst = Vec::new();
            if body::decode_base64(src, &mut dst) {
                let _ = writeln!(out, "decoded {}", hex(&dst));
            }
            if body::decode_base64_text(src, &mut dst) {
                let _ = writeln!(out, "text {}", hex(&dst));
            }
            Ok(())
        }
        "sniff" => {
            let (json, xml) = (body::sniff_json(src), body::sniff_xml(src));
            let gzip = body::sniff_gzip(src);
            let _ = writeln!(
                out,
                "json {} xml {} gzip {}",
                u8::from(json),
                u8::from(xml),
                u8::from(gzip)
            );
            body::sniff_boundary(src).map_or(Ok(()), |b| writeln!(out, "boundary {}", hex(b)))
        }
        "header" => {
            let content = match Content::of(src) {
                Content::Unknown => 0,
                Content::Json => 1,
                Content::Form => 2,
                Content::Xml => 3,
            };
            let _ = writeln!(
                out,
                "content {content} encoding {} grpc {}",
                Encoding::of(src).name(),
                Encoding::of_grpc(src).name()
            );
            body::boundary(src).map_or(Ok(()), |b| writeln!(out, "boundary {}", hex(b)))
        }
        _ => {
            let limit = if small { 100 } else { 1 << 20 };
            let mut dst = Vec::new();
            match body::decompress(src, Encoding::of(what.as_bytes()), limit, &mut dst) {
                Ok(()) => writeln!(out, "inflated {} {:016x}", dst.len(), fnv1a(&dst)),
                Err(body::InflateError::TooLarge) => writeln!(out, "too large"),
                Err(_) => writeln!(out, "corrupt"),
            }
        }
    };
    out
}

fn hex(b: &[u8]) -> String {
    if b.is_empty() {
        return "-".into();
    }
    b.iter().fold(String::new(), |mut s, c| {
        let _ = write!(s, "{c:02x}");
        s
    })
}

fn fnv1a(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf2_9ce4_8422_2325, |h, &c| {
        (h ^ u64::from(c)).wrapping_mul(0x100_0000_01b3)
    })
}
