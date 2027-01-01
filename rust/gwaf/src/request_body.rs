// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Decides how a request body is read.

use crate::body::{self, Content, Encoding, Kind, Parser, push_number};
use crate::recorder::{Part, Recorder};
use crate::schema::Schema;
use crate::types::{Span, TargetKind};

/// What is known about the body, and the memory to read it with.
#[derive(Debug, Default)]
pub(crate) struct BodyState {
    /// Headers that say how to read it, as places in the recorder's buffer.
    content_type: Option<Span>,
    content_encoding: Option<Span>,
    grpc_encoding: Option<Span>,
    /// Why it could not be read by its structure.
    pub(crate) error: Option<body::Error>,
    /// Why its content is not known at all.
    pub(crate) undecodable: Option<String>,
    buffers: Buffers,
}

#[derive(Debug, Default)]
struct Buffers {
    parser: Parser,
    inflated: Vec<u8>,
    decoded: Vec<u8>,
    frame: Vec<u8>,
    /// What multipart parts are separated by.
    boundary: Vec<u8>,
    /// What the text in a gRPC message is recorded under.
    name: Vec<u8>,
}

impl BodyState {
    pub(crate) fn reset(&mut self) {
        self.content_type = None;
        self.content_encoding = None;
        self.grpc_encoding = None;
        self.error = None;
        self.undecodable = None;
    }

    /// The bytes held for reuse.
    pub(crate) fn retained(&self) -> usize {
        let b = &self.buffers;
        let buffers = [&b.inflated, &b.decoded, &b.frame, &b.boundary, &b.name];
        b.parser.retained() + buffers.iter().map(|b| b.capacity()).sum::<usize>()
    }

    /// Remembers a header whose value is at `span` if it says how to read the
    /// body. Of several the first one that is not empty counts.
    pub(crate) fn note_header(&mut self, name: &[u8], span: Span) {
        let place = if name.eq_ignore_ascii_case(b"content-type") {
            &mut self.content_type
        } else if name.eq_ignore_ascii_case(b"content-encoding") {
            &mut self.content_encoding
        } else if name.eq_ignore_ascii_case(b"grpc-encoding") {
            &mut self.grpc_encoding
        } else {
            return;
        };
        if place.is_none() && span.len > 0 {
            *place = Some(span);
        }
    }
}

/// Reads one body into the recorder.
pub(crate) struct BodyReader<'a> {
    schema: Option<&'a Schema>,
    rec: &'a mut Recorder,
    state: &'a mut BodyState,
}

impl<'a> BodyReader<'a> {
    pub(crate) const fn new(
        schema: Option<&'a Schema>,
        rec: &'a mut Recorder,
        state: &'a mut BodyState,
    ) -> Self {
        Self { schema, rec, state }
    }

    fn header(&self, span: Option<Span>) -> &[u8] {
        span.unwrap_or_default().of(&self.rec.buf)
    }

    pub(crate) fn read(mut self, body: &[u8]) {
        let mut buffers = std::mem::take(&mut self.state.buffers);
        let mut inflated = std::mem::take(&mut buffers.inflated);
        let body = self.decompress(body, &mut inflated);
        self.read_plain(body, &mut buffers);
        buffers.inflated = inflated;
        self.state.buffers = buffers;
    }

    /// Undoes the content encoding. Gzip is undone also where no header names
    /// it, since an application may do the same.
    fn decompress<'b>(&mut self, body: &'b [u8], inflated: &'b mut Vec<u8>) -> &'b [u8] {
        let mut encoding = Encoding::of(self.header(self.state.content_encoding));
        if encoding == Encoding::None && body::sniff_gzip(body) {
            encoding = Encoding::Gzip;
        }
        let name = encoding.name();
        match encoding {
            Encoding::None => return body,
            Encoding::Brotli | Encoding::Unknown => {
                self.state.undecodable = Some(name.into());
                return body;
            }
            Encoding::Gzip | Encoding::Zlib | Encoding::Deflate => {}
        }
        if let Err(e) = body::decompress(body, encoding, self.rec.limits.body, inflated) {
            self.state.undecodable = Some(format!("{name}: {e}"));
            if inflated.is_empty() {
                return body;
            }
        }
        inflated
    }

    fn read_plain(&mut self, body: &[u8], buffers: &mut Buffers) {
        let content_type = self.header(self.state.content_type);
        let content = Content::of(content_type);
        // The boundary is copied out because the values are about to be recorded
        // where it is.
        buffers.boundary.clear();
        let declared = body::boundary(content_type);
        if let Some(boundary) = declared {
            buffers.boundary.extend_from_slice(boundary);
        }
        let is_multipart = declared.is_some();
        let boundary = if is_multipart {
            Some(buffers.boundary.as_slice())
        } else {
            body::sniff_boundary(body)
        };
        if let Some(boundary) = boundary {
            if boundary.is_empty() {
                self.state.error.get_or_insert(body::Error::NoBoundary);
            } else if self.parse(&mut buffers.parser, |p, mut emit| {
                p.multipart(body, boundary, &mut emit)
            }) {
                return;
            }
            if is_multipart {
                self.record_body(body);
                return;
            }
        }

        let parser = &mut buffers.parser;
        let json = content == Content::Json || body::sniff_json(body);
        let xml = content == Content::Xml || body::sniff_xml(body);
        let read = match content {
            Content::Json => self.json(parser, body),
            // XML is also kept whole, for the rules about its declarations.
            Content::Xml => {
                self.xml(parser, body);
                false
            }
            Content::Form => {
                json && self.json(parser, body)
                    || self.parse(parser, |p, mut emit| p.form(body, &mut emit))
            }
            Content::Unknown => {
                let read = json && self.json(parser, body);
                if !read && xml {
                    self.xml(parser, body);
                }
                read
            }
        };
        if !read {
            self.unstructured(body, buffers);
        }
    }

    fn json(&mut self, parser: &mut Parser, body: &[u8]) -> bool {
        self.parse(parser, |p, mut emit| p.json(body, &mut emit))
    }

    fn xml(&mut self, parser: &mut Parser, body: &[u8]) -> bool {
        self.parse(parser, |p, mut emit| p.xml(body, &mut emit))
    }

    /// Runs a parser and records what it finds.
    fn parse(
        &mut self,
        parser: &mut Parser,
        run: impl FnOnce(&mut Parser, &mut dyn FnMut(&[u8], &[u8], Kind)) -> Result<(), body::Error>,
    ) -> bool {
        let Self { schema, rec, .. } = self;
        parser.reset(rec.body_limits());
        let done = run(parser, &mut |path, value, kind| match kind {
            Kind::Name => rec.record_member(path, value),
            Kind::Value => {
                let inert = rec.check(*schema, Part::Body, path, value);
                rec.record_decoded(TargetKind::Args, path, value, inert);
            }
            Kind::Text => {
                rec.record(TargetKind::Args, path, value, false);
            }
            Kind::FileName => {
                rec.record(TargetKind::FileNames, path, value, false);
            }
            Kind::PartHeader => {
                rec.record(TargetKind::RequestHeaders, path, value, false);
            }
        });
        if let Err(e) = done {
            self.state.error = Some(e);
            return false;
        }
        true
    }

    fn record_body(&mut self, body: &[u8]) {
        self.rec.record(TargetKind::RequestBody, b"", body, false);
    }

    /// Reads a body without a structure of its own. gRPC-Web sends messages as
    /// base64.
    fn unstructured(&mut self, body: &[u8], buffers: &mut Buffers) {
        let mut decoded = std::mem::take(&mut buffers.decoded);
        if body::is_base64_body(body)
            && body::decode_base64(body, &mut decoded)
            && !decoded.is_empty()
        {
            self.unframed(&decoded, buffers);
            self.record_body(body);
        } else {
            self.unframed(body, buffers);
        }
        buffers.decoded = decoded;
    }

    fn unframed(&mut self, body: &[u8], buffers: &mut Buffers) {
        let Buffers {
            parser,
            frame,
            name,
            ..
        } = buffers;
        if !body::is_grpc_framed(body) {
            if body::is_binary(body) {
                self.text(parser, b"body", body);
            } else {
                self.record_body(body);
            }
            return;
        }
        let encoding = Encoding::of_grpc(self.header(self.state.grpc_encoding));
        // All messages share one limit, or each could unpack to all of it.
        let mut left = self.rec.limits.body;
        for (i, message) in body::frames(body).enumerate() {
            if !message.compressed {
                self.message(parser, name, i, message.payload);
                continue;
            }
            let done = match left {
                0 => Err(body::InflateError::TooLarge),
                _ => body::decompress(message.payload, encoding, left, frame),
            };
            match done {
                Ok(()) => {
                    left -= frame.len().min(left);
                    self.message(parser, name, i, frame);
                }
                Err(e) => {
                    // One message that cannot be read settles the request, so
                    // unpacking the others would only be work.
                    left = 0;
                    self.state
                        .undecodable
                        .get_or_insert_with(|| format!("grpc-encoding {}: {e}", encoding.name()));
                }
            }
        }
    }

    /// Reads one gRPC message: JSON or XML where it looks like that, protobuf
    /// where it is, and the text in it otherwise.
    fn message(&mut self, parser: &mut Parser, name: &mut Vec<u8>, index: usize, message: &[u8]) {
        if body::sniff_json(message) {
            if self.json(parser, message) {
                return;
            }
        } else if body::sniff_xml(message) {
            self.xml(parser, message);
        }
        let Self { schema, rec, .. } = self;
        parser.reset(rec.body_limits());
        let parsed = parser.protobuf(message, &mut |path, value, _| {
            let inert = rec.check(*schema, Part::Body, path, value);
            rec.record_decoded(TargetKind::Args, path, value, inert);
        });
        if !parsed {
            name.clear();
            name.extend_from_slice(b"body#");
            push_number(name, index as u64);
            self.text(parser, name, message);
        }
    }

    fn text(&mut self, parser: &mut Parser, name: &[u8], data: &[u8]) {
        let rec = &mut *self.rec;
        rec.record_stream(TargetKind::RequestBody, name, data);
        parser.reset(rec.body_limits());
        parser.text_in(name, data, &mut |name, text, _| {
            rec.record_decoded(TargetKind::RequestBody, name, text, false);
        });
    }
}
