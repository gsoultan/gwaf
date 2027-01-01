// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! One request and its response on their way through the rules.

use std::fmt;
use std::sync::Arc;

use crate::decision::{Decision, Finding, Reason, Verdict};
use crate::engine::{Evaluator, Findings, Hit, Scope, points_of};
use crate::fuel::FuelMeter;
use crate::readings::Reading;
use crate::recorder::{Part, Recorder, shown};
use crate::request_body::{BodyReader, BodyState};
use crate::rule::{Outcome, Resolver, Rule};
use crate::ruleset::Ruleset;
use crate::schema::Violation;
use crate::types::{Phase, Severity, Span, TargetKind};
use crate::waf::{Config, FailMode, Mode, SchemaMode, Waf};

/// The longest request line recorded whole.
const MAX_REQUEST_LINE: usize = 8 << 10;

const ARGS: (TargetKind, TargetKind) = (TargetKind::Args, TargetKind::ArgNames);
const REQUEST_HEADERS: (TargetKind, TargetKind) =
    (TargetKind::RequestHeaders, TargetKind::RequestHeaderNames);
const RESPONSE_HEADERS: (TargetKind, TargetKind) =
    (TargetKind::ResponseHeaders, TargetKind::ResponseHeaderNames);

/// What a transaction works with, reused by a later one.
#[derive(Debug, Default)]
pub(crate) struct State {
    rec: Recorder,
    body: BodyState,
    eval: Evaluator,
    findings: Findings,
    resolvers: Vec<(Arc<dyn Resolver>, bool)>,
}

impl State {
    /// Lets go of what belongs to the embedder.
    pub(crate) fn release(&mut self) {
        self.resolvers.clear();
    }

    /// The bytes held for reuse.
    pub(crate) fn retained(&self) -> usize {
        self.rec.retained()
            + self.body.retained()
            + self.eval.retained()
            + self.findings.retained()
            + self.resolvers.capacity() * size_of::<(Arc<dyn Resolver>, bool)>()
    }
}

/// Inspects one request and its response.
///
/// Give it each part as it arrives, and ask for a decision at the end of each
/// phase:
///
/// 1. [`set_request_line`](Self::set_request_line) and
///    [`add_request_header`](Self::add_request_header), then
///    [`process_request_headers`](Self::process_request_headers);
/// 2. [`set_request_body`](Self::set_request_body), then
///    [`process_request_body`](Self::process_request_body);
/// 3. [`set_response_status`](Self::set_response_status) and
///    [`add_response_header`](Self::add_response_header), then
///    [`process_response_headers`](Self::process_response_headers);
/// 4. [`write_response_body`](Self::write_response_body), then
///    [`process_response_body`](Self::process_response_body).
///
/// The first decision that rests on something is final, and later phases repeat
/// it.
pub struct Transaction {
    waf: Waf,
    rules: Arc<Ruleset>,
    state: State,
    meter: FuelMeter,
    score: i32,
    evaluated: u64,
    decision: Option<Decision>,

    method: Span,
    path: Span,
    framing: Framing,
    headers: usize,
    args: usize,
    body_len: usize,

    /// The first value of the body, and of the response.
    body_start: Option<usize>,
    response_start: Option<usize>,
    /// How many values there were when the headers were processed.
    query_end: Option<usize>,
    header_views: Option<bool>,
    body_views: bool,

    response: ResponseBody,
}

impl fmt::Debug for Transaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transaction")
            .field("values", &self.state.rec.values.len())
            .field("score", &self.score)
            .field("decision", &self.decision)
            .finish_non_exhaustive()
    }
}

/// What the headers say about the length of the body.
#[derive(Debug, Default)]
struct Framing {
    lengths: usize,
    length: Span,
    chunked: bool,
    conflict: Option<String>,
}

#[derive(Debug, Default)]
struct ResponseBody {
    span: Span,
    len: usize,
    announced: usize,
    truncated: bool,
}

/// A match in the last phase that ran.
#[derive(Debug, Clone, Copy)]
pub struct Match<'a> {
    /// The rule.
    pub rule: &'a Rule,
    /// What part of the request it matched in.
    pub target: TargetKind,
    /// The name of the value.
    pub key: &'a [u8],
    /// Where it matched in the value the rule saw.
    pub span: Span,
    /// How the value was read to find it.
    pub reading: Reading,
    /// What the match led to.
    pub outcome: Outcome,
    /// What it added to the anomaly score.
    pub score: i32,
}

impl Drop for Transaction {
    fn drop(&mut self) {
        self.waf.0.pool.put(std::mem::take(&mut self.state));
    }
}

impl Transaction {
    pub(crate) fn new(waf: &Waf) -> Self {
        let (rules, mut state) = waf.0.pool.take();
        let config = &waf.0.config;
        state.rec.reset(config.limits);
        state.body.reset();
        state.findings.clear();
        Self {
            rules,
            state,
            meter: FuelMeter::new(config.fuel),
            score: 0,
            evaluated: 0,
            decision: None,
            method: Span::default(),
            path: Span::default(),
            framing: Framing::default(),
            headers: 0,
            args: 0,
            body_len: 0,
            body_start: None,
            response_start: None,
            query_end: None,
            header_views: None,
            body_views: false,
            response: ResponseBody::default(),
            waf: waf.clone(),
        }
    }

    fn config(&self) -> &Config {
        &self.waf.0.config
    }

    // The request.

    /// Records the client's address.
    pub fn set_remote_addr(&mut self, addr: impl AsRef<[u8]>) {
        let rec = &mut self.state.rec;
        rec.record(TargetKind::RemoteAddr, b"", addr.as_ref(), false);
    }

    /// Records the request line. `target` is what was sent, not yet decoded.
    pub fn set_request_line(
        &mut self,
        method: impl AsRef<[u8]>,
        target: impl AsRef<[u8]>,
        protocol: impl AsRef<[u8]>,
    ) {
        let (method, target, protocol) = (method.as_ref(), target.as_ref(), protocol.as_ref());
        let rec = &mut self.state.rec;
        if let Some((_, span)) = rec.record(TargetKind::RequestMethod, b"", method, false) {
            self.method = span;
        }

        // An absolute target names a host before its path. What follows is what
        // the application routes by.
        let origin = origin_len(target).and_then(|n| target.get(n..));
        match origin {
            None | Some([b'/', ..]) => {
                let uri = origin.unwrap_or(target);
                rec.record(TargetKind::RequestUri, b"", uri, false);
            }
            Some(rest) => record_joined(rec, TargetKind::RequestUri, [b"/", rest]),
        }
        rec.record(TargetKind::RequestProtocol, b"", protocol, false);
        if self.rules.reads(TargetKind::RequestLine)
            && method.len() + target.len() + protocol.len() + 2 <= MAX_REQUEST_LINE
        {
            let line = [method, b" ", target, b" ", protocol];
            record_joined(rec, TargetKind::RequestLine, line);
        }

        let (mut path, query) = split_at_byte(origin.unwrap_or(target), b'?');
        if origin.is_some() && !path.starts_with(b"/") {
            path = b"/";
        }
        // Exceptions go by the path, so it is kept even when too long for a rule.
        let recorded = rec.record(TargetKind::RequestPath, b"", path, false);
        let span = recorded.map(|(_, span)| span);
        self.path = span.or_else(|| rec.store(path)).unwrap_or_default();
        if let Some(schema) = self.waf.0.config.schema.as_deref() {
            rec.operation = schema.lookup(method, path);
            if rec.operation.is_none() && schema.is_closed() {
                rec.violate(Violation::Undeclared, path);
            }
        }
        self.add_query(query.unwrap_or_default());
    }

    /// Records the arguments of a query. Some servers also split it at `;`, so
    /// where there is one the query is read both ways.
    fn add_query(&mut self, query: &[u8]) {
        let mut add = |pair: &[u8]| {
            if !pair.is_empty() {
                let (name, value) = split_at_byte(pair, b'=');
                self.add_argument(name, value.unwrap_or(pair));
            }
        };
        for pair in query.split(|&c| c == b'&') {
            add(pair);
            if pair.contains(&b';') {
                pair.split(|&c| c == b';').for_each(&mut add);
            }
        }
        let start = self.body_start.unwrap_or(0);
        self.state.rec.join_repeated(start);
    }

    /// Records an argument, as [`set_request_line`](Self::set_request_line) does
    /// for those of the query.
    pub fn add_argument(&mut self, name: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
        let (name, value) = (name.as_ref(), value.as_ref());
        self.args += 1;
        let config = &self.waf.0.config;
        if self.args > config.limits.args {
            return;
        }
        let rec = &mut self.state.rec;
        let inert = rec.check(config.schema.as_deref(), Part::Query, name, value);
        rec.record_named(ARGS, name, value, inert);
    }

    /// Records a request header.
    pub fn add_request_header(&mut self, name: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
        let (name, value) = (name.as_ref(), value.as_ref());
        self.headers += 1;
        if self.headers > self.config().limits.headers {
            return;
        }
        let State { rec, body, .. } = &mut self.state;
        let span = rec
            .record_named(REQUEST_HEADERS, name, value, false)
            .unwrap_or_default();
        body.note_header(name, span);
        self.framing.note(name, value, span, &rec.buf);
    }

    /// Supplies values of the embedder's own. Nothing is asked of it unless a
    /// rule reads it.
    pub fn add_resolver(&mut self, resolver: Arc<dyn Resolver>) {
        self.state.resolvers.push((resolver, false));
    }

    /// Evaluates the request line and the headers.
    pub fn process_request_headers(&mut self) -> Decision {
        let values = self.state.rec.values.len();
        self.query_end.get_or_insert(values);
        if self.headers > self.config().limits.headers {
            return self.over_limit("header count");
        }
        let method = self.method.of(&self.state.rec.buf);
        if let Some(conflict) = self.framing.settle(method, &self.state.rec.buf) {
            return self.refuse(Reason::Framing, Some(conflict));
        }
        if let Some(decision) = self.refuse_violation() {
            return decision;
        }
        if !self.derive_header_views() {
            return self.over_limit("cookie count");
        }
        self.run(Phase::RequestHeaders)
    }

    /// Records the whole body, as it was sent.
    pub fn set_request_body(&mut self, body: impl AsRef<[u8]>) {
        let body = body.as_ref();
        let config = &self.waf.0.config;
        let State {
            rec, body: state, ..
        } = &mut self.state;
        self.body_start.get_or_insert(rec.values.len());
        self.body_len = body.len();
        if body.len() <= config.limits.body {
            BodyReader::new(config.schema.as_deref(), rec, state).read(body);
        }
    }

    /// Evaluates the body.
    pub fn process_request_body(&mut self) -> Decision {
        let config = &self.waf.0.config;
        if self.body_len > config.limits.body {
            return self.over_limit("body size");
        }
        let schema = config.schema.as_deref();
        let rec = &mut self.state.rec;
        let operation = schema.zip(rec.operation).and_then(|(s, i)| s.operation(i));
        if operation.is_some_and(|op| op.no_body) && self.body_len > 0 {
            rec.violate(Violation::Body, b"");
        }
        let is_optional = self.body_len == 0 && operation.is_some_and(|op| op.optional_body);
        if let Some(missing) = rec.missing(schema).filter(|_| !is_optional) {
            rec.violate(Violation::Missing, missing.as_bytes());
        }
        if let Some(decision) = self.refuse_violation() {
            return decision;
        }
        if self.args > self.config().limits.args {
            return self.over_limit("argument count");
        }
        if !self.derive_header_views() {
            return self.over_limit("cookie count");
        }
        self.derive_body_views();
        self.run(Phase::RequestBody)
    }

    // The response.

    /// Records the response status.
    pub fn set_response_status(&mut self, status: u16) {
        self.begin_response();
        let rec = &mut self.state.rec;
        rec.record_number(TargetKind::ResponseStatus, status.into());
    }

    /// Records a response header.
    pub fn add_response_header(&mut self, name: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
        let (name, value) = (name.as_ref(), value.as_ref());
        self.begin_response();
        if name.eq_ignore_ascii_case(b"content-length") {
            let length = std::str::from_utf8(trim(value)).ok();
            let length = length.and_then(|v| v.parse().ok()).unwrap_or(0);
            self.response.announced = if length > self.config().limits.body {
                0
            } else {
                length
            };
        }
        let rec = &mut self.state.rec;
        rec.record_named(RESPONSE_HEADERS, name, value, false);
    }

    /// Evaluates the response's status and headers.
    pub fn process_response_headers(&mut self) -> Decision {
        self.begin_response();
        self.run(Phase::ResponseHeaders)
    }

    /// Records the next part of the response body. Nothing is held back here:
    /// whether to wait for [`process_response_body`](Self::process_response_body)
    /// before sending it on is the caller's choice.
    pub fn write_response_body(&mut self, chunk: impl AsRef<[u8]>) -> Decision {
        let chunk = chunk.as_ref();
        self.begin_response();
        if chunk.is_empty() {
            return self.decision();
        }
        self.response.len = self.response.len.saturating_add(chunk.len());
        if self.response.len > self.config().limits.body || !self.append_response(chunk) {
            self.response.truncated = true;
            return self.over_limit("response body size");
        }
        self.decision()
    }

    fn append_response(&mut self, chunk: &[u8]) -> bool {
        let rec = &mut self.state.rec;
        let span = self.response.span;
        if span.len == 0 {
            rec.expect(self.response.announced);
        } else if span.end() != rec.buf.len() {
            // Something else was recorded since. The body must be in one piece.
            self.response.span = Span::new(rec.buf.len(), span.len as usize);
            rec.store_again(span);
            if rec.full {
                return false;
            }
        }
        let Some(added) = rec.store(chunk) else {
            return false;
        };
        self.response.span = if span.len == 0 {
            added
        } else {
            Span::new(
                self.response.span.off as usize,
                span.len as usize + chunk.len(),
            )
        };
        true
    }

    /// Evaluates the response body.
    pub fn process_response_body(&mut self) -> Decision {
        self.begin_response();
        if self.response.truncated {
            return self.over_limit("response body size");
        }
        let span = self.response.span;
        let rec = &mut self.state.rec;
        if span.len > 0
            && rec.fits(TargetKind::ResponseBody, b"body", span.len as usize)
            && let Some(key) = rec.store(b"body")
        {
            rec.push(TargetKind::ResponseBody, key, span, false);
        }
        self.run(Phase::ResponseBody)
    }

    fn begin_response(&mut self) {
        self.response_start
            .get_or_insert(self.state.rec.values.len());
    }

    // Values derived from others, for the rules that read them.

    /// Where the query's values end.
    fn query_cut(&self) -> usize {
        let end = self.query_end.unwrap_or(self.state.rec.values.len());
        self.body_start.map_or(end, |body| body.min(end))
    }

    /// Returns false when there are too many cookies.
    fn derive_header_views(&mut self) -> bool {
        if let Some(done) = self.header_views {
            return done;
        }
        let end = self.query_cut();
        if self.rules.reads(TargetKind::ArgsGet) {
            self.copy_arguments(0, end, TargetKind::ArgsGet);
        }
        let done = !(self.rules.reads(TargetKind::RequestCookies)
            || self.rules.reads(TargetKind::RequestCookieNames))
            || self.record_cookies(end);
        self.header_views = Some(done);
        done
    }

    fn derive_body_views(&mut self) {
        if std::mem::replace(&mut self.body_views, true) {
            return;
        }
        let end = self.state.rec.values.len();
        if self.rules.reads(TargetKind::ArgsPost) {
            self.copy_arguments(self.query_cut(), end, TargetKind::ArgsPost);
        }
        if self.rules.reads(TargetKind::ArgsJoined) {
            self.state.rec.join_all(end);
        }
    }

    fn copy_arguments(&mut self, from: usize, to: usize, kind: TargetKind) {
        let rec = &mut self.state.rec;
        for i in from..to {
            if let Some(&v) = rec.values.get(i)
                && v.kind == TargetKind::Args
            {
                rec.push(kind, v.key, v.data, v.inert);
            }
        }
    }

    fn record_cookies(&mut self, end: usize) -> bool {
        let limit = self.config().limits.args;
        let Recorder { buf, values, .. } = &mut self.state.rec;
        let mut count = 0;
        for i in 0..end {
            let Some(&header) = values.get(i) else {
                break;
            };
            if header.kind != TargetKind::RequestHeaders
                || !header.key.of(buf).eq_ignore_ascii_case(b"cookie")
            {
                continue;
            }
            let data = header.data.of(buf);
            // Where a part of the header is in the buffer.
            let span =
                |part: &[u8]| Span::new(header.data.off as usize + offset(data, part), part.len());
            for pair in data.split(|&c| c == b';') {
                let pair = trim(pair);
                if pair.is_empty() {
                    continue;
                }
                count += 1;
                if count > limit {
                    return false;
                }
                let (name, value) = split_at_byte(pair, b'=');
                let (name, value) = (span(trim(name)), span(trim(value.unwrap_or(pair))));
                for (kind, data) in [
                    (TargetKind::RequestCookies, value),
                    (TargetKind::RequestCookieNames, name),
                ] {
                    values.push(crate::values::Value {
                        kind,
                        key: name,
                        data,
                        inert: false,
                    });
                }
            }
        }
        true
    }

    // Evaluation.

    fn run_resolvers(&mut self, phase: Phase) {
        let State { rec, resolvers, .. } = &mut self.state;
        for (resolver, done) in resolvers {
            let name = resolver.name();
            if *done || !self.rules.needs_resolver(phase, name) {
                continue;
            }
            *done = true;
            let mut left = rec.limits.args;
            let mut full_name = Vec::with_capacity(name.len() + 16);
            resolver.resolve(&mut |key, value| {
                if left == 0 {
                    return;
                }
                left -= 1;
                full_name.clear();
                full_name.extend_from_slice(name.as_bytes());
                if !key.is_empty() {
                    full_name.push(b'.');
                    full_name.extend_from_slice(key.as_bytes());
                }
                rec.record_decoded(TargetKind::Resolved, &full_name, value, false);
            });
        }
    }

    fn run(&mut self, phase: Phase) -> Decision {
        if let Some(decision) = &self.decision {
            return decision.clone();
        }
        self.run_resolvers(phase);

        let start = match phase {
            Phase::ResponseHeaders | Phase::ResponseBody => self.response_start,
            Phase::RequestBody if self.rules.mirrors_only(phase) => self.body_start,
            _ => None,
        };
        let config = &self.waf.0.config;
        let State {
            rec,
            eval,
            findings,
            ..
        } = &mut self.state;
        let scope = Scope {
            origins: &config.origins,
            exceptions: &config.exceptions,
            path: self.path.of(&rec.buf),
        };
        findings.clear();
        let done = eval.eval(
            &self.rules,
            phase,
            rec.from(start.unwrap_or(0)),
            &scope,
            &mut self.meter,
            findings,
        );
        self.score = self.score.saturating_add(findings.score);
        self.evaluated += findings.evaluated;

        if done.is_err() {
            return self.fail(Reason::Budget, None);
        }
        if findings.terminal
            && let Some(hit) = findings.hits.last().cloned()
        {
            return match hit.outcome {
                Outcome::Block(status) => self.refuse_by(Reason::Rule, status, &hit),
                _ => self.accept_by(&hit),
            };
        }
        if self.score >= config.threshold {
            let worst = self.worst_hit();
            return match worst {
                Some(hit) => self.refuse_by(Reason::Threshold, None, &hit),
                None => self.refuse(Reason::Threshold, self.body_note()),
            };
        }
        // Last, so that an attack in what could be read is called by its name.
        self.decide_unread().unwrap_or_else(|| self.decision())
    }

    /// Decides about a request of which something could not be inspected.
    fn decide_unread(&mut self) -> Option<Decision> {
        let value_len = self.config().limits.value_len;
        if let Some(why) = &self.state.body.undecodable {
            let detail = format!("body content encoding could not be decoded: {why}");
            return Some(self.fail(Reason::Undecidable, Some(detail)));
        }
        if let Some((name, len)) = &self.state.rec.oversize {
            let detail = format!(
                "value {name:?} is {len} bytes, over the {value_len}-byte inspection limit; \
                 it was not inspected"
            );
            return Some(self.fail(Reason::Limit, Some(detail)));
        }
        self.state
            .rec
            .full
            .then(|| self.over_limit("memory for the request"))
    }

    /// The first of the worst matches.
    fn worst_hit(&self) -> Option<Hit> {
        let mut worst: Option<(&Hit, Severity)> = None;
        for hit in &self.state.findings.hits {
            let severity = self.rules.rule(hit.rule)?.severity;
            if worst.is_none_or(|(_, s)| severity > s) {
                worst = Some((hit, severity));
            }
        }
        worst.map(|(hit, _)| hit.clone())
    }

    fn finding(&self, hit: &Hit) -> Option<Arc<Finding>> {
        let State { rec, findings, .. } = &self.state;
        self.rules.rule(hit.rule)?;
        Some(Arc::new(Finding {
            rules: Arc::clone(&self.rules),
            index: hit.rule as usize,
            target: hit.kind,
            key: hit.key.of(&rec.buf).into(),
            span: hit.span,
            transformed: hit.transformed,
            reading: hit.reading,
            matched: hit.matched.of(&findings.bytes).into(),
            path: self.path.of(&rec.buf).into(),
        }))
    }

    /// Why the body was not read by its structure, if it was not. A match in it
    /// may then be in a place the application never looks.
    fn body_note(&self) -> Option<String> {
        let error = self.state.body.error.as_ref()?;
        Some(format!("body not structured: {error}"))
    }

    fn refuse_by(&mut self, reason: Reason, status: Option<u16>, hit: &Hit) -> Decision {
        let config = self.config();
        let verdict = blocks(config.mode == Mode::Blocking);
        let status = status.filter(|&s| s != 0).unwrap_or(config.block_status);
        let (finding, note) = (self.finding(hit), self.body_note());
        self.finish(verdict, reason, status, note, finding)
    }

    fn accept_by(&mut self, hit: &Hit) -> Decision {
        let finding = self.finding(hit);
        self.finish(Verdict::Allow, Reason::Rule, 0, None, finding)
    }

    /// Refuses the request for what it is.
    fn refuse(&mut self, reason: Reason, detail: Option<String>) -> Decision {
        let config = self.config();
        let verdict = blocks(config.mode == Mode::Blocking);
        self.finish(verdict, reason, config.block_status, detail, None)
    }

    /// Treats the request as one that could not be inspected in full.
    fn fail(&mut self, reason: Reason, detail: Option<String>) -> Decision {
        let config = self.config();
        let closed = config.fail_mode == FailMode::Closed;
        let verdict = blocks(closed && config.mode == Mode::Blocking);
        self.finish(verdict, reason, config.block_status, detail, None)
    }

    fn over_limit(&mut self, what: &str) -> Decision {
        self.fail(Reason::Limit, Some(format!("{what} is over the limit")))
    }

    fn refuse_violation(&mut self) -> Option<Decision> {
        if self.config().schema_mode == SchemaMode::Observe {
            return None;
        }
        let (violation, at) = self.state.rec.violation.as_ref()?;
        let detail = if at.is_empty() {
            violation.to_string()
        } else {
            format!("{violation}: {at}")
        };
        Some(self.refuse(Reason::Schema, Some(detail)))
    }

    fn finish(
        &mut self,
        verdict: Verdict,
        reason: Reason,
        status: u16,
        detail: Option<String>,
        finding: Option<Arc<Finding>>,
    ) -> Decision {
        if let Some(decision) = &self.decision {
            return decision.clone();
        }
        let decision = Decision {
            verdict,
            reason,
            status,
            score: self.score,
            evaluated: self.evaluated,
            detail: detail.map(Into::into),
            finding,
        };
        self.decision = Some(decision.clone());
        if let Some(f) = &self.config().on_decision {
            f(&decision);
        }
        decision
    }

    // What can be asked at any time.

    /// The decision so far.
    #[must_use]
    pub fn decision(&self) -> Decision {
        self.decision.clone().unwrap_or(Decision {
            verdict: Verdict::Allow,
            reason: Reason::NoMatch,
            status: 0,
            score: self.score,
            evaluated: self.evaluated,
            detail: None,
            finding: None,
        })
    }

    /// The matches of the last phase that ran, those that only add to the score
    /// included.
    pub fn matches(&self) -> impl Iterator<Item = Match<'_>> {
        self.state.findings.hits.iter().filter_map(|h| {
            let rule = self.rules.rule(h.rule)?;
            Some(Match {
                rule,
                target: h.kind,
                key: h.key.of(&self.state.rec.buf),
                span: h.span,
                reading: h.reading,
                outcome: h.outcome,
                score: match h.outcome {
                    Outcome::Score(points) => points_of(points, rule.severity),
                    _ => 0,
                },
            })
        })
    }

    /// How much work this took so far, in the units of [`cost`](crate::cost).
    #[must_use]
    pub const fn fuel_spent(&self) -> u64 {
        self.meter.spent()
    }

    /// How the request first broke the schema and where, also when that refuses
    /// nothing.
    #[must_use]
    pub fn schema_violation(&self) -> Option<(Violation, &str)> {
        let (violation, at) = self.state.rec.violation.as_ref()?;
        Some((*violation, at))
    }

    /// Whether there is a schema and the request is for a route it does not have.
    #[must_use]
    pub fn is_undeclared_route(&self) -> bool {
        self.config().schema.is_some() && self.state.rec.operation.is_none()
    }

    /// Why the body could not be read as what it says it is.
    #[must_use]
    pub fn body_error(&self) -> Option<String> {
        self.state.body.error.as_ref().map(ToString::to_string)
    }
}

const fn blocks(block: bool) -> Verdict {
    if block {
        Verdict::Block
    } else {
        Verdict::Allow
    }
}

fn record_joined<const N: usize>(rec: &mut Recorder, kind: TargetKind, parts: [&[u8]; N]) {
    let len = parts.iter().map(|p| p.len()).sum();
    if rec.fits(kind, b"", len) {
        let from = rec.buf.len();
        for part in parts {
            rec.store(part);
        }
        let joined = Span::new(from, rec.buf.len() - from);
        rec.push(kind, Span::default(), joined, false);
    }
}

/// The length of the scheme and host an absolute target starts with.
fn origin_len(target: &[u8]) -> Option<usize> {
    if !target.first()?.is_ascii_alphabetic() {
        return None;
    }
    let in_scheme = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.');
    let scheme = target.iter().take_while(|c| in_scheme(c)).count();
    let host = target.get(scheme..)?.strip_prefix(b"://")?;
    let host = host.iter().take_while(|c| !b"/?#".contains(c)).count();
    Some(scheme + 3 + host)
}

/// Splits at the first `c`, which is in neither half.
fn split_at_byte(s: &[u8], c: u8) -> (&[u8], Option<&[u8]>) {
    match s.iter().position(|&x| x == c) {
        Some(i) => (s.get(..i).unwrap_or_default(), s.get(i + 1..)),
        None => (s, None),
    }
}

/// Where `part` starts in the slice it was taken from.
fn offset(whole: &[u8], part: &[u8]) -> usize {
    (part.as_ptr() as usize).saturating_sub(whole.as_ptr() as usize)
}

/// Drops the blanks that may surround a header's value.
fn trim(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

impl Framing {
    /// Looks at a header for what it says about the length of the body.
    fn note(&mut self, name: &[u8], value: &[u8], span: Span, buf: &[u8]) {
        let trimmed = trim(value);
        if name.eq_ignore_ascii_case(b"content-length") {
            self.lengths += 1;
            let first = trim(self.length.of(buf));
            if trimmed.is_empty() || !trimmed.iter().all(u8::is_ascii_digit) {
                self.found(|| format!("Content-Length is not a number: {}", shown(value)));
            } else if self.lengths == 1 {
                self.length = span;
            } else if trimmed != first {
                let (a, b) = (shown(first), shown(trimmed));
                self.found(|| format!("conflicting Content-Length headers: {a} and {b}"));
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            self.chunked = true;
            if trimmed != value {
                self.found(|| {
                    let value = shown(value);
                    format!("Transfer-Encoding has surrounding whitespace: \"{value}\"")
                });
            }
        }
    }

    fn found(&mut self, conflict: impl FnOnce() -> String) {
        self.conflict.get_or_insert_with(conflict);
    }

    /// Returns what is wrong once all headers are known.
    fn settle(&mut self, method: &[u8], buf: &[u8]) -> Option<String> {
        if self.chunked && self.lengths > 0 {
            self.found(|| "both Content-Length and Transfer-Encoding present".into());
        }
        if method.eq_ignore_ascii_case(b"get") || method.eq_ignore_ascii_case(b"head") {
            let length = trim(self.length.of(buf));
            if self.chunked {
                self.found(|| format!("Transfer-Encoding on a {} request", shown(method)));
            } else if length.iter().any(|&c| c != b'0') {
                self.found(|| {
                    let (length, method) = (shown(length), shown(method));
                    format!("Content-Length {length} on a {method} request")
                });
            }
        }
        self.conflict.take()
    }
}
