// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package gwaf

import (
	"bytes"
	"fmt"

	"github.com/gsoultan/gwaf/internal/body"
	"github.com/gsoultan/gwaf/internal/budget"
	"github.com/gsoultan/gwaf/internal/engine"
	"github.com/gsoultan/gwaf/internal/memz"
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/schema"
	"github.com/gsoultan/gwaf/types"
)

// Transaction analyses one request.
//
// A Transaction is owned by exactly one goroutine for its entire lifetime. It
// is not safe for concurrent use, unlike the WAF that produced it.
//
// Phases run in order and each may terminate the transaction. Blocking at
// ProcessRequestHeaders means the body is never read from the client, never
// parsed, and never transformed — the cheapest rules run first by construction.
type Transaction struct {
	waf   *WAF
	rs    *rules.Ruleset
	eval  *engine.Evaluator
	meter budget.Meter
	arena memz.Arena

	// reqPath is the request path with the query stripped. Explain scopes its
	// suggested exception to the route, so the narrow form it hands back
	// suppresses one finding rather than a rule everywhere.
	reqPath string

	// lineBuf holds the reconstructed request line. Retained on the transaction
	// so SetRequestLine does not allocate one per request; it is reset, not
	// freed, when the transaction is reused.
	lineBuf []byte

	values []engine.Value

	// spans records where each value's key and data live in the arena, so both
	// can be re-cut after a growth reallocates the backing array. Slices are
	// not stable across arena growth; offsets are.
	spans  []valueSpan
	result engine.Result

	score     int
	evaluated int
	decided   bool
	decision  Decision

	// phase tracks the furthest phase completed, so that calling phases out of
	// order is caught rather than silently producing a decision from data that
	// was never supplied.
	phase types.Phase

	headerCount     int
	argCount        int
	bodyLen         int
	contentType     string
	contentEncoding string
	grpcEncoding    string

	// op is the schema operation matched for this request, or nil when no
	// schema is configured or the route is not described.
	op *schema.Operation

	// bodyParser extracts fields from structured bodies. It owns reusable
	// buffers and is reset per body.
	bodyParser body.Parser

	// bodyErr records why a structured body could not be fully parsed.
	bodyErr error

	// bodyParseFailed carries that reason into the decision.
	bodyParseFailed string

	// matches is the reusable buffer behind Matches.
	matches []Match

	// resolvers are the embedder-supplied value sources for this request, each
	// called at most once and only when a rule reads it.
	resolvers []resolverState

	// decodeBuf backs base64 decoding, reused across values.
	decodeBuf []byte

	// inflateBuf backs Content-Encoding decompression, reused across requests.
	inflateBuf []byte

	// frameBuf backs per-message gRPC decompression. Distinct from inflateBuf
	// because a Content-Encoding-compressed body is decompressed into that one
	// and then unframed out of it, and one buffer cannot be both.
	frameBuf []byte

	// undecodable records a content encoding gwaf could not undo, so the body
	// was never really inspected.
	undecodable string

	// bodyStart is the index in values where request-body data begins, so a
	// body phase made entirely of generated counterparts does not re-walk the
	// request line, the headers, and the query arguments that the header phase
	// already evaluated against the same operators.
	bodyStart int

	// queryEnd is the index in values where the header phase began, and so
	// where query arguments end; -1 until it runs. headerViewsDone and
	// bodyViewsDone record that the derived collections in views.go have been
	// built, so a phase cannot build them twice.
	queryEnd        int
	headerViewsDone bool
	bodyViewsDone   bool

	// Response-phase state. responseStart is the index in values where response
	// data begins, so response phases do not re-walk the request.
	responseStart int
	respBodySpan  types.Span
	respBodyLen   int
	respTruncated bool
	// respKeySpan is the "body" key, appended with the first chunk so it sits
	// in front of the body rather than after it. respDeclared is the length the
	// origin declared, used only to size the arena once; it never decides what
	// is inspected.
	respKeySpan  types.Span
	respDeclared int

	// nestedBuf backs a second base64 layer. Separate from decodeBuf because
	// the first layer's output is this one's input.
	nestedBuf []byte

	// joinBuf backs the joined reading of repeated parameters.
	joinBuf []byte

	// Framing state for desync detection. See noteFraming.
	reqMethod       string
	contentLengths  int
	firstLength     string
	transferEncoded bool
	framingConflict string

	// oversizeKey and oversizeLen record the first value that exceeded the
	// per-value ceiling and was therefore not inspected at all. A value that
	// has no key is named after its target, and the length says whether there
	// is one.
	oversizeKey string
	oversizeLen int

	// arenaFull records that a value was left out because the transaction had
	// no memory left for it.
	arenaFull bool

	// violation records the first schema violation seen, so the request is
	// rejected with the reason rather than merely failing to match a rule.
	violation  schema.Violation
	violatedAt string

	// bodySeen and querySeen are bitmasks over the operation's declared Body and
	// Query fields, recording which the request actually supplied. A bitmask
	// rather than a set because this runs on every request and the hot path
	// allocates nothing.
	bodySeen  uint64
	querySeen uint64
}

// resolverState tracks whether a registered resolver has already been called.
type resolverState struct {
	r    rules.Resolver
	done bool
}

// valueSpan locates one recorded value inside the transaction arena.
type valueSpan struct{ key, data types.Span }

// reset prepares tx for reuse against a ruleset.
func (tx *Transaction) reset(rs *rules.Ruleset) {
	tx.rs = rs
	tx.meter.Reset(tx.waf.cfg.fuelLimit)
	tx.eval.SetOrigins(tx.waf.cfg.origins)
	tx.arena.SetLimit(tx.waf.cfg.limits.MaxArenaSize)
	tx.arena.Reset()
	tx.values = tx.values[:0]
	tx.spans = tx.spans[:0]
	tx.result.Reset()
	tx.score = 0
	tx.evaluated = 0
	tx.decided = false
	tx.decision = Decision{}
	tx.phase = 0
	tx.headerCount = 0
	tx.argCount = 0
	tx.bodyLen = 0
	tx.op = nil
	tx.bodySeen = 0
	tx.querySeen = 0
	tx.violation = schema.ViolationNone
	tx.violatedAt = ""
	tx.bodyErr = nil
	tx.bodyParseFailed = ""
	tx.reqPath = ""
	tx.lineBuf = tx.lineBuf[:0]
	tx.contentType = ""
	tx.contentEncoding = ""
	tx.grpcEncoding = ""
	tx.undecodable = ""
	tx.reqMethod = ""
	tx.contentLengths = 0
	tx.firstLength = ""
	tx.transferEncoded = false
	tx.framingConflict = ""
	tx.oversizeKey = ""
	tx.oversizeLen = 0
	tx.arenaFull = false
	tx.resolvers = tx.resolvers[:0]
	tx.bodyStart = -1
	tx.queryEnd = -1
	tx.headerViewsDone = false
	tx.bodyViewsDone = false
	tx.responseStart = -1
	tx.respBodySpan = types.Span{}
	tx.respBodyLen = 0
	tx.respTruncated = false
	tx.respKeySpan = types.Span{}
	tx.respDeclared = 0
}

// Close returns the transaction to its pool. It is safe to call more than once.
func (tx *Transaction) Close() {
	if tx.waf == nil {
		return
	}
	w := tx.waf
	if tx.rs == nil {
		// Already closed. Pooling it twice would hand one transaction to two
		// requests.
		return
	}
	tx.rs = nil
	if tx.retained() > maxPooledSize {
		// Left for the collector rather than trimmed. Recorded values, readings
		// and transform stages all alias these buffers, so releasing them one by
		// one leaves references that keep them alive.
		return
	}
	tx.values = tx.values[:0]
	tx.spans = tx.spans[:0]
	tx.arena.Reset()
	w.txPool.Put(tx)
}

// maxPooledSize is the most working memory a transaction may take back to the
// pool. One that grew past it, to inspect a large body, is not reused: it would
// otherwise hold several times that body while it served small requests. It is
// enough for the default 256 KiB response body, which is ordinary traffic.
const maxPooledSize = 768 << 10 // 768 KiB

// Roughly what one recorded value and its location occupy.
const (
	valueSize = 96
	spanSize  = 16
)

// retained returns the working memory tx would hold on to in the pool.
func (tx *Transaction) retained() int {
	return tx.arena.Cap() + cap(tx.lineBuf) + cap(tx.decodeBuf) +
		cap(tx.inflateBuf) + cap(tx.frameBuf) + cap(tx.nestedBuf) + cap(tx.joinBuf) +
		cap(tx.values)*valueSize + cap(tx.spans)*spanSize +
		tx.bodyParser.Retained() + tx.eval.Retained()
}

// Match is one rule that fired during a transaction.
//
// Decisions report the rule responsible for the outcome; this reports every
// rule that matched, including scoring rules that did not block on their own.
// Calibration needs the full set — a rule's false-positive rate is how often it
// matches benign traffic, whether or not that match decided anything — and so
// does any control plane explaining a decision to an operator.
type Match struct {
	RuleID     types.RuleID
	Msg        string
	Severity   types.Severity
	Confidence types.Confidence
	Target     types.Target
	Key        string
	Span       types.Span

	// Interpretation names the alternative decoding that revealed the payload,
	// or "none" when it matched the bytes as sent.
	Interpretation string

	// Score is this match's contribution to the anomaly total.
	Score int
}

// Matches returns every rule that fired in the phase most recently evaluated.
//
// The slice is owned by the transaction and is invalidated by the next phase or
// by Close. Callers that retain matches must copy them.
func (tx *Transaction) Matches() []Match {
	if cap(tx.matches) < len(tx.result.Hits) {
		tx.matches = make([]Match, 0, len(tx.result.Hits))
	}
	tx.matches = tx.matches[:0]

	for i := range tx.result.Hits {
		h := &tx.result.Hits[i]
		score := h.Outcome.Score
		if h.Outcome.Kind == rules.ActionScore && score == 0 {
			score = h.Rule.Rule.Severity.Score()
		}
		tx.matches = append(tx.matches, Match{
			RuleID:         h.Rule.Rule.ID,
			Msg:            h.Rule.Rule.Msg,
			Severity:       h.Rule.Rule.Severity,
			Confidence:     h.Rule.Rule.Confidence,
			Target:         h.Target,
			Key:            h.Key,
			Span:           h.Match.Span,
			Interpretation: h.Reading.String(),
			Score:          score,
		})
	}
	return tx.matches
}

// Score returns the accumulated anomaly score.
func (tx *Transaction) Score() int { return tx.score }

// RulesEvaluated returns how many operators have run. On benign traffic this
// must be zero; it is the leading indicator that the prefilter is working.
func (tx *Transaction) RulesEvaluated() int { return tx.evaluated }

// FuelSpent returns the work consumed so far.
func (tx *Transaction) FuelSpent() types.Fuel { return tx.meter.Spent() }

// Decision returns the decision reached so far. Before any phase has produced a
// terminal outcome it reports an allowing decision.
func (tx *Transaction) Decision() Decision {
	if tx.decided {
		return tx.decision
	}
	return allow(ReasonNoMatch, tx.score, tx.evaluated)
}

// maxRequestLineLen bounds the reconstructed start line. Servers cap the real
// thing well below this (nginx defaults to 8 KiB for the whole header block), so
// anything longer is not a request line a rule needs to reason about — and the
// bound is what keeps a hostile URI from growing the transaction's arena.
const maxRequestLineLen = 8 << 10

// SetRequestLine records the method, target, and protocol.
//
// target is the request-target exactly as it arrived. An absolute-form target
// ("http://host/path?q", RFC 9112 §3.2.2) is recorded as REQUEST_URI and
// REQUEST_PATH in origin form ("/path?q" and "/path"); the scheme and authority
// stay in REQUEST_LINE, and the authority is the request's Host, which the
// embedder supplies as a header. See originStart for why.
func (tx *Transaction) SetRequestLine(method, target, proto string) {
	tx.addValue(types.Target{Kind: types.TargetRequestMethod}, "", method)
	tx.reqMethod = method
	origin := originStart(target)
	tx.recordRequestURI(target, origin)
	tx.addValue(types.Target{Kind: types.TargetRequestProtocol}, "", proto)

	// The start line as it appeared on the wire. Built rather than captured
	// because the API takes the three parts separately, and rebuilt with single
	// spaces because that is the only form RFC 9112 permits — a rule asserting
	// the line is well-formed must not be handed a line this library malformed.
	//
	// Skipped entirely when no rule reads it, which is the common case: only
	// SecLang imports use REQUEST_LINE and the core ruleset has none. Building
	// it unconditionally charged every embedder ~50 bytes of extra prefilter
	// scan per request for a target a CRS bridge alone needs, and that was
	// enough to push the benign POST p50 past its budget.
	if tx.rs.Reads(types.TargetRequestLine) &&
		len(method)+len(target)+len(proto)+2 <= maxRequestLineLen {
		tx.lineBuf = append(tx.lineBuf[:0], method...)
		tx.lineBuf = append(tx.lineBuf, ' ')
		tx.lineBuf = append(tx.lineBuf, target...)
		tx.lineBuf = append(tx.lineBuf, ' ')
		tx.lineBuf = append(tx.lineBuf, proto...)
		tx.addValueBytes(types.Target{Kind: types.TargetRequestLine}, "", tx.lineBuf)
	}

	uri := target
	if origin >= 0 {
		uri = target[origin:]
	}
	path, query := uri, ""
	if i := indexByte(uri, '?'); i >= 0 {
		path, query = uri[:i], uri[i+1:]
	}
	if origin >= 0 && (path == "" || path[0] != '/') {
		// "http://host" and "http://host?q" have an empty path, which RFC 9110
		// §4.2.3 says means "/". Only for absolute form: any other target is
		// recorded as sent, because "../etc/passwd" must stay what a traversal
		// rule reads.
		path = "/"
	}
	tx.addValue(types.Target{Kind: types.TargetRequestPath}, "", path)
	tx.reqPath = path

	// Resolve the schema operation now, so that arguments recorded afterwards
	// can be validated and marked as they arrive rather than in a second pass.
	if s := tx.waf.cfg.schema; s != nil {
		if op, ok := s.Lookup(method, path); ok {
			tx.op = op
		} else if s.IsClosed() && tx.violation == schema.ViolationNone {
			// A closed schema defines the API rather than describing it, so a
			// request matching no operation is not underspecified -- it is for
			// a route that does not exist. This is what answers product-path
			// reconnaissance without naming a single product.
			tx.violation = schema.ViolationUndeclared
			tx.violatedAt = path
		}
	}

	tx.addQueryArguments(query)
}

// recordRequestURI records REQUEST_URI in origin form.
//
// origin is originStart(target). It may use lineBuf, which is free: the arena
// copies every value, and REQUEST_LINE rebuilds the buffer from the start.
func (tx *Transaction) recordRequestURI(target string, k int) {
	if k < 0 {
		tx.addValue(types.Target{Kind: types.TargetRequestURI}, "", target)
		return
	}
	rest := target[k:]
	if rest != "" && rest[0] == '/' {
		tx.addValue(types.Target{Kind: types.TargetRequestURI}, "", rest)
		return
	}
	// "http://host?q" is "/?q" in origin form. Built in the transaction's
	// buffer rather than by concatenation, so the rare form costs no allocation
	// once the buffer has grown; the request-line bound caps it.
	if len(rest)+1 > maxRequestLineLen {
		tx.addValue(types.Target{Kind: types.TargetRequestURI}, "", rest)
		return
	}
	tx.lineBuf = append(append(tx.lineBuf[:0], '/'), rest...)
	tx.addValueBytes(types.Target{Kind: types.TargetRequestURI}, "", tx.lineBuf)
}

// originStart reports where the origin-form part of an absolute-form
// request-target begins: the index just past "scheme://authority", or -1 when
// target is not in absolute form.
//
// # Why the scheme and authority are not part of REQUEST_URI
//
// RFC 9112 §3.2.2 requires a server to accept "GET http://host/index.php" and
// §3.2.2 again makes the authority the request's Host. Nothing about that line
// is an attack, but recorded as written it reads as one: the core RFI rule
// looks for an absolute URL that ends in a script extension, and this one
// does, so every PHP, JSP and ASP page on a site was blocked for any client
// that sent absolute form -- a forward proxy, an HTTP library pointed at a
// proxy URL, a load balancer configured to. Path rules were wrong the other
// way: a path that began "http:" matched no prefix and no closed-schema
// operation, so a closed schema refused every such request as undeclared.
//
// Origin form is what the application receives. net/http routes on URL.Path,
// a reverse proxy forwards origin form, and nginx and Apache both resolve the
// path from the absolute target the same way, so recording the path is
// inspecting what the backend interprets, which is the one thing invariant 1
// requires. Nothing is dropped: REQUEST_LINE keeps the target as sent, and the
// authority is the Host header the embedder supplies (the net/http middleware
// sets it from r.Host, which net/http takes from the absolute URL).
//
// The scheme grammar is RFC 3986's -- a letter, then letters, digits, "+",
// "-" or "." -- followed by "://". The authority ends at the first "/", "?"
// or "#". Anything else, including the network-path form "//host/x", which an
// origin server reads as a path, is left untouched.
func originStart(target string) int {
	if target == "" || !isASCIILetter(target[0]) {
		return -1
	}
	i := 1
	for i < len(target) && isSchemeByte(target[i]) {
		i++
	}
	if len(target)-i < 3 || target[i] != ':' || target[i+1] != '/' || target[i+2] != '/' {
		return -1
	}
	i += 3
	for i < len(target) && target[i] != '/' && target[i] != '?' && target[i] != '#' {
		i++
	}
	return i
}

func isASCIILetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

func isSchemeByte(c byte) bool {
	return isASCIILetter(c) || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'
}

// addQueryArguments records each query-string pair as an argument.
//
// This lives here rather than in the middleware because an embedder that hands
// gwaf a request line has already told it everything needed, and a library that
// silently inspects less than it was given is the worst kind of firewall. The
// asymmetry was real: rules reading argument *values* also read REQUEST_URI and
// so caught query payloads anyway, while rules reading argument *names* — the
// NoSQL ones — saw nothing at all unless the embedder happened to call
// AddArgument itself. They would have compiled, linted clean, and never fired.
//
// Pairs are split but not decoded. Decoding belongs to the transform chain and
// to internal/interpret, which evaluate every plausible reading rather than
// committing to one; decoding here would pick a single interpretation and throw
// the others away, which is the shape of CVE-2026-21876.
//
// Separators are multi-interpretation for the same reason decodings are.
//
// This used to split on ';' alongside '&', reasoning that some server-side
// parsers accept it and a payload hidden behind a separator the origin honours
// is one gwaf must honour too. That half is true. The half it missed is that
// committing to the ';' reading *discards* the other one, and the other one is
// what most origins actually do: Go's net/url has rejected ';' as a separator
// since 1.17, and PHP's arg_separator.input defaults to '&' alone.
//
// So for the common origin, gwaf split where the origin did not.
// "?cmd=;whoami" became the pair "cmd=" plus a stray "whoami", the value
// ";whoami" never existed, and the shell detector -- which scores it 5 against
// a threshold of 5, and blocks it in a form body, in a JSON body, and when the
// semicolon is percent-encoded -- was never handed it. A command injection in
// the single most obvious place it can appear walked through.
//
// That is the shape of CVE-2026-21876 one layer up from where this function
// already guards against it: the comment above says decoding here "would pick a
// single interpretation and throw the others away", and splitting was doing
// exactly that.
//
// Both readings are recorded, so a payload is caught whichever separator the
// origin honours. The '&' reading is emitted first because it is the one most
// origins use, which matters when MaxArgs is reached and later arguments are
// dropped. A query with no ';' costs one extra byte scan per pair and produces
// no extra arguments at all.
func (tx *Transaction) addQueryArguments(query string) {
	for len(query) > 0 {
		pair := query
		if i := indexByte(query, '&'); i >= 0 {
			pair, query = query[:i], query[i+1:]
		} else {
			query = ""
		}
		if pair == "" {
			continue
		}

		// Reading 1: '&' is the only separator. The whole pair is one argument,
		// semicolons and all.
		tx.addQueryPair(pair)

		// Reading 2: ';' separates too. Only reachable when one is present, so
		// ordinary traffic pays a single IndexByte and nothing else.
		if indexByte(pair, ';') < 0 {
			continue
		}
		for len(pair) > 0 {
			sub := pair
			if i := indexByte(pair, ';'); i >= 0 {
				sub, pair = pair[:i], pair[i+1:]
			} else {
				pair = ""
			}
			if sub != "" {
				tx.addQueryPair(sub)
			}
		}
	}

	tx.joinDuplicateArgs()
}

// joinArgScanLimit bounds the duplicate search.
//
// Finding repeats is quadratic in the argument count, and the argument count is
// attacker-chosen up to MaxArgs, so an unbounded scan would let a request with
// a thousand parameters cost a million comparisons. Sixty-four covers every
// real form -- the widest in the benign corpus has eleven -- and a request past
// it is already anomalous in its own right.
//
// Skipping the join above the limit loses nothing that matters: the payload is
// still inspected as two values, and REQUEST_URI still carries the whole query
// verbatim. What is lost is only the reading in which they are adjacent.
const joinArgScanLimit = 64

// joinDuplicateArgs records the value an origin sees when it joins repeated
// parameters.
//
// # Why this reading exists
//
// A red-team round split a payload across two parameters of the same name:
//
//	?q=1'+UNION&q=+SELECT+pw--
//
// Neither half is an attack. ASP.NET and several other stacks join repeated
// names with a comma before the handler sees them, and the joined value is
// "1' UNION, SELECT pw--" -- an injection that exists only in that reading.
// PHP keeps the last, Go keeps the first, Express builds an array; gwaf already
// inspects each value on its own, which covers those three, and this covers the
// fourth.
//
// It is the same argument as the ';' separator and the multipart sniff: the
// origin performs a reading, so evaluate it. The comma is the separator ASP.NET
// uses, and it is also what makes the joined value parse as two SQL fragments
// in sequence rather than one run-on token.
func (tx *Transaction) joinDuplicateArgs() {
	start := tx.bodyStart
	if start < 0 {
		start = 0
	}
	n := len(tx.values)
	if n-start > joinArgScanLimit {
		return
	}

	for i := start; i < n; i++ {
		if tx.values[i].Target.Kind != types.TargetArgs || len(tx.values[i].Key) == 0 {
			continue
		}
		// Only the first of a run builds the joined value, so three copies of a
		// name produce one reading rather than three.
		dup := false
		for j := start; j < i; j++ {
			if tx.values[j].Target.Kind == types.TargetArgs &&
				string(tx.values[j].Key) == string(tx.values[i].Key) {
				dup = true
				break
			}
		}
		if dup {
			continue
		}

		tx.joinBuf = tx.joinBuf[:0]
		count := 0
		for j := i; j < n; j++ {
			if tx.values[j].Target.Kind != types.TargetArgs ||
				string(tx.values[j].Key) != string(tx.values[i].Key) {
				continue
			}
			if count > 0 {
				tx.joinBuf = append(tx.joinBuf, ',')
			}
			tx.joinBuf = append(tx.joinBuf, tx.values[j].Data...)
			count++
		}
		if count < 2 {
			continue
		}
		tx.recordBytes(types.Target{Kind: types.TargetArgs},
			string(tx.values[i].Key), tx.joinBuf, false)
	}
}

// addQueryPair splits one "name=value" pair and records it.
//
// A pair with no '=' is recorded with an empty value rather than dropped:
// origins differ on whether "?debug" sets a flag, and a name an attacker chose
// is worth inspecting either way. This mirrors body.ParseForm.
func (tx *Transaction) addQueryPair(pair string) {
	name, value := pair, pair
	if i := indexByte(pair, '='); i >= 0 {
		name, value = pair[:i], pair[i+1:]
	}
	tx.AddArgument(name, value)
}

// SetRemoteAddr records the client address.
func (tx *Transaction) SetRemoteAddr(addr string) {
	tx.addValue(types.Target{Kind: types.TargetRemoteAddr}, "", addr)
}

// AddRequestHeader records one request header.
//
// Headers beyond the configured limit are not silently dropped: the count is
// tracked and ProcessRequestHeaders reports a limit breach, because a request
// that was only partly inspected must not be reported as clean.
func (tx *Transaction) AddRequestHeader(name, value string) {
	tx.headerCount++
	if tx.headerCount > tx.waf.cfg.limits.MaxHeaders {
		return
	}
	if len(tx.contentType) == 0 && equalFoldASCII(name, "content-type") {
		tx.contentType = value
	}
	if len(tx.contentEncoding) == 0 && equalFoldASCII(name, "content-encoding") {
		tx.contentEncoding = value
	}
	// gRPC compresses per message rather than per body, so it names its codec in
	// a header of its own. Content-Encoding does not describe it, which is
	// exactly why a compressed frame was passing uninspected.
	if len(tx.grpcEncoding) == 0 && equalFoldASCII(name, "grpc-encoding") {
		tx.grpcEncoding = value
	}
	tx.noteFraming(name, value)
	tx.addValue(types.Target{Kind: types.TargetRequestHeaders, Name: name}, name, value)
	tx.addValue(types.Target{Kind: types.TargetRequestHeaderNames}, name, name)
}

// noteFraming records the headers that decide where a request ends, and flags
// any disagreement between them.
//
// This is request smuggling. An attacker sends a request whose length one
// server computes from Content-Length and another from Transfer-Encoding; the
// two disagree about where it ends, and the bytes past the boundary become the
// start of a *different* request that the front end never inspected. No rule
// can catch it, because by the time rules run the parse has already happened
// and gwaf is looking at whichever request it happened to reconstruct.
//
// So framing ambiguity is treated as a decision rather than a parse detail, and
// it is checked before any rule runs. docs/CONCEPT.md §11 specified this; it
// was never built until a probe showed a CL.TE conflict passing cleanly.
//
// The rule is deliberately strict: ambiguity is rejected rather than resolved.
// Resolving it means picking an interpretation, and picking is exactly what the
// attacker is relying on both ends doing differently.
func (tx *Transaction) noteFraming(name, value string) {
	switch {
	case equalFoldASCII(name, "content-length"):
		tx.contentLengths++
		trimmed := trimOWS(value)

		if !isAllDigits(trimmed) {
			// A non-numeric length is rejected by one parser and coerced by
			// another, which is the disagreement itself.
			tx.setFramingConflict("Content-Length is not a number: " + value)
			return
		}
		if tx.contentLengths == 1 {
			tx.firstLength = trimmed
			return
		}
		// Repeated and identical is merely redundant; repeated and different
		// means the two ends can pick different answers.
		if trimmed != tx.firstLength {
			tx.setFramingConflict("conflicting Content-Length headers: " +
				tx.firstLength + " and " + trimmed)
		}

	case equalFoldASCII(name, "transfer-encoding"):
		tx.transferEncoded = true
		// An obfuscated value -- leading whitespace, an unusual case, a chunked
		// token buried in a list -- is how one end is made to see chunked
		// encoding while the other does not.
		if trimOWS(value) != value {
			tx.setFramingConflict("Transfer-Encoding has surrounding whitespace: " +
				"\"" + value + "\"")
		}
	}
}

// setFramingConflict records the first conflict seen.
func (tx *Transaction) setFramingConflict(reason string) {
	if tx.framingConflict == "" {
		tx.framingConflict = reason
	}
}

func trimOWS(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	return s
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// equalFoldASCII compares two ASCII strings case-insensitively without
// importing strings into the hot path for a single header-name check.
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		c := a[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != b[i] {
			return false
		}
	}
	return true
}

// AddArgument records one request argument.
func (tx *Transaction) AddArgument(name, value string) {
	tx.argCount++
	if tx.argCount > tx.waf.cfg.limits.MaxArgs {
		return
	}

	inert := tx.checkSchema(name, value)
	tx.addValueInert(types.Target{Kind: types.TargetArgs, Name: name}, name, value, inert)

	// The parameter *name* is attacker-controlled even when its value is
	// schema-constrained, so it is always inspected.
	tx.addValue(types.Target{Kind: types.TargetArgNames}, name, name)
}

// checkSchema validates one argument against the matched operation and reports
// whether the value is provably incapable of carrying a payload.
//
// A violation is recorded rather than acted on immediately: the request is
// rejected at the next phase boundary so that the decision carries the phase
// and the accumulated context, like every other decision.
func (tx *Transaction) checkSchema(name, value string) bool {
	if tx.op == nil {
		return false
	}

	f, ok := schema.FieldFor(tx.op.Query, name)
	if !ok {
		// An undeclared parameter under a strict operation is either a client
		// bug or an attacker probing, and neither should reach the origin.
		if tx.op.Strict && tx.violation == schema.ViolationNone {
			tx.violation = schema.ViolationUndeclared
			tx.violatedAt = name
		}
		return false
	}

	if v := schema.Validate(f, []byte(value)); v != schema.ViolationNone {
		if tx.violation == schema.ViolationNone {
			tx.violation = v
			tx.violatedAt = name
		}
		// A value that failed validation is emphatically not inert: it is the
		// most suspicious value in the request and gets full inspection.
		return false
	}
	return f.Inert()
}

// SetRequestBody records the request body.
//
// A body whose Content-Type gwaf can structure is parsed into fields, and each
// field is recorded separately. That is both faster and more accurate than
// inspecting the document whole:
//
//   - Faster, because detectors run over leaf values rather than the entire
//     document, and because a field the schema constrains can be skipped.
//   - More accurate, because a JSON string is not its bytes.
//     `{"c":"\u003cscript\u003e"}` contains no angle bracket on the wire and
//     the origin's parser hands the application `<script>`.
//
// A body gwaf cannot structure — or one that fails to parse — is recorded whole
// instead. That is slower and less precise but never less safe, and a parse
// failure is surfaced at the phase boundary rather than silently ignored.
func (tx *Transaction) SetRequestBody(b []byte) {
	// Everything recorded from here on is body data. The mark is taken before
	// any parsing so it holds whichever path the body takes -- parsed fields,
	// extracted text runs, or the whole document when nothing could parse it.
	if tx.bodyStart < 0 {
		tx.bodyStart = len(tx.values)
	}
	tx.bodyLen = len(b)
	if len(b) > tx.waf.cfg.limits.MaxBodySize {
		return
	}

	// Decompression comes first, because everything downstream — content-type
	// dispatch, field parsing, every detector — operates on the body the
	// application will receive. A compressed body inspected as-is is opaque:
	// there is no grammar in a DEFLATE stream, so nothing matches and the
	// request is reported clean while the origin decompresses and acts on the
	// payload. That is the entire firewall disabled by one header.
	b = tx.decompress(b)

	// A multipart body is checked first, because its Content-Type carries the
	// boundary rather than naming a structure.
	if boundary, isMultipart := body.Boundary(tx.contentType); isMultipart {
		if len(boundary) > 0 && tx.parseMultipartBody(b, boundary) {
			return
		}
		// A multipart type with no boundary, or one that will not split, is
		// malformed rather than merely unstructured: the origin cannot parse it
		// either. Record why, then inspect it whole.
		if len(boundary) == 0 && tx.bodyErr == nil {
			tx.bodyErr = body.ErrNoBoundary
		}
		tx.addValueBytes(types.Target{Kind: types.TargetRequestBody}, "", b)
		return
	}

	// A body shaped like a multipart document is parsed as one whatever it
	// claims to be, for the same reason SniffJSON exists below and with more
	// evidence behind it: the WAFFLED survey found over 90% of live sites accept
	// urlencoded and multipart interchangeably, so "Content-Type:
	// application/x-www-form-urlencoded" wrapped around a multipart body is a
	// multipart request to most origins. gwaf caught the mirror image already --
	// a urlencoded body labelled multipart falls through to the raw-body reading
	// -- and missed this direction completely, which made
	// "--B\r\nContent-Disposition: form-data; name=\"cmd\"\r\n\r\n;whoami" a
	// clean request.
	//
	// The boundary comes from the body, because the header is the thing not
	// being believed. Checked before DetectContent so it applies to every
	// declared type rather than only the form path.
	if sniffed, ok := body.SniffMultipart(b); ok {
		if _, declared := body.Boundary(tx.contentType); !declared {
			if tx.parseMultipartBody(b, sniffed) {
				return
			}
		}
	}

	switch body.DetectContent(tx.contentType) {
	case body.ContentJSON:
		if tx.parseStructuredBody(b, body.ContentJSON) {
			return
		}
	case body.ContentXML:
		// Parsed *and* recorded, unlike JSON, which returns here.
		//
		// The parser skips declarations on purpose -- an internal subset is the
		// one part of XML that exists to expand things -- so the DOCTYPE and the
		// entity declarations live outside every field it emits. Rule 4005 finds
		// them by scanning the raw body, and returning early here removed that
		// scan: the XXE corpus cases went from blocked to allowed the moment
		// this parser was wired in.
		//
		// Structural parsing is an additional reading, never a replacement. That
		// is the same rule the sniffed-JSON path follows and the same one
		// CVE-2026-21876 punished ModSecurity for breaking; it was easy to lose
		// here only because the evidence sits in a part of the document the
		// parser is right to ignore.
		tx.parseStructuredBody(b, body.ContentXML)
	case body.ContentForm:
		// A form-encoded body never starts with '{' or '['. When one does, the
		// declared type is not describing these bytes, and whichever decoder
		// the origin runs is what decides — so the JSON reading is tried first.
		if body.SniffJSON(b) && tx.parseStructuredBody(b, body.ContentJSON) {
			return
		}
		if tx.parseStructuredBody(b, body.ContentForm) {
			return
		}
	default:
		// Content-Type is attacker-controlled, so believing it is committing to
		// one interpretation of the body — the mistake behind CVE-2026-21876.
		// The declared type is a claim about the bytes, not a fact.
		//
		// It matters most in Go, where the ubiquitous idiom
		//
		//	json.NewDecoder(r.Body).Decode(&v)
		//
		// never looks at the header at all. Express with type:'*/*' and Flask
		// with force=True do the same. Against any of them, sending a JSON body
		// labelled text/plain left every object key unparsed: a value-position
		// payload was still caught in the raw body, but a key-position one --
		// {"password":{"$ne":null}} -- became invisible.
		//
		// So a body that looks like JSON is parsed as JSON whatever it claims
		// to be. This is an *additional* reading rather than a replacement, in
		// the same spirit as SniffGzip: gwaf does not know which parser the
		// origin runs, so it evaluates the plausible ones.
		if body.SniffJSON(b) && tx.parseStructuredBody(b, body.ContentJSON) {
			return
		}
		// And the same argument for XML. A SOAP body labelled text/plain is
		// still parsed as SOAP by the stack that receives it, and until there
		// was a parser here such a body was inspected only as one flat blob --
		// no path to name a field, and no per-field ceiling on it.
		// Parsed without returning, for the reason the declared-XML case above
		// gives: the entity declaration is not in any field.
		if body.SniffXML(b) {
			tx.parseStructuredBody(b, body.ContentXML)
		}
	}

	tx.recordBody(b)
}

// parseStructuredBody extracts fields, reporting whether parsing succeeded.
//
// On failure the caller falls back to recording the raw body: a document gwaf
// could not read is not a document it may ignore, and inspecting it whole is
// the safe direction.
func (tx *Transaction) parseStructuredBody(b []byte, kind body.ContentKind) bool {
	limits := body.Limits{
		MaxFields:    tx.waf.cfg.limits.MaxArgs,
		MaxValueLen:  tx.waf.cfg.limits.MaxValueLen,
		MaxTotalSize: tx.waf.cfg.limits.MaxBodySize,
	}
	tx.bodyParser.Reset(limits)

	// Fields are copied into the arena as they arrive, because the parser's
	// buffers are only valid for the duration of the callback.
	emit := func(name, value []byte, kind body.Kind) bool {
		if kind == body.KindKey {
			// A member name is attacker-controlled and is inspected in its own
			// right; a payload placed there would otherwise be invisible.
			tx.recordArgName(name, value)
			return true
		}

		inert := tx.checkBodySchema(name, value)
		tx.recordValueBytes(types.TargetArgs, name, value, inert)
		return true
	}

	var err error
	switch kind {
	case body.ContentJSON:
		err = tx.bodyParser.ParseJSON(b, emit)
	case body.ContentXML:
		err = tx.bodyParser.ParseXML(b, emit)
	default:
		err = tx.bodyParser.ParseForm(b, emit)
	}
	if err != nil {
		tx.bodyErr = err
		return false
	}
	return true
}

// decompress undoes a declared content encoding.
//
// An encoding gwaf cannot undo — brotli, or an unrecognised token — is recorded
// as undecodable rather than passed through as binary. A body nobody could read
// has not been shown to be clean, and reporting it clean is the bypass this
// exists to close.
func (tx *Transaction) decompress(b []byte) []byte {
	enc := body.DetectEncoding(tx.contentEncoding)

	// An origin that sniffs will decompress a body whose header says nothing.
	// gwaf does not know whether this one does, so a gzip stream is decoded
	// either way — the same reasoning as evaluating every plausible decoding
	// rather than guessing one.
	if enc == body.EncodingNone && body.SniffGzip(b) {
		enc = body.EncodingGzip
	}

	switch {
	case enc == body.EncodingNone:
		return b
	case !enc.Decodable():
		tx.undecodable = enc.String()
		return b
	}

	out, err := body.Decompress(tx.inflateBuf, b, enc, tx.waf.cfg.limits.MaxBodySize)
	if err != nil {
		// A stream that will not decode is not a body gwaf can vouch for. What
		// decoded before the error is still inspected, since some origins
		// accept exactly that, but the failure travels with the decision.
		tx.undecodable = enc.String() + ": " + err.Error()
		if len(out) == 0 {
			return b
		}
	}
	tx.inflateBuf = out
	return out
}

// recordBody records an unstructured body for inspection.
//
// Three wrappers can sit between the bytes on the wire and the bytes the origin
// acts on, and each one hid a payload until it was measured: whole-body base64
// (grpc-web-text), gRPC message framing, and per-message compression. They are
// peeled here in that order, because that is the order a client applies them.
func (tx *Transaction) recordBody(b []byte) {
	// grpc-web-text base64-encodes the entire body, which browsers send when
	// binary framing is unavailable. It is printable, so it is not "binary" and
	// it has no grammar, so nothing matches — the payload was simply invisible.
	// Decoded here rather than in the field-level base64 path, because there are
	// no fields: the whole body is one run.
	if body.IsBase64Body(b) {
		if decoded, ok := body.DecodeBase64(tx.decodeBuf, b); ok && len(decoded) > 0 {
			tx.recordUnframed(decoded)
			// Retained only after the decoded bytes have been consumed, since
			// decoded[:0] shares their backing array.
			tx.decodeBuf = decoded[:0]
			// The encoded form is recorded too. An origin that never decodes
			// still sees these bytes, and evaluating both readings is the same
			// rule followed everywhere else here.
			tx.addValueBytes(types.Target{Kind: types.TargetRequestBody}, "", b)
			return
		}
	}
	tx.recordUnframed(b)
}

// recordUnframed inspects a body that is not base64-wrapped, unframing gRPC
// messages when it finds them.
func (tx *Transaction) recordUnframed(b []byte) {
	// gRPC compresses *per message*, inside the frame, which is a different
	// mechanism from Content-Encoding and invisible to it. A compressed frame
	// inspected as-is is opaque exactly as a gzipped body is: no grammar in a
	// DEFLATE stream, nothing matches, request reported clean, origin
	// decompresses and acts on the payload.
	//
	// Unframing also removes the five header bytes between messages, which a
	// text detector has no business reading as a sentence.
	if body.IsGRPCFramed(b) {
		enc := body.DetectGRPCEncoding(tx.grpcEncoding)
		// frameBuf, not inflateBuf. A Content-Encoding-compressed body is
		// decompressed *into* inflateBuf and then arrives here as b, so reusing
		// that buffer as the frame scratch would overwrite the input while
		// parsing it — the decompressed body corrupting itself mid-scan.
		frames, scratch, err := body.UnframeGRPC(tx.frameBuf, b, enc,
			tx.waf.cfg.limits.MaxBodySize)
		tx.frameBuf = scratch
		if err != nil && tx.undecodable == "" {
			// A message nobody could read has not been shown to be clean.
			tx.undecodable = "grpc-encoding " + enc.String() + ": " + err.Error()
		}
		if len(frames) > 0 {
			for i := range frames {
				if frames[i].Payload == nil {
					continue
				}
				tx.recordText(i, frames[i].Payload)
			}
			return
		}
	}
	tx.recordText(-1, b)
}

// recordText inspects one payload, extracting printable runs when it is binary.
//
// Binary content is not handed to text detectors as one value. Doing so produces
// matches by chance: the shell rule's "$(" is two bytes, and in a few hundred
// random bytes it turns up about one time in a hundred. Measured against random
// protobuf payloads that was 1.2% of gRPC requests blocked with no attacker
// involved.
//
// Instead the printable runs are extracted and inspected individually — a
// protobuf string field, a filename inside an archive, a comment in an image —
// while the framing bytes between them are never presented as if they were
// text. See internal/body/binary.go.
func (tx *Transaction) recordText(frame int, b []byte) {
	switch {
	case frame < 0:
		// An unframed body: decide by content, as before.
		if !body.IsBinary(b) {
			tx.addValueBytes(types.Target{Kind: types.TargetRequestBody}, "", b)
			return
		}

	// An unframed gRPC message is protobuf unless it is JSON, and Connect's
	// streaming mode does frame JSON documents. Deciding that by *type* rather
	// than by whether a NUL byte happens to appear is what keeps a protobuf
	// payload out of the text detectors.
	//
	// Parsing the wire format is better still, because it removes an arbitrary
	// floor: printable-run extraction drops runs shorter than minTextRun, which
	// is right for a JPEG and wrong for a document made of fields. Measured, a
	// 7-byte SQL injection in a protobuf string field was invisible and a 9-byte
	// one was not.
	//
	// Consulting IsBinary here was a measured regression. Framing removal takes
	// the header with it, and the header's first byte is the compression flag —
	// zero for an uncompressed message. That NUL was what made IsBinary fire on
	// the whole frame; without it, a 256-byte protobuf payload containing no NUL
	// of its own reads as text, and 1.85% of random protobuf was blocked. The
	// same failure as the original 1.2%, reintroduced by removing the accident
	// that had been masking it.
	case body.SniffJSON(b):
		if tx.parseStructuredBody(b, body.ContentJSON) {
			return
		}
	case body.SniffXML(b):
		tx.parseStructuredBody(b, body.ContentXML)
	}

	name := []byte("body")
	if frame >= 0 {
		name = itoaBytes(append(name, '#'), frame)
	}

	tx.bodyParser.Reset(body.Limits{
		MaxFields:    tx.waf.cfg.limits.MaxArgs,
		MaxValueLen:  tx.waf.cfg.limits.MaxValueLen,
		MaxTotalSize: tx.waf.cfg.limits.MaxBodySize,
	})

	// A gRPC message is protobuf, and parsing the wire format beats extracting
	// printable runs from it: every field is inspected whatever its length, and
	// each carries a stable name that a descriptor can type (schema/grpc).
	//
	// Falls through to run extraction when the bytes do not parse, because a
	// message gwaf could not read is not a message it may ignore.
	if frame >= 0 {
		// Named by field-number path alone -- "3", "4.1" -- rather than by
		// frame. A schema declares field 3 of the request message once, and a
		// streaming call sends that same message many times, so folding the
		// frame index into the name would make the schema unmatchable and say
		// nothing an operator can act on.
		parsed := tx.bodyParser.ParseProtobuf(nil, b, func(n, v []byte, _ body.Kind) bool {
			inert := tx.checkBodySchema(n, v)
			tx.recordFieldBytes(types.TargetArgs, n, v, inert)
			return true
		})
		if parsed {
			return
		}
		tx.bodyParser.Reset(body.Limits{
			MaxFields:    tx.waf.cfg.limits.MaxArgs,
			MaxValueLen:  tx.waf.cfg.limits.MaxValueLen,
			MaxTotalSize: tx.waf.cfg.limits.MaxBodySize,
		})
	}
	tx.recordSerializedStream(types.TargetRequestBody, name, b)
	tx.bodyParser.ExtractText(name, b, func(name, value []byte, _ body.Kind) bool {
		tx.recordValueBytes(types.TargetRequestBody, name, value, false)
		return true
	})
}

// parseMultipartBody extracts every part of a multipart body.
//
// Every part is emitted, not merely the first or the last. That is the whole
// defence against the CVE-2026-21876 class, in which the Core Rule Set checked
// only the final part's charset and a payload in any earlier one passed
// unexamined.
// filenameKeySuffix is what the multipart parser appends to a field name when
// it records the client-supplied file name.
var filenameKeySuffix = []byte(".filename")

func (tx *Transaction) parseMultipartBody(b, boundary []byte) bool {
	tx.bodyParser.Reset(body.Limits{
		MaxFields:    tx.waf.cfg.limits.MaxArgs,
		MaxValueLen:  tx.waf.cfg.limits.MaxValueLen,
		MaxTotalSize: tx.waf.cfg.limits.MaxBodySize,
	})

	onPart := func(info body.PartInfo) bool {
		// A part's declared Content-Type and charset are attacker-controlled
		// and are inspected in their own right. A charset that re-interprets
		// content -- UTF-7 above all -- is the CVE-2026-21876 vector, and the
		// value itself goes through the same multi-interpretation pipeline as
		// everything else.
		if len(info.ContentType) > 0 {
			tx.recordFieldBytes(types.TargetRequestHeaders,
				[]byte("content-type"), info.ContentType, false)
		}
		if len(info.Charset) > 0 {
			tx.recordFieldBytes(types.TargetRequestHeaders,
				[]byte("charset"), info.Charset, false)
		}
		return true
	}

	emit := func(name, value []byte, kind body.Kind) bool {
		if kind == body.KindKey {
			tx.recordArgName(name, value)
			return true
		}
		// An uploaded file's name is also recorded under its own target, so a
		// rule can say "any upload's name" instead of having to know the
		// "<field>.filename" key the parser synthesises. The argument view
		// above is kept as well; the general detectors already scan it.
		if bytes.HasSuffix(name, filenameKeySuffix) {
			tx.recordFieldBytes(types.TargetFileNames, name, value, false)
		}
		// An uploaded file is binary for the same reason a protobuf frame is,
		// and 8 KiB of JPEG is 8 KiB of chances for a short literal to appear.
		if body.IsBinary(value) {
			tx.bodyParser.ExtractText(name, value, func(n, v []byte, _ body.Kind) bool {
				tx.recordFieldBytes(types.TargetArgs, n, v, false)
				return true
			})
			return true
		}

		inert := tx.checkBodySchema(name, value)
		// recordValueBytes rather than recordFieldBytes, so a base64 field in a
		// multipart body is decoded and re-inspected exactly as the same field
		// is in a JSON or urlencoded one.
		//
		// The inconsistency was the bug. gwaf already holds that an origin acts
		// on the decoded form -- that is why recordValueBytes exists, and why a
		// base64 web shell in a JSON field is caught -- but multipart went
		// through the plain recorder, so the identical payload in the identical
		// application passed because of how the form was posted. An adversarial
		// round put "<?php system($_GET[0]);?>" in a multipart field and it
		// walked through while the urlencoded spelling was blocked.
		tx.recordValueBytes(types.TargetArgs, name, value, inert)
		return true
	}

	if err := tx.bodyParser.ParseMultipart(b, boundary, onPart, emit); err != nil {
		tx.bodyErr = err
		return false
	}
	return true
}

// checkBodySchema validates one body field, mirroring checkSchema for query
// arguments.
func (tx *Transaction) checkBodySchema(name, value []byte) bool {
	if tx.op == nil || len(tx.op.Body) == 0 {
		return false
	}
	// The lookup takes a string, but Go compiles a map/slice lookup keyed by
	// string(bytes) without a copy when the result does not escape.
	f, ok := schema.FieldFor(tx.op.Body, string(name))
	if !ok {
		if tx.op.Strict && tx.violation == schema.ViolationNone {
			tx.violation = schema.ViolationUndeclared
			tx.violatedAt = string(name)
		}
		return false
	}
	// Record that this declared field was supplied, so a Required field that
	// never arrives can be reported once the whole body has been read.
	if i := schema.IndexFor(tx.op.Body, string(name)); i >= 0 && i < 64 {
		tx.bodySeen |= 1 << uint(i)
	}
	if v := schema.Validate(f, value); v != schema.ViolationNone {
		if tx.violation == schema.ViolationNone {
			tx.violation = v
			tx.violatedAt = string(name)
		}
		return false
	}
	return f.Inert()
}

// ProcessRequestHeaders evaluates the request-headers phase.
func (tx *Transaction) ProcessRequestHeaders() Decision {
	if tx.queryEnd < 0 {
		tx.queryEnd = len(tx.values)
	}
	if tx.headerCount > tx.waf.cfg.limits.MaxHeaders {
		return tx.limitExceeded("header count")
	}
	// Framing is checked before everything else. If the request boundary is
	// ambiguous, gwaf may be inspecting a different request than the origin
	// will process, and every later conclusion is about the wrong bytes.
	if tx.transferEncoded && tx.contentLengths > 0 {
		tx.setFramingConflict("both Content-Length and Transfer-Encoding present")
	}
	// A body on a method that does not take one.
	//
	// Same family as the check above and the same failure: the two ends disagree
	// about where this request stops. A front-end that forwards the body and a
	// back-end that does not expect one leave those bytes at the head of the
	// next request, which is request smuggling with no payload of its own.
	//
	// These arrived from CRS 920170 and 920171 by way of a decomposition that
	// rejected chained-SecRule support: of 55 chains, 37 need variables gwaf
	// refuses, one is already caught here, and what remained worth having was
	// three framing checks. They are engine checks rather than imported rules
	// because a rule on "the method is GET and Content-Length is set" has no
	// literal to prefilter on, so it would run on every request -- and the
	// budget for rules that do that is zero.
	if isBodylessMethod(tx.reqMethod) {
		switch {
		case tx.transferEncoded:
			tx.setFramingConflict("Transfer-Encoding on a " + tx.reqMethod + " request")
		case tx.contentLengths > 0 && tx.firstLength != "" && !isZeroLength(tx.firstLength):
			// Content-Length: 0 is ordinary and says the opposite -- that there
			// is no body. Only a declared, non-empty body is the anomaly.
			//
			// Compared as a number rather than as the string "0", because the
			// grammar allows leading zeros and a client that writes "00" means
			// zero exactly as much as one that writes "0". A lexical compare
			// read it as a body, and a GET carrying "Content-Length: 00" was
			// rejected as a desync -- a false positive on a request that says
			// nothing unusual at all, reachable through the net/http middleware,
			// which forwards header values verbatim.
			tx.setFramingConflict("Content-Length " + tx.firstLength +
				" on a " + tx.reqMethod + " request")
		}
	}
	if tx.framingConflict != "" {
		return tx.framingAmbiguous()
	}
	if d, rejected := tx.schemaViolation(); rejected {
		return d
	}
	if !tx.deriveHeaderViews() {
		return tx.limitExceeded("cookie count")
	}
	return tx.runPhase(types.PhaseRequestHeaders)
}

// schemaViolation rejects a request that fell outside its declared schema.
//
// This is positive security: rather than asking whether the input looks like a
// known attack, it asks whether the input is something the API accepts at all.
// It runs before rule evaluation because a request the origin would reject is
// not worth inspecting.
func (tx *Transaction) schemaViolation() (Decision, bool) {
	// Under SchemaObserve the violation stays recorded and the rules run: the
	// request is outside the description, which says nothing yet about whether
	// the description or the request is the one that is wrong.
	if tx.violation == schema.ViolationNone || tx.waf.cfg.schemaMode == SchemaObserve {
		return Decision{}, false
	}
	d := Decision{
		verdict:        VerdictBlock,
		reason:         ReasonSchema,
		status:         tx.waf.cfg.blockCode,
		score:          tx.score,
		detail:         tx.violation.String() + ": " + tx.violatedAt,
		rulesEvaluated: tx.evaluated,
	}
	if tx.waf.cfg.mode == DetectionOnly {
		d.verdict = VerdictAllow
	}
	return tx.finish(d), true
}

// SchemaViolation returns the first way this request fell outside the schema,
// and the parameter, member or path it happened at. It returns ViolationNone
// and "" for a request inside the schema, and for a WAF with no schema.
//
// Under SchemaEnforce the same information arrives in the Decision that
// refused the request. Under SchemaObserve nothing refuses it, so this is the
// only place the violation can be read: call it after ProcessRequestBody,
// because a missing required member is only knowable once the body has ended.
//
// The name is the client's bytes. It is data for a log or a count, and is
// never safe to render as markup.
func (tx *Transaction) SchemaViolation() (schema.Violation, string) {
	return tx.violation, tx.violatedAt
}

// ---- response phase --------------------------------------------------------
//
// The response API mirrors the request API deliberately: an embedder who has
// learned one has learned the other.
//
// gwaf never buffers. Buffering a response breaks streaming, server-sent
// events, and time-to-first-byte, and only whoever owns the connection can
// weigh that trade — so the decision belongs to the embedder, not to a library
// they imported. Feed gwaf what you choose to feed it; feed it nothing and it
// says so rather than reporting the response clean.

// SetResponseStatus records the upstream status code.
//
// It opens the response window, as AddResponseHeader does. It did not, and an
// embedder that reports the status before the headers -- the natural order, and
// the one net/http's WriteHeader imposes -- had the status recorded just before
// the window began, where no response-phase rule ever saw it. A rule on
// RESPONSE_STATUS compiled and never matched.
func (tx *Transaction) SetResponseStatus(status int) {
	tx.markResponse()
	var buf [8]byte
	tx.recordString(types.Target{Kind: types.TargetResponseStatus}, "",
		string(itoaBytes(buf[:0], status)), false)
}

// AddResponseHeader records one response header.
func (tx *Transaction) AddResponseHeader(name, value string) {
	tx.markResponse()
	if equalFoldASCII(name, "content-length") {
		tx.respDeclared = tx.declaredLength(value)
	}
	tx.addValue(types.Target{Kind: types.TargetResponseHeaders, Name: name}, name, value)
	tx.addValue(types.Target{Kind: types.TargetResponseHeaderNames}, name, name)
}

// ProcessResponseHeaders evaluates the response-headers phase.
//
// Call it after the upstream status and headers are known and before the body
// is written, so a leak detectable from headers alone stops the response before
// any of it reaches the client.
func (tx *Transaction) ProcessResponseHeaders() Decision {
	tx.markResponse()
	return tx.runPhase(types.PhaseResponseHeaders)
}

// WriteResponseBody hands gwaf a chunk of the response body.
//
// It may be called repeatedly, which is how an embedder that streams feeds gwaf
// without buffering the whole response itself. Chunks accumulate into the
// transaction arena up to MaxBodySize; past that the response is reported as
// exceeding the inspection limit rather than being partly inspected and called
// clean.
//
// The returned Decision is terminal only when a limit was breached. Content
// analysis happens in ProcessResponseBody, once the body is complete.
func (tx *Transaction) WriteResponseBody(chunk []byte) Decision {
	tx.markResponse()
	if len(chunk) == 0 {
		return tx.Decision()
	}

	tx.respBodyLen += len(chunk)
	if tx.respBodyLen > tx.waf.cfg.limits.MaxBodySize {
		tx.respTruncated = true
		return tx.limitExceeded("response body size")
	}

	if tx.respBodySpan.Len == 0 && !tx.startResponseBody(len(chunk)) {
		tx.respTruncated = true
		return tx.limitExceeded("response body size")
	}
	if !tx.appendResponseChunk(chunk) {
		tx.respTruncated = true
		return tx.limitExceeded("response body size")
	}
	return tx.Decision()
}

// startResponseBody places the body's key and sizes the arena for the body.
//
// The key goes first so that the body is the last thing appended and its span
// can be recorded as the value directly. Copying it again after the last chunk,
// as this once did, doubled the arena a final time for nothing.
//
// The arena is sized once, to the declared length when there is one. That is a
// hint about capacity and nothing else: a short body leaves the reservation
// unused, a long one grows past it as before, and MaxBodySize bounds it either
// way. It waits for the first chunk so that a HEAD response or a 304, which
// declare a length and carry no body, reserve nothing.
func (tx *Transaction) startResponseBody(first int) bool {
	key, ok := tx.arena.AppendString(responseBodyKey)
	if !ok {
		return false
	}
	tx.respKeySpan = key
	tx.arena.Grow(max(tx.respDeclared, first))
	return true
}

// appendResponseChunk appends a chunk to the accumulated body, keeping it one
// contiguous span.
//
// Chunks are usually adjacent, but anything recorded between two of them -- a
// trailer passed to AddResponseHeader is the ordinary case -- lands in between.
// Growing the span by the chunk's length then covered those bytes and left the
// same number at the end of the body unread, so a leak placed there passed. The
// body is moved to the end instead, which costs a copy only in that case.
func (tx *Transaction) appendResponseChunk(chunk []byte) bool {
	body := tx.respBodySpan
	if body.Len > 0 && int(body.End()) != tx.arena.Len() {
		moved, dst, ok := tx.arena.Alloc(int(body.Len) + len(chunk))
		if !ok {
			return false
		}
		n := copy(dst, tx.arena.Resolve(body))
		copy(dst[n:], chunk)
		tx.respBodySpan = moved
		return true
	}
	span, ok := tx.arena.Append(chunk)
	if !ok {
		return false
	}
	if body.Len == 0 {
		tx.respBodySpan = span
	} else {
		tx.respBodySpan.Len += span.Len
	}
	return true
}

// responseBodyKey names the response body for exceptions and Explain.
const responseBodyKey = "body"

// declaredLength reads a response Content-Length as a sizing hint. Anything it
// cannot use -- not a number, or more than would be inspected -- reads as zero,
// which means no hint rather than a wrong one.
func (tx *Transaction) declaredLength(value string) int {
	v := trimOWS(value)
	if v == "" || !isAllDigits(v) {
		return 0
	}
	limit := tx.waf.cfg.limits.MaxBodySize
	n := 0
	for i := 0; i < len(v); i++ {
		n = n*10 + int(v[i]-'0')
		if n > limit {
			return 0
		}
	}
	return n
}

// ProcessResponseBody evaluates the response-body phase over everything
// WriteResponseBody was given.
func (tx *Transaction) ProcessResponseBody() Decision {
	tx.markResponse()

	if tx.respTruncated {
		return tx.limitExceeded("response body size")
	}
	if tx.respBodySpan.Len > 0 {
		tx.recordResponseBody()
	}
	return tx.runPhase(types.PhaseResponseBody)
}

// recordResponseBody records the accumulated body where it already lies in the
// arena, under the same value-length ceiling recordFieldBytes applies.
func (tx *Transaction) recordResponseBody() {
	if int(tx.respBodySpan.Len) > tx.waf.cfg.limits.MaxValueLen {
		tx.noteOversize(types.TargetResponseBody, responseBodyKey, int(tx.respBodySpan.Len))
		return
	}
	tx.appendValue(types.Target{Kind: types.TargetResponseBody}, tx.respKeySpan, tx.respBodySpan, false)
}

// markResponse records where response values begin, so the response phases
// evaluate response data rather than re-walking the whole request.
func (tx *Transaction) markResponse() {
	if tx.responseStart < 0 {
		tx.responseStart = len(tx.values)
	}
}

// itoaBytes writes a non-negative int without allocating.
func itoaBytes(dst []byte, n int) []byte {
	if n <= 0 {
		return append(dst, '0')
	}
	var tmp [20]byte
	i := len(tmp)
	for n > 0 {
		i--
		tmp[i] = byte('0' + n%10)
		n /= 10
	}
	return append(dst, tmp[i:]...)
}

// ProcessRequestBody evaluates the request-body phase.
func (tx *Transaction) ProcessRequestBody() Decision {
	if tx.bodyLen > tx.waf.cfg.limits.MaxBodySize {
		return tx.limitExceeded("body size")
	}
	// A route declaring no body must not receive one; the origin has no code
	// path for it, so anything sent is probing.
	if tx.op != nil && tx.op.NoBody && tx.bodyLen > 0 {
		if tx.waf.cfg.schemaMode != SchemaObserve {
			return tx.finish(Decision{
				verdict:        VerdictBlock,
				reason:         ReasonSchema,
				status:         tx.waf.cfg.blockCode,
				detail:         "body sent to an operation that declares none",
				rulesEvaluated: tx.evaluated,
			})
		}
		if tx.violation == schema.ViolationNone {
			tx.violation = schema.ViolationBody
		}
	}
	// Required fields are checked once the body has been read, because absence
	// is only knowable at the end. Doing this here rather than per field is
	// also what keeps it free for the common case: one pass over a small
	// declaration, and only when the route declares a required field at all.
	if tx.op != nil && tx.violation == schema.ViolationNone {
		if missing := schema.MissingRequired(tx.op.Body, tx.bodySeen); missing != "" {
			tx.violation = schema.ViolationMissing
			tx.violatedAt = missing
		}
	}
	if d, rejected := tx.schemaViolation(); rejected {
		return d
	}
	if tx.argCount > tx.waf.cfg.limits.MaxArgs {
		return tx.limitExceeded("argument count")
	}
	if !tx.deriveHeaderViews() {
		return tx.limitExceeded("cookie count")
	}
	tx.deriveBodyViews()
	// A structured body that failed to parse was inspected whole as a fallback,
	// which is safe but imprecise: schema validation cannot apply to fields that
	// were never extracted. The reason travels with the decision so an operator
	// can distinguish "analysed and clean" from "could not be structured",
	// rather than the difference being invisible.
	if tx.bodyErr != nil {
		tx.bodyParseFailed = tx.bodyErr.Error()
	}
	return tx.runPhase(types.PhaseRequestBody)
}

// addValueInert records a string value, marking whether it is schema-inert.
func (tx *Transaction) addValueInert(target types.Target, key, value string, inert bool) {
	tx.recordString(target, key, value, inert)
}

// addValue records a string value for evaluation.
func (tx *Transaction) addValue(target types.Target, key, value string) {
	tx.recordString(target, key, value, false)
}

// addValueBytes records a byte value for evaluation.
func (tx *Transaction) addValueBytes(target types.Target, key string, value []byte) {
	tx.recordBytes(target, key, value, false)
}

// recordString and recordBytes copy a key and value into the arena.
//
// They are separate rather than one function taking []byte because converting a
// string to a byte slice allocates, and doing that per field per request is
// precisely the cost the arena exists to remove. Each path appends in the
// representation it already has.
func (tx *Transaction) recordString(target types.Target, key, value string, inert bool) {
	if len(value) > tx.waf.cfg.limits.MaxValueLen {
		tx.noteOversize(target.Kind, key, len(value))
		return
	}
	keySpan, ok := tx.arena.AppendString(key)
	if !ok {
		tx.arenaFull = true
		return
	}
	dataSpan, ok := tx.arena.AppendString(value)
	if !ok {
		tx.arenaFull = true
		return
	}
	tx.appendValue(target, keySpan, dataSpan, inert)
}

func (tx *Transaction) recordBytes(target types.Target, key string, value []byte, inert bool) {
	if len(value) > tx.waf.cfg.limits.MaxValueLen {
		tx.noteOversize(target.Kind, key, len(value))
		return
	}
	keySpan, ok := tx.arena.AppendString(key)
	if !ok {
		tx.arenaFull = true
		return
	}
	dataSpan, ok := tx.arena.Append(value)
	if !ok {
		tx.arenaFull = true
		return
	}
	tx.appendValue(target, keySpan, dataSpan, inert)
}

// recordArgName records a body member name under ARGS_NAMES.
//
// The bare key is recorded as-is, which is the cheap common path. For a nested
// key it is *also* recorded with its parent prepended -- but only when the key
// is a name whose danger is positional, because a nested key is otherwise
// meaningless on its own and paying to flatten every key was a measured 28%
// regression on benign JSON (the parent gets repeated for every child, so the
// bytes every downstream rule scans grow with nesting depth).
//
// The positional names are the object-model members that JavaScript prototype
// pollution abuses: "prototype" under "constructor", and "__proto__". The JSON
// parser emits each level separately, so {"constructor":{"prototype":{...}}}
// produced "constructor", "prototype", "isAdmin" -- none containing the literal
// "constructor.prototype" the rule matches. A query string already flattens to
// "constructor.prototype", which is why the query form was caught and the nested
// JSON form was not; prepending the parent for these keys closes that gap while
// leaving ordinary nested data untouched.
//
// The join is written straight into the arena, so it adds no allocation, and the
// guard is three length-gated comparisons per key -- free for the keys that are
// not one of them.
func (tx *Transaction) recordArgName(parent, key []byte) {
	// Every key is inspected in its own right, unchanged.
	tx.recordFieldBytes(types.TargetArgNames, parent, key, false)

	// A nesting-sensitive key is additionally inspected with its path, so a
	// rule matching "constructor.prototype" sees it. Bare "__proto__" already
	// matches by substring, so only the two-level "constructor"->"prototype"
	// form actually needs this; "__proto__" is included for robustness and
	// costs nothing when the key is anything else.
	if len(parent) == 0 || !isPositionalKey(key) {
		return
	}
	total := len(parent) + 1 + len(key)
	if total > tx.waf.cfg.limits.MaxValueLen {
		return
	}
	dataSpan, buf, ok := tx.arena.Alloc(total)
	if !ok {
		tx.arenaFull = true
		return
	}
	n := copy(buf, parent)
	buf[n] = '.'
	copy(buf[n+1:], key)
	tx.appendValue(types.Target{Kind: types.TargetArgNames}, dataSpan, dataSpan, false)
}

// isPositionalKey reports whether a member name is one whose danger depends on
// its parent -- the object-model names prototype pollution abuses. Length-gated
// so a key of any other length returns immediately.
func isPositionalKey(key []byte) bool {
	switch len(key) {
	case 9: // prototype, __proto__
		return string(key) == "prototype" || string(key) == "__proto__"
	case 11: // constructor
		return string(key) == "constructor"
	default:
		return false
	}
}

// recordFieldBytes records a value whose key is also bytes, which is how the
// body parser supplies fields.
//
// The target carries no Name: rule matching compares the *rule's* target name
// against the value's key, so a per-value name is never read. Omitting it avoids
// converting every field name to a string.
func (tx *Transaction) recordFieldBytes(kind types.TargetKind, key, value []byte, inert bool) {
	if len(value) > tx.waf.cfg.limits.MaxValueLen {
		tx.noteOversize(kind, string(key), len(value))
		return
	}
	keySpan, ok := tx.arena.Append(key)
	if !ok {
		tx.arenaFull = true
		return
	}
	dataSpan, ok := tx.arena.Append(value)
	if !ok {
		tx.arenaFull = true
		return
	}
	tx.appendValue(types.Target{Kind: kind}, keySpan, dataSpan, inert)
}

// recordValueBytes records a value, decoding it first when it is base64.
//
// Base64 is encoded binary that happens to be printable, so a text detector run
// over it costs real time and finds nothing: a 700 KiB base64 field burned 20
// million fuel and 20ms, 62% of the default budget for one upload. Skipping it
// would be a coverage hole, because the origin decodes it and a base64-encoded
// web shell is a real technique.
//
// So it is decoded and the decoded content is inspected — as text if it is
// text, as printable runs if it is binary. The application acts on the decoded
// form, so that is the form worth inspecting.
func (tx *Transaction) recordValueBytes(kind types.TargetKind, key, value []byte, inert bool) {
	if !body.IsBase64(value) {
		// Below the length floor, the decode decides instead of the length.
		// A red-team pass put a base64 PHP web shell in a JSON field and it
		// passed: "<?php system($_GET['c']); ?>" encodes to 40 characters,
		// well under the 64 the floor requires. Both readings are recorded --
		// the origin may decode it or may not, and which it does is not
		// knowable from here.
		if decoded, ok := body.IsBase64Text(tx.decodeBuf[:0], value); ok {
			tx.decodeBuf = decoded
			tx.recordFieldBytes(kind, key, decoded, false)
			// A decode that yields more base64 is a second layer; see
			// recordNestedBase64. Both entry points need this, and the first
			// version of the fix had it on only one -- which is precisely the
			// spelling the red team had used.
			tx.recordNestedBase64(kind, key, decoded, 1)
		}
		tx.recordFieldBytes(kind, key, value, inert)
		return
	}

	decoded, ok := body.DecodeBase64(tx.decodeBuf[:0], value)
	if !ok {
		tx.recordFieldBytes(kind, key, value, inert)
		return
	}
	tx.decodeBuf = decoded

	if body.IsBinary(decoded) {
		tx.recordSerializedStream(kind, key, decoded)
		tx.bodyParser.ExtractText(key, decoded, func(n, v []byte, _ body.Kind) bool {
			tx.recordFieldBytes(kind, n, v, false)
			return true
		})
		return
	}
	tx.recordFieldBytes(kind, key, decoded, false)

	// A decode that yields more base64 is a second layer, and a red-team pass
	// walked a PHP web shell through as base64(base64(shell)): one decode left
	// printable base64 text, which was recorded and never looked at again.
	//
	// Bounded at maxBase64Depth, and the bound is the point. Each layer is a
	// full decode and scan, so an unbounded loop would let an attacker choose
	// how much work the firewall does for a few hundred bytes of input. Two is
	// what real nesting uses; anything deeper is a payload built to be expensive
	// rather than to be decoded.
	tx.recordNestedBase64(kind, key, decoded, 1)
}

// recordSerializedStream records the header of a native object stream that is
// about to be split into printable runs.
//
// The split is what made these streams invisible: the bytes that identify a
// Java or .NET object stream are not printable, so ExtractText drops them and
// the detectors see only the class names inside. The header is recorded as its
// own value, under the same key, so the stream reaches them as what it is.
// Only a bounded prefix is kept (body.SerializedStreamPrefix), and nothing is
// recorded for binary content that does not begin with a recognized header,
// so an ordinary upload costs one comparison.
func (tx *Transaction) recordSerializedStream(kind types.TargetKind, key, b []byte) {
	if n := body.SerializedStreamPrefix(b); n > 0 {
		tx.recordFieldBytes(kind, key, b[:n], false)
	}
}

// maxBase64Depth bounds how many layers of base64 are unwrapped.
const maxBase64Depth = 2

// recordNestedBase64 unwraps further base64 layers, depth-bounded.
//
// The buffer alternates rather than being reused, because the previous layer's
// bytes are the input to this one and decoding into them in place would read
// what it had just overwritten.
func (tx *Transaction) recordNestedBase64(kind types.TargetKind, key, value []byte, depth int) {
	if depth >= maxBase64Depth {
		return
	}
	var next []byte
	var ok bool
	if body.IsBase64(value) {
		next, ok = body.DecodeBase64(tx.nestedBuf[:0], value)
	} else {
		next, ok = body.IsBase64Text(tx.nestedBuf[:0], value)
	}
	if !ok || len(next) == 0 {
		return
	}
	if body.IsBinary(next) {
		tx.recordSerializedStream(kind, key, next)
		return
	}
	tx.nestedBuf = next
	tx.recordFieldBytes(kind, key, next, false)
	tx.recordNestedBase64(kind, key, next, depth+1)
}

// noteOversize records that a value exceeded the per-value ceiling.
//
// It is deliberately *not* a truncation. Inspecting the first 64 KiB of a value
// and reporting the request as clean is a bypass with a padding step: an
// attacker prepends filler, puts the payload past the cut, and the firewall
// says no_match while the origin reads the whole thing. That is precisely what
// docs/PERFORMANCE.md §4 forbids, and it was doing it.
//
// The value is dropped and the breach is raised at the next phase boundary, so
// the deployment's fail mode decides rather than the outcome being silently
// "clean".
func (tx *Transaction) noteOversize(kind types.TargetKind, key string, size int) {
	if tx.oversizeLen == 0 {
		if key == "" {
			key = kind.String()
		}
		tx.oversizeKey = key
		tx.oversizeLen = size
	}
}

// appendValue registers a recorded key/value pair.
func (tx *Transaction) appendValue(target types.Target, keySpan, dataSpan types.Span, inert bool) {
	tx.spans = append(tx.spans, valueSpan{key: keySpan, data: dataSpan})
	tx.values = append(tx.values, engine.Value{
		Target: target,
		Key:    tx.arena.Resolve(keySpan),
		Data:   tx.arena.Resolve(dataSpan),
		Inert:  inert,
	})
}

// applyExceptions drops the hits an embedder has scoped away, and takes their
// score with them.
//
// Removing the score matters as much as removing the hit. A suppressed finding
// that still contributes to the anomaly total blocks the request anyway, one
// rule later, with a message naming a rule the operator did not except -- which
// is the most confusing possible outcome of adding an exception.
//
// Runs after evaluation rather than before it, because the exception is scoped
// by target and key, and neither is known until a rule has actually matched
// something. The cost lands only on requests that produced a hit.
func (tx *Transaction) applyExceptions() {
	xs := tx.waf.cfg.exceptions
	if len(xs) == 0 || len(tx.result.Hits) == 0 {
		return
	}

	kept := tx.result.Hits[:0]
	for i := range tx.result.Hits {
		h := &tx.result.Hits[i]
		if _, ok := xs.Suppresses(h.Rule.Rule.ID, h.Rule.Rule.DerivedFrom,
			tx.reqPath, h.Target, h.Key); ok {
			if h.Outcome.Kind == rules.ActionScore {
				score := h.Outcome.Score
				if score == 0 {
					score = h.Rule.Rule.Severity.Score()
				}
				tx.result.Score -= score
			}
			if h.Outcome.Terminal() {
				tx.result.Terminal = false
			}
			continue
		}
		kept = append(kept, *h)
	}
	tx.result.Hits = kept

	// A terminal action may have stopped evaluation early; if the rule that
	// stopped it was excepted, the remaining hits still stand on their own.
	if tx.result.Score < 0 {
		tx.result.Score = 0
	}
}

// AddResolver registers a source of embedder-supplied values for this request.
//
// A resolver is how a signal gwaf deliberately does not compute reaches a rule:
// an IP reputation score, a JA4 fingerprint, a bot score, a tenant identifier.
// gwaf consumes the value; it never fetches, computes, or remembers one.
//
//	tx.AddResolver(myReputation{score: score, asn: asn})
//
// Per transaction rather than per WAF, because a resolver almost always closes
// over data specific to one request, and a WAF is shared by every goroutine.
//
// The resolver is called only if a rule in the phase reads its name, and at
// most once per phase. Do the work inside Resolve rather than before
// registering: skipping the call entirely is the point, since a signal is
// usually out of gwaf's scope because it is expensive.
func (tx *Transaction) AddResolver(r rules.Resolver) {
	if r == nil {
		return
	}
	tx.resolvers = append(tx.resolvers, resolverState{r: r})
}

// runResolvers materialises the resolved collections this phase reads.
func (tx *Transaction) runResolvers(phase types.Phase) {
	if len(tx.resolvers) == 0 {
		return
	}
	for i := range tx.resolvers {
		st := &tx.resolvers[i]
		if st.done {
			continue
		}
		name := st.r.Name()
		if !tx.rs.NeedsResolver(phase, name) {
			continue
		}
		// Marked before the call, so a resolver that panics or yields nothing is
		// not retried on the next phase. Repeating an expensive lookup because
		// it returned no rows would be the opposite of lazy.
		st.done = true

		// Keys are qualified with the resolver name, so a rule can select every
		// value a resolver supplies or exactly one of them, and an Explain
		// record says which signal fired rather than only that one did.
		qualified := make([]byte, 0, len(name)+1+16)
		count := 0
		for key, value := range st.r.Resolve() {
			// Bounded like every other collection: a resolver is embedder code,
			// but an embedder can have a bug, and an unbounded loop here would
			// be an unbounded read the transaction never agreed to.
			if count >= tx.waf.cfg.limits.MaxArgs {
				break
			}
			count++
			qualified = append(qualified[:0], name...)
			if key != "" {
				qualified = append(qualified, '.')
				qualified = append(qualified, key...)
			}
			// Copied into the arena as it arrives, because a resolver is
			// explicitly allowed to reuse its buffers between values.
			tx.recordValueBytes(types.TargetResolved, qualified, value, false)
		}
	}
}

// runPhase evaluates one phase and folds the result into the transaction.
func (tx *Transaction) runPhase(phase types.Phase) Decision {
	if tx.decided {
		return tx.decision
	}
	tx.phase = phase

	// Resolvers run before the values are re-cut, because resolving appends.
	tx.runResolvers(phase)

	// Values are re-resolved against the arena because appending may have
	// reallocated the backing array since they were recorded. Spans are stable;
	// the slices cut from them are not.
	tx.refreshValues()

	values := tx.values
	switch {
	case phase >= types.PhaseResponseHeaders && tx.responseStart >= 0:
		// Response rules target response collections, so request values could
		// never match them — walking those again would be pure cost.
		values = tx.values[tx.responseStart:]

	case phase == types.PhaseRequestBody && tx.bodyStart > 0 &&
		tx.rs.MirrorsOnly(phase):
		// Every rule in this phase is a generated counterpart evaluating
		// exactly as its original did, so a value the header phase already saw
		// cannot produce a new finding. Skipping those is most of the work on a
		// request with a body: the request line, every header, and every query
		// argument were otherwise transformed and scanned a second time to
		// reach the same verdict.
		values = tx.values[tx.bodyStart:]
	}

	tx.result.Reset()
	tx.eval.Eval(tx.rs, phase, values, &tx.meter, &tx.result)

	tx.applyExceptions()

	tx.score += tx.result.Score
	tx.evaluated += tx.result.RulesEvaluated

	if tx.result.Exhausted {
		return tx.budgetExhausted()
	}

	if tx.result.Undecidable {
		return tx.undecidable(tx.result.UndecidableReason)
	}

	if tx.result.Terminal {
		out := tx.result.TerminalOutcome
		if out.Kind == rules.ActionAllow {
			return tx.finish(Decision{
				verdict:        VerdictAllow,
				reason:         ReasonRule,
				score:          tx.score,
				rule:           tx.result.TerminalRule,
				rulesEvaluated: tx.evaluated,
			})
		}
		return tx.finish(tx.blockDecision(ReasonRule, out.Status, tx.result.TerminalRule))
	}

	if tx.score >= tx.waf.cfg.threshold {
		return tx.finish(tx.blockDecision(ReasonThreshold, 0, tx.highestHit()))
	}

	// Asked last, so that an attack in the part that was read is refused even by
	// a deployment that fails open, whose padding would otherwise buy it a pass.
	switch {
	case tx.undecodable != "":
		return tx.undecodableBody()
	case tx.oversizeLen > 0:
		return tx.oversizeExceeded()
	case tx.arenaFull:
		return tx.limitExceeded("request memory")
	}

	return allow(ReasonNoMatch, tx.score, tx.evaluated)
}

// refreshValues re-cuts every recorded key and value from the current arena.
//
// Appending may have reallocated the backing array since a value was recorded,
// which invalidates any slice cut from the old one. The spans are offsets and
// stay correct across growth, which is the reason they are kept.
func (tx *Transaction) refreshValues() {
	buf := tx.arena.Bytes()
	for i := range tx.values {
		sp := tx.spans[i]
		tx.values[i].Key = sp.key.Bytes(buf)
		tx.values[i].Data = sp.data.Bytes(buf)
	}
}

// highestHit returns the most severe rule that matched, for attribution when a
// threshold rather than a single rule caused the block.
func (tx *Transaction) highestHit() *rules.CompiledRule {
	var best *rules.CompiledRule
	for i := range tx.result.Hits {
		h := &tx.result.Hits[i]
		if best == nil || h.Rule.Rule.Severity > best.Rule.Severity {
			best = h.Rule
		}
	}
	return best
}

// blockDecision builds a blocking decision, honouring detection-only mode.
func (tx *Transaction) blockDecision(reason Reason, status int, rule *rules.CompiledRule) Decision {
	if status == 0 {
		status = tx.waf.cfg.blockCode
	}
	d := Decision{
		verdict:        VerdictBlock,
		reason:         reason,
		status:         status,
		score:          tx.score,
		rule:           rule,
		rulesEvaluated: tx.evaluated,
	}
	if rule != nil {
		for i := range tx.result.Hits {
			if tx.result.Hits[i].Rule == rule {
				m := tx.result.Hits[i].Match
				d.hit = &m
				d.target = tx.result.Hits[i].Target
				d.key = tx.result.Hits[i].Key
				d.reading = tx.result.Hits[i].Reading
				d.matchedBytes = tx.result.Hits[i].Matched
				d.derivedFrom = tx.result.Hits[i].Rule.Rule.DerivedFrom
				break
			}
		}
	}
	if d.detail == "" && tx.bodyParseFailed != "" {
		d.detail = "body not structured: " + tx.bodyParseFailed
	}
	if tx.waf.cfg.mode == DetectionOnly {
		d.verdict = VerdictAllow
	}
	return d
}

// BodyParseError returns why a structured body could not be parsed, or empty.
//
// A body that fell back to whole-document inspection is still analysed, but
// less precisely — schema validation cannot apply to fields that were never
// extracted. Surfacing it lets an operator notice a client sending malformed
// JSON rather than discovering it as a coverage gap later.
func (tx *Transaction) BodyParseError() string { return tx.bodyParseFailed }

// UndeclaredRoute reports whether a schema is configured and this request
// matched none of its operations — a *shadow endpoint*, in API-security terms.
//
// # Why this is only half the feature, on purpose
//
// "You cannot protect APIs you do not know about" is the most common gap in API
// security programmes, and the endpoints nobody documented are where it lives.
// Finding them needs two things: noticing that one request went somewhere
// undeclared, and remembering that across requests to produce a list.
//
// gwaf does the first and refuses the second. Aggregating is memory, and memory
// is the embedder's by the first ownership test (CLAUDE.md §1) — a WAF that kept
// a running inventory would need eviction, cardinality limits, and persistence,
// which is a database growing inside a request filter. So this reports one bit
// about one request and the embedder counts:
//
//	if tx.UndeclaredRoute() {
//	    inventory.Observe(r.Method, r.URL.Path) // the embedder's map, not gwaf's
//	}
//
// # Relationship to Schema.Closed
//
// They are the two ends of the same observation. A closed schema *rejects* an
// undeclared route; this *reports* one. Discovery is what you run first — in an
// open schema, to learn which endpoints exist — and closing the schema is what
// you do once the inventory is complete. Reporting works in both modes, so the
// signal does not disappear at the moment enforcement starts.
//
// It returns false when no schema is configured, because without one every route
// is undeclared and the answer would be noise rather than a finding.
func (tx *Transaction) UndeclaredRoute() bool {
	return tx.waf.cfg.schema != nil && tx.op == nil
}

// budgetExhausted applies the configured fail mode.
//
// The ruleset was only partially evaluated, so this is not a statement that the
// request was clean — it is what the deployment chose to do about not knowing.
func (tx *Transaction) budgetExhausted() Decision {
	d := Decision{
		reason:         ReasonBudget,
		score:          tx.score,
		status:         tx.waf.cfg.blockCode,
		rulesEvaluated: tx.evaluated,
	}
	if tx.waf.cfg.failMode == FailClosed && tx.waf.cfg.mode == Blocking {
		d.verdict = VerdictBlock
	}
	return tx.finish(d)
}

// undecidable rejects input too ambiguous to analyse, per the fail mode.
//
// Allowing here would assert that a value gwaf could not fully read is clean,
// which is the assumption CVE-2026-21876 turned into a bypass. Under FailOpen
// the request proceeds, but the reason travels with the decision so the choice
// is visible rather than implied.
func (tx *Transaction) undecidable(reason string) Decision {
	d := Decision{
		reason:         ReasonUndecidable,
		score:          tx.score,
		status:         tx.waf.cfg.blockCode,
		detail:         reason,
		rulesEvaluated: tx.evaluated,
	}
	if tx.waf.cfg.failMode == FailClosed && tx.waf.cfg.mode == Blocking {
		d.verdict = VerdictBlock
	}
	return tx.finish(d)
}

// framingAmbiguous rejects a request whose boundary two parsers could place
// differently.
//
// Unlike a budget or size limit, this is not softened by FailOpen. A request
// with ambiguous framing is not one request that went uninspected -- it is
// potentially two requests, the second of which no firewall has seen at all.
// Allowing it forwards an uninspected request by construction, so the fail mode
// has nothing to weigh.
func (tx *Transaction) framingAmbiguous() Decision {
	d := Decision{
		verdict:        VerdictBlock,
		reason:         ReasonDesync,
		status:         tx.waf.cfg.blockCode,
		score:          tx.score,
		detail:         tx.framingConflict,
		rulesEvaluated: tx.evaluated,
	}
	if tx.waf.cfg.mode == DetectionOnly {
		d.verdict = VerdictAllow
	}
	return tx.finish(d)
}

// undecodableBody rejects a request whose body gwaf could not decode.
//
// Brotli is the case that matters in practice: decoding it needs a third-party
// library the core module will not carry, so a brotli-encoded body cannot be
// inspected here. Passing it through would restore exactly the bypass that
// decompression closes — one header, and the firewall is off.
//
// A deployment that serves brotli should decompress before calling gwaf, or run
// with FailOpen and accept that those bodies are uninspected. Either is a
// choice; silently reporting them clean is not.
func (tx *Transaction) undecodableBody() Decision {
	d := Decision{
		reason:         ReasonUndecidable,
		score:          tx.score,
		status:         tx.waf.cfg.blockCode,
		detail:         "body content encoding could not be decoded: " + tx.undecodable,
		rulesEvaluated: tx.evaluated,
	}
	if tx.waf.cfg.failMode == FailClosed && tx.waf.cfg.mode == Blocking {
		d.verdict = VerdictBlock
	}
	return tx.finish(d)
}

// oversizeExceeded rejects a request carrying a value too large to inspect.
//
// A deployment that legitimately receives values this large -- a base64 file in
// a JSON field, a long bearer token in a query parameter, since browsers cannot
// set headers on WebSocket or EventSource -- should raise MaxValueLen rather
// than accept an uninspected value. Fuel remains the bound on total work, so a
// larger ceiling costs latency on large requests, not unbounded latency.
func (tx *Transaction) oversizeExceeded() Decision {
	d := Decision{
		reason: ReasonLimit,
		score:  tx.score,
		status: tx.waf.cfg.blockCode,
		detail: fmt.Sprintf("value %q is %d bytes, over the %d-byte inspection limit; "+
			"it was not inspected", tx.oversizeKey, tx.oversizeLen,
			tx.waf.cfg.limits.MaxValueLen),
		rulesEvaluated: tx.evaluated,
	}
	if tx.waf.cfg.failMode == FailClosed && tx.waf.cfg.mode == Blocking {
		d.verdict = VerdictBlock
	}
	return tx.finish(d)
}

// limitExceeded rejects input beyond a hard limit, per the fail mode.
func (tx *Transaction) limitExceeded(string) Decision {
	d := Decision{
		reason:         ReasonLimit,
		score:          tx.score,
		status:         tx.waf.cfg.blockCode,
		rulesEvaluated: tx.evaluated,
	}
	if tx.waf.cfg.failMode == FailClosed && tx.waf.cfg.mode == Blocking {
		d.verdict = VerdictBlock
	}
	return tx.finish(d)
}

// finish records a terminal decision and notifies the callback.
func (tx *Transaction) finish(d Decision) Decision {
	d.path = tx.reqPath
	tx.decided = true
	tx.decision = d
	if fn := tx.waf.cfg.onDecide; fn != nil {
		fn(d)
	}
	return d
}

// indexByte returns the index of c in s, or -1. It avoids importing strings
// into the hot path for a single byte scan.
func indexByte(s string, c byte) int {
	for i := range len(s) {
		if s[i] == c {
			return i
		}
	}
	return -1
}

// isBodylessMethod reports whether a method is defined to carry no body.
//
// GET and HEAD only. DELETE and OPTIONS are left out on purpose: both are
// widely used with a body in real APIs -- a DELETE carrying a JSON list of IDs
// is ordinary REST -- and flagging them would be enforcing a reading of the RFC
// that the traffic does not follow. The two listed here are the ones where a
// body is both meaningless and a documented smuggling vector.
// The comparands are lower case because equalFoldASCII folds only its first
// argument and compares the rest byte for byte -- every other call site passes
// "content-length", "content-type". Passing "GET" here matched nothing, and it
// failed silently: a framing check that never fires looks exactly like a
// request that was fine.
// isZeroLength reports whether a Content-Length value denotes an empty body.
//
// Any run of ASCII digits that are all '0' is zero. A value that is not all
// digits is not a length gwaf can read, and saying it is zero would be claiming
// something about a header it did not understand -- so that returns false and
// the framing check treats it as a declared body.
func isZeroLength(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] != '0' {
			return false
		}
	}
	return true
}

func isBodylessMethod(m string) bool {
	return equalFoldASCII(m, "get") || equalFoldASCII(m, "head")
}
