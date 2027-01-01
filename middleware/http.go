// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

// Package middleware wires gwaf into net/http.
//
// This is integration profile A from docs/INTEGRATION.md — the case that covers
// most users, where the answer should be three lines:
//
//	waf, _ := gwaf.New()
//	mux := http.NewServeMux()
//	http.ListenAndServe(":8080", middleware.HTTP(waf)(mux))
//
// It lives in the core module because net/http is standard library, so it costs
// an embedder nothing. Framework adapters — chi, echo, gin — need their own
// dependencies and therefore their own modules; importing the chi adapter must
// never put chi in someone else's dependency graph.
//
// # Two traps this handles
//
// Both are things most WAF middleware gets wrong, and both are silent.
//
// **Body double-read.** The handler still needs the body the firewall just
// inspected. Reading it without putting it back gives the handler an empty
// body, and reading it twice is not possible from a stream. The body is read
// once into a bounded buffer and r.Body is replaced with a reader over it.
//
// **ResponseWriter interface loss.** Wrapping a ResponseWriter naively drops
// http.Flusher, http.Hijacker, and io.ReaderFrom, which silently breaks
// server-sent events, WebSocket upgrades, and sendfile. The wrapper here
// implements Unwrap so http.ResponseController finds the original, and also
// delegates the classic interfaces directly for code that type-asserts.
package middleware

import (
	"bufio"
	"bytes"
	"io"
	"maps"
	"net"
	"net/http"
	"strconv"

	"github.com/gsoultan/gwaf"
)

// BlockHandler writes the response for a blocked request.
//
// The default writes a bare 403 with no detail. What a rejected client is told
// is an application decision — some deployments want a correlation ID, some
// want to look like a 404 — and it is not the library's to make.
type BlockHandler func(w http.ResponseWriter, r *http.Request, d gwaf.Decision)

// Option configures the middleware.
type Option func(*config)

type config struct {
	onBlock      BlockHandler
	onDecision   func(*http.Request, gwaf.Decision)
	onUndeclared func(*http.Request)
	inspectResp  bool
	maxRespBytes int
}

func defaultConfig() config {
	return config{
		onBlock:      defaultBlockHandler,
		maxRespBytes: 128 << 10,
	}
}

// WithBlockHandler sets the response written for a blocked request.
func WithBlockHandler(h BlockHandler) Option {
	return func(c *config) {
		if h != nil {
			c.onBlock = h
		}
	}
}

// OnDecision registers a callback for every decision, blocking or not, with the
// request that produced it. It runs on the request path and must not block.
func OnDecision(fn func(*http.Request, gwaf.Decision)) Option {
	return func(c *config) { c.onDecision = fn }
}

// OnUndeclaredRoute registers a callback for requests that matched no operation
// in the configured schema — a shadow endpoint.
//
// It fires once per request, before the body is read, and only when a schema is
// configured. Use it to build the inventory gwaf deliberately does not keep:
//
//	middleware.OnUndeclaredRoute(func(r *http.Request) {
//	    shadowAPIs.Observe(r.Method, r.URL.Path)
//	})
//
// Aggregating is memory, and memory is the embedder's (CLAUDE.md §1). gwaf
// reports the bit; what you count and how long you keep it is yours.
func OnUndeclaredRoute(fn func(*http.Request)) Option {
	return func(c *config) { c.onUndeclared = fn }
}

// WithResponseInspection enables response-phase analysis.
//
// This is what catches what *leaves*: a private key, a stack trace, a database
// error that confirms an injection landed. It is a different question from the
// request side — not "is this an attack" but "did the origin just disclose
// something".
//
// It is off by default because it changes behaviour, not merely cost.
// Inspecting a body means holding it until it is complete, which defeats
// streaming and delays time-to-first-byte. gwaf itself never buffers; that
// decision belongs to whoever owns the connection, and this option is the
// middleware making one reasonable choice on your behalf, explicitly.
//
// Response *headers* are inspected regardless of size, before anything is
// written, which is the only moment a leaking response can still be stopped.
// Bodies larger than maxBytes or than Limits.MaxBodySize, and bodies the handler
// flushes, stream through uninspected rather than being buffered without bound.
func WithResponseInspection(maxBytes int) Option {
	return func(c *config) {
		c.inspectResp = true
		if maxBytes > 0 {
			c.maxRespBytes = maxBytes
		}
	}
}

// defaultBlockHandler writes a bare 403.
//
// Deliberately says nothing about why. Telling a client which rule fired is
// telling an attacker which rule to work around, and the detail belongs in the
// audit record instead.
func defaultBlockHandler(w http.ResponseWriter, _ *http.Request, d gwaf.Decision) {
	status := d.Status()
	if status == 0 {
		status = http.StatusForbidden
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "Forbidden\n")
}

// HTTP returns middleware that runs every request through waf.
func HTTP(waf *gwaf.WAF, opts ...Option) func(http.Handler) http.Handler {
	cfg := defaultConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	// gwaf reports a longer body as one it could not inspect, and failing closed
	// on that would refuse every download between the two limits.
	if n := waf.Limits().MaxBodySize; n > 0 && cfg.maxRespBytes > n {
		cfg.maxRespBytes = n
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			serve(waf, &cfg, next, w, r)
		})
	}
}

func serve(waf *gwaf.WAF, cfg *config, next http.Handler, w http.ResponseWriter, r *http.Request) {
	tx := waf.NewTransaction()
	defer tx.Close()

	populateRequest(tx, r)

	// Reported before the phase runs, so a shadow endpoint is observed even when
	// the request is then blocked for something else — the inventory should not
	// have holes shaped like "these endpoints were also attacked".
	if cfg.onUndeclared != nil && tx.UndeclaredRoute() {
		cfg.onUndeclared(r)
	}

	if d := tx.ProcessRequestHeaders(); d.Blocked() {
		report(cfg, r, d)
		cfg.onBlock(w, r, d)
		return
	}

	// Blocking above means the body was never read from the client, which is
	// the point of the phase ordering: a request rejected on its headers costs
	// nothing to read.
	restore, ok := captureBody(tx, waf, r)
	if !ok {
		// The body could not be read. Treating that as clean would assert
		// something about bytes nobody saw.
		d := tx.Decision()
		report(cfg, r, d)
		cfg.onBlock(w, r, d)
		return
	}
	restore()

	if d := tx.ProcessRequestBody(); d.Blocked() {
		report(cfg, r, d)
		cfg.onBlock(w, r, d)
		return
	}

	if !cfg.inspectResp {
		report(cfg, r, tx.Decision())
		next.ServeHTTP(w, r)
		return
	}

	rw := &responseWriter{
		ResponseWriter: w,
		limit:          cfg.maxRespBytes,
		tx:             tx,
		cfg:            cfg,
		req:            r,
		before:         w.Header().Clone(),
	}
	next.ServeHTTP(rw, r)
	rw.finish()
	report(cfg, r, tx.Decision())
}

func report(cfg *config, r *http.Request, d gwaf.Decision) {
	if cfg.onDecision != nil {
		cfg.onDecision(r, d)
	}
}

// populateRequest hands the request line, headers, and query arguments to the
// transaction.
func populateRequest(tx *gwaf.Transaction, r *http.Request) {
	target := r.URL.RequestURI()
	if r.RequestURI != "" {
		// The raw request-target is preferred over the parsed URL: parsing
		// normalizes, and a normalized view can differ from what the origin
		// receives. Inspecting what was actually sent is the whole point.
		target = r.RequestURI
	}
	tx.SetRequestLine(r.Method, target, r.Proto)

	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		tx.SetRemoteAddr(host)
	} else if r.RemoteAddr != "" {
		tx.SetRemoteAddr(r.RemoteAddr)
	}

	for name, values := range r.Header {
		for _, v := range values {
			tx.AddRequestHeader(name, v)
		}
	}
	// Host is carried on the struct rather than in Header, so it would
	// otherwise never be inspected — and it reaches routing and cache keys.
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
	}

	// Query arguments are not added here. SetRequestLine derives them from the
	// request target, so every embedder gets them and not only this one -- and
	// one implementation means one set of anti-evasion decisions rather than
	// two that can drift.
}

// captureBody reads the request body for inspection and puts it back.
//
// The returned function restores r.Body so the handler reads the same bytes.
// The bool reports whether the body could be read at all; a body that could not
// be read has not been shown to be clean.
//
// # The read is bounded, and it was not
//
// This called io.ReadAll on a client-controlled stream. The engine rejects a
// body over MaxBodySize -- 1 MiB by default -- but that check happens after the
// bytes are already in memory, so a 256 MiB body allocated 572 MiB to reach a
// verdict available at 1 MiB. io.ReadAll doubles its buffer as it grows, which
// is where the 2.2x comes from. A handful of concurrent requests like that ends
// the process, and the firewall is then the outage rather than the defence --
// the thing CLAUDE.md §2 invariant 3 exists to prevent, and a plain violation
// of "no unbounded reads from a request, ever".
//
// One byte past the limit is enough to know the body is over it, so that is
// what is read. The engine sees an oversize body and returns ReasonLimit
// exactly as before; what changes is the memory spent getting there.
//
// # Why the handler still sees a whole body
//
// Truncating for the origin would be worse than the bug: under FailOpen an
// oversize request proceeds, and handing the handler a silently shortened body
// corrupts data rather than protecting anything. The restore chains the
// buffered prefix to the *unread remainder*, so the handler streams the rest
// and the middleware never holds more than the limit plus one byte.
func captureBody(tx *gwaf.Transaction, waf *gwaf.WAF, r *http.Request) (restore func(), ok bool) {
	if r.Body == nil || r.Body == http.NoBody {
		return func() {}, true
	}

	// A GET with no declared body is the common case and must not pay for a read.
	if r.ContentLength == 0 {
		return func() {}, true
	}

	limit := waf.Limits().MaxBodySize
	if limit <= 0 {
		limit = gwaf.DefaultLimits().MaxBodySize
	}

	// One past the ceiling: enough to distinguish "at the limit" from "over it"
	// without reading a byte more.
	buf, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	if err != nil {
		_ = r.Body.Close()
		return func() {}, false
	}

	tx.SetRequestBody(buf)

	if len(buf) <= limit {
		// The whole body. Close now, since nothing else will read it.
		_ = r.Body.Close()
		return func() {
			r.Body = io.NopCloser(bytes.NewReader(buf))
			r.ContentLength = int64(len(buf))
		}, true
	}

	// Over the limit. The engine will say so; the handler, if it ever runs,
	// gets the prefix followed by whatever is still on the wire.
	rest := r.Body
	return func() {
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(buf), rest), rest}
	}, true
}

// responseWriter buffers a response for inspection.
//
// It implements Unwrap so http.ResponseController reaches the original writer,
// and delegates Flush, Hijack, Push, and ReadFrom directly for code that type
// asserts instead. Without both, wrapping silently breaks server-sent events,
// WebSocket upgrades, and sendfile — a failure that shows up as "streaming
// mysteriously buffers" long after the middleware was added.
type responseWriter struct {
	http.ResponseWriter

	tx  *gwaf.Transaction
	cfg *config
	req *http.Request

	buf    bytes.Buffer
	limit  int
	status int

	// before is what the headers were when the handler was given the
	// response: what a block response starts from.
	before http.Header

	// blocked records that gwaf rejected the response. Once set, nothing more
	// reaches the client.
	blocked bool

	wroteHeader bool
	// passthrough is set once buffering is abandoned, either because the
	// response exceeded the limit or because the handler took over the
	// connection. From then on writes go straight through.
	passthrough bool
	// hijacked records that the handler took the connection, so there is no
	// response left to finish.
	hijacked bool
}

// Unwrap lets http.ResponseController find the underlying writer, which is the
// modern way optional interfaces are reached.
func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *responseWriter) WriteHeader(status int) {
	if w.wroteHeader || w.blocked {
		return
	}
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		// 103 Early Hints and its kind come before the response and are not
		// it. Taking one for the response loses the real status, and a 404
		// that followed a 103 went out as a 200.
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.wroteHeader = true
	w.status = status

	// The response-headers phase runs here, before anything is written, which
	// is the only moment a leaking response can still be stopped. Once bytes
	// are on the wire there is no taking them back.
	w.tx.SetResponseStatus(status)
	for name, values := range w.Header() {
		for _, v := range values {
			w.tx.AddResponseHeader(name, v)
		}
	}
	if d := w.tx.ProcessResponseHeaders(); d.Blocked() {
		w.block(d)
		return
	}

	if w.passthrough {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	// A body that says it is over the limit will not be inspected, so holding
	// the start of it would only delay the client.
	if n, err := strconv.Atoi(w.Header().Get("Content-Length")); err == nil && n > w.limit {
		w.startPassthrough()
	}
}

// block replaces the response with the configured block response.
//
// Only possible because nothing has been written yet. A leak found after the
// first byte is reported, not prevented — which is exactly why the header phase
// runs before the write rather than after it.
//
// The headers the handler set go with the response they described. Its
// Content-Length made the client wait for bytes that never came, and its
// Set-Cookie and the header that leaked would have been sent all the same.
//
// The decision is reported once the handler has returned, like every other:
// reporting it here as well counted every blocked response twice.
func (w *responseWriter) block(d gwaf.Decision) {
	w.blocked = true
	w.buf.Reset()
	h := w.Header()
	clear(h)
	maps.Copy(h, w.before)
	w.cfg.onBlock(w.ResponseWriter, w.req, d)
}

func (w *responseWriter) Write(p []byte) (int, error) {
	if w.blocked {
		// Report success so the handler completes normally; the client already
		// received the block response.
		return len(p), nil
	}
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
		if w.blocked {
			return len(p), nil
		}
	}
	if w.passthrough {
		return w.ResponseWriter.Write(p)
	}
	if w.buf.Len()+len(p) > w.limit {
		// Over the limit: stop buffering and let everything through rather
		// than growing without bound. The response is not inspected, which is
		// a coverage decision the caller sees through OnDecision.
		w.startPassthrough()
		return w.ResponseWriter.Write(p)
	}
	return w.buf.Write(p)
}

// startPassthrough flushes what was buffered and stops buffering.
//
// Once this runs the response can no longer be stopped, so any body the caller
// still wants inspected must be handed over first. Flush and Hijack reach here
// because each means the handler wants bytes on the wire now — and honouring
// that is more important than inspecting them, since the alternative is silently
// breaking streaming.
func (w *responseWriter) startPassthrough() {
	if w.passthrough || w.blocked {
		return
	}
	w.passthrough = true
	if w.status != 0 {
		w.ResponseWriter.WriteHeader(w.status)
	}
	if w.buf.Len() > 0 {
		_, _ = w.ResponseWriter.Write(w.buf.Bytes())
		w.buf.Reset()
	}
}

// finish runs the response-body phase over what was buffered, then releases it.
//
// This is the point of buffering at all: an option that buffered and inspected
// nothing was pure cost, which is what this used to be.
func (w *responseWriter) finish() {
	if w.blocked || w.hijacked {
		return
	}

	if !w.passthrough && w.buf.Len() > 0 {
		// Hand the body to gwaf before writing it, so a leak found here still
		// stops the response.
		if d := w.tx.WriteResponseBody(w.buf.Bytes()); d.Blocked() {
			w.block(d)
			return
		}
		if d := w.tx.ProcessResponseBody(); d.Blocked() {
			w.block(d)
			return
		}
	}

	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
		if w.blocked {
			return
		}
	}
	w.startPassthrough()
}

// Flush implements http.Flusher.
//
// Flushing means the handler wants bytes on the wire now — server-sent events,
// streaming JSON — so buffering is abandoned rather than silently defeating it.
//
// A flush before anything was written sends the headers, so they are inspected
// first: otherwise they went out unseen.
func (w *responseWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	w.startPassthrough()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack implements http.Hijacker, which is what a WebSocket upgrade needs.
func (w *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	// The connection is leaving HTTP entirely; anything buffered must go out
	// first or it is lost.
	w.startPassthrough()
	conn, rw, err := h.Hijack()
	w.hijacked = err == nil
	return conn, rw, err
}

// Push implements http.Pusher.
func (w *responseWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

// ReadFrom implements io.ReaderFrom so sendfile is still reachable.
//
// io.Copy and http.ServeContent come this way, and they are how most handlers
// send a file, so this is a write like any other: the headers are inspected, a
// body within the limit is held, and a blocked response sends nothing. It used
// to give up inspection altogether, and wrote the body of a response that had
// already been blocked after the block response. What is past the limit is not
// inspected, and for that the underlying ReadFrom avoids the copy.
func (w *responseWriter) ReadFrom(src io.Reader) (int64, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	var held int64
	if !w.passthrough && !w.blocked {
		var err error
		// One byte past the limit is what ends the holding.
		held, err = io.Copy(writerOnly{w}, io.LimitReader(src, int64(w.limit-w.buf.Len())+1))
		if err != nil || !w.passthrough {
			return held, err
		}
	}
	if w.blocked {
		n, err := io.Copy(io.Discard, src)
		return held + n, err
	}
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		n, err := rf.ReadFrom(src)
		return held + n, err
	}
	n, err := io.Copy(writerOnly{w.ResponseWriter}, src)
	return held + n, err
}

// writerOnly hides ReadFrom from io.Copy, which would otherwise call it again.
type writerOnly struct{ io.Writer }
