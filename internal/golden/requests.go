// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package golden

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/gsoultan/gwaf"
	"github.com/gsoultan/gwaf/audit"
	"github.com/gsoultan/gwaf/detect/sqli"
	"github.com/gsoultan/gwaf/detect/xss"
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/rules/op"
	"github.com/gsoultan/gwaf/rules/transform"
	"github.com/gsoultan/gwaf/schema"
	"github.com/gsoultan/gwaf/types"
)

// WriteDecisions records what a whole firewall makes of generated requests.
//
//	gwaf-golden-decisions 1
//	r <config> <method> <target> <protocol>     begins a request
//	h <name> <value>                            a request header
//	b <bytes>                                   the request body
//	s <status>, p <name> <value>, c <bytes>     the response
//	v <target> <key> <bytes> <inert>            each value a rule could read
//	m <rule> <target> <key> <off> <len> <reading> <score>   each match of a phase
//	d <phase> ...                               the decision of a phase
//	j <nanoseconds> <line>                      its record in an audit log
//
// The configurations are written out in configs here and in
// rust/gwaf/tests/decisions.rs, and must say the same.
func WriteDecisions(w io.Writer, opts Options) error {
	bw := bufio.NewWriterSize(w, 1<<20)
	fmt.Fprintln(bw, "gwaf-golden-decisions 1")
	rng := rand.New(rand.NewPCG(opts.Seed, 0x646563))
	g := &requestGen{bodyGen{rng: rng}}
	wafs := map[string]*configured{}
	for _, name := range configNames {
		c, err := newConfigured(name)
		if err != nil {
			return fmt.Errorf("golden: config %s: %w", name, err)
		}
		wafs[name] = c
	}
	for range opts.Mutations / 20 {
		name := configNames[rng.IntN(len(configNames))]
		wafs[name].describe(bw, name, g.request())
	}
	return bw.Flush()
}

// everything reads every value of its phase and matches none, which shows what
// was recorded and in what order.
type everything struct{ out io.Writer }

func (*everything) Name() string               { return "everything" }
func (*everything) Literals() ([]string, bool) { return nil, false }
func (*everything) Cost() types.Fuel           { return 64 }
func (e *everything) Eval(ctx *rules.EvalContext, v []byte) (rules.Match, bool) {
	fmt.Fprintf(e.out, "v %d %s %s\n", ctx.Target.Kind, hexOf([]byte(ctx.Key)), hexOf(v))
	return rules.Match{}, false
}

type place struct{}

func (place) Name() string { return "geo" }
func (place) Resolve() iter.Seq2[string, []byte] {
	return func(yield func(string, []byte) bool) {
		_ = yield("country", []byte("XX")) && yield("", []byte("PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="))
	}
}

var requestKinds = []types.TargetKind{
	types.TargetRequestMethod, types.TargetRequestURI, types.TargetRequestPath,
	types.TargetRequestProtocol, types.TargetRequestLine, types.TargetRequestHeaders,
	types.TargetRequestHeaderNames, types.TargetArgs, types.TargetArgNames, types.TargetArgsGet,
	types.TargetRequestCookies, types.TargetRequestCookieNames, types.TargetRemoteAddr,
	types.TargetResolved,
}

func all(kinds ...types.TargetKind) []types.Target {
	out := make([]types.Target, len(kinds))
	for i, k := range kinds {
		out[i].Kind = k
	}
	return out
}

func testRules() rules.Set {
	sql := sqli.Operator()
	lower := []rules.Transform{transform.Lowercase}
	rule := func(id types.RuleID, phase types.Phase, sev types.Severity, op rules.Operator, act rules.Action, targets ...types.TargetKind) rules.Rule {
		return rules.Rule{
			ID: id, Phase: phase, Severity: sev, Confidence: types.Certain, Msg: fmt.Sprintf("test %d", id),
			Targets: all(targets...), Op: op, Actions: []rules.Action{act},
		}
	}
	head, body := types.PhaseRequestHeaders, types.PhaseRequestBody
	set := rules.Set{
		rule(1_000_001, head, types.SeverityCritical, sql, rules.Block, types.TargetArgs, types.TargetRequestCookies),
		rule(1_000_002, body, types.SeverityCritical, sql, rules.Block, types.TargetArgs),
		rule(1_000_003, head, types.SeverityWarning, op.Contains("alpha"), rules.Score, types.TargetArgs, types.TargetRequestHeaders, types.TargetArgNames),
		rule(1_000_004, body, types.SeverityNotice, op.Contains("alpha"), rules.Score, types.TargetArgsPost, types.TargetArgsGet, types.TargetRequestBody),
		rule(1_000_005, head, types.SeverityError, op.Contains("/secret"), rules.BlockWithStatus(418), types.TargetRequestLine, types.TargetRequestPath),
		rule(1_000_006, head, types.SeverityNotice, op.Equals("letmein"), rules.Allow, types.TargetRequestHeaders),
		rule(1_000_007, body, types.SeverityError, op.ContainsAny("unionselect", "alphabeta"), rules.Block, types.TargetArgsJoined),
		rule(1_000_008, body, types.SeverityCritical, op.ContainsAny(".php", ".jsp"), rules.Block, types.TargetFileNames),
		rule(1_000_009, body, types.SeverityCritical, op.Contains("<!entity"), rules.Block, types.TargetRequestBody, types.TargetArgs),
		rule(1_000_010, head, types.SeverityCritical, xss.Operator(), rules.Score, types.TargetRequestCookies, types.TargetRequestHeaders),
		rule(1_000_011, types.PhaseResponseHeaders, types.SeverityError, op.HasPrefix("50"), rules.Score, types.TargetResponseStatus),
		rule(1_000_012, types.PhaseResponseBody, types.SeverityCritical, op.Contains("stack trace"), rules.Block, types.TargetResponseBody),
		rule(1_000_013, head, types.SeverityNotice, op.Contains("beta"), rules.Log, types.TargetRequestURI),
	}
	set[1].DerivedFrom = 1_000_001
	set[2].Transforms = lower
	set[9].Tags = []string{"xss"}
	return set
}

var configNames = []string{
	"values", "values", "values-small", "rules", "rules", "rules-small", "rules-open", "detect",
	"exceptions", "mirror", "strict", "strict", "observe", "fuel",
}

type configured struct {
	waf      *gwaf.WAF
	all      *everything
	resolver bool
}

func newConfigured(name string) (*configured, error) {
	c := &configured{}
	small := gwaf.Limits{MaxBodySize: 400, MaxArgs: 6, MaxHeaders: 5, MaxValueLen: 120, MaxArenaSize: 1500}
	opts := []gwaf.Option{gwaf.WithoutCoreRuleset(), gwaf.WithLogger(slog.New(slog.DiscardHandler))}
	set := testRules()
	switch name {
	case "values", "values-small":
		c.all = &everything{}
		c.resolver = true
		set = nil
		respond := all(types.TargetResponseStatus, types.TargetResponseHeaders, types.TargetResponseHeaderNames)
		for i, targets := range [][]types.Target{
			all(requestKinds...),
			append(all(requestKinds...), all(types.TargetArgsPost, types.TargetRequestBody, types.TargetArgsJoined, types.TargetFileNames)...),
			respond,
			append(respond, all(types.TargetResponseBody)...),
		} {
			set = append(set, rules.Rule{
				ID: types.RuleID(1_000_100 + i), Confidence: types.Certain, Msg: "everything", Targets: targets, Op: c.all,
				Phase: []types.Phase{
					types.PhaseRequestHeaders, types.PhaseRequestBody, types.PhaseResponseHeaders, types.PhaseResponseBody,
				}[i],
			})
		}
		if name == "values-small" {
			opts = append(opts, gwaf.WithLimits(small))
		}
	case "rules-small":
		opts = append(opts, gwaf.WithLimits(small))
	case "rules-open":
		opts = append(opts, gwaf.WithLimits(small), gwaf.WithFailMode(gwaf.FailOpen), gwaf.WithThreshold(3), gwaf.WithBlockStatus(406))
	case "detect":
		opts = append(opts, gwaf.WithMode(gwaf.DetectionOnly))
	case "exceptions":
		opts = append(opts, gwaf.WithExceptions(
			rules.Exception{RuleID: 1_000_001, Key: "a"},
			rules.Exception{Path: "/api/*", Target: types.TargetRequestHeaders},
			rules.Exception{Path: "/", RuleID: 1_000_009},
		))
	case "mirror":
		set = set[:2]
	case "strict", "observe":
		s, err := testSchema()
		if err != nil {
			return nil, err
		}
		opts = append(opts, gwaf.WithSchema(s))
		if name == "observe" {
			opts = append(opts, gwaf.WithSchemaMode(gwaf.SchemaObserve))
		}
	case "fuel":
		opts = append(opts, gwaf.WithFuelLimit(2000))
	}
	waf, err := gwaf.New(append(opts, gwaf.WithRuleset(set))...)
	c.waf = waf
	return c, err
}

func testSchema() (*schema.Schema, error) {
	s, err := schema.New(
		schema.Operation{Method: "GET", Path: "/", NoBody: true, Query: []schema.Field{
			{Name: "a", Kind: schema.KindInteger, Min: schema.Bound(1), Max: schema.Bound(99.5)},
			{Name: "b", Kind: schema.KindEnum, Enum: []string{"1", "alpha"}},
			{Name: "id", Kind: schema.KindNumber},
		}},
		schema.Operation{Path: "/", Strict: true, Query: []schema.Field{
			{Name: "a", Kind: schema.KindString, MaxLength: 12},
			{Name: "id", Kind: schema.KindInteger},
		}, Body: []schema.Field{
			{Name: "a", Kind: schema.KindInteger, Required: true},
			{Name: "name", Kind: schema.KindString, Format: schema.FormatEmail},
			{Name: "", Kind: schema.KindUnknown},
		}},
		schema.Operation{Method: "POST", Path: "/", Strict: true, OptionalBody: true, Query: []schema.Field{
			{Name: "a", Kind: schema.KindObject},
			{Name: "b", Kind: schema.KindInteger, Nullable: true},
			{Name: "a.b.c", Kind: schema.KindInteger},
		}, Body: []schema.Field{
			{Name: "a", Kind: schema.KindObject, Required: true},
			{Name: "b", Kind: schema.KindArray, Required: true},
			{Name: "c", Kind: schema.KindUnknown, Required: true},
			{Name: "id", Kind: schema.KindInteger, Nullable: true, Required: true},
			{Name: "name", Kind: schema.KindString, MaxLength: 5},
			{Name: "a.b", Kind: schema.KindObject},
			{Name: "a.b.c", Kind: schema.KindString},
		}},
		schema.Operation{Path: "/api/{id}/items", Query: []schema.Field{
			{Name: "a", Kind: schema.KindString, Format: schema.FormatUUID},
			{Name: "b", Kind: schema.KindString, Format: schema.FormatDateTime},
			{Name: "id", Kind: schema.KindString, Format: schema.FormatIPv4},
			{Name: "name", Kind: schema.KindBoolean},
			{Name: "c", Kind: schema.KindString, Format: schema.FormatBase64},
			{Name: "d", Kind: schema.KindString, Format: schema.FormatHexadecimal},
			{Name: "e", Kind: schema.KindString, Format: schema.FormatDate},
			{Name: "", Kind: schema.KindString, Format: schema.FormatEmail},
		}},
		schema.Operation{Path: "/files/*", Strict: true},
	)
	if err != nil {
		return nil, err
	}
	return s.Closed(), nil
}

type pair struct{ name, value string }

type request struct {
	method, target, protocol string
	headers                  []pair
	body                     []byte
	sendsBody                bool
	status                   int
	response                 []pair
	chunks                   [][]byte
}

func (c *configured) describe(w io.Writer, config string, r request) {
	fmt.Fprintf(w, "r %s %s %s %s\n", config, hexOf([]byte(r.method)), hexOf([]byte(r.target)), hexOf([]byte(r.protocol)))
	for _, h := range r.headers {
		fmt.Fprintf(w, "h %s %s\n", hexOf([]byte(h.name)), hexOf([]byte(h.value)))
	}
	if r.sendsBody {
		fmt.Fprintf(w, "b %s\n", hexOf(r.body))
	}
	if r.status != 0 {
		fmt.Fprintf(w, "s %d\n", r.status)
		for _, h := range r.response {
			fmt.Fprintf(w, "p %s %s\n", hexOf([]byte(h.name)), hexOf([]byte(h.value)))
		}
		for _, c := range r.chunks {
			fmt.Fprintf(w, "c %s\n", hexOf(c))
		}
	}

	if c.all != nil {
		c.all.out = w
	}
	tx := c.waf.NewTransaction()
	defer tx.Close()
	tx.SetRemoteAddr("192.0.2.1")
	if c.resolver {
		tx.AddResolver(place{})
	}
	tx.SetRequestLine(r.method, r.target, r.protocol)
	for _, h := range r.headers {
		tx.AddRequestHeader(h.name, h.value)
	}
	c.decision(w, tx, r, 1, tx.ProcessRequestHeaders())
	if r.sendsBody {
		tx.SetRequestBody(r.body)
	}
	c.decision(w, tx, r, 2, tx.ProcessRequestBody())
	if r.status == 0 {
		return
	}
	tx.SetResponseStatus(r.status)
	for _, h := range r.response {
		tx.AddResponseHeader(h.name, h.value)
	}
	c.decision(w, tx, r, 3, tx.ProcessResponseHeaders())
	for _, chunk := range r.chunks {
		tx.WriteResponseBody(chunk)
	}
	c.decision(w, tx, r, 4, tx.ProcessResponseBody())
}

func (c *configured) decision(w io.Writer, tx *gwaf.Transaction, r request, phase int, d gwaf.Decision) {
	for _, m := range tx.Matches() {
		fmt.Fprintf(w, "m %d %d %s %d %d %s %d\n", m.RuleID, m.Target.Kind, hexOf([]byte(m.Key)),
			m.Span.Off, m.Span.Len, strings.ReplaceAll(m.Interpretation, " ", "_"), m.Score)
	}
	e := d.Explain()
	path := ""
	if x, ok := e.NarrowestException(); ok {
		path = x.Path
	}
	v, at := tx.SchemaViolation()
	fmt.Fprintf(w, "d %d %s %s %d %d %d %d %d %s %s %s %s %s %s\n", phase, d.Verdict(), d.Reason(), d.Status(),
		d.Score(), d.RuleID(), d.RulesEvaluated(), tx.FuelSpent(), hexOf([]byte(d.Key())), hexOf([]byte(path)),
		hexOf(e.MatchedBytes()), hexOf([]byte(d.Detail())), v, hexOf([]byte(at)))

	// A request that a rule accepted is not said to have matched anything.
	if d.RuleID() == 0 && !d.Blocked() || d.Reason() == gwaf.ReasonRule && d.Status() == 0 {
		return
	}
	// Any time will do, and some with a round number of seconds.
	when := time.Unix(0, int64(tx.FuelSpent()*97_777_777_771%4e18))
	if phase%2 == 0 {
		when = when.Truncate(time.Millisecond)
	} else if phase == 3 {
		when = when.Truncate(time.Second)
	}
	var line bytes.Buffer
	ctx := audit.Context{Method: r.method, Path: r.target, ClientIP: "192.0.2.1", Route: "<&\u2028\x01\b\x7f>"}
	if err := audit.NewJSON(&line).Write(audit.NewRecord(d, ctx, when)); err != nil {
		panic(err)
	}
	fmt.Fprintf(w, "j %d %s\n", when.UnixNano(), hexOf(line.Bytes()))
}

type requestGen struct{ bodyGen }

func (g *requestGen) request() request {
	rng := g.rng
	r := request{
		method:   g.pick([]string{"GET", "GET", "POST", "POST", "PUT", "HEAD", "get", "OPTIONS", ""}),
		protocol: g.pick([]string{"HTTP/1.1", "HTTP/1.1", "HTTP/2.0", ""}),
		target: g.pick([]string{
			"/", "/", "/", "/api/7/items", "/api/7/items", "/api//items", "/files/a/b", "/files", "/secret", "/a%2fb",
			"http://example.com/", "http://example.com", "HTTPS://h/api/1/items", "x+y://h?", "http:/a", "*", "", "h:80", "/#",
		}),
	}
	if rng.IntN(3) > 0 {
		r.target += "?" + string(g.query())
	}
	if rng.IntN(300) == 0 {
		r.target += "?" + strings.Repeat("&a=1", 10+rng.IntN(1200))
	}
	if rng.IntN(4) > 0 {
		r.sendsBody = true
		r.body, r.headers = g.body()
	}
	for range rng.IntN(5) {
		r.headers = append(r.headers, g.header())
	}
	rng.Shuffle(len(r.headers), func(i, j int) { r.headers[i], r.headers[j] = r.headers[j], r.headers[i] })
	if rng.IntN(4) == 0 {
		r.status = []int{200, 404, 500, 503}[rng.IntN(4)]
		for range rng.IntN(3) {
			r.response = append(r.response, pair{
				g.pick([]string{"Content-Length", "content-type", "Set-Cookie"}),
				g.pick([]string{"5", "70", "99999999999999999999999", "text/html", "a=b", ""}),
			})
		}
		for range rng.IntN(5) {
			r.chunks = append(r.chunks, g.join([]string{"stack ", "trace", "stack trace", "ok ", "", "é", strings.Repeat("-", 90)}, 4))
		}
	}
	return r
}

var values = []string{
	"1", "50", "100", "1.5", "-3", "1e3", "alpha", "Alpha", "beta", "al", "pha", "union", "select", "' or '1'='1", "1%27%20or%201=1--",
	"1 union select a from b", "<script>alert(1)</script>", "%3Cscript%3Ealert(1)%3C/script%3E", "true", "", "a@b.co", "é", "%00",
	"6ba7b810-9dad-11d1-80b4-00c04fd430c8", "2026-10-05T10:20:30Z", "2026-10-05 10:20:30Z", "2026-10-05T10:20:30.5+07:00", "2026-10-05",
	"192.0.2.1", "192.0.2.256", "1.2.3", "00ff", "0g", "YWxwaGE=", "a b", "..%2f..%2fetc%2fpasswd", "+12", "12345678901234567890",
}

func (g *requestGen) query() []byte {
	var out []byte
	for range 1 + g.rng.IntN(5) {
		out = append(out, g.pick([]string{"a", "a", "b", "id", "name", "c", "d", "e", "zz", "", "a%5B%5D", "alpha"})...)
		out = append(out, g.pick([]string{"=", "=", "=", "=", "", "=="})...)
		out = append(out, g.value()...)
		out = append(out, g.pick([]string{"&", "&", "&", ";", "&&", ""})...)
	}
	return out
}

func (g *requestGen) value() string {
	switch g.rng.IntN(12) {
	case 0:
		return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(g.pick(values), 1+g.rng.IntN(8))))
	case 1:
		v := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(g.pick(values), 1+g.rng.IntN(8))))
		return base64.RawURLEncoding.EncodeToString([]byte(v))
	case 2:
		return base64.StdEncoding.EncodeToString(g.binary())
	default:
		return g.pick(values)
	}
}

func (g *requestGen) header() pair {
	switch g.rng.IntN(40) / 2 {
	case 0:
		return pair{g.pick([]string{"Content-Length", "content-length"}), g.pick([]string{"0", "00", "5", "5", " 5", "x", "", "5, 5", "-1"})}
	case 1:
		return pair{g.pick([]string{"Transfer-Encoding", "transfer-encoding"}), g.pick([]string{"chunked", " chunked", "gzip"})}
	case 2, 3, 4, 5, 6:
		return pair{g.pick([]string{"Cookie", "cookie"}), string(g.join([]string{
			"a=1", "; ", ";", "b = alpha ", "=", " ", "\t", "session=' or '1'='1", "x=<script>alert(1)</script>", "flag",
		}, 9))}
	case 7:
		return pair{g.pick([]string{"Content-Type", "content-type"}), string(g.make("header"))}
	case 8:
		return pair{"X-Key", "letmein"}
	case 9, 10:
		return pair{g.word(), g.word()}
	default:
		return pair{g.pick([]string{"X-A", "User-Agent", ""}), g.value()}
	}
}

// body makes a body and the headers that name it, which are sometimes wrong.
func (g *requestGen) body() ([]byte, []pair) {
	rng := g.rng
	var b []byte
	var headers []pair
	kind := func(name string) { headers = append(headers, pair{"Content-Type", name}) }
	switch rng.IntN(9) {
	case 0:
		b = g.query()
		kind("application/x-www-form-urlencoded")
	case 1:
		b = g.make("form")
		kind("application/x-www-form-urlencoded")
	case 2, 3:
		b = g.document()
		kind("application/json")
	case 4:
		b = g.make("xml")
		kind("application/xml")
	case 5:
		b = g.multipart()
		kind("multipart/form-data; boundary=X")
	case 6:
		b = g.grpc(&headers)
		kind("application/grpc")
	case 7:
		b = g.binary()
		kind("application/octet-stream")
	default:
		b = []byte(g.value())
		kind("text/plain")
	}
	if rng.IntN(8) == 0 {
		b = []byte(base64.StdEncoding.EncodeToString(b))
	}
	if rng.IntN(6) == 0 {
		b = mutateOnce(rng, b, nil)
	}
	if rng.IntN(6) == 0 {
		how := g.pick([]string{"gzip", "deflate", "br", "identity"})
		b = compressBytes(b, how)
		headers = append(headers, pair{"Content-Encoding", how})
		if rng.IntN(5) == 0 {
			b = b[:rng.IntN(len(b)+1)]
		}
	}
	if rng.IntN(8) == 0 {
		headers = headers[:rng.IntN(len(headers)+1)]
	}
	return b, headers
}

func (g *requestGen) document() []byte {
	out := []byte("{")
	for i := range 1 + g.rng.IntN(4) {
		if i > 0 {
			out = append(out, ',')
		}
		v := strings.NewReplacer("\"", "", "\\", "").Replace(g.value())
		out = fmt.Appendf(out, "%q:", g.pick([]string{"a", "b", "name", "__proto__", "alpha"}))
		switch g.rng.IntN(4) {
		case 0:
			out = fmt.Appendf(out, `{"constructor":{"prototype":"%s"},"c":["%s",%d]}`, v, v, g.rng.IntN(200))
		case 1:
			out = fmt.Appendf(out, "%d", g.rng.IntN(200))
		default:
			out = fmt.Appendf(out, `"%s"`, v)
		}
	}
	return append(out, '}')
}

func (g *requestGen) grpc(headers *[]pair) []byte {
	var b []byte
	how := g.pick([]string{"gzip", "gzip", "deflate", "identity", "snappy"})
	*headers = append(*headers, pair{"grpc-encoding", how})
	for range g.rng.IntN(5) {
		var p []byte
		switch g.rng.IntN(5) {
		case 0:
			p = g.document()
		case 1:
			p = g.binary()
		case 2:
			p = []byte("<a>" + g.value() + "</a>")
		case 3:
			p = binary.AppendUvarint([]byte{0x0a}, 40)
			p = append(p, strings.Repeat("alphabet", 5)...)
		default:
			p = g.proto(0)
		}
		flag := byte(0)
		if g.rng.IntN(3) == 0 {
			flag = 1
			if g.rng.IntN(4) > 0 {
				p = compressBytes(p, how)
			}
		}
		b = append(b, flag)
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return b
}

// compressBytes encodes b, or returns it as it is when how names no codec.
func compressBytes(b []byte, how string) []byte {
	var out bytes.Buffer
	var w io.WriteCloser
	switch how {
	case "gzip":
		w = gzip.NewWriter(&out)
	case "deflate":
		w = zlib.NewWriter(&out)
	default:
		return b
	}
	_, _ = w.Write(b)
	_ = w.Close()
	return out.Bytes()
}
