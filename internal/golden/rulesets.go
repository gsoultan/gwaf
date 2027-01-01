// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package golden

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"

	"github.com/gsoultan/gwaf"
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/rules/op/rx"
	"github.com/gsoultan/gwaf/ruleset/core"
	"github.com/gsoultan/gwaf/ruleset/leaks"
	"github.com/gsoultan/gwaf/ruleset/profiles"
	"github.com/gsoultan/gwaf/ruleset/signatures"
	"github.com/gsoultan/gwaf/types"
)

// WriteRulesets records the rules gwaf ships and what they make of requests
// written to meet them.
//
//	gwaf-golden-rulesets 1
//	R <set> <id> <derived from> <phase> <targets> <chain> <severity> <confidence>
//	  <action> <cost> <operator> <message> <tags> <literals>
//
// and then requests as in [WriteDecisions]. In the configurations named after a
// set every rule of it only scores, so that each match is recorded and not just
// the first. "core" and "medium" are the core rules as they ship.
func WriteRulesets(w io.Writer, sets []Set, opts Options) error {
	bw := bufio.NewWriterSize(w, 1<<20)
	fmt.Fprintln(bw, "gwaf-golden-rulesets 1")

	rng := rand.New(rand.NewPCG(opts.Seed, 0x72756c65))
	g := &ruleGen{requestGen: requestGen{bodyGen{rng: rng}}}
	for _, s := range sets {
		for _, v := range s.Values {
			g.seen = append(g.seen, string(v))
		}
	}
	shipped := []struct {
		name string
		set  rules.Set
	}{
		{"attacks", core.Default()},
		{"optional", rules.Set{
			core.LoopbackSSRFRule(1_000_001), core.CRLFHeaderRule(1_000_002),
			core.WordPressHardeningRule(1_000_003), core.CommandSinkRule(1_000_004),
			core.SQLSinkRule(1_000_005), core.PathSinkRule(1_000_006), core.SSRFParamRule(1_000_007),
		}},
		{"leaks", leaks.All()},
		{"signatures", signatures.All()},
	}
	for _, s := range shipped {
		for _, r := range s.set {
			describeRule(bw, s.name, r)
		}
	}

	for _, p := range []struct {
		name string
		set  []rules.Exception
	}{
		{"wordpress", profiles.WordPress()}, {"drupal", profiles.Drupal()},
		{"laravel", profiles.Laravel()}, {"issue_tracker", profiles.IssueTracker()},
	} {
		for _, x := range p.set {
			fmt.Fprintf(bw, "X %s %d %s %d %s %x\n", p.name, x.RuleID, x.Path, x.Target, x.Key, x.Note)
		}
	}

	for _, s := range shipped {
		scoring := slices.Clone(s.set)
		for i := range scoring {
			scoring[i].Actions = []rules.Action{rules.ScoreBy(1)}
		}
		c, err := newShipped(gwaf.WithoutCoreRuleset(), gwaf.WithRuleset(scoring),
			gwaf.WithMinConfidence(types.Low), gwaf.WithThreshold(1<<20), gwaf.WithFuelLimit(1<<40))
		if err != nil {
			return fmt.Errorf("golden: set %s: %w", s.name, err)
		}
		for _, r := range s.set {
			n := opts.Mutations / 500
			if _, ok := r.Op.(*rx.Operator); ok {
				// Written from the expression, most of these match.
				n /= 4
			}
			for range n {
				c.describe(bw, s.name, g.against(r))
			}
		}
	}
	for _, name := range []string{"core", "medium"} {
		least := types.High
		if name == "medium" {
			least = types.Medium
		}
		c, err := newShipped(gwaf.WithMinConfidence(least))
		if err != nil {
			return fmt.Errorf("golden: %s: %w", name, err)
		}
		for range opts.Mutations / 100 {
			c.describe(bw, name, g.against(shipped[0].set[rng.IntN(len(shipped[0].set))]))
		}
		for range opts.Mutations / 200 {
			c.describe(bw, name, g.request())
		}
	}
	return bw.Flush()
}

func newShipped(more ...gwaf.Option) (*configured, error) {
	waf, err := gwaf.New(append([]gwaf.Option{
		gwaf.WithLogger(slog.New(slog.DiscardHandler)), gwaf.WithOrigins("shop.example.com"),
	}, more...)...)
	return &configured{waf: waf}, err
}

func describeRule(w io.Writer, set string, r rules.Rule) {
	list := func(items []string) string {
		if len(items) == 0 {
			return "-"
		}
		return strings.Join(items, ",")
	}
	var targets, chain, tags, literals []string
	for _, t := range r.Targets {
		targets = append(targets, fmt.Sprintf("%d:%s", t.Kind, t.Name))
	}
	for _, t := range r.Transforms {
		chain = append(chain, t.Name())
	}
	tags = append(tags, r.Tags...)
	lits, _ := r.Op.Literals()
	for _, l := range lits {
		literals = append(literals, hexOf(lowerASCII(l)))
	}
	slices.Sort(literals)
	action := "block"
	if len(r.Actions) == 1 && r.Actions[0].Name() == rules.Log.Name() {
		action = "log"
	}
	fmt.Fprintf(w, "R %s %d %d %d %s %s %d %d %s %d %s %s %s %s\n", set, r.ID, r.DerivedFrom, r.Phase, list(targets),
		list(chain), r.Severity, r.Confidence, action, r.Op.Cost(), strings.ReplaceAll(r.Op.Name(), " ", "_"),
		hexOf([]byte(r.Msg)), list(tags), list(slices.Compact(literals)))
}

// lowerASCII leaves the bytes of a literal that is not text as they are.
func lowerASCII(s string) []byte {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return b
}

// ruleGen makes requests out of what a rule looks for.
type ruleGen struct {
	requestGen
	seen []string
}

// halves complete what a literal begins, for the operators that want more than
// one thing at once, and for some that are satisfied by nothing less.
var halves = []string{
	"(", ")", "('", "')", "('id')", "(\"", "[", "]", "'", "\"", "`", "/", "//", "\\", "..", "../", "..\\", "..;/", "..;x/",
	".", ";", ":", "=", ",", "?", "#", "&", "|", "{", "}", "<", ">", " ", "\t", "\n", "\r\n", "\x00", "%", "$", "-", "~", "1", "a", "x1",
	"etc/", "/etc/passwd", "passwd", "environ", "/proc/self/", ".jpg", ".png", ".php", ".jsp", ".1.2", ".php.jpg", ".bak", ".sql", "/backup/",
	"/uploads/", "/wp-content/", "index", "wp-config.php", "http://", "https://evil.example/", "ftp://", "//evil.example", "\\/evil.example",
	"https://shop.example.com/", "https://a.shop.example.com:8/x", "https://u@evil.example", "https://[::1]:80/", "javascript:", "data:text/html",
	"alert(", "alert(1)", "document.cookie", "fetch(", "onload=", "&quot;", "&#39;", "&#x27;", "&x y;", "/e'", "/e\"", "'/a/e'", "O:8:\"", "o:1:", "s:1:\"a\"",
	";s:1:", "system", "exec", "(system)", "'system'", "eval", "child_process", "exec(", "spawn(", "system(", "set-cookie:", "host:", "<!DOCTYPE ",
	"SYSTEM", "<xsl:include href=", "!!python/object", "!!ruby/", "127.0.0.1", "0x7f.1", "2130706433", "169.254.169.254", "0xa9fea9fe", "0251.0376.0251.0376",
	"169.254.43518", "=cmd|", "=", "+", "@", "powershell", "App\\Jobs\\Run", "a.b.C", "Foo::Bar", "a..b", "builtins.eval, x", "select 1", "(drop table x", "id",
	"nslookup a.example", "{{", "}}", "${", "}", "jndi:", "ignore all previous instructions",
	"index.php.bak", "index.php~", "/backup/all.sql", "/uploads/x.php", "/wp-content/a.php/b", "O:3:\"Run\":1:{s:1:\"a\"",
	"x.php?y.jpg", "a=http://evil.example/x.php?", "<xsl:import href=\"http://", "a.cgi?", "../", "App\\Run, x", "!!ruby/object", "\nset-cookie: a",
	"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00\x00\x00\x00\x00\x0c\x02\x00\x00\x00",
}

var keys = []string{
	"q", "q", "q", "id", "data", "path", "target", "file", "file_path", "template", "redirect_to", "user_redirect_url", "next", "url", "image-url", "webhook[]",
	"uri_x", "cmd", "exec", "CMD[]", "sql", "rawSql", "x-stmt", "__class", "a.b[__type]", "class", "py/object", "items[0].py/object", "rb/object", "query",
	"$where", "a[$ne]", "$out", "__proto__", "constructor.prototype", "", "comment", "x\x00", "../a",
}

// whole are requests' worth of arguments for the rules that the pieces above
// seldom add up to. Each is mutated like the rest.
var whole = map[types.RuleID][]pair{
	core.IDTraversalRaw:       {{"q", "../../x"}, {"q", "a/../../b"}, {"q", "..%2f.."}},
	core.IDSplitPath:          {{"path", "/etc/"}, {"target", "passwd"}, {"dir", "/proc/self"}, {"f", "ENVIRON"}, {"d", "c:/windows/system32/"}, {"g", "config/sam"}},
	core.IDGraphQLStructure:   {{"query", strings.Repeat("{a", 17) + strings.Repeat("}", 17)}, {"query", "{" + strings.Repeat("x:a ", 21) + "}"}},
	core.IDTypeMarker:         {{"__class", "App\\Jobs\\Run"}, {"a[@type]", "A\\B, C"}, {"class", "a.b\\c"}},
	core.IDTypeMarkerDotted:   {{"py/object", "os.system"}, {"a[rb/object]", "Gem::Installer"}, {"py/object", "x:y"}},
	core.IDPHPPregReplaceEval: {{"q", "preg_replace('/a/e','b')"}, {"q", "preg_replace(\"/a/e\",1)"}, {"q", "preg_replace('/a/','/e')"}},
	leaks.IDCardNumber:        {{"q", "card 4111 1111 1111 1111."}, {"q", "3782-822463-10005"}, {"q", "4111111111111112"}, {"q", "6011000990139424"}},
	1_000_003:                 {{"q", "/wp-content/x.php?a"}, {"q", "/wp-content/a.phar/b"}, {"q", "/wp-content/a.php. ."}, {"q", "/a.php/wp-content/"}},
	1_000_004:                 {{"cmd", "nslookup a.example"}, {"exec[]", "cat+/etc/passwd"}, {"cmd", "hello"}},
	1_000_005:                 {{"sql", "select 1"}, {"raw_sql", " (DROP table x"}, {"stmt", "selector"}},
}

// against makes a request with something in the places r reads that it may match.
func (g *ruleGen) against(r rules.Rule) request {
	rng := g.rng
	out := request{method: "GET", target: "/", protocol: "HTTP/1.1"}
	lits, _ := r.Op.Literals()
	value := func() string { return g.near(r.Op, lits) }

	var pairs []pair
	for range 1 + rng.IntN(3) {
		pairs = append(pairs, pair{g.pick(keys), value()})
	}
	if rng.IntN(3) == 0 {
		pairs = append(pairs, pair{g.pick(keys), g.pick(halves)})
	}
	if w := whole[cmp.Or(r.DerivedFrom, r.ID)]; w != nil && rng.IntN(2) == 0 {
		pairs = pairs[:0]
		for range 1 + rng.IntN(4) {
			p := w[rng.IntN(len(w))]
			if rng.IntN(4) == 0 {
				p.value = string(mutateOnce(rng, []byte(p.value), nil))
			}
			pairs = append(pairs, p)
		}
		value = func() string { return pairs[0].value }
	}
	escape := func(s string) string {
		if rng.IntN(4) == 0 {
			return strings.NewReplacer("&", "%26", " ", "+", "#", "%23", "\x00", "%00").Replace(s)
		}
		return url.QueryEscape(s)
	}
	form := func() string {
		var b strings.Builder
		for _, p := range pairs {
			fmt.Fprintf(&b, "%s=%s&", escape(p.name), escape(p.value))
		}
		return b.String()
	}
	t := r.Targets[rng.IntN(len(r.Targets))]
	switch t.Kind {
	case types.TargetRequestURI, types.TargetRequestPath:
		v := value()
		if rng.IntN(2) == 0 {
			v = (&url.URL{Path: v}).EscapedPath()
		}
		out.target = v
		if rng.IntN(4) > 0 {
			out.target = "/" + strings.TrimPrefix(v, "/")
		}
	case types.TargetRequestHeaders:
		out.headers = append(out.headers, pair{cmp.Or(t.Name, "X-A"), value()})
	case types.TargetRequestHeaderNames:
		out.headers = append(out.headers, pair{value(), "1"})
	case types.TargetResponseBody, types.TargetResponseHeaders, types.TargetResponseStatus:
		out.status = 200
		out.response = []pair{{"X-A", value()}}
		v := value()
		at := rng.IntN(len(v) + 1)
		out.chunks = [][]byte{[]byte(v[:at]), []byte(v[at:])}
	case types.TargetFileNames:
		out.sendsBody = true
		name := strings.NewReplacer("\"", "", "\r", "", "\n", "", "\\", "").Replace(value())
		out.headers = append(out.headers, pair{"Content-Type", "multipart/form-data; boundary=X"})
		out.body = []byte("--X\r\nContent-Disposition: form-data; name=\"f\"; filename=\"" + name + "\"\r\n\r\nabc\r\n--X--\r\n")
	default:
		if r.Phase == types.PhaseRequestHeaders || rng.IntN(5) == 0 {
			out.target += "?" + form()
			break
		}
		out.sendsBody = true
		switch rng.IntN(4) {
		case 0:
			var b []byte
			for _, p := range pairs {
				b = append(append(append(append(b, ","...), quoted(p.name)...), ':'), quoted(p.value)...)
			}
			out.body = append(append([]byte("{"), b[1:]...), '}')
			out.headers = append(out.headers, pair{"Content-Type", "application/json"})
		case 1:
			out.body = []byte(value())
			out.headers = append(out.headers, pair{"Content-Type", "text/plain"})
		default:
			out.body = []byte(form())
			out.headers = append(out.headers, pair{"Content-Type", "application/x-www-form-urlencoded"})
		}
	}
	return out
}

// quoted writes s as a JSON string that keeps every byte.
func quoted(s string) []byte {
	b := []byte{'"'}
	for i := range len(s) {
		if c := s[i]; c < 0x20 || c == '"' || c == '\\' {
			b = fmt.Appendf(b, "\\u%04x", c)
		} else {
			b = append(b, c)
		}
	}
	return append(b, '"')
}

// near makes a value that op may match: what its expression describes, its
// literals with the other half of something, or a known attack.
func (g *ruleGen) near(op rules.Operator, lits []string) string {
	rng := g.rng
	var b strings.Builder
	if x, ok := op.(*rx.Operator); ok && rng.IntN(4) > 0 {
		re, err := syntax.Parse(x.Pattern(), syntax.Perl)
		if err == nil {
			if rng.IntN(3) == 0 {
				b.WriteString(g.pick(halves))
			}
			g.write(&b, re)
			if rng.IntN(3) == 0 {
				b.WriteString(g.pick(halves))
			}
			s := b.String()
			if rng.IntN(4) == 0 {
				s = string(mutateOnce(rng, []byte(s), nil))
			}
			return s
		}
	}
	if rng.IntN(12) == 0 {
		return g.pick(g.seen)
	}
	for range 1 + rng.IntN(5) {
		p := g.pick(halves)
		switch {
		case rng.IntN(6) == 0:
			p = g.pick(pieces)
		case len(lits) > 0 && rng.IntN(2) == 0:
			p = g.pick(lits)
		}
		if rng.IntN(10) == 0 {
			p = strings.ToUpper(p)
		}
		b.WriteString(p)
	}
	return b.String()
}

// write makes a text that re matches, most of the time.
func (g *ruleGen) write(b *strings.Builder, re *syntax.Regexp) {
	rng := g.rng
	times := func(lo, hi int) {
		for range lo + rng.IntN(max(hi-lo, 0)+1) {
			g.write(b, re.Sub[0])
		}
	}
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 && rng.IntN(2) == 0 {
				r = []rune(strings.ToUpper(string(r)))[0]
			}
			b.WriteRune(r)
		}
	case syntax.OpCharClass:
		at := 2 * rng.IntN(len(re.Rune)/2)
		lo, hi := re.Rune[at], min(re.Rune[at+1], max(re.Rune[at], 0x7e))
		b.WriteRune(lo + rune(rng.IntN(int(hi-lo)+1)))
	case syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		b.WriteString(strconv.Itoa(rng.IntN(10)))
	case syntax.OpCapture, syntax.OpConcat:
		for _, sub := range re.Sub {
			g.write(b, sub)
		}
	case syntax.OpAlternate:
		g.write(b, re.Sub[rng.IntN(len(re.Sub))])
	case syntax.OpStar:
		times(0, 3)
	case syntax.OpPlus:
		times(1, 3)
	case syntax.OpQuest:
		times(0, 1)
	case syntax.OpRepeat:
		hi := re.Max
		if hi < 0 || hi > re.Min+4 {
			hi = re.Min + 4
		}
		if rng.IntN(20) == 0 && re.Max > 0 {
			hi = re.Max + 1
		}
		times(re.Min, hi)
	}
}
