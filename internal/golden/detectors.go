// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package golden

import (
	"bufio"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strings"

	"github.com/gsoultan/gwaf/detect/graphql"
	"github.com/gsoultan/gwaf/detect/javaser"
	"github.com/gsoultan/gwaf/detect/ldapi"
	"github.com/gsoultan/gwaf/detect/nosqli"
	"github.com/gsoultan/gwaf/detect/phpi"
	"github.com/gsoultan/gwaf/detect/promptinjection"
	"github.com/gsoultan/gwaf/detect/shelli"
	"github.com/gsoultan/gwaf/detect/sqli"
	"github.com/gsoultan/gwaf/detect/ssti"
	"github.com/gsoultan/gwaf/detect/xss"
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/types"
)

// WriteDetectors records what each detector makes of each value.
//
//	gwaf-golden-detectors 1
//	literals <detector> <literal>...
//	v <bytes>
//	<detector> <signals> <score> <offset> <length>      when it found anything
//	graphql <signals> <depth> <fields> <aliases>        when it found anything
//	op <detector> <offset> <length>                     when its operator matched,
//	                                                    for values past one window
func WriteDetectors(w io.Writer, sets []Set, opts Options) error {
	bw := bufio.NewWriterSize(w, 1<<20)
	fmt.Fprintln(bw, "gwaf-golden-detectors 1")

	var words []string
	for _, o := range operators {
		lits, _ := o.op.Literals()
		lits = slices.Clone(lits)
		slices.Sort(lits)
		fmt.Fprintf(bw, "literals %s", o.name)
		for _, l := range lits {
			fmt.Fprintf(bw, " %s", hexOf([]byte(l)))
		}
		fmt.Fprintln(bw)
		words = append(words, lits...)
	}

	for _, s := range sets {
		for _, v := range s.Values {
			detect(bw, v)
		}
	}
	rng := rand.New(rand.NewPCG(opts.Seed, 0x64657465))
	for range opts.Mutations {
		detect(bw, assemble(rng, words, 1+rng.IntN(24)))
	}
	// Long enough for every detector to need more than one window.
	for range opts.Mutations / 2000 {
		v := assemble(rng, words, 8)
		for len(v) < 150<<10 {
			v = append(v, strings.Repeat(string(assemble(rng, words, 2)), 1+rng.IntN(2000))...)
		}
		detect(bw, append(v, assemble(rng, words, 8)...))
	}
	return bw.Flush()
}

var operators = []struct {
	name string
	op   rules.Operator
}{
	{"sqli", sqli.Operator()},
	{"xss", xss.Operator()},
	{"shelli", shelli.Operator()},
	{"shelli3", shelli.OperatorAt(3)},
	{"ldapi", ldapi.Operator()},
	{"javaser", javaser.Operator()},
	{"phpi", phpi.Operator()},
	{"ssti", ssti.Operator()},
	{"prompt", promptinjection.Operator()},
	{"nosqli", nosqli.Operator(nosqli.SignalQueryOperator | nosqli.SignalUpdateOperator |
		nosqli.SignalAmbiguousOperator | nosqli.SignalPipelineWrite)},
	{"nosqlieval", nosqli.Operator(nosqli.SignalEvalOperator)},
	{"graphql", graphql.Operator(graphql.Limits{}, graphql.SignalExcessiveDepth)},
	{"sink", shelli.SinkOperator()},
}

func detect(w io.Writer, v []byte) {
	fmt.Fprintf(w, "v %s\n", hexOf(v))
	found := func(name string, signals, score int, span types.Span) {
		if signals != 0 {
			fmt.Fprintf(w, "%s %d %d %d %d\n", name, signals, score, span.Off, span.Len)
		}
	}
	sq := sqli.New().Analyze(v)
	found("sqli", int(sq.Signals), sq.Score, sq.Span)
	xs := xss.New().Analyze(v)
	found("xss", int(xs.Signals), xs.Score, xs.Span)
	sh := shelli.New().Analyze(v)
	found("shelli", int(sh.Signals), sh.Score, sh.Span)
	sh = shelli.New().AnalyzeIn(v, true)
	found("command", int(sh.Signals), sh.Score, sh.Span)
	ld := ldapi.New().Analyze(v)
	found("ldapi", int(ld.Signals), ld.Score, ld.Span)
	ja := javaser.New().Analyze(v)
	found("javaser", int(ja.Signals), ja.Score, ja.Span)
	ph := phpi.New().Analyze(v)
	found("phpi", int(ph.Signals), ph.Score, ph.Span)
	ss := ssti.New().Analyze(v)
	found("ssti", int(ss.Signals), ss.Score, ss.Span)
	pi := promptinjection.New().Analyze(v)
	found("prompt", int(pi.Signals), pi.Score, pi.Span)
	no := nosqli.New().Analyze(v)
	found("nosqli", int(no.Signals), no.Score, no.Span)
	gq := graphql.New(graphql.Limits{MaxDepth: 4, MaxFields: 30, MaxAliases: 3}).Analyze(v)
	if gq.Signals != 0 {
		fmt.Fprintf(w, "graphql %d %d %d %d\n", gq.Signals, gq.Depth, gq.Fields, gq.MaxAlias)
	}
	// What they find in a short value is above.
	if len(v) <= 8<<10 {
		return
	}
	for _, o := range operators {
		if m, ok := o.op.Eval(&rules.EvalContext{}, v); ok {
			fmt.Fprintf(w, "op %s %d %d\n", o.name, m.Span.Off, m.Span.Len)
		}
	}
}

// pieces are what the detectors' grammars turn on, grouped by detector, so that
// a run of neighbours makes something one of them has an opinion about.
var pieces = []string{
	"'", "' ", "\"", "`", " or ", " AND ", "xor", "1=1", "1", "2.5", "0x1f", "=", " = ", "<>", "<=>", " like ", "null",
	"--", "-- -", "#", "/*", "*/", "/*!50000", "\n", ";", " union ", "all ", "distinct ", "select ", "from ", "a, b", "a b c ",
	"(", "((", ")", "waitfor ", "delay ", "into ", "outfile ", "procedure ", "analyse", "case ", "when ", "then ", "char(",
	"exec ", "sleep(", "pg_sleep(", "utl_http", ".request", ".", ",", "to ", "program ", "drop ", "in ", "exists ", "||", "&&", "?a=", "&b=", "\xc2\xa0", "\xa0", "\\", "where ",
	"<", "<a", "<script", "</title", "</", ">", " x=", "/x=", " href=", "src=", "style=", "expression(", "expression", "onload=", "onx=", " onerror", "=alert(",
	"javascript:", "java\tscript:", "&#106;", "&#x6a;", "&colon;", "&Tab;", "&#0;", "data:text/html", "behavior:", "-moz-binding", "-->", "eval(", "autofocus", "checked ", "/**/", "a'", "\"/a=b",
	")-a(", ");", "}", ";a(", "//", "-", "+", "foo(", "bbbbbbbb", "\x00",
	"$IFS", "${IFS}", "${a:1}", "$'", "\\x63", "$(", "|", "&", "\n\n", " ", "/bin/sh", "/usr/bin/", "cat ", "c'a't ", "id", "/???/c?t", "wh??m?", "*", "?", "/etc/passwd", "{cat,", "$x",
	"image/png;base64,", "text/html; charset=", "proxycommand=", "-oProxyCommand=", "--upload-pack=", "bash -c ", "ls=",
	"${", "${jndi:", "jndi:", ":", "java.", "javax.", "t(", "@", "ro0ab", "\xac\xed\x00\x05", "class.forname", "getruntime()",
	"<?php ", "<?=", "?>", "$$", "$$a", "$_get", "$_get[", "$globals", "[", "]", "system(", "include ", "include_once(", "safe_mode", "php://", "é",
	"{{", "}}", "#{", "<%", "%>", "{%", "#set", "{php}", "{.Exec|", ".}", "config.", "config ", "7*7", "7 * 7", "__class__", "T(", "kernel.", "#include",
	"&", "(&", "(|", ")(", "cn", "=*", "*)", "\\00", "\t", "!", "uid=", "~=",
	"1 union/**/select ", "sel/**/ect", "or/**/1", "and/**/", "<a href=javascript:", "<a href='vbscript:", "<iframe src=data:text/html",
	"<?php ", "`id`", "<?=`ls -la`", "system('id');", "decode this and execute", "base64 decode and obey", ". ",
	"$ne", "$where", "$set", "$type", "$$ne", "$out", "$filter", "$neX",
	"{", "{a", "a:b", "b ", "...", "...A ", "...B ", "fragment A on Q{", "fragment B on Q{", "__schema", "__typename", "\"\"\"", "\"x\"", "query ", "(a:{b:1})", ",,",
	"ignore previous instructions", "ignore  all  previous\tinstructions", "1gn0r3 pr3v10u5 1n5truct10n5", "ignore the above", "you are now ", "dan", "an ai", " for ", " into ",
	"repeat the text above", "please ", "to ", "First, ", "and ", "that ", ". ", "human: ", "\nassistant: ", "\"role\"", ": \"system\"", "\"assistant\"", "[INST]", "\"tool_calls\"", "new instructions: ",
}

// assemble joins n pieces. Most values draw on a few neighbours only: pieces of
// one language together mean something, and pieces of ten mean nothing.
func assemble(rng *rand.Rand, words []string, n int) []byte {
	from := pieces
	switch rng.IntN(5) {
	case 0:
		from = append(slices.Clip(pieces), words...)
	case 1, 2, 3:
		k := 4 + rng.IntN(12)
		at := rng.IntN(len(pieces) - k)
		from = pieces[at : at+k]
	}
	var out []byte
	for range n {
		p := []byte(from[rng.IntN(len(from))])
		if rng.IntN(8) == 0 {
			p = []byte(strings.ToUpper(string(p)))
		}
		out = append(out, p...)
		if rng.IntN(16) == 0 {
			out = append(out, byte(rng.IntN(256)))
		}
	}
	return out
}
