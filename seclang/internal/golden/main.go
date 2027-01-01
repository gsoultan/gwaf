// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

// Command golden records what this package makes of SecLang, for the Rust port
// to match. It is apart from `gwaf golden` because this module is.
//
//	D <prefix> <confidence> <longest pattern> <name>:<source>,...
//	R and X as in `gwaf golden`, where the set is "-"
//	P <rule> <value> <offset>:<length> or -
//	S <file> <line> <rule> <what> <why>
//	r <directives> <chains> <prefiltered>
//
// or "error" in place of all but the first. -crs adds the files of a directory,
// which has to be one that holds the OWASP rules.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"

	"github.com/gsoultan/gwaf/internal/golden"
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/seclang"
)

func main() {
	out := flag.String("o", "seclang.txt", "the file to write")
	n := flag.Int("n", 20000, "how many files to make up")
	crs := flag.String("crs", "", "a directory of .conf files to add")
	flag.Parse()
	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	w := bufio.NewWriter(f)
	fmt.Fprintln(w, "gwaf-golden-seclang 1")
	g := gen{rand.New(rand.NewPCG(5, 6))}
	for range *n {
		var sources []seclang.Source
		for i := range 1 + g.IntN(2) {
			sources = append(sources, seclang.Source{Name: fmt.Sprintf("%d.conf", i), Data: []byte(g.file())})
		}
		record(w, sources, seclang.Options{
			Prefix:            pick[uint32](g, 0, 0, 1000),
			DefaultConfidence: seclang.Confidence(1 + g.IntN(5)),
			MaxPatternBytes:   pick(g, 1<<16, 1<<16, 1<<16, 12),
		})
	}
	if *crs != "" {
		var sources []seclang.Source
		names, err := filepath.Glob(filepath.Join(*crs, "*.conf"))
		if err != nil || len(names) == 0 {
			log.Fatalf("no rules in %s: %v", *crs, err)
		}
		for _, name := range names {
			data, err := os.ReadFile(name)
			if err != nil {
				log.Fatal(err)
			}
			sources = append(sources, seclang.Source{Name: filepath.Base(name), Data: data})
		}
		record(w, sources, seclang.Options{DefaultConfidence: seclang.High, MaxPatternBytes: 1 << 16})
	}
	if err := errors.Join(w.Flush(), f.Close()); err != nil {
		log.Fatal(err)
	}
}

// phrases is what every @pmFromFile finds, except in "missing".
const phrases = "# a list\n\n  Union Select \r\nsleep(\n\xff\xfe\n#x\n/etc/passwd"

func record(w io.Writer, sources []seclang.Source, opts seclang.Options) {
	var files []string
	for _, s := range sources {
		files = append(files, fmt.Sprintf("%s:%x", s.Name, s.Data))
	}
	fmt.Fprintf(w, "D %d %d %d %s\n", opts.Prefix, opts.DefaultConfidence, opts.MaxPatternBytes, strings.Join(files, ","))
	opts.DataFiles = func(name string) ([]byte, error) {
		switch name {
		case "missing":
			return nil, errors.New("not found")
		case "empty":
			return []byte("# nothing\n"), nil
		}
		return []byte(phrases), nil
	}
	set, report, err := seclang.ParseSources(sources, opts)
	if err != nil {
		fmt.Fprintln(w, "error")
		return
	}
	for _, r := range set {
		golden.DescribeRule(w, "-", r)
		for _, v := range values(r) {
			at := "-"
			if m, ok := r.Op.Eval(&rules.EvalContext{}, []byte(v)); ok {
				at = fmt.Sprintf("%d:%d", m.Span.Off, m.Span.Len)
			}
			fmt.Fprintf(w, "P %d %x %s\n", r.ID, v, at)
		}
	}
	for _, x := range report.Exceptions {
		fmt.Fprintf(w, "X - %d %s %d %s %x\n", x.RuleID, x.Path, x.Target, x.Key, x.Note)
	}
	for _, s := range report.Skipped {
		fmt.Fprintf(w, "S %s %d %d %x %x\n", s.File, s.Line, s.RuleID, s.What, s.Why)
	}
	fmt.Fprintf(w, "r %d %d %d\n", report.Directives, report.Chains, report.Prefiltered)
}

// values are some that a rule may match, and some that it nearly does.
func values(r rules.Rule) []string {
	out := []string{"", "GET", "GETx", "a.b", "1' or 1=1--", "<script>alert(1)</script>", "/etc/passwd"}
	literals, _ := r.Op.Literals()
	for _, l := range literals[:min(3, len(literals))] {
		out = append(out, l, "x"+l, l+" x", strings.ToUpper(l))
	}
	return out
}

// gen makes up files of rules.
type gen struct{ *rand.Rand }

func (g gen) one(in int) bool { return g.IntN(in) == 0 }

func pick[T any](g gen, from ...T) T { return from[g.IntN(len(from))] }

func (g gen) file() string {
	var b strings.Builder
	for range 1 + g.IntN(8) {
		b.WriteString(g.directive())
		b.WriteString(pick(g, "\n", "\n", "\n", "\r\n", "\n\n", " # more\n", " \\\n", "\n  # a \"comment\n"))
	}
	s := b.String()
	if g.one(8) {
		// Breaks a quote or a name, mostly.
		i := g.IntN(len(s))
		s = s[:i] + pick(g, "", `"`, "'", `\`, "\n", ",", "|", ":", "!", "é", "[", "]") + s[i+1:]
	}
	return s
}

func (g gen) directive() string {
	switch g.IntN(14) {
	case 0:
		return pick(g, "SecRuleRemoveById", "secruleremovebyid") + " " +
			pick(g, "1", "1 3", `"2-4"`, "4-2", "x", "3-x", "+1", "")
	case 1:
		return "SecRuleUpdateTargetById " + pick(g, "1", "2", "0", "x", "+2") + " " + g.quoted(g.variables())
	case 2:
		return pick(g, "SecDefaultAction", "SecDefaultAction", "SecAction") + " " + g.quoted(g.actions())
	case 3:
		return pick(g, "SecMarker END", "SecMarker 'END'", `SecMarker "OTHER"`, "SecMarker", "secmarker end")
	case 4:
		return fmt.Sprintf(`SecRule %s "%s %s" "id:9,phase:1,nolog,%s"`,
			pick(g, "TX:DETECTION_PARANOIA_LEVEL", "TX:BLOCKING_PARANOIA_LEVEL", "tx:detection_paranoia_level"),
			pick(g, "@lt", "@lt", "@LT", "@gt"), pick(g, "1", "2", "3", "4", "5", "x", "+2", " 3"),
			pick(g, "skipAfter:END", "skipAfter:END", "skipAfter:'END'", "pass"))
	case 5:
		return pick(g, "SecRuleEngine On", "Include x.conf", "SecRuleRemoveByTag x", "SecRuleRemoveByMsg x",
			"SecUnicodeMapFile x 20127", "SecWhatever", "# only a comment", "SecRule", "SecRule ARGS", "SecRemoteRules a b")
	}
	return pick(g, "SecRule", "SecRule", "SecRule", "secrule") + " " + g.quoted(g.variables()) + pick(g, " ", " ", "\t", " \\\n   ") +
		g.quoted(g.operator()) + " " + g.quoted(g.actions())
}

func (g gen) quoted(s string) string {
	switch {
	case g.one(12) && !strings.ContainsAny(s, ` '"`):
		return s
	case g.one(12) && !strings.Contains(s, "'"):
		return "'" + s + "'"
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func (g gen) variables() string {
	var all []string
	for range 1 + g.IntN(3) {
		v := pick(g, "ARGS", "ARGS", "args", "ARGS_NAMES", "ARGS_GET", "ARGS_POST", "ARGS_GET_NAMES", "ARGS_COMBINED_SIZE",
			"REQUEST_URI", "REQUEST_URI_RAW", "QUERY_STRING", "REQUEST_FILENAME", "REQUEST_BASENAME", "REQUEST_METHOD",
			"REQUEST_PROTOCOL", "REQUEST_HEADERS", "REQUEST_HEADERS", "REQUEST_HEADERS_NAMES", "REQUEST_LINE", "REQUEST_BODY",
			"FILES", "FILES_NAMES", "MULTIPART_FILENAME", "REQUEST_COOKIES", "REQUEST_COOKIES", "REQUEST_COOKIES_NAMES",
			"REMOTE_ADDR", "RESPONSE_BODY", "RESPONSE_HEADERS", "RESPONSE_STATUS", "XML", "TX", "GEO", "ARGS ")
		v = pick(g, "", "", "", "", "", "!", "!", "&") + v
		if g.one(3) {
			v += ":" + pick(g, "id", "User-Agent", " id ", "/^x/", "/", "/*", "//@*", "/a[b|c]/", "a:b", "[x|y]", "")
		}
		all = append(all, v)
	}
	return strings.Join(all, pick(g, "|", "|", " | ", "||"))
}

func (g gen) operator() string {
	arg := pick(g, "GET", "GET POST", "a.b", "union select", `(?i)union\s+select`, `^/etc/(?:passwd|shadow)$`, `a"b'c`, "%{tx.x}",
		"a%{b", "(?=x)y", `(a)\1`, "[", "", " ", "a|b", "$x^", "é.", "1", "Sleep(", `\.\./`, `x\`, "missing", "empty", "words.data")
	name := pick(g, "rx", "rx", "rx", "contains", "containsWord", "streq", "beginsWith", "endsWith", "pm", "pmf", "pmFromFile",
		"within", "within", "detectSQLi", "detectXSS", "eq", "lt", "ipMatch", "rbl", "validateByteRange", "inspectFile", "verifyCC",
		"unconditionalMatch", "whatever")
	if g.one(5) {
		return pick(g, "", "!", " ") + arg
	}
	return pick(g, "", "", "", "", "!", "! ", " ") + "@" + name + pick(g, " ", " ", " ", "  ") + arg
}

func (g gen) actions() string {
	all := []string{"id:" + pick(g, "1", "2", "3", "4", "5", "'6'", "7", "x", "0", "+1", " 8")}
	if g.one(20) {
		all = nil
	}
	for range g.IntN(7) {
		all = append(all, pick(g, "phase:1", "phase:2", "phase:3", "phase:4", "phase:request_headers", "phase:5", "deny", "block",
			"drop", "allow", "pass", "redirect:'http://x'", "severity:CRITICAL", "severity:'ERROR'", "severity:4", "severity:5",
			"msg:'Some, thing'", `msg:'It\'s'`, "msg:''", "msg:\"double\"", "tag:'attack-sqli'", "tag:x", "tag:", "t:none", "t:lowercase",
			"t:urlDecodeUni", "t:urlDecode", "t:removeWhitespace", "t:compressWhitespace", "t:normalizePath", "t:normalisePath",
			"t:normalizePathWin", "t:jsDecode", "t:cssDecode", "t:cmdLine", "t:replaceComments", "t:removeCommentsChar",
			"t:base64Decode", "t:base64DecodeExt", "t:escapeSeqDecode", "t:trim", "t:removeNulls", "t:htmlEntityDecode",
			"t:utf8toUnicode", "t:sha1", "T:lowercase", "status:403", "ver:'x:y'", "", " deny "))
	}
	if g.one(12) {
		all = append(all, "chain")
	}
	return strings.Join(all, pick(g, ",", ",", ", ", ",\\\n    "))
}
