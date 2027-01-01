// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

// Package ldapi detects LDAP injection by reading filter syntax rather than by
// matching payload strings.
//
// # The attack is unbalanced structure
//
// An LDAP search filter is a fully parenthesised prefix expression (RFC 4515):
//
//	(&(uid=alice)(userPassword=hunter2))
//
// The application builds it by substituting user input into a template, so the
// payload's job is to close the parenthesis it was placed inside and open its
// own clauses:
//
//	uid = *)(uid=*))(|(uid=*
//	→  (&(uid=*)(uid=*))(|(uid=*)(userPassword=anything))
//
// The password clause is now in a branch of an OR that is already satisfied,
// and authentication is bypassed. What identifies this is not any keyword — it
// is that the value contains *unbalanced parentheses combined with filter
// operators*. A value that legitimately contains parentheses balances them.
//
// # Why the operator alone is not enough
//
// "(" and "&" and "|" and "*" are ordinary characters. "Smith & Sons (Ltd)" is
// a company name, "(see note)" is prose, "*" is a wildcard search a user typed
// on purpose, and "a|b" is a filter expression in half the query languages in
// existence. Any of them alone is nothing.
//
// So the detector requires *structure*: an unbalanced parenthesis, plus an
// attribute-comparison or logical operator in the position the filter grammar
// would put one. Both together are the shape of an injected clause and neither
// is common in text.
//
// # Attribute names are not enumerated
//
// A list of LDAP attributes — uid, cn, objectClass — would be the same losing
// game as a list of SQL keywords, since the schema is site-specific and an
// attacker can inject against any attribute the application already uses. The
// grammar is what is fixed, so the grammar is what is read.
package ldapi

import (
	"github.com/gsoultan/gwaf/internal/scan"
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/types"
)

// Signal is one piece of structural evidence.
type Signal uint8

// Signals.
const (
	// SignalUnbalancedParen is more closing than opening parentheses, or the
	// reverse, at some point in the value. Legitimate text balances; a payload
	// escaping a filter clause cannot.
	SignalUnbalancedParen Signal = 1 << iota

	// SignalInjectedClause is a parenthesis immediately followed by a filter
	// operator or an attribute comparison — "(|(", ")(uid=", "(&(". This is a
	// new clause being opened, which is what the payload is for.
	SignalInjectedClause

	// SignalAlwaysTrueFilter is a presence filter on a wildcard — "uid=*" or a
	// bare "*)" — which matches every entry. Weak alone: users type "*" as a
	// search wildcard on purpose.
	SignalAlwaysTrueFilter

	// SignalNullByte is an escaped or literal NUL that ends the value, which
	// truncates the filter in some client libraries and drops whatever the
	// application appended.
	SignalNullByte

	// SignalEmbeddedNull is a NUL with more of the value after it, right after
	// a closing parenthesis. Truncation throws away what follows the NUL, so
	// text the sender wrote after it is text they wrote to be discarded: it
	// corroborates a filter break-out ("admin)%00x" still scores, with the
	// unbalanced parenthesis) and does not convict alone. A NUL mid-value with
	// no parenthesis before it scores nothing; see nulSignal.
	SignalEmbeddedNull
)

// String implements fmt.Stringer so a decision can say what it saw.
func (s Signal) String() string {
	var out []byte
	add := func(n string) {
		if len(out) > 0 {
			out = append(out, '+')
		}
		out = append(out, n...)
	}
	if s&SignalUnbalancedParen != 0 {
		add("unbalanced_paren")
	}
	if s&SignalInjectedClause != 0 {
		add("injected_clause")
	}
	if s&SignalAlwaysTrueFilter != 0 {
		add("always_true_filter")
	}
	if s&SignalNullByte != 0 {
		add("null_byte")
	}
	if s&SignalEmbeddedNull != 0 {
		add("embedded_null")
	}
	if len(out) == 0 {
		return "none"
	}
	return string(out)
}

// Threshold is the score at or above which a value is reported.
const Threshold = 5

// weightOf prices each signal by what it means alone.
//
// Nothing fires alone except a NUL byte, and that is deliberate. Parentheses,
// wildcards, and ampersands are all ordinary in text; only their *combination*
// in filter position is evidence.
//
// The weights are chosen so that reaching the threshold requires **an injected
// clause together with unbalanced parentheses**, or a NUL byte. Both halves
// matter, and calibration proved why: ")(" on its own is how a well-formed
// filter separates clauses, so "(&(uid=*)(!(accountStatus=disabled)))" -- a
// directory-sync configuration an administrator saved on purpose -- scored 5
// when the always-true signal could complete the total by itself. A balanced
// filter escapes nothing; only an unbalanced one does.
//
// It also keeps the declared literals exhaustive, since an injected clause is
// always one of the declared pairs. An earlier version priced imbalance and the always-true filter at
// 3 and 2, and the fuzz harness immediately found "*)" — score 5, no literal
// covering it, so the prefilter would have dropped the value and the rule could
// never have fired on it. The weights were wrong, not the harness.
func weightOf(s Signal) int {
	switch s {
	case SignalNullByte:
		return 5
	case SignalInjectedClause, SignalEmbeddedNull:
		// SignalEmbeddedNull is priced below a conviction because the rule's
		// text chain decodes "\0" as C and JavaScript do, to a NUL, and "\0"
		// is everywhere in ordinary values: a Windows folder named "0" or
		// "08" (`D:\photos\08\beach.jpg`), a regex backreference, a printf
		// format. No LDAP client reads "\0" as a NUL -- RFC 4515's escape is
		// "\00" -- and a truncating NUL is the last thing a payload carries.
		// Moving the rule off the shared chain fixed the same cases and cost
		// 12-22% on the benign benchmarks; see .serena/memories/decisions.md.
		return 3
	case SignalUnbalancedParen:
		return 2
	case SignalAlwaysTrueFilter:
		return 1
	default:
		return 0
	}
}

// nulSignal classifies a NUL occupying src[at:j]: SignalNullByte when nothing
// but further NULs and whitespace follow it, SignalEmbeddedNull when the value
// goes on but the NUL closes a clause, and nothing otherwise.
//
// A NUL in the middle of a value truncates the filter only usefully when a
// parenthesis right before it closed the clause the value sat in --
// "admin)%00x" leaves "(&(uid=admin)" and drops the password test. Anywhere
// else the truncated filter is malformed and the directory rejects it. Without
// that requirement every binary upload, which is full of NULs and never has
// balanced parentheses, scored an embedded NUL plus an unbalanced parenthesis
// and was refused as LDAP injection.
//
// runEnd is where the run of NULs and whitespace last looked at stops. Every NUL
// of a run asks about the same run, and reading it once for each costs the
// square of its length.
func nulSignal(src []byte, at, j int, runEnd *int) Signal {
	if j < *runEnd {
		j = *runEnd
	}
	for j < len(src) {
		switch {
		case src[j] == 0, src[j] == ' ', src[j] == '\t', src[j] == '\r', src[j] == '\n':
			j++
		case src[j] == '\\' && j+2 < len(src) && src[j+1] == '0' && src[j+2] == '0':
			j += 3
		default:
			*runEnd = j
			if at > 0 && src[at-1] == ')' {
				return SignalEmbeddedNull
			}
			return 0
		}
	}
	*runEnd = j
	return SignalNullByte
}

// Verdict is the result of analysing one value.
type Verdict struct {
	Signals Signal
	Score   int
	Span    types.Span
}

// Detected reports whether the evidence reached the threshold.
func (v Verdict) Detected() bool { return v.Score >= Threshold }

// Detector analyses values for LDAP injection.
//
// A Detector is immutable and safe for concurrent use.
type Detector struct{}

// New returns a Detector.
func New() *Detector { return &Detector{} }

// Name implements the operator contract.
func (*Detector) Name() string { return "detect_ldapi" }

// maxScan bounds how much of a value is analysed. A filter clause is short, so
// a payload needing more than this does not exist.
const maxScan = 8 << 10

// Analyze scores value and returns the verdict.
func (d *Detector) Analyze(value []byte) Verdict {
	if len(value) == 0 {
		return Verdict{}
	}
	src := value
	if len(src) > maxScan {
		src = src[:maxScan]
	}

	var sigs Signal
	var span types.Span
	found := false

	mark := func(s Signal, off, n int) {
		sigs |= s
		if !found && weightOf(s) > 0 {
			span = types.SpanOf(off, n)
			found = true
		}
	}

	// Parenthesis balance. Tracked as a running depth so that ")(" is seen even
	// when the totals happen to match: "a)(b" is balanced by count and is still
	// a clause boundary the value had no business containing.
	depth := 0
	minDepth := 0
	nulRunEnd := 0
	for i := 0; i < len(src); i++ {
		switch src[i] {
		case '(':
			depth++
			// "(|", "(&", "(!" open a logical clause -- when a filter follows.
			if i+1 < len(src) && isLogicalOp(src[i+1]) && opensFilterList(src, i+1) {
				mark(SignalInjectedClause, i, 2)
			}
		case ')':
			depth--
			if depth < minDepth {
				minDepth = depth
			}
			// ")(" closes the clause the value sits in and opens another --
			// when what it opens is a filter.
			if i+1 < len(src) && src[i+1] == '(' && opensFilter(src, i+2) {
				mark(SignalInjectedClause, i, 2)
			}
			// "*)" is the always-true presence filter, closing early.
			if i > 0 && src[i-1] == '*' {
				mark(SignalAlwaysTrueFilter, i-1, 2)
			}
		case '\x00':
			mark(nulSignal(src, i, i+1, &nulRunEnd), i, 1)
		case '\\':
			// "\00" is the escaped form, which several client libraries decode
			// before building the filter.
			if i+2 < len(src) && src[i+1] == '0' && src[i+2] == '0' {
				mark(nulSignal(src, i, i+3, &nulRunEnd), i, 3)
			}
		case '=':
			// "=*" is a presence filter: true for every entry that has the
			// attribute at all.
			if i+1 < len(src) && src[i+1] == '*' {
				mark(SignalAlwaysTrueFilter, i, 2)
			}
		}
	}
	if depth != 0 || minDepth < 0 {
		mark(SignalUnbalancedParen, 0, len(src))
	}

	total := 0
	for bit := Signal(1); bit != 0; bit <<= 1 {
		if sigs&bit != 0 {
			total += weightOf(bit)
		}
	}
	return Verdict{Signals: sigs, Score: total, Span: span}
}

// A clause boundary only counts when the grammar continues after it.
//
// The pairs ")(", "(&", "(|" and "(!" are two bytes of punctuation, and random
// text produces them: about one generated password in two hundred and fifty
// drawn from every printable character ("h'(|sUG,^LZ.", "6)(*y-0KvhM}") was
// blocked, and so was a share of every encrypted or compressed upload, whose
// printable runs are exactly that kind of text. Nearly every such value is also
// unbalanced, so the second half of the conviction came free.
//
// An injected clause is not two bytes, though. RFC 4515 says what has to come
// next, and a payload that does not supply it is not a filter the directory
// will parse: after "(&" or "(|" comes a filter list, which starts with "(" --
// or ")" for the absolute true and false filters of RFC 4526, "(&)" and "(|)",
// which is the classic "admin)(&)" bypass. After "(!" comes exactly one filter.
// After ")(" comes a new filter: another logical operator, or an attribute
// description and a match type. Whitespace is skipped because some servers
// tolerate it, and a check that a lenient server would ignore is a bypass. A
// value that ends straight after ")(&" or ")(|" counts, because the
// application's template supplies what comes next.

// opensFilterList reports whether the logical operator at i is followed by
// what the grammar requires of it.
func opensFilterList(src []byte, i int) bool {
	op := src[i]
	j := skipSpace(src, i+1)
	if j >= len(src) {
		// The value ends where the application's template resumes, and the
		// template supplies what follows: "*)(&" relies on exactly that. It
		// is only that payload when the operator opens a clause the value
		// itself just started with ")(" -- a bare "q(!" at the end of a run
		// of random bytes is not.
		return i >= 2 && src[i-2] == ')'
	}
	switch src[j] {
	case '(':
		return true
	case ')':
		return op != '!'
	}
	return false
}

// opensFilter reports whether a filter begins at i, the byte after ")(".
func opensFilter(src []byte, i int) bool {
	j := skipSpace(src, i)
	if j >= len(src) {
		// ")(" with nothing after it opens nothing the value supplies.
		return false
	}
	if isLogicalOp(src[j]) {
		return opensFilterList(src, j)
	}
	if src[j] == '(' {
		// "admin*)((|userPassword=*)": malformed by the RFC and still in
		// every published payload list, so it is read as the attempt it is.
		return true
	}
	start := j
	for j < len(src) && isAttrByte(src[j]) {
		j++
	}
	if j == start {
		return false
	}
	j = skipSpace(src, j)
	if j >= len(src) {
		return false
	}
	switch src[j] {
	case '=', ':':
		// Equality, presence, substring, or extensible match ("cn:dn:=x").
		return true
	case '~', '>', '<':
		return j+1 < len(src) && src[j+1] == '='
	}
	return false
}

// isAttrByte reports whether c can appear in an attribute description: a name
// or a dotted OID, with ";option" suffixes.
func isAttrByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || c == '-' || c == '.' || c == ';' || c == '_'
}

func skipSpace(src []byte, i int) int {
	for i < len(src) && (src[i] == ' ' || src[i] == '\t') {
		i++
	}
	return i
}

// isLogicalOp reports whether c is an LDAP filter logical operator.
func isLogicalOp(c byte) bool {
	return c == '&' || c == '|' || c == '!'
}

// ---- operator ---------------------------------------------------------------

// Operator adapts the detector to the rule engine, so it is prefiltered,
// metered, and reported like every other rule.
func Operator() rules.Operator { return &operator{d: New()} }

type operator struct{ d *Detector }

func (o *operator) Name() string { return "detect_ldapi" }

// Eval scores the value, covering all of it rather than its first maxScan bytes.
//
// The windowing is the fix for a padding bypass: the bound was applied by
// truncating, which reasons correctly about how long a payload is and not at all
// about where it sits. The same payload scored nothing when preceded by enough
// ordinary text. See internal/scan.
func (o *operator) Eval(_ *rules.EvalContext, value []byte) (rules.Match, bool) {
	var match rules.Match
	var found bool
	scan.Windows(value, maxScan, func(off int, w []byte) bool {
		v := o.d.Analyze(w)
		if !v.Detected() {
			return true
		}
		// The span is relative to the window; callers want it relative to the
		// value they passed in.
		match = rules.Match{Span: types.SpanOf(off+int(v.Span.Off), int(v.Span.Len))}
		found = true
		return false
	})
	return match, found
}

// Literals are the byte sequences without which no scoring combination can
// reach the threshold.
//
// Reaching 5 needs either a NUL byte or an injected clause, and an injected
// clause is always two adjacent bytes: ")(", "(|", "(&", "(!". Declaring those
// pairs rather than a bare "(" is what keeps the automaton selective — "(" on
// its own appears in a great deal of ordinary text.
// FuzzLiteralsAreExhaustive enforces that this stays true.
func (o *operator) Literals() ([]string, bool) {
	return []string{")(", "(|", "(&", "(!", "\x00", "\\00"}, true
}

// Cost prices one analysis: a single pass with one-byte lookahead.
func (o *operator) Cost() types.Fuel { return types.CostLiteralMatch * 2 }
