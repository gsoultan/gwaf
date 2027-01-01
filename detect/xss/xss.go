// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

// Package xss detects cross-site scripting by reading markup structure rather
// than matching strings.
//
// # Why this is harder than SQL
//
// A SQL parser rejects malformed input; an HTML parser never does. Browsers
// recover from anything, which means a payload does not have to be well formed
// to execute — "<svg/onload=alert(1)" has no closing bracket and works anyway.
// There is correspondingly more room for a detector to be wrong in both
// directions, so the signals here are narrower than the SQL ones and the
// false-positive corpus is larger.
//
// # What is actually dangerous
//
// Not "angle brackets". Not "the word script". Users write "<b>bold</b>" in
// comment fields and "if (a < b)" in bug reports, and a detector that blocks
// those gets switched off.
//
// What is dangerous is a small, enumerable set of structures:
//
//   - a tag that executes on insertion — script, iframe, object, embed, and
//     the handful of others browsers run without interaction;
//   - an event-handler attribute, which is how a harmless tag like img becomes
//     a payload;
//   - a scheme that executes — javascript:, vbscript:, data:text/html;
//   - breaking out of a quoted attribute to add either of the above;
//   - a CSS expression or binding, which older engines execute.
//
// Each is checked in *position*: an "onerror" in prose is a word, while an
// "onerror=" inside a tag is a handler. That distinction is the whole detector.
//
// # Contexts
//
// Injected values usually land inside an attribute, so the payload's first job
// is to escape it. As in detect/sqli, the value is analysed both as-is and as
// if it were interpolated inside a quoted attribute, and the strongest verdict
// wins. gwaf does not know which the origin will produce.
package xss

import (
	"bytes"

	"github.com/gsoultan/gwaf/internal/scan"
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/types"
)

// Signal is one piece of structural evidence.
type Signal uint16

// Signals.
const (
	// SignalExecutingTag is a tag browsers run on insertion: script, iframe,
	// object, embed, and similar. Ordinary user markup does not contain
	// these; ordinary user markup contains b, i, em, a, p.
	SignalExecutingTag Signal = 1 << iota

	// SignalEventHandler is an on*= attribute inside a tag. This is what turns
	// a harmless element into a payload — "<img src=x onerror=alert(1)>" — and
	// it is why detecting dangerous *tags* alone is not enough.
	SignalEventHandler

	// SignalScriptURI is a scheme that executes rather than fetches, occurring
	// anywhere in the value. Weak alone: "the javascript: scheme is blocked" is
	// a sentence someone writes.
	SignalScriptURI

	// SignalSchemeInAttribute is an executing scheme in the value position of a
	// URI attribute — href, src, formaction. That is not a mention of a scheme,
	// it is a link that runs code, and it is unambiguous.
	SignalSchemeInAttribute

	// SignalAttributeBreakout is a quote followed by what looks like a new
	// attribute: the shape of escaping attr="..." to add a handler.
	SignalAttributeBreakout

	// SignalStyleExpression is CSS that executes — expression(), -moz-binding,
	// behavior:url(). Legacy, still present in the wild.
	SignalStyleExpression

	// SignalTagBreakout is closing one element to open another, which escapes
	// raw-text contexts like <textarea> and <title>.
	SignalTagBreakout

	// SignalSinkCall is a JavaScript sink invoked with arguments. Weak on its
	// own — developers discuss eval() — and corroborating alongside anything
	// else.
	SignalSinkCall

	// SignalScriptBreakout is injection into a *script* context rather than into
	// markup: the value opens no tag at all, it closes whatever expression the
	// page already opened and appends a call --  `"-alert(1)-"` inside a JS
	// string, `1);alert(1);/*` inside a call argument. Nothing in the markup
	// scans sees these, because there is no tag to read.
	SignalScriptBreakout

	// SignalCommentBreakout is "-->" escaping an HTML comment.
	SignalCommentBreakout

	// SignalHandlerAssignment is an event-handler name assigned a call, standing
	// on its own rather than inside a tag or after a quote that closed one.
	//
	// Weak by design and never enough alone: "onclick=alert(1)" as a whole
	// parameter value is not an attack until something places it inside a tag,
	// and blocking it outright would block every article that quotes it. It
	// corroborates — with a javascript: scheme in the same value it is the
	// Ostrowski XSS polyglot, whose separators are comments and parentheses
	// rather than spaces, so no breakout or tag scan anchors on it.
	SignalHandlerAssignment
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
	if s&SignalExecutingTag != 0 {
		add("executing_tag")
	}
	if s&SignalEventHandler != 0 {
		add("event_handler")
	}
	if s&SignalScriptURI != 0 {
		add("script_uri")
	}
	if s&SignalSchemeInAttribute != 0 {
		add("scheme_in_attribute")
	}
	if s&SignalAttributeBreakout != 0 {
		add("attribute_breakout")
	}
	if s&SignalStyleExpression != 0 {
		add("style_expression")
	}
	if s&SignalTagBreakout != 0 {
		add("tag_breakout")
	}
	if s&SignalSinkCall != 0 {
		add("sink_call")
	}
	if s&SignalScriptBreakout != 0 {
		add("script_breakout")
	}
	if s&SignalCommentBreakout != 0 {
		add("comment_breakout")
	}
	if s&SignalHandlerAssignment != 0 {
		add("handler_assignment")
	}
	if len(out) == 0 {
		return "none"
	}
	return string(out)
}

// weightOf prices each signal by what it means alone.
//
// Threshold is 5, so anything weighted 5 is sufficient by itself. The weak
// signals are weak deliberately: a lone "-->" or a mention of eval() appears in
// real text, and pricing those to fire alone is how a detector starts blocking
// bug reports about XSS.
func weightOf(s Signal) int {
	switch s {
	case SignalScriptBreakout:
		return 5
	case SignalExecutingTag, SignalEventHandler, SignalStyleExpression,
		SignalSchemeInAttribute:
		return 5
	case SignalScriptURI:
		return 3
	case SignalAttributeBreakout, SignalTagBreakout:
		return 3
	case SignalSinkCall:
		return 2
	case SignalCommentBreakout:
		return 2
	case SignalHandlerAssignment:
		return 2
	default:
		return 0
	}
}

// Threshold is the score at or above which a value is reported.
const Threshold = 5

// executingTags run without any user interaction once inserted.
//
// Deliberately excludes the tags people actually write in comment fields — b,
// i, em, strong, p, a, code, pre, ul, li. An <a> becomes dangerous through its
// href scheme, which SignalScriptURI covers, not through being an <a>.
//
// svg is deliberately absent. An <svg> element is a drawing; it executes only
// through what it carries — a script element, an on* handler, a javascript:
// link, an animate or set that rewrites an attribute — and every one of those
// is a signal here in its own right. Pricing the <svg> tag itself at full
// weight convicted every logo and icon upload made of nothing but shapes,
// which is the false positive gateon's benign corpus had recorded as debt.
// The SVG-borne vectors from the PortSwigger cheat sheet and the
// DOMPurify/mXSS write-ups are pinned in svg_test.go and all still convict.
var executingTags = map[string]bool{
	"script": true, "iframe": true, "object": true, "embed": true,
	"applet": true, "math": true, "base": true,
	"meta": true, "link": true, "style": true, "frame": true,
	"frameset": true, "isindex": true, "portal": true,
	"animate": true, "set": true, "handler": true,
}

// rawTextTags hold unparsed text, so closing one escapes into markup context.
var rawTextTags = map[string]bool{
	"textarea": true, "title": true, "script": true, "style": true,
	"xmp": true, "iframe": true, "noembed": true, "noframes": true,
	"plaintext": true,
}

// sinks are JavaScript functions that turn a string into code.
var sinks = map[string]bool{
	"eval": true, "settimeout": true, "setinterval": true,
	"function": true, "atob": true, "unescape": true,
	"execscript": true, "createcontextualfragment": true,
}

// sinkLeads is the set of bytes that can begin a sink name, in both cases.
//
// Derived from sinks rather than written beside it: a hand-maintained copy of a
// table is a table that goes stale, and going stale here means a sink that is
// silently never looked up. TestSinkLeadsCoverEverySink asserts the derivation
// still holds, so adding "prompt" to sinks cannot quietly disable it.
var sinkLeads = func() (t [256]bool) {
	for s := range sinks {
		if s == "" {
			continue
		}
		c := s[0]
		t[c] = true
		if c >= 'a' && c <= 'z' {
			t[c-'a'+'A'] = true
		}
	}
	return t
}()

// isSinkLead reports whether c can begin a sink name.
func isSinkLead(c byte) bool { return sinkLeads[c] }

// executingSchemes execute rather than fetch.
var executingSchemes = []string{
	"javascript:", "vbscript:", "livescript:", "mocha:",
	"data:text/html", "data:application/javascript", "data:text/javascript",
}

// Verdict is the result of analysing one value.
type Verdict struct {
	Signals Signal
	Score   int
	Span    types.Span
}

// Detected reports whether the evidence reached the threshold.
func (v Verdict) Detected() bool { return v.Score >= Threshold }

// Detector analyses values for cross-site scripting.
//
// A Detector is immutable and safe for concurrent use.
type Detector struct{}

// New returns a Detector.
func New() *Detector { return &Detector{} }

// Name implements the operator contract.
func (*Detector) Name() string { return "detect_xss" }

// maxScan bounds how much of a value is analysed.
//
// Every signal is local — a tag and its attributes, a scheme, a quote and what
// follows it — so a payload that needs more than this to express itself does
// not exist. The bound keeps a large body from driving unbounded work.
const maxScan = 64 << 10

// Analyze scores value and returns the verdict.
func (d *Detector) Analyze(value []byte) Verdict {
	if len(value) == 0 {
		return Verdict{}
	}
	src := value
	if len(src) > maxScan {
		src = src[:maxScan]
	}

	sigs := scanMarkup(src)

	// Attribute breakout: the value closes a quoted attribute and starts what
	// looks like a new one. Checked separately because it is about the boundary
	// with markup the value did not contain, so there is no tag to anchor to.
	sigs |= scanBreakout(src)
	sigs |= scanHandlerAssignment(src)
	sigs |= scanScriptBreakout(src)

	total := 0
	for bit := Signal(1); bit != 0; bit <<= 1 {
		if sigs&bit != 0 {
			total += weightOf(bit)
		}
	}
	return Verdict{Signals: sigs, Score: total, Span: types.SpanOf(0, len(value))}
}

// scanMarkup walks the value looking for tag, scheme, and sink structure.
func scanMarkup(src []byte) Signal {
	var sigs Signal
	var tags tagWalker

	for i := 0; i < len(src); i++ {
		switch src[i] {
		case '<':
			// A '<' is only a tag if a name follows immediately. "if (a < b)"
			// has a space and is arithmetic; "</textarea>" and "<svg/onload"
			// are markup. This single check is what keeps prose out.
			j := i + 1
			closing := false
			if j < len(src) && src[j] == '/' {
				closing = true
				j++
			}
			if j >= len(src) || !isAlpha(src[j]) {
				continue
			}

			nameStart := j
			for j < len(src) && isNameByte(src[j]) {
				j++
			}
			name := lowerWord(src[nameStart:j])

			if closing {
				// Closing a raw-text element escapes into markup context, but
				// only if something follows it to exploit that.
				if rawTextTags[name] && hasMarkupAfter(src, j) {
					sigs |= SignalTagBreakout
				}
				continue
			}

			// A tag name alone is not a tag. To be markup the element must be
			// either *completed* by a '>' or *elaborated* by attributes; text
			// that merely names a tag is neither.
			//
			// This distinction was found by calibration, not by reasoning: the
			// benign corpus contains gateon's own SecLang WAF rules, whose
			// regexes legitimately contain "<script" inside a quoted string
			// with no '>' anywhere after it. A firewall that blocks an operator
			// from saving a rule mentioning <script is the classic failure
			// where the WAF blocks the security team.
			//
			// The narrow cost is an executing tag left unclosed and carrying no
			// name=value attribute, relying on surrounding markup to complete
			// it. Such a payload still needs an attribute or a handler to do
			// anything, and both are detected independently.
			tags.open(src, j, executingTags[name])
			i = j - 1

		case 'j', 'J', 'v', 'V', 'l', 'L', 'm', 'M', 'd', 'D':
			// Lead bytes of the executing schemes, checked here so the common
			// case is one comparison rather than a substring search per scheme.
			if matchesScheme(src, i) {
				sigs |= SignalScriptURI
			}

		case 'e', 'E':
			// expression( in a style context.
			if hasFoldedPrefix(src[i:], "expression") && callFollows(src, i+len("expression")) {
				sigs |= SignalStyleExpression
			}

		case '-':
			if hasFoldedPrefix(src[i:], "-moz-binding") {
				sigs |= SignalStyleExpression
			}
			// "-->" escapes an HTML comment.
			if i+2 < len(src) && src[i+1] == '-' && src[i+2] == '>' {
				sigs |= SignalCommentBreakout
			}

		case 'b', 'B':
			if hasFoldedPrefix(src[i:], "behavior:") {
				sigs |= SignalStyleExpression
			}
		}

		// Sink calls anywhere: eval(...), setTimeout(...), atob(...).
		//
		// The lead-byte gate is a performance guard, not a semantic one. Without
		// it this ran for every word in the input: walk the word, fold it into a
		// buffer, hash it, and probe a map. On a 1 MiB JSON body that is every
		// "id", "sku", "qty" and "note" in the document, and it showed up as
		// mapaccess1_faststr plus aeshashbody at 13% of a profile whose input
		// contained no markup at all.
		//
		// Every sink begins with one of a/c/e/f/s/u, so a byte outside that set
		// cannot start one and the fold and the hash are both wasted. The gate
		// is derived from the sinks table rather than written next to it, so a
		// sink added later cannot fall through it — the test asserts that.
		if isSinkLead(src[i]) && (i == 0 || !isNameByte(src[i-1])) {
			j := i
			for j < len(src) && isNameByte(src[j]) {
				j++
			}
			// callFollows before the map probe: a sink is only a sink when it is
			// called, and the check is a handful of bytes against a fold, a hash
			// and a probe. Text with no "(" in it never reaches the map.
			if callFollows(src, j) && sinks[lowerWord(src[i:j])] {
				sigs |= SignalSinkCall
			}
		}
	}
	return sigs | tags.finish(src)
}

// tagWalker walks the attributes of every tag in a value, from just after the
// tag's name to the closing bracket.
//
// Position is what matters. "onerror" as a word in prose is nothing; "onerror="
// between a tag name and its '>' is a handler the browser will run.
//
// A tag with no '>' runs to the end of the value, and the next '<' opens another
// inside it, so walking each tag on its own reads "<a<a<a" once per tag: 64 KB
// of it held a core for seconds. Two walks that reach the same byte between
// attributes go on identically from there, so they are joined. Walks that have
// not met are inside an attribute value, and a value ends at the next single
// quote, double quote or blank, so only a handful can be apart at once.
type tagWalker struct {
	walks   [maxTagWalks]tagWalk
	n       int
	sigs    Signal
	single  nextByte
	double  nextByte
	bareEnd int
	// bareFrom is the lowest offset whose unquoted value is known to end at
	// bareEnd.
	bareFrom int
	// lastExpression is one past the last "expression", once looked for.
	lastExpression int
	searched       bool
}

// maxTagWalks is above what can be apart at once. Should that reasoning be
// wrong, the walk that does not fit is run to its end on its own, which is
// slower and finds the same.
const maxTagWalks = 8

type tagWalk struct {
	at int
	// executing means a tag that executes was opened and has not yet proved to
	// be markup, by being completed with '>' or by carrying an attribute. A bare
	// name followed by a quote, with no '>' after it, is text about a tag.
	executing bool
}

// open starts a walk at i, just after a tag's name.
func (w *tagWalker) open(src []byte, i int, executing bool) {
	w.advance(src, i)
	for k := range w.n {
		if w.walks[k].at == i {
			w.walks[k].executing = w.walks[k].executing || executing
			return
		}
	}
	t := tagWalk{at: i, executing: executing}
	if w.n == len(w.walks) {
		for w.step(src, &t) {
		}
		return
	}
	w.walks[w.n] = t
	w.n++
}

// finish runs every walk to its end.
func (w *tagWalker) finish(src []byte) Signal {
	w.advance(src, len(src)+1)
	return w.sigs
}

// advance brings every walk to its first stop at or after i, and joins those
// that stop at the same place.
func (w *tagWalker) advance(src []byte, i int) {
	kept := 0
next:
	for k := range w.n {
		t := w.walks[k]
		for t.at < i {
			if !w.step(src, &t) {
				continue next
			}
		}
		for m := range kept {
			if w.walks[m].at == t.at {
				w.walks[m].executing = w.walks[m].executing || t.executing
				continue next
			}
		}
		w.walks[kept] = t
		kept++
	}
	w.n = kept
}

// step reads one attribute, or one byte between attributes, and reports whether
// the tag goes on.
func (w *tagWalker) step(src []byte, t *tagWalk) bool {
	i := t.at
	if i >= len(src) {
		return false
	}
	if src[i] == '>' {
		if t.executing {
			w.sigs |= SignalExecutingTag
		}
		return false
	}
	// Attribute names may be separated by whitespace or, in browsers, by '/',
	// which is why "<svg/onload=alert(1)" works.
	if !isAlpha(src[i]) {
		t.at = i + 1
		return true
	}

	nameStart := i
	for i < len(src) && isNameByte(src[i]) {
		i++
	}
	attr := lowerWord(src[nameStart:i])
	for i < len(src) && isSpace(src[i]) {
		i++
	}
	t.at = i
	if i >= len(src) || src[i] != '=' {
		return true
	}

	// A real attribute is name=value. A bare word is not: the text following an
	// unclosed tag name is full of words, and counting those as attributes is
	// what let a SecLang directive ("...msg:'possible xss'...") read as markup.
	if t.executing {
		w.sigs |= SignalExecutingTag
		t.executing = false
	}
	i++
	for i < len(src) && isSpace(src[i]) {
		i++
	}

	// An event handler with a value is executable code.
	if isEventHandler(attr) {
		w.sigs |= SignalEventHandler
	}
	if isURIAttr(attr) && matchesScheme(src, i) {
		w.sigs |= SignalSchemeInAttribute
	}
	if attr == "style" && i < w.expressionEnd(src) {
		w.sigs |= SignalStyleExpression
	}

	// Step over the value so its contents are not read as attributes.
	t.at = w.valueEnd(src, i)
	return true
}

// valueEnd returns the offset just past the attribute value at i.
func (w *tagWalker) valueEnd(src []byte, i int) int {
	if i >= len(src) {
		return i
	}
	switch src[i] {
	case '"':
		return min(w.double.find(src, i+1, '"')+1, len(src))
	case '\'':
		return min(w.single.find(src, i+1, '\'')+1, len(src))
	}
	if i < w.bareFrom || i > w.bareEnd {
		end := i
		for end < len(src) && !isSpace(src[end]) && src[end] != '>' {
			end++
			if end == w.bareFrom {
				end = w.bareEnd
				break
			}
		}
		w.bareFrom, w.bareEnd = i, end
	}
	return w.bareEnd
}

// expressionEnd returns one past the offset of the last "expression", or 0.
func (w *tagWalker) expressionEnd(src []byte) int {
	if !w.searched {
		w.searched = true
		for i := len(src) - len("expression"); i >= 0; i-- {
			if hasFoldedPrefix(src[i:], "expression") {
				w.lastExpression = i + 1
				break
			}
		}
	}
	return w.lastExpression
}

// nextByte remembers where the next of some byte is, so that asking again from
// further along does not read the same stretch again. Input made of openings
// that are never closed otherwise costs the square of its length.
type nextByte struct{ from, at int }

// find returns the offset of the first c at or after i, or len(src).
func (n *nextByte) find(src []byte, i int, c byte) int {
	if i >= len(src) {
		return len(src)
	}
	if i < n.from {
		if k := bytes.IndexByte(src[i:n.from], c); k >= 0 {
			return i + k
		}
		n.from = i
		return n.at
	}
	if i > n.at || n.at == 0 {
		n.from, n.at = i, len(src)
		if k := bytes.IndexByte(src[i:], c); k >= 0 {
			n.at = i + k
		}
	}
	return n.at
}

// scanHandlerAssignment finds an event-handler name assigned a function call,
// anywhere in the value.
//
// It exists for payloads that carry a handler without giving the tag or breakout
// scanners anything to anchor on. The Ostrowski XSS polyglot is the case: it
// separates its tokens with comments and parentheses rather than whitespace, so
// "oNcliCk=alert()" sits in the middle of "/* */(...)" and neither scan reaches
// it. On its own that is a weak reading and stays below the threshold; with the
// javascript: scheme the same value carries, it is the polyglot.
//
// Two conditions keep ordinary JavaScript out. The name must not be a property
// access — "el.onclick = fn" is code someone is discussing, and the leading dot
// says so. And the value must start a call, so "onclick=null" and "the onclick
// handler" contribute nothing.
func scanHandlerAssignment(src []byte) Signal {
	for i := 0; i < len(src); i++ {
		if !isAlpha(src[i]) {
			continue
		}
		// Must start a token: a preceding dot makes it a property access, and a
		// preceding name byte makes it the tail of a longer word.
		if i > 0 && (src[i-1] == '.' || isNameByte(src[i-1])) {
			for i < len(src) && isNameByte(src[i]) {
				i++
			}
			continue
		}

		start := i
		for i < len(src) && isNameByte(src[i]) {
			i++
		}
		if !isEventHandler(lowerWord(src[start:i])) {
			i--
			continue
		}

		j := i
		for j < len(src) && isSpace(src[j]) {
			j++
		}
		if j >= len(src) || src[j] != '=' {
			i--
			continue
		}
		j++
		for j < len(src) && isSpace(src[j]) {
			j++
		}
		// The assigned value has to start a call: a name followed by '('.
		nameStart := j
		for j < len(src) && isNameByte(src[j]) {
			j++
		}
		if j > nameStart && j < len(src) && src[j] == '(' {
			return SignalHandlerAssignment
		}
		i--
	}
	return 0
}

// scanBreakout looks for a quote that closes an attribute followed by what
// looks like a new attribute, which is the shape of escaping attr="...".
func scanBreakout(src []byte) Signal {
	// An unquoted value runs to the next blank, over any quotes in it, and each
	// of those quotes is then tried as a breakout of its own. They all arrive at
	// that same blank, so where it is, and that the walk going on from there
	// found nothing, are remembered instead of worked out once per quote.
	blankFrom, blank := 0, -1
	deadEnd, deadSteps := -1, 0

	for i := 0; i < len(src); i++ {
		if src[i] != '"' && src[i] != '\'' {
			continue
		}
		// Skip whatever separates the closing quote from the next attribute
		// name. Whitespace and '/' are the obvious ones; '*' is accepted once a
		// '/' has been seen, because "/**/" between attributes separates them
		// exactly as a space does -- a browser inside a tag reads the first '/'
		// as a separator, "**" as an attribute name and the second '/' as
		// another separator. That is why the Ostrowski XSS polyglot is written
		// with comments instead of spaces, and it walked through here until the
		// polyglot phase found it. A bare "*onclick" is one attribute name to a
		// browser and executes nothing, so the '/' is required first.
		j := i + 1
		spaced, slashed := false, false
		for j < len(src) && (isSpace(src[j]) || src[j] == '/' || (src[j] == '*' && slashed)) {
			if src[j] == '/' {
				slashed = true
			}
			j++
			spaced = true
		}
		// A quote must be followed by separation and then a name, or it is just
		// a quotation mark in text.
		//
		// The separator is not actually required by a browser: `class="a"style=b`
		// is a parse error that every engine recovers from by starting a new
		// attribute, and payloads use that to drop the space. Allowing it
		// unconditionally would read `set "FOO=bar"` in prose as a tag, so the
		// unseparated form is accepted only when the name that follows is one
		// HTML actually defines -- a closed set no sentence wanders into.
		if j >= len(src) || !isAlpha(src[j]) {
			continue
		}
		if !spaced && !startsKnownAttr(src, j) {
			continue
		}

		// Walk the attributes that follow the closing quote, the way a browser
		// parses an attribute list. Inspecting only the first would miss every
		// payload that pads the handler behind something harmless --
		// `" autofocus onfocus=alert(1)` behind a valueless boolean attribute,
		// `" style=position:fixed onmouseover=alert(1)` behind a value-bearing
		// one. Both shapes are real WordPress plugin CVEs, and to the browser
		// that will run them the padding is not there at all.
		//
		// Two things keep this from reading prose as a tag. A word that is
		// neither a known boolean attribute nor followed by '=' ends the walk
		// immediately, which is what ordinary text looks like after a quote. And
		// an unquoted value ends at whitespace exactly as HTML says it does, so
		// the walk cannot slide across a sentence. The step count is bounded
		// because everything on this path takes attacker input.
		landed := false
		for steps := 0; steps < maxBreakoutAttrs; steps++ {
			nameStart := j
			for j < len(src) && isNameByte(src[j]) {
				j++
			}
			attr := lowerWord(src[nameStart:j])
			// Skip the separators after the name; the next thing is either '='
			// (a value-bearing attribute) or the start of the next attribute.
			k := j
			for k < len(src) && (isSpace(src[k]) || src[k] == '/') {
				k++
			}
			if k < len(src) && src[k] == '=' {
				switch {
				case isEventHandler(attr):
					// Escaping a quoted attribute to add a handler is not merely a
					// breakout, it *is* handler injection: the browser will run it
					// exactly as if the tag had been written that way.
					return SignalAttributeBreakout | SignalEventHandler
				case isURIAttr(attr) && matchesScheme(src, k+1):
					return SignalAttributeBreakout | SignalSchemeInAttribute
				case isURIAttr(attr):
					return SignalAttributeBreakout
				}
				// A value-bearing attribute that is neither a handler nor a URI
				// attr is padding -- `style=...` is the common one. Skip its
				// value the way HTML delimits one and keep walking: a quoted
				// value ends at its matching quote, an unquoted value ends at
				// whitespace.
				j = k + 1
				if j < len(src) && (src[j] == '"' || src[j] == '\'') {
					q := src[j]
					j++
					for j < len(src) && src[j] != q {
						j++
					}
					if j >= len(src) {
						break
					}
					j++ // past the closing quote
				} else if landed {
					for j < len(src) && !isSpace(src[j]) {
						j++
					}
				} else {
					landed = true
					if j < blankFrom || j > blank {
						blankFrom, blank = j, j
						for blank < len(src) && !isSpace(src[blank]) {
							blank++
						}
					}
					j = blank
					if j == deadEnd && steps >= deadSteps {
						break
					}
					deadEnd, deadSteps = j, steps
				}
				if !skipAttrSep(src, &j) {
					break
				}
				continue
			}
			if !isBooleanAttr(attr) {
				break
			}
			// Valueless boolean attribute (autofocus, hidden, ...): a browser
			// reads it as padding and moves to the next attribute, so we do too.
			// k already sits on the next attribute name; anything that is not one
			// -- a '>' closing the tag, punctuation, end of input -- ends the walk.
			if k >= len(src) || !isAlpha(src[k]) {
				break
			}
			j = k
		}
	}
	return 0
}

// startsKnownAttr reports whether the name at src[i:] is an HTML attribute
// name followed by '='. It gates the unseparated `..."style=...` breakout form,
// where there is no whitespace to distinguish a tag from a quoted string.
func startsKnownAttr(src []byte, i int) bool {
	j := i
	for j < len(src) && isNameByte(src[j]) {
		j++
	}
	if j >= len(src) || src[j] != '=' {
		return false
	}
	attr := lowerWord(src[i:j])
	if isEventHandler(attr) || isURIAttr(attr) || isBooleanAttr(attr) {
		return true
	}
	switch attr {
	case "style", "class", "id", "type", "name", "value", "title", "alt", "width", "height":
		return true
	}
	return false
}

// maxBreakoutAttrs bounds how many attributes scanBreakout walks after a
// quote-break. A real tag's attribute list is short; the bound is here because
// this loop reads attacker-controlled bytes and everything on that path gets a
// ceiling (CLAUDE.md invariant 2).
const maxBreakoutAttrs = 16

// skipAttrSep advances *i past the whitespace separating two attributes and
// reports whether an attribute name follows. Separators are required: without
// one, `x="a"onclick=` is a single attribute name to the tokenizer.
func skipAttrSep(src []byte, i *int) bool {
	j := *i
	spaced := false
	for j < len(src) && (isSpace(src[j]) || src[j] == '/') {
		j++
		spaced = true
	}
	if !spaced || j >= len(src) || !isAlpha(src[j]) {
		return false
	}
	*i = j
	return true
}

// isBooleanAttr reports whether attr is one of HTML's valueless boolean
// attributes. Unlike event handlers -- an open shape that browsers keep
// extending, so isEventHandler matches structurally -- the boolean attributes
// are a closed, slow-moving set, and enumerating them keeps scanBreakout from
// walking past arbitrary prose words to reach a distant handler. autofocus is
// the load-bearing entry: it auto-fires onfocus/onblur with no interaction.
func isBooleanAttr(attr string) bool {
	switch attr {
	case "autofocus", "autoplay", "checked", "controls", "default", "defer",
		"disabled", "formnovalidate", "hidden", "ismap", "loop", "multiple",
		"muted", "nomodule", "novalidate", "open", "playsinline", "readonly",
		"required", "reversed", "selected":
		return true
	}
	return false
}

// isEventHandler reports whether an attribute name is an event handler.
//
// The "on" prefix plus at least two more letters. Checking the shape rather
// than enumerating handlers matters: browsers keep adding them, and a list
// would be permanently one event behind.
func isEventHandler(attr string) bool {
	if len(attr) < 4 || attr[0] != 'o' || attr[1] != 'n' {
		return false
	}
	for i := 2; i < len(attr); i++ {
		if attr[i] < 'a' || attr[i] > 'z' {
			return false
		}
	}
	return true
}

// isURIAttr reports whether an attribute takes a URI, so its scheme matters.
func isURIAttr(attr string) bool {
	switch attr {
	case "href", "src", "action", "formaction", "data", "poster",
		"background", "codebase", "cite", "longdesc", "usemap", "xlink:href":
		return true
	}
	return false
}

// matchesScheme reports whether an executing scheme starts at i, tolerating the
// whitespace and control bytes browsers strip before parsing one.
func matchesScheme(src []byte, i int) bool {
	// A quote may precede the scheme when it opens an attribute value.
	if i < len(src) && (src[i] == '"' || src[i] == '\'') {
		i++
	}

	// Try only the schemes that can start with the byte actually present.
	//
	// A control byte, a NUL or a '&' says nothing about what follows, because
	// the folded matcher skips the first two and decodes the third — so those
	// fall through and try everything, which is both correct and rare.
	//
	// Every other byte has to fold-match the scheme's first character, so the
	// six schemes that cannot start with it are six walks of a matcher that
	// skips controls and decodes character references as it goes. This ran for
	// every 'j', 'v', 'l', 'm' and 'd' in the input; "standard delivery" pays it
	// four times and matches nothing.
	if i < len(src) {
		if c := src[i]; c >= 0x21 && c != '&' {
			lc := c | 0x20 // ASCII fold; scheme leads are all letters
			for _, s := range executingSchemes {
				if s[0] == lc && matchesSchemeFolded(src, i, s) {
					return true
				}
			}
			return false
		}
	}

	for _, s := range executingSchemes {
		if matchesSchemeFolded(src, i, s) {
			return true
		}
	}
	return false
}

// matchesSchemeFolded compares case-insensitively while skipping the bytes
// browsers ignore inside a scheme — whitespace, NUL, and other controls. This
// is why "java\tscript:" and "java\x00script:" execute.
func matchesSchemeFolded(src []byte, i int, want string) bool {
	w := 0
	for i < len(src) && w < len(want) {
		c := src[i]
		// A raw control or whitespace byte is ignored by the URL parser, so
		// "java\tscript:" reaches the interpreter and has to match here.
		if c < 0x21 && c != 0 {
			i++
			continue
		}
		if c == 0 {
			i++
			continue
		}
		// An HTML character reference is decoded by the browser before it parses
		// the scheme, so "java&Tab;script:" and "javascript&colon;alert(1)" both
		// execute. Decode it and treat the result the same as a raw byte: a
		// control/space code point is skipped, and any other is folded and
		// matched. Without this the entity broke the scan and the payload passed.
		if c == '&' {
			if r, next, ok := decodeCharRef(src, i); ok {
				if r < 0x21 {
					i = next
					continue
				}
				if r < 0x80 && fold(byte(r)) == want[w] {
					i = next
					w++
					continue
				}
				return false
			}
			return false
		}
		if fold(c) != want[w] {
			return false
		}
		i++
		w++
	}
	return w == len(want)
}

// decodeCharRef decodes the HTML character reference at src[i], which must be
// '&'. It returns the code point, the index just past the reference, and whether
// one was found. A literal ampersand that is not a reference reports ok=false,
// so it is treated as an ordinary byte.
//
// Numeric references (&#58; and &#x3a;) are decoded in full. Named references
// are limited to the handful that obfuscate a scheme -- tab, newline, colon,
// slash -- because a full HTML entity table does not belong on this path and
// those are the ones an attacker reaches for. The trailing semicolon is optional
// because browsers accept it missing.
func decodeCharRef(src []byte, i int) (rune, int, bool) {
	j := i + 1 // past '&'
	if j < len(src) && src[j] == '#' {
		j++
		hex := false
		if j < len(src) && (src[j] == 'x' || src[j] == 'X') {
			hex = true
			j++
		}
		start := j
		var v rune
		for j < len(src) {
			c := src[j]
			var d rune
			switch {
			case c >= '0' && c <= '9':
				d = rune(c - '0')
			case hex && c >= 'a' && c <= 'f':
				d = rune(c-'a') + 10
			case hex && c >= 'A' && c <= 'F':
				d = rune(c-'A') + 10
			default:
				c = 0 // sentinel: stop
			}
			if c == 0 {
				break
			}
			base := rune(10)
			if hex {
				base = 16
			}
			v = v*base + d
			if v > 0x10FFFF {
				return 0, 0, false
			}
			j++
		}
		if j == start {
			return 0, 0, false
		}
		if j < len(src) && src[j] == ';' {
			j++
		}
		return v, j, true
	}
	for _, ref := range schemeNamedRefs {
		if hasFoldedPrefixAt(src, j, ref.name) {
			k := j + len(ref.name)
			if k < len(src) && src[k] == ';' {
				k++
			}
			return ref.cp, k, true
		}
	}
	return 0, 0, false
}

// schemeNamedRefs are the named character references that obfuscate a scheme.
var schemeNamedRefs = []struct {
	name string
	cp   rune
}{
	{"newline", '\n'}, // longest first, so "newline" is tried before "new"
	{"tab", '\t'},
	{"colon", ':'},
	{"sol", '/'},
}

// hasFoldedPrefixAt reports whether src[i:] begins with want, case-insensitively.
func hasFoldedPrefixAt(src []byte, i int, want string) bool {
	if i+len(want) > len(src) {
		return false
	}
	for k := 0; k < len(want); k++ {
		if fold(src[i+k]) != want[k] {
			return false
		}
	}
	return true
}

// hasMarkupAfter reports whether a tag opens after position i, which is what
// makes closing a raw-text element useful to an attacker.
func hasMarkupAfter(src []byte, i int) bool {
	for ; i < len(src); i++ {
		if src[i] == '<' && i+1 < len(src) && (isAlpha(src[i+1]) || src[i+1] == '/') {
			return true
		}
	}
	return false
}

// callFollows reports whether a '(' follows at i, past whitespace.
func callFollows(src []byte, i int) bool {
	for i < len(src) && isSpace(src[i]) {
		i++
	}
	return i < len(src) && src[i] == '('
}

func hasFoldedPrefix(src []byte, want string) bool {
	if len(src) < len(want) {
		return false
	}
	for i := 0; i < len(want); i++ {
		if fold(src[i]) != want[i] {
			return false
		}
	}
	return true
}

func fold(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func isAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isNameByte(c byte) bool {
	return isAlpha(c) || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == ':'
}

func isSpace(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '\v', '\f':
		return true
	}
	return false
}

const maxWordLen = 32

// lowerWord returns an ASCII-lowercased copy of a short name. Longer names
// cannot be a tag, attribute, or sink, so they fold to the empty string.
func lowerWord(w []byte) string {
	if len(w) > maxWordLen {
		return ""
	}
	var buf [maxWordLen]byte
	for i := range w {
		buf[i] = fold(w[i])
	}
	return string(buf[:len(w)])
}

// Operator adapts the detector to the rule engine, so it is prefiltered,
// metered, and reported like every other rule.
func Operator() rules.Operator { return &operator{d: New(), threshold: Threshold} }

// OperatorAt returns an operator that reports at a caller-chosen score.
//
// This is how a rule earns a confidence tier below High out of the *same*
// evidence, rather than by writing a second, sloppier detector. Lower is more
// sensitive and less certain; a ruleset that lowers it is opting into false
// positives it has decided it can absorb, and that decision belongs to whoever
// runs the traffic.
func OperatorAt(threshold int) rules.Operator {
	return &operator{d: New(), threshold: threshold}
}

type operator struct {
	d         *Detector
	threshold int
}

func (o *operator) Name() string { return "detect_xss" }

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
		if v.Score < o.threshold {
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

// Literals are the byte sequences without which no signal can fire.
//
// Derived from the signals rather than guessed: a tag needs '<', a handler
// needs "on" adjacent to '=', a scheme needs its own name, a breakout needs a
// quote, a CSS execution needs its keyword. The prefilter relies on this being
// exhaustive, and TestOperatorLiteralsCoverEveryAttack checks that it is.
func (o *operator) Literals() ([]string, bool) {
	return []string{
		"<",
		"javascript:", "vbscript:", "livescript:", "mocha:", "data:",
		"expression", "-moz-binding", "behavior:",
		"eval", "settimeout", "setinterval", "atob", "unescape", "function",
		"\"", "'",
		"-->",
		"(",
	}, true
}

// Cost prices one analysis: a single pass with local lookahead.
func (o *operator) Cost() types.Fuel { return types.CostLiteralMatch * 4 }

// scanScriptBreakout finds injection into a JavaScript context.
//
// The markup scans are blind here by construction: the payload opens no tag, so
// there is nothing for them to read. What it does instead is *resume* the page's
// own script -- close the string or the call the page opened, run something, and
// then keep the remainder parseable.
//
// That last part is the discriminator, and it is why this does not fire on code
// samples. `foo(); bar()` in a snippet closes and calls too. What a snippet
// never does is swallow the rest of the line with a comment or re-open the
// string it closed, because it is not trying to survive being pasted into the
// middle of somebody else's expression.
func scanScriptBreakout(src []byte) Signal {
	// Every byte of a run of closing brackets starts the same run over again, so
	// where the run ends, and what follows it, are worked out once per run.
	runEnd, lastSep := 0, -1
	tail := breakoutTail{lastComment: -1}

	for i := 0; i < len(src); i++ {
		// The breakout: whatever ends what the page opened. A quote closes a
		// string, a paren closes a call, a brace closes a block -- and a bare
		// ';' closes a statement, which is what a payload landing in a numeric
		// context has to do because there is no quote around it.
		c := src[i]
		if c != '"' && c != '\'' && c != ')' && c != '}' && c != ';' {
			continue
		}
		j := i + 1
		if c == ';' {
			// The terminator is itself the separator, so do not require another.
			// It must follow something, or a leading ';' in prose qualifies.
			if i == 0 {
				continue
			}
			for j < len(src) && isSpace(src[j]) {
				j++
			}
			if j < len(src) && isAlpha(src[j]) {
				if k := tail.callAt(src, j); k > 0 && tail.balanced(src, k, 0) {
					return SignalScriptBreakout
				}
			}
			continue
		}
		// A separator that keeps the expression well-formed: an operator for a
		// string context ("-alert(1)-"), a terminator for a statement context
		// (1);alert(1)).
		// Separators are what a payload writes between closing the page's
		// construct and starting its own: an operator to rejoin a string, or a
		// terminator and closing brackets to finish a statement and a block.
		if j > runEnd {
			runEnd = j
			for runEnd < len(src) && isBreakoutSeparator(src[runEnd]) {
				if !isSpace(src[runEnd]) {
					lastSep = runEnd
				}
				runEnd++
			}
		}
		sep := lastSep >= j
		j = runEnd
		if !sep || j >= len(src) || !isAlpha(src[j]) {
			continue
		}
		// The call: an identifier, possibly dotted, followed by '('.
		k := tail.callAt(src, j)
		if k < 0 {
			continue
		}
		// The tail that proves intent: a comment swallowing the remainder, or a
		// quote re-balancing the string that was closed.
		if tail.balanced(src, k, c) {
			return SignalScriptBreakout
		}
	}
	return 0
}

func isBreakoutSeparator(c byte) bool {
	switch c {
	case '-', '+', ';', ',', '|', '&', ')', '}':
		return true
	}
	return isSpace(c)
}

// breakoutTail answers what follows an injected call, remembering enough that a
// value full of calls is still read only once.
type breakoutTail struct {
	// callStart and callEnd are the last call looked at.
	callStart, callEnd int
	// lastComment is the offset of the last comment opener, or -1, once looked
	// for.
	lastComment    int
	searched       bool
	comment        int
	single, double nextByte
}

// callAt returns the index of the '(' opening a call whose identifier starts at
// j, or -1 when what follows is not a call.
func (t *breakoutTail) callAt(src []byte, j int) int {
	if t.callStart == j && j > 0 {
		return t.callEnd
	}
	k := j
	for k < len(src) && (isNameByte(src[k]) || src[k] == '.') {
		k++
	}
	if k == j || k >= len(src) || src[k] != '(' {
		k = -1
	}
	t.callStart, t.callEnd = j, k
	return k
}

// balanced reports whether what follows the injected call at i keeps the
// surrounding script parseable: a comment swallowing the rest, or a re-opened
// quote matching the one the payload closed.
func (t *breakoutTail) balanced(src []byte, i int, opened byte) bool {
	if !t.searched {
		t.searched = true
		for k := len(src) - 2; k >= 0; k-- {
			if opensComment(src, k) {
				t.lastComment = k
				break
			}
		}
	}
	comment := i <= t.lastComment
	if opened != '"' && opened != '\'' {
		return comment
	}

	quote := len(src)
	if opened == '"' {
		quote = t.double.find(src, i, opened)
	} else {
		quote = t.single.find(src, i, opened)
	}
	if comment {
		// The next comment, not merely some comment: a quote before it decides.
		for t.comment < i || !opensComment(src, t.comment) {
			t.comment = max(t.comment+1, i)
		}
		if t.comment < quote {
			return true
		}
	}
	if quote >= len(src) {
		return false
	}
	// Re-balancing only counts when the payload put the string back the way it
	// found it: an operator rejoins an expression (`"-alert(1)-"`), and an
	// assignment or an opening bracket starts a fresh one (`; s='`, `x=("`,
	// `function test(){"`). A quote that simply appears later is somebody
	// quoting twice in a sentence.
	switch src[quote-1] {
	case '-', '+', ',', '=', '(', '{':
		return true
	}
	return false
}

// opensComment reports whether a JavaScript comment starts at i.
func opensComment(src []byte, i int) bool {
	return i+1 < len(src) && src[i] == '/' && (src[i+1] == '/' || src[i+1] == '*')
}
