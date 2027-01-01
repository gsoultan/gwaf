// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package core

import (
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/types"
)

// SplitPathRule reports a sensitive file assembled from two parameters.
//
// "path=/etc/&target=passwd" is a real WordPress plugin CVE. The application
// joins them and opens /etc/passwd, and every rule here is right to pass each
// half: "/etc/" is a directory a file manager legitimately browses and "passwd"
// is a word. The payload exists only in the concatenation, which is why this is
// the one rule that reads EvalContext.Siblings.
//
// It is deliberately narrow. It fires when a value is a *sensitive directory
// prefix* and some other argument of the same request completes it into a file
// this ruleset already blocks whole — so it inherits sensitiveFileOp's judgement
// rather than inventing a second, looser one, and adds no new opinion about
// which files matter.
func SplitPathRule(id types.RuleID) rules.Rule {
	return rules.Rule{
		ID:    id,
		Phase: types.PhaseRequestHeaders,
		// Arguments only: the rule is about the relationship between two of
		// them.
		Targets:    []types.Target{{Kind: types.TargetArgs}},
		Transforms: pathChain,
		Op:         splitPathOp{},
		Actions:    []rules.Action{rules.Block},
		Severity:   types.SeverityCritical,
		Confidence: types.Certain,
		Msg:        "Sensitive file assembled from separate parameters",
		Tags:       []string{"lfi", "traversal", "owasp-a01"},
	}
}

// sensitiveDirs are directory prefixes worth completing.
//
// Short, and every entry is the head of something sensitiveFileOp already
// matches whole. A prefix not on this list cannot produce a finding here, which
// is what bounds the sibling scan to the values that could matter.
var sensitiveDirs = []string{"etc/", "proc/self/", "windows/system32/", "root/.ssh/", "/.ssh/", "/.aws/"}

type splitPathOp struct{}

func (splitPathOp) Name() string { return "split_path" }

func (splitPathOp) Eval(ctx *rules.EvalContext, value []byte) (rules.Match, bool) {
	if ctx == nil || ctx.Target.Kind == types.TargetArgNames || len(ctx.Siblings.Names) < 2 {
		return rules.Match{}, false
	}
	if !endsWithSensitiveDir(value) {
		return rules.Match{}, false
	}

	for _, c := range completions {
		if !endsWithDir(value, c.dir) {
			continue
		}
		for i, name := range ctx.Siblings.Names {
			if i < len(ctx.Siblings.Values) && string(name) != ctx.Key &&
				hasPrefixFold(ctx.Siblings.Values[i], c.file) {
				return rules.WholeValue(value), true
			}
		}
	}
	return rules.Match{}, false
}

// completions are the sensitive files cut in two at each of their slashes: the
// directory with its slash, and what has to follow it.
//
// Joining the value to each argument and searching the result cost a pass over
// both for every pair, which is the square of what a request carries.
var completions = func() []completion {
	var out []completion
	for _, f := range sensitiveFiles {
		for i := range len(f) {
			if f[i] == '/' {
				out = append(out, completion{dir: f[:i+1], file: f[i+1:]})
			}
		}
	}
	return out
}()

type completion struct{ dir, file string }

func hasPrefixFold(v []byte, prefix string) bool {
	return len(v) >= len(prefix) && equalFoldASCII(v[:len(prefix)], prefix)
}

// Literals is honest: every sensitive directory prefix contains a slash, and a
// value with no slash cannot be one.
func (splitPathOp) Literals() ([]string, bool) { return []string{"/"}, true }

func (splitPathOp) Cost() types.Fuel { return types.CostLiteralMatch * 4 }

// endsWithSensitiveDir reports whether v is a directory worth completing.
func endsWithSensitiveDir(v []byte) bool {
	for _, d := range sensitiveDirs {
		if endsWithDir(v, d) {
			return true
		}
	}
	return false
}

// endsWithDir reports whether v ends with dir, whose last byte is a slash.
// "/etc" with no trailing slash is the same directory.
func endsWithDir(v []byte, dir string) bool {
	return hasSuffixBytes(v, dir) || hasSuffixBytes(v, dir[:len(dir)-1])
}
