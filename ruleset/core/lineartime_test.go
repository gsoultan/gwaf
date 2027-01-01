// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package core

import (
	"strings"
	"testing"
	"time"

	"github.com/gsoultan/gwaf/rules"
)

// An operator is charged a flat price however long the value is, so one whose
// time grows with the square of the length is a way to hold a core: 64 KB of
// "<a" used to take detect_xss seconds. Each of these inputs is made of openings
// that are never closed, or of a run that every byte of it starts again.
var repeating = []string{
	"<a", "<a/x=", "<a x='", ")", "}", ")-a(", "\"/a=b", "style=",
	"$'", "$(", "$(/", "\n", " \n", ";\n",
	"\x00", "\\00", "${", "${a", "$_get[", "?", ".php?", "alert(", "javascript:",
	"{{", "(", "(&", "`", "'", "\"role\"", "#set", "/*", "$$",
}

func TestOperatorsTakeLinearTime(t *testing.T) {
	// Several detectors read a long value in windows of 8 KiB, which hides the
	// growth above that size.
	const short, long = 1 << 10, 8 << 10
	// Linear is 8 and quadratic is 64.
	const most = 24

	seen := map[string]bool{}
	for _, r := range ruleOperators(t) {
		if seen[r.Op.Name()] {
			continue
		}
		seen[r.Op.Name()] = true
		for _, s := range repeating {
			// A scheduler pause lands on one attempt, not on all of them.
			var growth float64
			for range 5 {
				a := evalTime(r.Op, strings.Repeat(s, short/len(s)))
				b := evalTime(r.Op, strings.Repeat(s, long/len(s)))
				// Below this the clock and the cache decide, not the operator.
				growth = float64(b) / float64(max(a, 20*time.Microsecond))
				if growth <= most {
					break
				}
			}
			if growth > most {
				t.Errorf("rule %d %s: 8 times as much of %q takes %.0f times as long",
					r.ID, r.Op.Name(), s, growth)
			}
		}
	}
}

func evalTime(op rules.Operator, value string) time.Duration {
	v := []byte(value)
	best := time.Hour
	for range 5 {
		start := time.Now()
		op.Eval(&rules.EvalContext{}, v)
		best = min(best, time.Since(start))
	}
	return best
}
