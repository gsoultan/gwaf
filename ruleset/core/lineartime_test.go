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
	"\r\n",
}

func TestOperatorsTakeLinearTime(t *testing.T) {
	// Several detectors read a long value in windows of 8 KiB, which hides the
	// growth above that size.
	const short, long = 1 << 10, 8 << 10
	// Linear is 8 and quadratic is 64.
	const most = 24

	set := append(ruleOperators(t), LoopbackSSRFRule(1), CRLFHeaderRule(2),
		WordPressHardeningRule(3), CommandSinkRule(4), SSRFParamRule(5), PathSinkRule(6), SQLSinkRule(7))
	seen := map[string]bool{}
	for _, r := range set {
		if seen[r.Op.Name()] {
			continue
		}
		seen[r.Op.Name()] = true
		for _, s := range repeating {
			// A scheduler pause lands on one attempt, not on all of them.
			var growth float64
			for range 5 {
				b := evalTime(r.Op, strings.Repeat(s, long/len(s)), 1)
				// Eight thousand squared takes longer than this on any machine,
				// and the clock on Windows moves half a millisecond at a time.
				if b < 2*time.Millisecond {
					growth = 0
					break
				}
				a := evalTime(r.Op, strings.Repeat(s, short/len(s)), 32)
				growth = float64(b) / float64(max(a, time.Microsecond))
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

// Each URL looked for the end of its own path, which all of them share. The
// square is small enough to hide at 8 KiB.
func TestManyURLsTakeLinearTime(t *testing.T) {
	took := evalTime(remoteFileInclusion(), strings.Repeat("=http://", 8<<10), 1)
	if took > 20*time.Millisecond {
		t.Errorf("64 KiB of URLs took %v", took)
	}
}

// evalTime is how long one evaluation takes, timed over runs of them together so
// that a coarse clock can tell.
func evalTime(op rules.Operator, value string, runs int) time.Duration {
	v := []byte(value)
	best := time.Hour
	for range 5 {
		start := time.Now()
		for range runs {
			op.Eval(&rules.EvalContext{}, v)
		}
		best = min(best, time.Since(start))
	}
	return best / time.Duration(runs)
}
