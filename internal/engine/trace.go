// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package engine

import (
	"github.com/gsoultan/gwaf/internal/bitset"
	"github.com/gsoultan/gwaf/internal/budget"
	"github.com/gsoultan/gwaf/rules"
)

// Tracer runs the chain-and-prefilter half of Eval and reports what each group
// saw, without evaluating any operator.
//
// It exists so the Rust port can be checked one stage at a time: a wrong
// verdict says only that something is wrong, while a wrong candidate set names
// the group and the value. It uses the same stages and automata as Eval rather
// than a copy, because an oracle that reimplements what it vouches for vouches
// for nothing.
type Tracer struct {
	stages     stages
	candidates bitset.Set
}

// Trace applies each group's chain to value and scans the result. The slice
// passed to visit is reused by the next group. It reports false when the meter
// ran out, at which point no further group is visited.
func (t *Tracer) Trace(
	groups []*rules.ChainGroup,
	value []byte,
	meter *budget.Meter,
	visit func(group int, data []byte, changed bool, candidates *bitset.Set),
) bool {
	t.stages.reset(value)
	for i, g := range groups {
		data, changed, ok := t.stages.apply(g.Transforms, meter)
		if !ok {
			return false
		}
		t.candidates.Grow(len(g.Rules))
		t.candidates.Reset()
		if g.Automaton != nil && !g.Automaton.Empty() {
			n := g.Automaton.Scan(data, &t.candidates)
			if !meter.Spend(budget.Fuel(n) * budget.CostPerByteScanned) {
				return false
			}
		}
		visit(i, data, changed, &t.candidates)
	}
	return true
}
