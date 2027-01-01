// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package golden_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/gsoultan/gwaf/calibrate"
	"github.com/gsoultan/gwaf/internal/bitset"
	"github.com/gsoultan/gwaf/internal/budget"
	"github.com/gsoultan/gwaf/internal/engine"
	"github.com/gsoultan/gwaf/internal/golden"
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/types"
)

func setup(tb testing.TB) (*rules.Ruleset, [][]byte) {
	tb.Helper()
	corpus, err := calibrate.LoadCorpusFile("../../testdata/corpus/benign.jsonl")
	if err != nil {
		tb.Fatal(err)
	}
	waf, err := calibrate.NewWAF()
	if err != nil {
		tb.Fatal(err)
	}
	return waf.Ruleset(), golden.BenignValues(corpus)
}

// TestWriteIsRepeatable: two runs that differ could not be compared, so a
// failure in the port could not be reproduced from its seed.
func TestWriteIsRepeatable(t *testing.T) {
	rs, values := setup(t)
	sets := []golden.Set{{Name: "benign", Values: values[:200]}}
	record := func(seed uint64) string {
		var b bytes.Buffer
		if err := golden.Write(&b, rs, sets, golden.Options{Mutations: 2000, Seed: seed, FuelEvery: 16}); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	first := record(1)
	if first != record(1) {
		t.Error("the same seed wrote two different files")
	}
	if first == record(2) {
		t.Error("the seed has no effect on the mutated values")
	}
	for _, kind := range []string{"\nrule ", "\nt ", "\ng ", "\nx ", "\nset mutated\n"} {
		if !strings.Contains(first, kind) {
			t.Errorf("no %q record was written", strings.TrimSpace(kind))
		}
	}
}

// BenchmarkStages measures what rust/gwaf/benches/stages.rs measures, on the
// same values and groups, so the two can be compared.
func BenchmarkStages(b *testing.B) {
	rs, values := setup(b)
	groups := rs.Groups(types.PhaseRequestHeaders)
	var size int64
	for _, v := range values {
		size += int64(len(v))
	}
	var tr engine.Tracer
	var m budget.Meter
	visit := func(int, []byte, bool, *bitset.Set) {}
	b.SetBytes(size)
	b.ReportAllocs()
	for b.Loop() {
		for _, v := range values {
			m.Reset(budget.DefaultLimit)
			tr.Trace(groups, v, &m, visit)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(len(values)), "ns/value")
}
