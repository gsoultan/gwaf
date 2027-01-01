// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package core

import (
	"strings"
	"testing"

	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/types"
)

func coreRule(t *testing.T, id types.RuleID) rules.Rule {
	t.Helper()
	for _, r := range Default() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("there is no rule %d", id)
	return rules.Rule{}
}

// A rule that looks at the first place a name occurs is switched off by writing
// the name once more in front.
func TestEveryOccurrenceIsLookedAt(t *testing.T) {
	for _, c := range []struct {
		id    types.RuleID
		decoy string
		value string
	}{
		{IDStringToCode, "(system)", "(system)('id')"},
		{IDStringToCode, "'eval'", "'eval'(x)"},
		{IDProcessSpawnWeak, "exec()", "exec('id')"},
		{IDXSLTRemoteInclude, `<xsl:include href="a.xsl"/>`, `<xsl:include href="http://x/a.xsl"/>`},
		{IDXSLTRemoteInclude, `<xsl:include href="a.xsl"/>`, `<xsl:include href="http://x/a.xsl"`},
		{IDPHPPregReplaceEval, "preg_replace('/a/','b')", "preg_replace('/a/e','b')"},
		{IDPHPPregReplaceEval, "", "preg_replace('/" + strings.Repeat("a", 201) + "/e','b')"},
	} {
		op := coreRule(t, c.id).Op
		if _, ok := op.Eval(&rules.EvalContext{}, []byte(c.value)); !ok {
			t.Errorf("rule %d misses %.40s", c.id, c.value)
		}
		if _, ok := op.Eval(&rules.EvalContext{}, []byte(c.decoy)); ok {
			t.Errorf("rule %d matches %s", c.id, c.decoy)
		}
		if _, ok := op.Eval(&rules.EvalContext{}, []byte(c.decoy+c.value)); !ok {
			t.Errorf("rule %d misses %.40s after %s", c.id, c.value, c.decoy)
		}
	}
}

func TestAnAddressInAnotherSpellingIsInsideTheValue(t *testing.T) {
	value := []byte("http://0xa9.0xfe.0xa9.0xfe/")
	m, ok := coreRule(t, IDSSRFMetadata).Op.Eval(&rules.EvalContext{}, value)
	if !ok || m.Span != types.SpanOf(0, len(value)) {
		t.Errorf("matched %v, %v", m.Span, ok)
	}
}

// Every rule of a phase with a body has to read the body, or nothing tells it
// apart from the phase before.
func TestResponseBodyRulesReadTheBody(t *testing.T) {
	for _, r := range Default() {
		reads := false
		for _, target := range r.Targets {
			reads = reads || target.Kind == types.TargetResponseBody
		}
		if r.Phase == types.PhaseResponseBody && !reads {
			t.Errorf("rule %d runs in the response body phase and does not read the body", r.ID)
		}
	}
}
