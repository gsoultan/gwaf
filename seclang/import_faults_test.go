// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package seclang_test

import (
	"testing"

	"github.com/gsoultan/gwaf/seclang"
	"github.com/gsoultan/gwaf/types"
)

// A gwaf exception for rule zero is one for every rule. A SecLang rule without
// an ID is not imported, and an exclusion on it used to leave such an exception
// behind: one faulty line in a rule file opened an argument to all attacks.
func TestNoExceptionForEveryRule(t *testing.T) {
	for _, src := range []string{
		`SecRule ARGS|!ARGS:comment "@rx x" "phase:2,deny"`,
		`SecRuleUpdateTargetById 0 "!ARGS:comment"`,
	} {
		_, rep, err := seclang.Parse("t.conf", []byte(src), seclang.Options{DefaultConfidence: seclang.High})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Exceptions) != 0 {
			t.Errorf("%s left the exception %+v", src, rep.Exceptions)
		}
		if len(rep.Skipped) != 1 {
			t.Errorf("%s is not reported: %v", src, rep.Skipped)
		}
	}
}

// The tiers here start at one, so that none can be told from a forgotten one,
// and those of gwaf at zero. Converting one to the other by its number raised
// every imported rule by a tier: rules imported as Medium blocked by default.
func TestConfidenceIsTheOneAskedFor(t *testing.T) {
	for tier, want := range map[seclang.Confidence]types.Confidence{
		seclang.Heuristic: types.Heuristic,
		seclang.Low:       types.Low,
		seclang.Medium:    types.Medium,
		seclang.High:      types.High,
		seclang.Certain:   types.Certain,
	} {
		set, _, err := seclang.Parse("t.conf", []byte(`SecRule ARGS "@rx x" "id:1"`), seclang.Options{DefaultConfidence: tier})
		if err != nil || len(set) != 1 {
			t.Fatal(len(set), err)
		}
		if got := set[0].Confidence; got != want {
			t.Errorf("a rule imported as %v is %v", want, got)
		}
	}
}

// An operator whose argument is missing is found in every value, so a blocking
// rule would block every request.
func TestEmptyArgumentIsNotImported(t *testing.T) {
	for _, op := range []string{"@contains", "@rx", "", "@beginsWith", "@endsWith ", "!@rx"} {
		set, rep, err := seclang.Parse("t.conf", []byte(`SecRule ARGS "`+op+`" "id:1,deny"`), seclang.Options{DefaultConfidence: seclang.High})
		if err != nil || len(set) != 0 || len(rep.Skipped) != 1 {
			t.Errorf("%q: %d rules, skipped %v, %v", op, len(set), rep.Skipped, err)
		}
	}
}
