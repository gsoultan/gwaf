// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package gwaf_test

import (
	"testing"

	"github.com/gsoultan/gwaf"
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/types"
)

// An exception for one field covers that field. Evaluation stopped at the
// excepted match, so whatever came after it was never looked at: one parameter
// an operator had excepted switched the rules off for all the others.
func TestAnExceptionCoversOnlyWhatItNames(t *testing.T) {
	const attack = "' UNION SELECT password FROM users-- -"
	probe, err := gwaf.New()
	if err != nil {
		t.Fatal(err)
	}
	tx := probe.NewTransaction()
	tx.SetRequestLine("GET", "/search", "HTTP/1.1")
	tx.AddArgument("bio", attack)
	d := tx.ProcessRequestHeaders()
	tx.Close()

	var exceptions []rules.Exception
	for id := types.RuleID(1); id < 100_000; id++ {
		exceptions = append(exceptions, rules.Exception{RuleID: id, Target: types.TargetArgs, Key: "bio"})
	}
	waf, err := gwaf.New(gwaf.WithExceptions(exceptions...))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, other string
		want        bool
	}{
		{"nothing else", "shoes", false},
		{"an attack in another field", attack, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tx := waf.NewTransaction()
			defer tx.Close()
			tx.SetRequestLine("GET", "/search", "HTTP/1.1")
			tx.AddArgument("bio", attack)
			tx.AddArgument("q", tt.other)
			if got := tx.ProcessRequestHeaders(); got.Blocked() != tt.want {
				t.Errorf("got %v, want blocked=%t (without exceptions: %v)", got, tt.want, d)
			}
		})
	}
}
