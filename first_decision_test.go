// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package gwaf_test

import (
	"strings"
	"testing"

	"github.com/gsoultan/gwaf"
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/rules/op"
	"github.com/gsoultan/gwaf/types"
)

func blockOn(id types.RuleID, needle string) rules.Set {
	return rules.Set{{
		ID: id, Phase: types.PhaseRequestHeaders, Confidence: types.Certain, Msg: "test",
		Targets: []types.Target{{Kind: types.TargetArgs}},
		Op:      op.Contains(needle),
		Actions: []rules.Action{rules.Block},
	}}
}

// What was decided about a request stays decided. A later phase that runs into a
// limit replaced it, so with FailOpen a blocked request became an allowed one.
func TestALaterLimitDoesNotReplaceADecision(t *testing.T) {
	var told []gwaf.Decision
	waf, err := gwaf.New(
		gwaf.WithoutCoreRuleset(),
		gwaf.WithRuleset(blockOn(1_000_001, "attack")),
		gwaf.WithFailMode(gwaf.FailOpen),
		gwaf.WithLimits(gwaf.Limits{MaxBodySize: 10}),
		gwaf.OnDecision(func(d gwaf.Decision) { told = append(told, d) }),
	)
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.SetRequestLine("POST", "/?q=attack", "HTTP/1.1")
	if d := tx.ProcessRequestHeaders(); !d.Blocked() {
		t.Fatalf("the attack was not blocked: %s", d)
	}
	tx.SetRequestBody([]byte(strings.Repeat("x", 11)))
	if d := tx.ProcessRequestBody(); !d.Blocked() || !tx.Decision().Blocked() {
		t.Errorf("the block was replaced by %s", d)
	}
	if len(told) != 1 {
		t.Errorf("OnDecision was called %d times for one request", len(told))
	}
}

// DetectionOnly refuses nothing, and a limit says which one it was.
func TestDetectionOnlyReportsABodyWhereNoneBelongs(t *testing.T) {
	waf, err := gwaf.New(gwaf.WithSchema(ordersAPI(t, false)), gwaf.WithMode(gwaf.DetectionOnly))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.SetRequestLine("GET", "/api/v1/orders", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	tx.SetRequestBody([]byte("x=1"))
	d := tx.ProcessRequestBody()
	if d.Blocked() || d.Reason() != gwaf.ReasonSchema {
		t.Errorf("got %s, want the violation reported and the request allowed", d)
	}
}

func TestALimitIsNamed(t *testing.T) {
	waf, err := gwaf.New(gwaf.WithoutCoreRuleset(), gwaf.WithLimits(gwaf.Limits{MaxBodySize: 10}))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.SetRequestLine("POST", "/", "HTTP/1.1")
	tx.SetRequestBody([]byte(strings.Repeat("x", 11)))
	if d := tx.ProcessRequestBody(); d.Detail() != "body size is over the limit" {
		t.Errorf("detail is %q", d.Detail())
	}
}
