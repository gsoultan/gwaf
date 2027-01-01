// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package seclang_test

import (
	"strings"
	"testing"

	"github.com/gsoultan/gwaf"
	"github.com/gsoultan/gwaf/seclang"
	"github.com/gsoultan/gwaf/types"
)

// TestRulesMatchWhatTheySay covers directives that were imported and then
// matched something other than what they name.
func TestRulesMatchWhatTheySay(t *testing.T) {
	const multipart = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"%NAME%\"\r\n\r\nx;y=z\r\n--b--\r\n"
	form := func(name string) [3]string {
		return [3]string{"/", "multipart/form-data; boundary=b", strings.ReplaceAll(multipart, "%NAME%", name)}
	}
	for name, c := range map[string]struct {
		rule       string
		pass, deny [3]string // target, content type, body
	}{
		"a file name is not the body": {
			`SecRule FILES|FILES_NAMES "!@rx ^[^;=]*$" "id:1,phase:2,deny"`,
			form("a.txt"), form("a;b.txt"),
		},
		"the text of an element is not its markup": {
			`SecRule XML:/* "@rx b" "id:1,phase:2,deny"`,
			[3]string{"/", "text/xml", "<a><b>x</b></a>"}, [3]string{"/", "text/xml", "<a>b</a>"},
		},
		"the list contains the value": {
			`SecRule ARGS:m "@within one two" "id:1,phase:2,deny"`,
			[3]string{"/?m=not+one+of+them"}, [3]string{"/?m=two"},
		},
		"the list does not contain the value": {
			`SecRule ARGS:m "!@within one two" "id:1,phase:2,deny"`,
			[3]string{"/?m=two"}, [3]string{"/?m=three"},
		},
		"a quote inside quotes": {
			`SecRule ARGS:m "@contains a\"b" "id:1,phase:2,deny"`,
			[3]string{"/?m=ab"}, [3]string{"/?m=a%22b"},
		},
	} {
		set, report, err := seclang.ParseStrict("", []byte(c.rule), seclang.Options{DefaultConfidence: seclang.High})
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, report)
		}
		waf, err := gwaf.New(gwaf.WithoutCoreRuleset(), gwaf.WithRuleset(set))
		if err != nil {
			t.Fatal(err)
		}
		for want, r := range map[bool][3]string{false: c.pass, true: c.deny} {
			tx := waf.NewTransaction()
			tx.SetRequestLine("POST", r[0], "HTTP/1.1")
			if r[1] != "" {
				tx.AddRequestHeader("Content-Type", r[1])
			}
			tx.ProcessRequestHeaders()
			tx.SetRequestBody([]byte(r[2]))
			if got := tx.ProcessRequestBody().Blocked(); got != want {
				t.Errorf("%s: blocked = %v, want %v: %q", name, got, want, r)
			}
			tx.Close()
		}
	}
}

// TestPrefixReachesExceptions covers exceptions that named the rule of the
// source and not the imported one. They excused nothing, or the findings of a
// rule of the embedder's that has that number.
func TestPrefixReachesExceptions(t *testing.T) {
	const src = `
SecRule ARGS|!args:note "@rx x" "id:7,phase:2,deny"
SecRuleUpdateTargetById 7 "!ARGS:other"
SecRule ARGS "@contains ,id:9" "phase:2,deny"
SecRule ARGS "@rx y" "id:250000,phase:2,deny"
SecRuleRemoveById 100000-300000`
	set, report, err := seclang.Parse("", []byte(src), seclang.Options{DefaultConfidence: seclang.High, Prefix: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(set) != 1 || set[0].ID != 1007 {
		t.Errorf("imported %v, want only 1007\n%s", set, report)
	}
	if len(report.Exceptions) != 2 {
		t.Fatalf("exceptions: %+v", report.Exceptions)
	}
	for i, key := range []string{"other", "note"} {
		if e := report.Exceptions[i]; e.RuleID != 1007 || e.Target != types.TargetArgs || e.Key != key {
			t.Errorf("exception %d is %+v, want 1007 for %s", i, e, key)
		}
	}
	if len(report.Skipped) != 1 || !strings.Contains(report.Skipped[0].Why, "no id:") {
		t.Errorf("only the rule without an id cannot be imported:\n%s", report)
	}
}
