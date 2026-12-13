// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package core_test

import (
	"testing"

	"github.com/gsoultan/gwaf"
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/ruleset/core"
)

func ldapWAF(t *testing.T) *gwaf.WAF {
	t.Helper()
	var set rules.Set
	for _, r := range core.Default() {
		if r.ID == core.IDLDAPiFilter {
			set = append(set, r)
		}
	}
	if len(set) != 1 {
		t.Fatalf("found %d rules with ID %d, want 1", len(set), core.IDLDAPiFilter)
	}
	w, err := gwaf.New(gwaf.WithoutCoreRuleset(), gwaf.WithRuleset(set))
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// TestLDAPRuleDoesNotInventANul is the regression test for the LDAP rule
// convicting on a backslash followed by a zero.
//
// The rule's text chain reads "\0" as C and JavaScript do, as a NUL, and the
// detector convicted on a NUL alone, so a Windows path with a folder named "0"
// or "08", a printf format and a regex backreference were each blocked as LDAP
// injection. A truncating NUL is the last thing a payload carries -- what
// follows it is discarded -- so a NUL with more value after it now only
// corroborates a filter break-out. Every NUL that ends a value still convicts.
func TestLDAPRuleDoesNotInventANul(t *testing.T) {
	w := ldapWAF(t)
	for _, benign := range []string{
		`D:\photos\08\beach.jpg`,
		`C:\data\0\report.csv`,
		`\\fileserver\share\0\minutes.docx`,
		`printf("%s\0", s)`,
		`char buf[4] = "ab\0";`,
		`the regex (\0) backreference`,
		`s/(a)/\0\0/`,
		`D:\photos\2026\00_intro.jpg`,
	} {
		if blocked(t, w, "q", benign) {
			t.Errorf("false positive on %q", benign)
		}
	}
	// Every NUL a backend can actually decode still convicts.
	for _, attack := range []string{
		"admin\x00",
		"admin%00",
		`admin\00`,
		`admin\x00`,
		`admin\u0000`,
		"*)(uid=*))\x00",
		`*)(uid=*))\00`,
		`*)(uid=*))\u0000`,
		"*)(|(objectClass=*)",
		"admin))%00junk",
		"admin%00%20",
	} {
		if !blocked(t, w, "user", attack) {
			t.Errorf("missed %q", attack)
		}
	}
}

func blocked(t *testing.T, w *gwaf.WAF, k, v string) bool {
	t.Helper()
	tx := w.NewTransaction()
	defer tx.Close()
	tx.SetRequestLine("GET", "/x", "HTTP/1.1")
	tx.AddArgument(k, v)
	return tx.ProcessRequestHeaders().Blocked()
}
