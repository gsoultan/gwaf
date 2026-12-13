// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package gwaf_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/gsoultan/gwaf"
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/ruleset/core"
	"github.com/gsoultan/gwaf/types"
)

// nemesiisPayload is the request path seen against an IIS/WSUS origin behind
// gateon on 2026-12-12. Three techniques in one probe: an ASP.NET cookieless
// session segment "(X(A))", VB.NET source with conditional compilation that
// writes "NEMESIIS-RCE:" and the machine name if the path is ever compiled, and
// eight "..." segments that walk to the .NET webadmin default.aspx in WinSxS.
const nemesiisPayload = `/wsuscontent/(X(A))/:",1) #If P=0 End Sub Shared Sub New Dim r=HttpContext.Current.Response r.Write("NEMESIIS-R") r.Write("CE:") r.Write(System.Environment.MachineName) r.Headers("X-NemesIIS")="84a19133" r.Flush r.End End Sub Sub R(__ctrl) #Const P=1 #EndIf '84a19133/.../.../.../.../.../.../.../.../Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_6ce2ccfb28865649/default.aspx/ssssssssssssssssssssssssssssssssssssssssss/..`

// TestNemesIISProbe is the regression for that probe. The full request was
// blocked, but by rules reading incidental features of it -- 3010 read its
// quotes and parentheses as markup -- and neither technique was recognised:
// the "..." walk without the code passed, and so did the code without the walk.
// Each half is asserted on its own, by the rule that owns it, and the whole is
// asserted with the XSS rule removed.
func TestNemesIISProbe(t *testing.T) {
	w := newWAF(t)
	esc := func(p string) string { return (&url.URL{Path: p}).EscapedPath() }

	cases := []struct {
		name   string
		target string
		rule   types.RuleID
	}{
		{"dot-segment walk", "/wsuscontent/(X(A))/.../.../.../.../Windows/WinSxS/x/default.aspx", core.IDTraversalRepeated},
		{"dot-segment walk, backslashes", `/wsuscontent/...\...\...\Windows\WinSxS\x\default.aspx`, core.IDTraversalRepeated},
		{"dot-segment walk, encoded", "/wsuscontent/...%2f...%2fWindows/WinSxS/default.aspx", core.IDTraversalRepeated},
		{"dot-segment walk, double-encoded", "/wsuscontent/...%252f...%252fWindows/WinSxS/default.aspx", core.IDTraversalRepeated},
		{"code in path", esc(`/wsuscontent/(X(A))/Dim r=HttpContext.Current.Response r.Write(1)/default.aspx`), core.IDASPNetCodeInPath},
		{"preprocessor in path", esc(`/wsuscontent/(X(A))/x #If P=0 y #EndIf/default.aspx`), core.IDASPNetCodeInPath},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := run(t, w, req{target: c.target})
			if !d.Blocked() || d.RuleID() != c.rule {
				t.Fatalf("%s: got %v (rule %d), want block by %d", c.target, d, d.RuleID(), c.rule)
			}
		})
	}

	t.Run("whole probe without the XSS rule", func(t *testing.T) {
		var set rules.Set
		for _, r := range core.Default() {
			if r.ID != core.IDXSSSemantic && r.ID != core.IDXSSSemantic+900 {
				set = append(set, r)
			}
		}
		nx := newWAF(t, gwaf.WithoutCoreRuleset(), gwaf.WithRuleset(set))
		for _, target := range []string{
			esc(nemesiisPayload),
			strings.ReplaceAll(nemesiisPayload, " ", "%20"),
		} {
			if d := run(t, nx, req{target: target}); !d.Blocked() {
				t.Errorf("passed: %v", d)
			}
		}
	})
}

// TestNemesIISBenignNeighbours keeps the two rules off the paths that share
// their vocabulary: .NET API documentation, ellipses in slugs, and a cookieless
// session segment on an ordinary page, which legacy ASP.NET still emits.
func TestNemesIISBenignNeighbours(t *testing.T) {
	w := newWAF(t)
	for _, target := range []string{
		"/en-us/dotnet/api/system.web.httpcontext.current",
		"/en-us/dotnet/api/system.environment.machinename",
		"/en-us/dotnet/api/system.web.httpresponse.write",
		"/en-us/dotnet/csharp/language-reference/preprocessor-directives",
		"/(S(lit3py55t21z5v55vlm25s55))/orders/default.aspx",
		"/blog/wait.../the-sequel",
		"/compare/v1.2...v1.3",
		"/a/.../b",
	} {
		if d := run(t, w, req{target: target}); d.Blocked() {
			t.Errorf("%s: false positive %v", target, d)
		}
	}
}
