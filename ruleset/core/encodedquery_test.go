// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package core_test

import (
	"testing"

	"github.com/gsoultan/gwaf"
)

func pathBlocked(t *testing.T, w *gwaf.WAF, target string) bool {
	t.Helper()
	tx := w.NewTransaction()
	defer tx.Close()
	tx.SetRemoteAddr("192.0.2.10")
	tx.SetRequestLine("GET", target, "HTTP/1.1")
	return tx.ProcessRequestHeaders().Blocked()
}

// TestEncodedQuestionMarkAfterScript is the regression test for Apache HTTP
// Server CVE-2024-38474 and its siblings from Orange Tsai's "Confusion
// Attacks" (Black Hat USA 2024), added to CISA KEV in December 2026.
//
// mod_rewrite unescapes the path once and then treats a "?" in the result as
// the start of a query string, so "%3F" truncates whatever the rule appended:
// "/admin.php%3Fooo.php" passes a <Files> ACL written for "*.php" and reaches
// admin.php, "/user/orange%2Fsecret.yml%3F" discards the ".../profile.yml" the
// rule appended and serves the file the client named, and "1.gif%3Fooo.php"
// hands an upload to the PHP handler. Core passed all of them: nothing reads a
// question mark that arrived inside the path.
func TestEncodedQuestionMarkAfterScript(t *testing.T) {
	w, err := gwaf.New()
	if err != nil {
		t.Fatal(err)
	}
	for _, attack := range []string{
		"/index.php%3Fooo.txt",
		"/admin.php%3Fooo.php",
		"/user/orange%2Fsecret.yml%3F",
		"/upload/1.gif%3fooo.php",
		"/cgi-bin/redir.cgi%3Fr=http://203.0.113.7/",
		"/.htaccess%3F",
		"/includes/config.inc%3F.html",
		"/app/WEB-INF/x.jsp%3F.css",
		"/admin/Default.ASPX%3Fx",
	} {
		if !pathBlocked(t, w, attack) {
			t.Errorf("missed %q", attack)
		}
	}
	for _, benign := range []string{
		"/wiki/Who%3F",
		"/blog/why-php%3F",
		"/faq/what-is-new%3F.html",
		"/index.php?page=1",
		"/index.php?q=a.php%3Fb",
		"/search/c%2B%2B%3F",
		"/files/report.pdf%3Fv=2",
		"/static/app.js%3Fv=3",
		"/notes/v1.2%3F",
		"/docs/php%3F/install",
		"/questions/is-config.yaml-better%3F",
	} {
		if pathBlocked(t, w, benign) {
			t.Errorf("false positive on %q", benign)
		}
	}
}
