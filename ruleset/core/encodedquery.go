// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package core

import (
	"bytes"

	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/types"
)

// encodedQueryInPath reports a question mark that arrived percent-encoded
// inside the request path, next to a server-side script or configuration file
// name.
//
// # The attack
//
// Apache HTTP Server CVE-2024-38474 and the rest of Orange Tsai's "Confusion
// Attacks" (Black Hat USA 2024; added to CISA KEV in December 2026).
// mod_rewrite unescapes the path once and then reads a "?" in its own output as
// the start of a query string, so "%3F" cuts off whatever the rewrite appended:
//
//	/admin.php%3Fooo.php           a <Files "*.php"> ACL sees ooo.php; admin.php runs
//	/user/orange%2Fsecret.yml%3F   the appended /profile.yml is dropped
//	/upload/1.gif%3Fooo.php        the upload is handed to the PHP handler
//
// A real query string never reaches this target -- the path ends at the first
// literal "?" -- so after decoding, a "?" here is one the client deliberately
// encoded.
//
// # Why only next to a script or configuration name
//
// An encoded question mark in a path is otherwise ordinary: wiki and blog
// slugs ("/wiki/Who%3F"), and cache-busting suffixes some clients encode by
// mistake ("app.js%3Fv=3"). What no client produces by accident is the mark
// directly after, or directly before, a file the server executes or reads its
// configuration from, which is exactly where truncation pays.
func encodedQueryInPath() rules.Operator { return encodedQueryOp{} }

type encodedQueryOp struct{}

func (encodedQueryOp) Name() string { return "encoded_query_in_path" }

func (encodedQueryOp) Eval(_ *rules.EvalContext, value []byte) (rules.Match, bool) {
	for i, c := range value {
		if c != '?' {
			continue
		}
		if serverSideExt(extBefore(value[:i])) || serverSideExt(extAfter(value[i+1:])) {
			return rules.Match{Span: types.SpanOf(i, 1)}, true
		}
	}
	return rules.Match{}, false
}

// Literals is honest: without a question mark in the path there is nothing to
// truncate, so the operator cannot match.
func (encodedQueryOp) Literals() ([]string, bool) { return []string{"?"}, true }

func (encodedQueryOp) Cost() types.Fuel { return types.CostLiteralMatch }

// extBefore returns the extension of the path segment that ends at the end of
// seg: what follows its last dot, or nil.
//
// It looks back only as far as the longest extension in the list reaches. A path
// of nothing but question marks would otherwise be read back to its start from
// each of them.
func extBefore(seg []byte) []byte {
	for i := len(seg) - 1; i >= max(0, len(seg)-1-maxServerSideExt); i-- {
		switch seg[i] {
		case '/':
			return nil
		case '.':
			return seg[i+1:]
		}
	}
	return nil
}

// maxServerSideExt is the length of "htaccess", the longest in serverSideExt.
const maxServerSideExt = 8

// extAfter returns the extension of the name that starts at rest and runs to
// the next slash or question mark.
func extAfter(rest []byte) []byte {
	if i := bytes.IndexAny(rest, "/?"); i >= 0 {
		rest = rest[:i]
	}
	return extOf(rest)
}

func extOf(name []byte) []byte {
	if i := bytes.LastIndexByte(name, '.'); i >= 0 {
		return name[i+1:]
	}
	return nil
}

// serverSideExt reports an extension the origin executes or reads as
// configuration. The value has been lowercased by the path chain. JavaScript,
// stylesheets and documents are absent: the server sends those, it does not run
// them, and they are where encoded question marks turn up innocently.
func serverSideExt(ext []byte) bool {
	switch string(ext) {
	case "php", "php3", "php4", "php5", "php7", "php8", "phtml", "phar", "pht", "phps",
		"cgi", "pl", "py", "rb", "jsp", "jspx", "asp", "aspx", "ashx", "asmx", "shtml", "cfm",
		"yml", "yaml", "env", "ini", "conf", "config", "cfg", "inc", "htaccess", "htpasswd":
		return true
	}
	return false
}
