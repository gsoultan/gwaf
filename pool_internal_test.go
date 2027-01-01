// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package gwaf

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

// TestLargeBodyIsNotKeptInThePool: inspecting a 1 MB body grows a transaction's
// buffers to several megabytes, and only the arena used to be given up on Close.
// Gateon on a 2 GB host reached 1.4 GB with 128 clients uploading, most of it in
// pooled transactions that were serving small requests or none.
func TestLargeBodyIsNotKeptInThePool(t *testing.T) {
	const size = 1 << 20
	zip := func(s string) string {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		return b.String()
	}
	for _, tc := range []struct{ name, contentType, encoding, body string }{
		{"json string", "application/json", "", `{"data":"` + strings.Repeat("0", size) + `"}`},
		{"json escapes", "application/json", "", `{"data":"` + strings.Repeat(`\n A`, size/4) + `"}`},
		{"many json fields", "application/json", "", `[` + strings.Repeat(`1,`, size/256) + `1]`},
		{"form", "application/x-www-form-urlencoded", "", "a=" + strings.Repeat("%41+", size/4)},
		{"base64", "text/plain", "", strings.Repeat("QUJD", size/4)},
		{"gzip", "text/plain", "gzip", zip(strings.Repeat("Plain text. ", size/12))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limits := DefaultLimits()
			limits.MaxBodySize, limits.MaxValueLen, limits.MaxArenaSize = 2*size, 4*size, 8*size
			w, err := New(WithMode(DetectionOnly), WithLimits(limits))
			if err != nil {
				t.Fatal(err)
			}
			tx := w.NewTransaction()
			tx.SetRequestLine("POST", "/upload", "HTTP/1.1")
			tx.AddRequestHeader("Content-Type", tc.contentType)
			if tc.encoding != "" {
				tx.AddRequestHeader("Content-Encoding", tc.encoding)
			}
			tx.ProcessRequestHeaders()
			tx.SetRequestBody([]byte(tc.body))
			tx.ProcessRequestBody()
			grown := tx.retained()
			if tc.name != "many json fields" && grown < size {
				t.Fatalf("only %d bytes were needed; the body did not exercise the buffers", grown)
			}
			tx.Close()

			for range 8 {
				next := w.NewTransaction()
				if got := next.retained(); got > maxPooledSize {
					t.Errorf("a new transaction started out holding %d KiB", got>>10)
				}
				defer next.Close()
			}
		})
	}
}

// TestSmallRequestsStillReuseTheirTransaction: the bound must not cost ordinary
// traffic its pool.
func TestSmallRequestsStillReuseTheirTransaction(t *testing.T) {
	w, err := New()
	if err != nil {
		t.Fatal(err)
	}
	tx := w.NewTransaction()
	tx.SetRequestLine("POST", "/v1/orders?expand=lines", "HTTP/1.1")
	tx.AddRequestHeader("Content-Type", "application/json")
	tx.ProcessRequestHeaders()
	tx.SetRequestBody([]byte(`{"note":"` + strings.Repeat("An ordinary sentence. ", 700) + `"}`))
	tx.ProcessRequestBody()
	if got := tx.retained(); got > maxPooledSize {
		t.Errorf("a 15 KB body left %d KiB, past the pool's limit of %d", got>>10, maxPooledSize>>10)
	}
}

// TestClosingTwicePoolsOnce: Close says it may be called again, and a second
// call used to pool the transaction again, so two requests could share one.
func TestClosingTwicePoolsOnce(t *testing.T) {
	w, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for range 200 {
		tx := w.NewTransaction()
		tx.Close()
		tx.Close()
		a, b := w.NewTransaction(), w.NewTransaction()
		if a == b {
			t.Fatal("two requests were given the same transaction")
		}
		a.Close()
		b.Close()
	}
}
