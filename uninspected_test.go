// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package gwaf_test

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"runtime"
	"strings"
	"testing"

	"github.com/gsoultan/gwaf"
)

const attack = "' UNION SELECT password FROM users-- -"

// What was not read must not be reported as clean, whatever kept it from being
// read. Each of these requests carries an attack the engine has no room for.
func TestWhatWasNotReadIsNotClean(t *testing.T) {
	small := gwaf.DefaultLimits()
	small.MaxValueLen = 1 << 10

	tests := []struct {
		name   string
		limits gwaf.Limits
		decide func(tx *gwaf.Transaction) gwaf.Decision
	}{
		{"a request target past the value limit", small, func(tx *gwaf.Transaction) gwaf.Decision {
			tx.SetRequestLine("GET", "/"+strings.Repeat("a", 2<<10)+"/../../etc/passwd", "HTTP/1.1")
			return tx.ProcessRequestHeaders()
		}},
		{"a body past the value limit", small, func(tx *gwaf.Transaction) gwaf.Decision {
			tx.SetRequestLine("POST", "/", "HTTP/1.1")
			tx.AddRequestHeader("Content-Type", "text/plain")
			if d := tx.ProcessRequestHeaders(); d.Blocked() {
				return d
			}
			tx.SetRequestBody([]byte(strings.Repeat("a ", 1<<10) + attack))
			return tx.ProcessRequestBody()
		}},
		{"a response body past the value limit", small, func(tx *gwaf.Transaction) gwaf.Decision {
			tx.SetResponseStatus(200)
			tx.WriteResponseBody(bytes.Repeat([]byte("a "), 1<<10))
			return tx.ProcessResponseBody()
		}},
		{"a frame after the memory ran out", gwaf.DefaultLimits(), func(tx *gwaf.Transaction) gwaf.Decision {
			tx.SetRequestLine("POST", "/", "HTTP/2.0")
			tx.AddRequestHeader("Content-Type", "application/grpc")
			if d := tx.ProcessRequestHeaders(); d.Blocked() {
				return d
			}
			// Text that is also a message holding text that is also a message,
			// each of which is recorded whole.
			nested := bytes.Repeat([]byte("a"), 420<<10)
			for range 14 {
				nested = protoField(nested)
			}
			// Too long for what little is left.
			big := []byte(strings.Repeat("a ", 200<<10) + attack)
			body := append(framed(nested, false), framed(protoField(big), false)...)
			tx.SetRequestBody(body)
			return tx.ProcessRequestBody()
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			waf, err := gwaf.New(gwaf.WithLimits(tt.limits), gwaf.WithFuelLimit(0))
			if err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()
			defer tx.Close()
			if d := tt.decide(tx); !d.Blocked() || d.Reason() != gwaf.ReasonLimit {
				t.Errorf("got %v, want it refused for passing a limit", d)
			}
		})
	}
}

// Failing open is for what cannot be read. It is not a way to have the rest of
// the request skipped too.
func TestPaddingDoesNotHideTheRestWhenFailingOpen(t *testing.T) {
	small := gwaf.DefaultLimits()
	small.MaxValueLen = 1 << 10
	waf, err := gwaf.New(gwaf.WithLimits(small), gwaf.WithFailMode(gwaf.FailOpen))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{attack, "shoes"} {
		tx := waf.NewTransaction()
		tx.SetRequestLine("GET", "/search", "HTTP/1.1")
		tx.AddArgument("padding", strings.Repeat("a", 2<<10))
		tx.AddArgument("q", q)
		d := tx.ProcessRequestHeaders()
		if d.Blocked() != (q == attack) {
			t.Errorf("q=%q: got %v", q, d)
		}
		tx.Close()
	}
}

// Each compressed frame was allowed the whole body limit, so 256 of them, which
// fit in a quarter of a megabyte, were unpacked into 256 MiB.
func TestCompressedFramesShareTheBodyLimit(t *testing.T) {
	var z bytes.Buffer
	w, _ := gzip.NewWriterLevel(&z, gzip.BestCompression)
	_, _ = w.Write(make([]byte, 1<<20-16))
	_ = w.Close()
	body := bytes.Repeat(framed(z.Bytes(), true), 256)

	waf, err := gwaf.New()
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.SetRequestLine("POST", "/", "HTTP/2.0")
	tx.AddRequestHeader("Content-Type", "application/grpc")
	tx.AddRequestHeader("Grpc-Encoding", "gzip")
	tx.ProcessRequestHeaders()

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	tx.SetRequestBody(body)
	d := tx.ProcessRequestBody()
	runtime.ReadMemStats(&after)

	if used := after.TotalAlloc - before.TotalAlloc; used > 32<<20 {
		t.Errorf("a %d KiB body took %d MiB to unpack", len(body)>>10, used>>20)
	}
	if !d.Blocked() || d.Reason() != gwaf.ReasonUndecidable {
		t.Errorf("got %v, want it refused as undecidable", d)
	}
}

func framed(payload []byte, compressed bool) []byte {
	head := make([]byte, 5)
	if compressed {
		head[0] = 1
	}
	binary.BigEndian.PutUint32(head[1:], uint32(len(payload)))
	return append(head, payload...)
}

// protoField is field 1 holding b.
func protoField(b []byte) []byte {
	return append(binary.AppendUvarint([]byte{0x0a}, uint64(len(b))), b...)
}
