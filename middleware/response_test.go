// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package middleware_test

import (
	"bufio"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gsoultan/gwaf"
	"github.com/gsoultan/gwaf/middleware"
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/rules/op"
	"github.com/gsoultan/gwaf/types"
)

const leakedKey = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n"

// answer is what a real client gets from h behind a firewall that inspects
// responses, and every decision reported on the way.
func answer(t *testing.T, w *gwaf.WAF, limit int, h http.HandlerFunc) (*http.Response, string, []gwaf.Decision) {
	t.Helper()
	decided := make(chan gwaf.Decision, 8)
	srv := httptest.NewServer(middleware.HTTP(w,
		middleware.WithResponseInspection(limit),
		middleware.OnDecision(func(_ *http.Request, d gwaf.Decision) { decided <- d }),
	)(h))
	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("the client could not read the response: %v", err)
	}
	srv.Close()
	close(decided)
	var all []gwaf.Decision
	for d := range decided {
		all = append(all, d)
	}
	return resp, string(body), all
}

// secretHeaderWAF blocks a response with the header X-Secret: leaked.
func secretHeaderWAF(t *testing.T) *gwaf.WAF {
	t.Helper()
	return newWAF(t, gwaf.WithRuleset(rules.Set{{
		ID:         900100,
		Phase:      types.PhaseResponseHeaders,
		Severity:   types.SeverityCritical,
		Confidence: types.Certain,
		Targets:    []types.Target{{Kind: types.TargetResponseHeaders, Name: "x-secret"}},
		Op:         op.Contains("leaked"),
		Msg:        "secret header",
	}}))
}

// A blocked response kept the headers of the response it replaced. The
// Content-Length was the one that broke clients: they waited for bytes that
// never came and reported an unexpected end instead of a 403.
func TestBlockedResponseDropsTheHandlersHeaders(t *testing.T) {
	resp, body, decisions := answer(t, newWAF(t), 1<<20, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Length", strconv.Itoa(len(leakedKey)))
		rw.Header().Set("Content-Encoding", "identity")
		rw.Header().Set("Set-Cookie", "session=abc")
		_, _ = io.WriteString(rw, leakedKey)
	})
	if resp.StatusCode != http.StatusForbidden || body != "Forbidden\n" {
		t.Errorf("got %d %q, want the block response", resp.StatusCode, body)
	}
	for _, name := range []string{"Set-Cookie", "Content-Encoding"} {
		if v := resp.Header.Get(name); v != "" {
			t.Errorf("%s: %s survived from the blocked response", name, v)
		}
	}
	if len(decisions) != 1 || !decisions[0].Blocked() {
		t.Errorf("reported %d decisions, want the block once", len(decisions))
	}
}

func TestBlockedResponseKeepsHeadersFromOutside(t *testing.T) {
	h := middleware.HTTP(newWAF(t), middleware.WithResponseInspection(1<<20))(
		http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(rw, leakedKey)
		}))
	rec := httptest.NewRecorder()
	rec.Header().Set("X-Request-Id", "42")
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusForbidden || rec.Header().Get("X-Request-Id") != "42" {
		t.Errorf("got %d with headers %v", rec.Code, rec.Header())
	}
}

// io.Copy reaches the writer through ReadFrom, which skipped inspection, and
// after a block wrote the body the block was meant to stop.
func TestCopiedResponseIsInspected(t *testing.T) {
	t.Run("body", func(t *testing.T) {
		resp, body, _ := answer(t, newWAF(t), 1<<20, func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = io.Copy(rw, reader(leakedKey))
		})
		if resp.StatusCode != http.StatusForbidden || strings.Contains(body, "PRIVATE") {
			t.Errorf("got %d %q, want the block response", resp.StatusCode, body)
		}
	})
	t.Run("blocked by a header", func(t *testing.T) {
		_, body, _ := answer(t, secretHeaderWAF(t), 1<<20, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("X-Secret", "leaked")
			rw.WriteHeader(http.StatusOK)
			n, err := io.Copy(rw, reader("the blocked body"))
			if n != 16 || err != nil {
				t.Errorf("the handler saw %d, %v", n, err)
			}
		})
		if body != "Forbidden\n" {
			t.Errorf("body = %q, want only the block response", body)
		}
	})
	t.Run("blocked by a header before any write", func(t *testing.T) {
		_, body, _ := answer(t, secretHeaderWAF(t), 1<<20, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("X-Secret", "leaked")
			_, _ = io.Copy(rw, reader("the blocked body"))
		})
		if body != "Forbidden\n" {
			t.Errorf("body = %q, want only the block response", body)
		}
	})
	for _, size := range []int{0, 1, 99, 100, 101, 5000, 200_000} {
		t.Run("arrives whole "+strconv.Itoa(size), func(t *testing.T) {
			want := strings.Repeat("x", size)
			_, body, _ := answer(t, newWAF(t), 100, func(rw http.ResponseWriter, _ *http.Request) {
				n, err := io.Copy(rw, reader(want))
				if n != int64(size) || err != nil {
					t.Errorf("the handler saw %d, %v, want %d", n, err, size)
				}
			})
			if body != want {
				t.Errorf("the client got %d bytes, want %d", len(body), size)
			}
		})
	}
}

// A flush before the first write sent the headers without inspecting them.
func TestFlushedHeadersAreInspected(t *testing.T) {
	resp, body, _ := answer(t, secretHeaderWAF(t), 1<<20, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("X-Secret", "leaked")
		rw.(http.Flusher).Flush()
		_, _ = io.WriteString(rw, "body")
	})
	if resp.StatusCode != http.StatusForbidden || body != "Forbidden\n" {
		t.Errorf("got %d %q, want the block response", resp.StatusCode, body)
	}
}

// An interim response was taken for the response, so the status that followed
// it was lost.
func TestEarlyHintsDoNotReplaceTheStatus(t *testing.T) {
	resp, body, _ := answer(t, newWAF(t), 1<<20, func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusEarlyHints)
		rw.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(rw, "nothing here")
	})
	if resp.StatusCode != http.StatusNotFound || body != "nothing here" {
		t.Errorf("got %d %q, want the handler's 404", resp.StatusCode, body)
	}
}

// A handler that took the connection has no response left to finish.
func TestHijackedConnectionIsLeftAlone(t *testing.T) {
	srv := httptest.NewUnstartedServer(middleware.HTTP(newWAF(t), middleware.WithResponseInspection(100))(
		http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			conn, _, err := http.NewResponseController(rw).Hijack()
			if err != nil {
				t.Errorf("Hijack: %v", err)
				return
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\n\r\nraw")
			_ = conn.Close()
		})))
	defer srv.Close()
	var logged strings.Builder
	srv.Config.ErrorLog = log.New(&logged, "", 0)
	srv.Start()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
	got, _ := io.ReadAll(bufio.NewReader(conn))
	if !strings.HasSuffix(string(got), "raw") {
		t.Errorf("got %q", got)
	}
	srv.Close()
	if logged.Len() > 0 {
		t.Errorf("the server complained: %s", logged.String())
	}
}

// A limit above MaxBodySize refused every response between the two, because
// gwaf then reports a body it could not inspect.
func TestLimitAboveTheEnginesRefusesNothing(t *testing.T) {
	want := strings.Repeat("x", 3<<20)
	resp, body, _ := answer(t, newWAF(t), 8<<20, func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(rw, want)
	})
	if resp.StatusCode != http.StatusOK || body != want {
		t.Errorf("got %d and %d bytes, want the response", resp.StatusCode, len(body))
	}
}

// reader hides WriteTo, which io.Copy would otherwise prefer to ReadFrom. A
// file has none.
func reader(s string) io.Reader { return struct{ io.Reader }{strings.NewReader(s)} }
