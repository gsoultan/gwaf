// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package gwaf_test

import (
	"net/url"
	"testing"
)

// Chance matches: values no attacker wrote, blocked because a detector read a
// few bytes of punctuation as structure.
//
// Two populations produce them, and both are traffic every application has.
// Password managers generate random strings from letters, digits and symbols,
// and those strings arrive at login and sign-up forms. Compressed, encrypted and
// media uploads are random bytes, and gwaf inspects their printable runs. Both
// are close to uniform random text, which is what these tests send.
//
// The counts are ratchets rather than zero. Each was measured, the PHP, shell and
// LDAP detectors were then fixed for the variable-variable read, the slash-less
// glob and the two-byte clause pair, and the numbers below are what remains. A
// change that raises one is a false-positive regression; a change that lowers
// one should lower the ceiling with it. The inputs are a fixed xorshift
// sequence, so every run sends the same values and the counts are exact.

// chanceSource is a deterministic xorshift64 stream.
type chanceSource uint64

func (s *chanceSource) next() uint64 {
	x := uint64(*s)
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	*s = chanceSource(x)
	return x >> 11
}

// TestGeneratedPasswordsAreNotBlocked posts generated passwords to a login form.
//
// Before the fixes, 21 of these 4,000 were blocked with a generator's default
// symbol set (one sign-in in two hundred) and 68 with every printable symbol.
func TestGeneratedPasswordsAreNotBlocked(t *testing.T) {
	w := newWAF(t)
	for _, tc := range []struct {
		name     string
		alphabet string
		ceiling  int
	}{
		// Bitwarden's default: no look-alike characters, eight symbols.
		{"default symbols", "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*", 6},
		{"every printable symbol", " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~", 34},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := chanceSource(0x1234567)
			blocked, total := 0, 0
			for _, n := range []int{12, 20} {
				for range 2000 {
					pw := make([]byte, n)
					for i := range pw {
						pw[i] = tc.alphabet[src.next()%uint64(len(tc.alphabet))]
					}
					total++
					tx := w.NewTransaction()
					tx.SetRequestLine("POST", "/login", "HTTP/1.1")
					tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
					tx.ProcessRequestHeaders()
					tx.SetRequestBody([]byte("username=alice&password=" + url.QueryEscape(string(pw))))
					if d := tx.ProcessRequestBody(); d.Blocked() {
						blocked++
						t.Logf("blocked rule=%d password=%q", d.RuleID(), pw)
					}
					tx.Close()
				}
			}
			t.Logf("%d/%d generated passwords blocked", blocked, total)
			if blocked > tc.ceiling {
				t.Errorf("%d/%d generated passwords blocked, ceiling %d", blocked, total, tc.ceiling)
			}
		})
	}
}

// TestRandomUploadsAreRarelyBlocked sends random bytes as a raw body and as a
// multipart file part, standing in for zip, encrypted and compressed uploads.
//
// Before the fixes, 51 of these 2,000 were blocked either way. What remains is mostly short shell command names after a
// separator ("&w", ";ss"), an escaped NUL that the text chain decodes ("\0"),
// and template-injection matches, each recorded for a later round.
func TestRandomUploadsAreRarelyBlocked(t *testing.T) {
	w := newWAF(t)
	for _, tc := range []struct {
		name    string
		ceiling int
		wrap    func(tx interface{ AddRequestHeader(string, string) }, p []byte) []byte
	}{
		{"raw body", 45, func(tx interface{ AddRequestHeader(string, string) }, p []byte) []byte {
			tx.AddRequestHeader("Content-Type", "application/octet-stream")
			return p
		}},
		{"multipart file", 45, func(tx interface{ AddRequestHeader(string, string) }, p []byte) []byte {
			tx.AddRequestHeader("Content-Type", "multipart/form-data; boundary=B")
			b := []byte("--B\r\nContent-Disposition: form-data; name=\"up\"; filename=\"x.zip\"\r\n" +
				"Content-Type: application/zip\r\n\r\n")
			b = append(b, p...)
			return append(b, "\r\n--B--\r\n"...)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := chanceSource(0x2545F4914F6CDD1D)
			blocked := 0
			const total = 2000
			for range total {
				p := make([]byte, 4096)
				for i := range p {
					p[i] = byte(src.next())
				}
				tx := w.NewTransaction()
				tx.SetRequestLine("POST", "/upload", "HTTP/1.1")
				body := tc.wrap(tx, p)
				tx.ProcessRequestHeaders()
				tx.SetRequestBody(body)
				if d := tx.ProcessRequestBody(); d.Blocked() {
					blocked++
				}
				tx.Close()
			}
			t.Logf("%d/%d random uploads blocked", blocked, total)
			if blocked > tc.ceiling {
				t.Errorf("%d/%d random uploads blocked, ceiling %d", blocked, total, tc.ceiling)
			}
		})
	}
}
