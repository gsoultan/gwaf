// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package gwaf_test

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/gsoultan/gwaf"
	"github.com/gsoultan/gwaf/types"
)

// A protobuf field was recorded as sent where the same field of a JSON body is
// also decoded, so base64 hid an attack from gRPC alone.
func TestBase64InAProtobufFieldIsDecoded(t *testing.T) {
	attack := base64.StdEncoding.EncodeToString([]byte("1' UNION SELECT password, 1 FROM users WHERE '1'='1' -- x"))
	message := append(binary.AppendUvarint([]byte{0x0a}, uint64(len(attack))), attack...)
	framed := append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(message))), message...)
	waf := newWAF(t)
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.SetRequestLine("POST", "/users.Users/Get", "HTTP/2.0")
	tx.AddRequestHeader("Content-Type", "application/grpc")
	tx.ProcessRequestHeaders()
	tx.SetRequestBody(framed)
	if d := tx.ProcessRequestBody(); !d.Blocked() || d.Reason() != gwaf.ReasonRule {
		t.Errorf("got %s, want the attack blocked", d)
	}
}

// The text found inside binary values counted against the limit on the fields of
// the document around them, so a few images made valid JSON unreadable.
func TestTextInBinaryValuesIsNotCountedAsFields(t *testing.T) {
	image := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("\x00\x01\x02ordinary"), 300))
	var fields []string
	for i := range 6 {
		fields = append(fields, fmt.Sprintf(`"image%d":%q`, i, image))
	}
	waf := newWAF(t)
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.SetRequestLine("POST", "/", "HTTP/1.1")
	tx.AddRequestHeader("Content-Type", "application/json")
	tx.ProcessRequestHeaders()
	tx.SetRequestBody([]byte("{" + strings.Join(fields, ",") + "}"))
	if d := tx.ProcessRequestBody(); d.Blocked() || tx.BodyParseError() != "" {
		t.Errorf("got %s, parse error %q", d, tx.BodyParseError())
	}
}

// The body decoded from base64 was in the buffer its own fields were then
// decoded into, so a field was recorded after the attempt to decode it had
// written over it.
func TestAFieldOfABase64BodyIsRecordedAsSent(t *testing.T) {
	const field = "alphabetalphabetalphabetalphabetalphabet"
	message := fmt.Appendf(nil, `{"a":%q}`, field)
	framed := append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(message))), message...)
	sent := base64.StdEncoding.EncodeToString(framed)
	set := blockOn(1_000_001, field)
	set[0].Phase = types.PhaseRequestBody
	waf := newWAF(t, gwaf.WithoutCoreRuleset(), gwaf.WithRuleset(set))
	// The buffer is only shared once an earlier request has made it large enough.
	for range 5 {
		tx := waf.NewTransaction()
		tx.SetRequestLine("POST", "/users.Users/Get", "HTTP/1.1")
		tx.ProcessRequestHeaders()
		tx.SetRequestBody([]byte(sent))
		if d := tx.ProcessRequestBody(); !d.Blocked() {
			t.Errorf("got %s, want the field matched", d)
		}
		tx.Close()
	}
}
