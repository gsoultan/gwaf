// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package body

import (
	"slices"
	"testing"
)

// A finding in binary data says where in it the text was.
func TestTextInBinaryIsNamedByItsOffset(t *testing.T) {
	var p Parser
	p.Reset(DefaultLimits())
	var names []string
	p.ExtractText([]byte("body"), []byte("\x00\x01printable\x00\x00also text"),
		func(name, _ []byte, _ Kind) bool {
			names = append(names, string(name))
			return true
		})
	if want := []string{"body@2", "body@13"}; !slices.Equal(names, want) {
		t.Errorf("got %q, want %q", names, want)
	}
}
