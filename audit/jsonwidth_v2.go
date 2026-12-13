// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build goexperiment.jsonv2

package audit

// invalidByteWidth is how many bytes encoding/json writes for one byte that is
// not valid UTF-8.
//
// Go 1.27 turned the jsonv2 experiment on by default, and under it
// encoding/json's Marshal runs on the v2 encoder, which replaces each such byte
// with U+FFFD written as itself: three bytes, not the six of the `\ufffd`
// escape the v1 encoder writes. Which one is linked is a build-time choice the
// embedder makes (GOEXPERIMENT=nojsonv2 restores v1), so the width is chosen
// by the same build tag that chooses the encoder, and
// FuzzEncodedWidthIsWhatJSONWrites holds the claim under either.
const invalidByteWidth = len("\ufffd") // utf8.RuneLen(utf8.RuneError)
