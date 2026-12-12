// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build !goexperiment.jsonv2

package audit

// invalidByteWidth is how many bytes encoding/json writes for one byte that is
// not valid UTF-8: the v1 encoder writes it as the six-byte escape `\ufffd`.
// See jsonwidth_v2.go for why this depends on a build tag.
const invalidByteWidth = len(`\u0000`) // the same width as `\ufffd`
