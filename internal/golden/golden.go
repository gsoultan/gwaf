// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

// Package golden records what the Go engine computes, so the Rust port can be
// held to the same answers.
//
// The file is generated rather than committed: a recorded answer that is not
// regenerated from today's Go code drifts from it silently, and then the port
// is being checked against a version of gwaf nobody runs.
//
// The format is one record per line, space separated, with bytes in hex and "-"
// for an empty field, because the Rust side has no dependencies and so no JSON
// parser.
//
//	gwaf-golden 1
//	transform <index> <name>
//	group <index> <phase> <transform,...>
//	rule <group> <index> <rule id> <unconditional 0|1> <literal>...
//	set <name>
//	value <fuel limit> <bytes>
//	t <transform> <length> <fnv1a-64 of output>      only when it changed the value
//	r <kind> <length> <fnv1a-64>                     each reading after the value itself
//	g <group> <changed 0|1> <length> <fnv1a-64> <fuel spent so far> <candidate,...>
//	x <group>                                        fuel ran out in this group
package golden

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand/v2"
	"slices"
	"strings"

	"github.com/gsoultan/gwaf/calibrate"
	"github.com/gsoultan/gwaf/internal/bitset"
	"github.com/gsoultan/gwaf/internal/budget"
	"github.com/gsoultan/gwaf/internal/engine"
	"github.com/gsoultan/gwaf/internal/interpret"
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/rules/transform"
	"github.com/gsoultan/gwaf/types"
)

// transforms is every transform the port must reproduce. transform.All leaves
// two out, and both are in the core ruleset.
var transforms = append(slices.Clone(transform.All),
	transform.HexEscapeDecode, transform.NumericHost)

// Set is a named group of values. Benchmarks use one set, so the benign numbers
// are not diluted by mutated garbage.
type Set struct {
	Name   string
	Values [][]byte
}

// Options controls Write.
type Options struct {
	// Mutations is how many mutated values to add to the corpora.
	Mutations int
	// Seed makes the mutated values repeatable.
	Seed uint64
	// FuelEvery gives every nth value a budget too small to finish, so running
	// out of fuel is checked as well as having enough. Zero disables it.
	FuelEvery int
}

// BenignValues returns the distinct values of a request corpus in order.
func BenignValues(corpus []calibrate.Request) [][]byte {
	var out [][]byte
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, []byte(s))
		}
	}
	// Map order is random, and a file that differs between runs cannot be
	// compared with yesterday's.
	addMap := func(m map[string]string) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			add(m[k])
		}
	}
	for i := range corpus {
		r := &corpus[i]
		add(r.Target)
		addMap(r.Headers)
		addMap(r.Args)
		add(r.Body)
	}
	return out
}

// Write records the ruleset's groups and the Go engine's answer for each value.
func Write(w io.Writer, rs *rules.Ruleset, sets []Set, opts Options) error {
	bw := bufio.NewWriterSize(w, 1<<20)
	fmt.Fprintln(bw, "gwaf-golden 1")
	for i, t := range transforms {
		fmt.Fprintf(bw, "transform %d %s\n", i, t.Name())
	}

	groups, literals, err := writeGroups(bw, rs)
	if err != nil {
		return err
	}
	if opts.Mutations > 0 {
		sets = append(slices.Clone(sets), Set{
			Name:   "mutated",
			Values: mutate(sets, literals, opts),
		})
	}

	rec := recorder{w: bw, groups: groups}
	n := 0
	for _, s := range sets {
		fmt.Fprintf(bw, "set %s\n", s.Name)
		for _, v := range s.Values {
			n++
			limit := budget.DefaultLimit
			if opts.FuelEvery > 0 && n%opts.FuelEvery == 0 {
				limit = budget.Fuel(len(v)*(n/opts.FuelEvery%12) + 1)
			}
			rec.value(v, limit)
		}
	}
	return bw.Flush()
}

func writeGroups(w io.Writer, rs *rules.Ruleset) ([][]*rules.ChainGroup, [][]byte, error) {
	var phases [][]*rules.ChainGroup
	var literals [][]byte
	seen := map[string]bool{}
	index := 0
	for p := types.PhaseRequestHeaders; p <= types.PhaseLogging; p++ {
		groups := rs.Groups(p)
		if len(groups) == 0 {
			continue
		}
		phases = append(phases, groups)
		for _, g := range groups {
			names := make([]string, len(g.Transforms))
			for i, t := range g.Transforms {
				k := slices.Index(transforms, t)
				if k < 0 {
					return nil, nil, fmt.Errorf("golden: transform %q is not recorded; add it to transforms", t.Name())
				}
				names[i] = fmt.Sprint(k)
			}
			fmt.Fprintf(w, "group %d %d %s\n", index, p, join(names))
			for i, cr := range g.Rules {
				lits, _ := cr.Rule.Op.Literals()
				fmt.Fprintf(w, "rule %d %d %d %d", index, i, cr.Rule.ID, bit(cr.Unconditional()))
				if !cr.Unconditional() {
					for _, l := range lits {
						fmt.Fprintf(w, " %s", hexOf([]byte(l)))
						if !seen[l] {
							seen[l] = true
							literals = append(literals, []byte(l))
						}
					}
				}
				fmt.Fprintln(w)
			}
			index++
		}
	}
	return phases, literals, nil
}

type recorder struct {
	w        io.Writer
	groups   [][]*rules.ChainGroup
	tracer   engine.Tracer
	scratch  []byte
	readings interpret.Set
}

func (r *recorder) value(v []byte, limit budget.Fuel) {
	fmt.Fprintf(r.w, "value %d %s\n", limit, hexOf(v))
	for i, t := range transforms {
		r.scratch = slices.Grow(r.scratch[:0], t.MaxOutputLen(len(v)))
		if out, changed := t.Apply(r.scratch[:0], v); changed {
			fmt.Fprintf(r.w, "t %d %d %x\n", i, len(out), sum(out))
		}
	}
	r.readings.Build(v, interpret.Detect(v))
	for _, x := range r.readings.All()[1:] {
		fmt.Fprintf(r.w, "r %d %d %x\n", x.Class, len(x.Bytes), sum(x.Bytes))
	}
	base := 0
	for _, groups := range r.groups {
		var m budget.Meter
		m.Reset(limit)
		next := 0
		ok := r.tracer.Trace(groups, v, &m, func(g int, data []byte, changed bool, set *bitset.Set) {
			var ids []string
			set.All(func(c int) bool { ids = append(ids, fmt.Sprint(c)); return true })
			fmt.Fprintf(r.w, "g %d %d %d %x %d %s\n", base+g, bit(changed), len(data), sum(data), m.Spent(), join(ids))
			next = g + 1
		})
		if !ok {
			fmt.Fprintf(r.w, "x %d\n", base+next)
		}
		base += len(groups)
	}
}

// fragments are the byte sequences the transforms and the automaton treat
// specially. Random bytes almost never form one.
var fragments = []string{
	"%", "%2", "%2e", "%2F", "%00", "%zz", "+", "\\", "\\x", "\\x2f", "\\u002f", "\\uD800", "\\ufffd", "\\u00e9",
	"\\0", "\\377", "\\777", "\\n", "\\65 ", "\\000065", "\\\r\n", "\\\n", "..", "/", "//", "/../", "\\..\\", "./", "../",
	"/*", "*/", "--", "#", "^", "\"", "'", ",", ";", "(", " /", " (", "  ", "\t", "\r\n", "\v", "\f", "\x00", "\xff", "\xc3\xa9",
	"0x7f.1", "127.1", "0177.0.0.1", "169.16689662", "0xa9fea9fe", "http://127.1/", "@0x7f000001", "1.1.1.1", "08.1", "1.2.3.4.5",
	"=000000000000000177.0.0.1 ", "=0000000000000000177.0.0.1 ", "=", "QUJD", "==",
	"%25", "%2525", "%252f", "%%32%66", "%2\x15", "%u002f", "%uFF0F", "%u0141", "%EF%BC%8F", "\uff0f", "\u2215", "%CA%BC", "%E2%80%B2",
	"+ADw-", "%2BADw-", "+-", "+AGEAYg-", "&lt;", "&#60;", "&#x3c", "&#xFFFFFFFF;", "&#x1F600;", "&Tab;", "%26lt;", "%26%2360;", "<a", "%3C/b",
	"' + '", "\" . \"", "'.'", "`+`", "\\x41", "\\101", "\\400", "\xff\xfe", "\xfe\xff", "a\x00b\x00", "\x00", "%00", "\xc0\xaf", "%c0%af", "%c1%9c",
	"\xe0\x80\xaf", "%e0%81%81", "%5c", "\\..\\",
}

func mutate(sets []Set, literals [][]byte, opts Options) [][]byte {
	rng := rand.New(rand.NewPCG(opts.Seed, 0x67776166))
	var seeds [][]byte
	for _, s := range sets {
		seeds = append(seeds, s.Values...)
	}
	out := make([][]byte, 0, opts.Mutations)
	for range opts.Mutations {
		v := []byte{}
		if len(seeds) > 0 && rng.IntN(4) != 0 {
			v = slices.Clone(seeds[rng.IntN(len(seeds))])
			if len(v) > 512 {
				at := rng.IntN(len(v) - 512)
				v = v[at : at+512]
			}
		}
		for range 1 + rng.IntN(8) {
			v = mutateOnce(rng, v, literals)
		}
		out = append(out, v)
	}
	return out
}

func mutateOnce(rng *rand.Rand, v []byte, literals [][]byte) []byte {
	at := rng.IntN(len(v) + 1)
	switch rng.IntN(7) {
	case 0, 1:
		return slices.Insert(v, at, []byte(fragments[rng.IntN(len(fragments))])...)
	case 2, 3:
		if len(literals) == 0 {
			return v
		}
		lit := slices.Clone(literals[rng.IntN(len(literals))])
		// Half of them cut short or case-flipped: a literal that nearly
		// matches is what sends the automaton down its failure links.
		if len(lit) > 1 && rng.IntN(2) == 0 {
			lit = lit[:1+rng.IntN(len(lit)-1)]
		}
		for i := range lit {
			if rng.IntN(3) == 0 && lit[i] >= 'a' && lit[i] <= 'z' {
				lit[i] -= 'a' - 'A'
			}
		}
		return slices.Insert(v, at, lit...)
	case 4:
		if at < len(v) {
			v[at] = byte(rng.IntN(256))
		}
		return v
	case 5:
		if at < len(v) {
			return slices.Delete(v, at, min(len(v), at+1+rng.IntN(4)))
		}
		return v
	default:
		if at < len(v) {
			end := min(len(v), at+1+rng.IntN(16))
			return slices.Insert(v, at, slices.Clone(v[at:end])...)
		}
		return v
	}
}

func sum(b []byte) uint64 {
	h := fnv.New64a()
	_, _ = h.Write(b)
	return h.Sum64()
}

func hexOf(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

func join(parts []string) string {
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}
