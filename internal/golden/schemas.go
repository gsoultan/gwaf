// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package golden

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math/rand/v2"

	"github.com/gsoultan/gwaf/schema"
	"github.com/gsoultan/gwaf/schema/infer"
)

// DescribeOperation writes a route and its fields.
//
//	o <method> <path> <strict> <no body> <optional body>
//	q <name> <kind> <format> <required> <nullable> <max length> <enum value>...
//	b <the same, for a field of the body>
func DescribeOperation(w io.Writer, op schema.Operation) {
	fmt.Fprintf(w, "o %s %x %t %t %t\n", op.Method, op.Path, op.Strict, op.NoBody, op.OptionalBody)
	describeFields(w, "q", op.Query)
	describeFields(w, "b", op.Body)
}

func describeFields(w io.Writer, place string, fields []schema.Field) {
	for _, f := range fields {
		fmt.Fprintf(w, "%s %x %s %s %t %t %d", place, f.Name, f.Kind, f.Format, f.Required, f.Nullable, f.MaxLength)
		for _, v := range f.Enum {
			fmt.Fprintf(w, " %x", v)
		}
		fmt.Fprintln(w)
	}
}

// WriteInferred records what is learned from generated traffic.
//
//	gwaf-golden-infer 1
//	L <max operations> <max fields> <max name length> <min samples>
//	r <method> <path> [<name> <value>]...
//	<the draft, as of DescribeOperation>
//	s <observed> <dropped operations> <dropped fields>
//	d <the draft as an OpenAPI document>
func WriteInferred(w io.Writer, opts Options) error {
	bw := bufio.NewWriterSize(w, 1<<20)
	fmt.Fprintln(bw, "gwaf-golden-infer 1")
	rng := rand.New(rand.NewPCG(opts.Seed, 0x696e666572))
	for range opts.Mutations / 40 {
		limits := infer.Limits{
			MaxOperations: 1 + rng.IntN(8), MaxFields: 1 + rng.IntN(6),
			MaxNameLength: 8 + rng.IntN(60), MinSamples: 1 + rng.IntN(4),
		}
		fmt.Fprintf(bw, "L %d %d %d %d\n", limits.MaxOperations, limits.MaxFields, limits.MaxNameLength, limits.MinSamples)
		l := infer.New(limits)
		for range rng.IntN(60) {
			method, path, query := traffic(rng)
			fmt.Fprintf(bw, "r %x %x", method, path)
			for _, p := range query {
				fmt.Fprintf(bw, " %s %s", hexOf([]byte(p.Name)), hexOf([]byte(p.Value)))
			}
			fmt.Fprintln(bw)
			l.Observe(method, path, query)
		}
		draft := l.Draft()
		for _, op := range draft {
			DescribeOperation(bw, op)
		}
		st := l.Stats()
		fmt.Fprintf(bw, "s %d %d %d\n", st.Observed, st.DroppedOperations, st.DroppedFields)
		var doc bytes.Buffer
		if err := infer.WriteOpenAPI(&doc, "a <b> & \"c\" é", draft); err != nil {
			return err
		}
		fmt.Fprintf(bw, "d %x\n", doc.Bytes())
	}
	return bw.Flush()
}

func traffic(rng *rand.Rand) (method, path string, query []infer.Pair) {
	pick := func(from ...string) string { return from[rng.IntN(len(from))] }
	values := []string{
		"1", "-20", "007", "1.5", "1e9", "true", "0", "false", "TRUE", "", "abc", "é", "2026-10-05", "2026-13-05",
		"2026-10-05T10:00:00Z", "2026-10-05 10:00:00+02:00", "123e4567-e89b-12d3-a456-426614174000",
		"0123456789abcdef", "0123456789abcde", "cafe", "x0123456789012345678901234567890123456789", "99999999999999999999",
	}
	for range 1 + rng.IntN(3) {
		path += "/" + pick("orders", "users", pick(values...))
	}
	if rng.IntN(20) == 0 {
		path = pick("", "/", "orders", "/a b", "//", "/a/", "/1/2/3/4/5/6/7/8/9/a/b/c/d/e/f/g/h", "/\x7f", "*")
	}
	// Few columns for most requests, so that some parameters keep to one kind.
	column := rng.IntN(4) * 5
	for range rng.IntN(5) {
		name := pick("id", "page", "q", "<x>", `a"b\`, "a&b", "a b", "", "naïve", "a_rather_long_name_for_a_parameter")
		query = append(query, infer.Pair{Name: name, Value: values[(column+len(name)+rng.IntN(3))%len(values)]})
	}
	return pick("GET", "get", "Post", "DELETE", "BREW", "HEAD", ""), path, query
}
