// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package golden

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"

	"github.com/gsoultan/gwaf/calibrate"
)

// WriteMeasured records what calibration makes of a corpus with attacks in it,
// in which most rules match something. One without would show that both sides
// count to zero.
//
//	gwaf-golden-calibrate 1
//	q <line of the corpus>
//	b <how many requests match a sure rule>
//	c <rule> <how many requests it matches>
//	s <rule> <how many it runs on> <how many have each of its literals>,...
func WriteMeasured(w io.Writer, benign []calibrate.Request, opts Options) error {
	bw := bufio.NewWriterSize(w, 1<<20)
	fmt.Fprintln(bw, "gwaf-golden-calibrate 1")
	waf, err := calibrate.NewWAF()
	if err != nil {
		return err
	}
	rng := rand.New(rand.NewPCG(opts.Seed, 0x63616c69))
	g := &ruleGen{requestGen: requestGen{bodyGen{rng: rng}}}
	for _, v := range BenignValues(benign) {
		g.seen = append(g.seen, string(v))
	}
	var lines bytes.Buffer
	var requests []request
	for _, cr := range waf.Ruleset().All() {
		for range 20 {
			requests = append(requests, g.against(*cr.Rule))
		}
	}
	for i, r := range requests {
		q := calibrate.Request{Name: fmt.Sprintf("%d \u2028\x01\\/\U0001f600", i), Method: r.method, Target: r.target, Body: string(r.body)}
		if len(r.headers) > 0 {
			q.Headers = map[string]string{}
		}
		for _, h := range r.headers {
			// The order of a map is not one, and two names may be the same one.
			if len(q.Headers) == 0 {
				q.Headers[h.name] = h.value
			}
		}
		if _, query, ok := strings.Cut(r.target, "="); ok && i%3 == 0 {
			q.Args = map[string]string{"arg": query}
		}
		line, err := json.Marshal(q)
		if err != nil {
			return err
		}
		lines.Write(append(line, '\n'))
	}
	for i := range benign {
		if i%10 == 0 && len(benign[i].Headers) < 2 && len(benign[i].Args) < 2 {
			line, err := json.Marshal(benign[i])
			if err != nil {
				return err
			}
			lines.Write(append(line, '\n'))
		}
	}
	for line := range bytes.Lines(lines.Bytes()) {
		fmt.Fprintf(bw, "q %s", line)
	}

	corpus, err := calibrate.LoadCorpus(&lines)
	if err != nil {
		return err
	}
	report, err := calibrate.Run(waf, corpus)
	if err != nil {
		return err
	}
	fmt.Fprintf(bw, "b %d\n", report.Blocking)
	for _, r := range report.Rules {
		fmt.Fprintf(bw, "c %d %d\n", r.ID, r.Hits)
	}
	runs, err := calibrate.Selectivity(waf, corpus)
	if err != nil {
		return err
	}
	for _, r := range runs.Rules {
		var counts []string
		for _, l := range r.Literals {
			counts = append(counts, fmt.Sprint(l.Requests))
		}
		fmt.Fprintf(bw, "s %d %d %s\n", r.ID, r.Nominated, strings.Join(counts, ","))
	}
	return bw.Flush()
}
