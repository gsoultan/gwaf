// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/gsoultan/gwaf/calibrate"
	"github.com/gsoultan/gwaf/internal/golden"
)

// runGolden records the engine's answers for the Rust port to be checked
// against. See internal/golden for the format.
func runGolden(args []string) error {
	fs := flag.NewFlagSet("golden", flag.ExitOnError)
	out := fs.String("o", "", "file to write (required)")
	corpusPath := fs.String("corpus", "testdata/corpus/benign.jsonl", "JSON Lines file of benign requests")
	evasionPath := fs.String("evasion", "testdata/evasion_encodings.json", "encoded attack paths")
	mutations := fs.Int("mutations", 200000, "mutated values to add")
	seed := fs.Uint64("seed", 1, "seed for the mutated values")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return fmt.Errorf("golden: -o is required")
	}

	corpus, err := calibrate.LoadCorpusFile(*corpusPath)
	if err != nil {
		return err
	}
	attacks, err := loadEvasion(*evasionPath)
	if err != nil {
		return err
	}
	waf, err := calibrate.NewWAF()
	if err != nil {
		return err
	}

	f, err := os.Create(*out)
	if err != nil {
		return fmt.Errorf("golden: %w", err)
	}
	sets := []golden.Set{
		{Name: "benign", Values: golden.BenignValues(corpus)},
		{Name: "evasion", Values: attacks},
	}
	err = golden.Write(f, waf.Ruleset(), sets, golden.Options{
		Mutations: *mutations, Seed: *seed, FuelEvery: 16,
	})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func loadEvasion(path string) ([][]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("golden: %w", err)
	}
	var doc struct {
		Cases []struct {
			Path string `json:"path"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("golden: %s: %w", path, err)
	}
	var out [][]byte
	for _, c := range doc.Cases {
		out = append(out, []byte(c.Path))
		if _, q, ok := strings.Cut(c.Path, "?"); ok {
			out = append(out, []byte(q))
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("golden: %s has no cases", path)
	}
	return out, nil
}
