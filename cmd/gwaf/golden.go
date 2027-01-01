// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"

	"github.com/gsoultan/gwaf/calibrate"
	"github.com/gsoultan/gwaf/internal/golden"
)

// runGolden records the engine's answers for the Rust port to be checked
// against. See internal/golden for the format.
func runGolden(args []string) error {
	fs := flag.NewFlagSet("golden", flag.ExitOnError)
	out := fs.String("o", "", "directory to write to (required)")
	corpusPath := fs.String("corpus", "testdata/corpus/benign.jsonl", "JSON Lines file of benign requests")
	evasionPath := fs.String("evasion", "testdata/evasion_encodings.json", "encoded attack paths")
	mutations := fs.Int("mutations", 200000, "mutated values to add")
	only := fs.String("only", "", "write just this file")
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

	sets := []golden.Set{
		{Name: "benign", Values: golden.BenignValues(corpus)},
		{Name: "evasion", Values: attacks},
	}
	opts := golden.Options{Mutations: *mutations, Seed: *seed, FuelEvery: 16}
	files := map[string]func(io.Writer) error{
		"golden.txt": func(w io.Writer) error {
			return golden.Write(w, waf.Ruleset(), sets, opts)
		},
		"detectors.txt": func(w io.Writer) error {
			return golden.WriteDetectors(w, sets, opts)
		},
		"bodies.txt": func(w io.Writer) error {
			return golden.WriteBodies(w, opts)
		},
		"decisions.txt": func(w io.Writer) error {
			return golden.WriteDecisions(w, opts)
		},
		"rulesets.txt": func(w io.Writer) error {
			return golden.WriteRulesets(w, sets, opts)
		},
		"infer.txt": func(w io.Writer) error {
			return golden.WriteInferred(w, opts)
		},
		"calibrate.txt": func(w io.Writer) error {
			return golden.WriteMeasured(w, corpus, opts)
		},
	}
	if *only != "" {
		maps.DeleteFunc(files, func(name string, _ func(io.Writer) error) bool { return name != *only })
		if len(files) == 0 {
			return fmt.Errorf("golden: there is no file %q", *only)
		}
	}
	failed := make(chan error)
	for name, write := range files {
		go func() { failed <- writeFile(filepath.Join(*out, name), write) }()
	}
	for range files {
		err = errors.Join(err, <-failed)
	}
	return err
}

func writeFile(path string, write func(io.Writer) error) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("golden: %w", err)
	}
	return errors.Join(write(f), f.Close())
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
