// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

// Command golden records what this package makes of descriptor sets, for the
// Rust port to match. It is apart from `gwaf golden` because this module is.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/gsoultan/gwaf/internal/golden"
	"github.com/gsoultan/gwaf/schema/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
)

func main() {
	out := flag.String("o", "grpc.txt", "the file to write")
	n := flag.Int("n", 4000, "how many descriptor sets to make up")
	flag.Parse()
	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	w := bufio.NewWriter(f)
	fmt.Fprintln(w, "gwaf-golden-grpc 1")
	g := gen{rand.New(rand.NewPCG(3, 4))}
	record(w, nil, grpc.Options{})
	for i := range *n {
		doc, err := proto.Marshal(g.set())
		if err != nil {
			log.Fatal(err)
		}
		if i%4 == 0 {
			for range 1 + g.IntN(3) {
				doc[g.IntN(len(doc))] = byte(g.IntN(256))
			}
		}
		record(w, doc, grpc.Options{Strict: g.one(2), AssumeNoBody: g.one(2), MaxDepth: pick(g, 0, 0, 1, 2, 9, 40)})
	}
	if err := errors.Join(w.Flush(), f.Close()); err != nil {
		log.Fatal(err)
	}
}

func record(w *bufio.Writer, doc []byte, opts grpc.Options) {
	ops, report, err := grpc.Compile(doc, opts)
	for _, op := range ops {
		// Go keeps such a name as it is, and the port does not.
		if !utf8.ValidString(op.Path) {
			return
		}
	}
	for _, s := range report.Skipped {
		if strings.Contains(s, `\x`) {
			return
		}
	}
	fmt.Fprintf(w, "D %t %t %d %x\n", opts.Strict, opts.AssumeNoBody, opts.MaxDepth, doc)
	if err != nil {
		fmt.Fprintln(w, "error")
		return
	}
	for _, op := range ops {
		golden.DescribeOperation(w, op)
	}
	fmt.Fprintf(w, "r %d %d %d\n", report.Methods, report.Fields, report.Inert)
	for _, s := range report.Skipped {
		fmt.Fprintf(w, "s %s\n", s)
	}
}

// gen makes up services.
type gen struct{ *rand.Rand }

func (g gen) one(in int) bool { return g.IntN(in) == 0 }

func pick[T any](g gen, from ...T) T { return from[g.IntN(len(from))] }

func (g gen) set() *descriptorpb.FileDescriptorSet {
	set := &descriptorpb.FileDescriptorSet{}
	for range 1 + g.IntN(3) {
		f := &descriptorpb.FileDescriptorProto{Syntax: proto.String("proto3"), Name: proto.String("x.proto")}
		if !g.one(3) {
			f.Package = proto.String(pick(g, "p", "p.v1", ""))
		}
		for i := range 1 + g.IntN(5) {
			f.MessageType = append(f.MessageType, g.message(fmt.Sprintf("M%d", i), 0))
		}
		for range g.IntN(3) {
			s := &descriptorpb.ServiceDescriptorProto{Name: proto.String(pick(g, "S", "T"))}
			for i := range g.IntN(4) {
				s.Method = append(s.Method, &descriptorpb.MethodDescriptorProto{
					Name: proto.String(fmt.Sprintf("Do%d", i)), InputType: proto.String(g.typeName()),
					OutputType: proto.String(g.typeName()), ClientStreaming: proto.Bool(g.one(2)),
				})
			}
			f.Service = append(f.Service, s)
		}
		set.File = append(set.File, f)
	}
	return set
}

func (g gen) typeName() string {
	name := pick(g, ".", ".p.", ".p.v1.") + fmt.Sprintf("M%d", g.IntN(5))
	if g.one(4) {
		name += ".N0"
	}
	return name
}

func (g gen) message(name string, depth int) *descriptorpb.DescriptorProto {
	m := &descriptorpb.DescriptorProto{Name: proto.String(name)}
	fields := g.IntN(6)
	if g.one(100) {
		fields = 1100
	}
	for i := range fields {
		f := &descriptorpb.FieldDescriptorProto{
			Name: proto.String("f"), Number: proto.Int32(int32(i + 1)),
			Type: descriptorpb.FieldDescriptorProto_Type(1 + g.IntN(18)).Enum(),
		}
		if g.one(3) {
			f.Type = descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum()
		}
		if *f.Type == descriptorpb.FieldDescriptorProto_TYPE_MESSAGE || g.one(8) {
			f.TypeName = proto.String(g.typeName())
		}
		if !g.one(3) {
			f.Label = pick(g, descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL, descriptorpb.FieldDescriptorProto_LABEL_REPEATED).Enum()
		}
		m.Field = append(m.Field, f)
	}
	for i := range g.IntN(3) {
		if depth < 2 {
			m.NestedType = append(m.NestedType, g.message(fmt.Sprintf("N%d", i), depth+1))
		}
	}
	return m
}
