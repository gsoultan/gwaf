// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package grpc_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gsoultan/gwaf"
	"github.com/gsoultan/gwaf/schema"
	gwafgrpc "github.com/gsoultan/gwaf/schema/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
)

const (
	tString  = descriptorpb.FieldDescriptorProto_TYPE_STRING
	tBytes   = descriptorpb.FieldDescriptorProto_TYPE_BYTES
	tInt32   = descriptorpb.FieldDescriptorProto_TYPE_INT32
	tMessage = descriptorpb.FieldDescriptorProto_TYPE_MESSAGE
)

func descriptorField(number int32, kind descriptorpb.FieldDescriptorProto_Type, typeName string) *descriptorpb.FieldDescriptorProto {
	return &descriptorpb.FieldDescriptorProto{
		Name: proto.String(fmt.Sprintf("f%d", number)), Number: proto.Int32(number), Type: kind.Enum(),
		TypeName: proto.String(typeName),
	}
}

// service describes S, with a method for each message that takes it.
func service(messages ...*descriptorpb.DescriptorProto) []byte {
	methods := make([]*descriptorpb.MethodDescriptorProto, len(messages))
	for i, m := range messages {
		methods[i] = &descriptorpb.MethodDescriptorProto{Name: m.Name, InputType: proto.String("." + m.GetName())}
	}
	b, err := proto.Marshal(&descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{{
		MessageType: messages,
		Service:     []*descriptorpb.ServiceDescriptorProto{{Name: proto.String("S"), Method: methods}},
	}}})
	if err != nil {
		panic(err)
	}
	return b
}

func TestValidCallsPass(t *testing.T) {
	numbers := descriptorField(2, tInt32, "")
	numbers.Label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()
	doc := service(
		&descriptorpb.DescriptorProto{Name: proto.String("All"), Field: []*descriptorpb.FieldDescriptorProto{
			descriptorField(1, tString, ""), numbers, descriptorField(3, tBytes, ""),
			descriptorField(4, tMessage, ".not.Here"), descriptorField(5, tInt32, ""),
		}},
		&descriptorpb.DescriptorProto{Name: proto.String("Empty")},
	)
	s, report, err := gwafgrpc.Parse(doc, gwafgrpc.Options{Strict: true, AssumeNoBody: true})
	if err != nil {
		t.Fatal(err)
	}
	w, err := gwaf.New(gwaf.WithSchema(s))
	if err != nil {
		t.Fatal(err)
	}
	// A string inside a message, as the bytes of one.
	inner := pbField(6, "hello")[5:]
	for name, c := range map[string][2]string{
		"text":                              {"All", pbField(1, "hello")},
		"text that also reads as a message": {"All", pbField(1, "J 0123456789abcdefghijklmnopqrstuv")},
		"numbers in one field":              {"All", pbField(2, "\x01\x02\xac\x02")},
		"a message in bytes":                {"All", pbField(3, inner)},
		"a message of an unknown type":      {"All", pbField(4, inner)},
		"an empty message":                  {"Empty", "\x00\x00\x00\x00\x00"},
	} {
		if d := call(t, w, "/S/"+c[0], c[1]); d.Blocked() {
			t.Errorf("%s is refused: %s\n%s", name, d.Message(), report)
		}
	}
	for name, c := range map[string][2]string{
		"text for a number": {"All", pbField(5, "hello")},
		"an unknown field":  {"All", pbField(9, "hello")},
		"a field of Empty":  {"Empty", pbField(1, "hello")},
	} {
		if d := call(t, w, "/S/"+c[0], c[1]); !d.Blocked() {
			t.Errorf("%s is accepted", name)
		}
	}
}

// TestMessagesThatMultiply covers types that hold many of the next. Seven levels
// of ten are ten million paths, and each of them costs memory and is compared
// with the fields of every request.
func TestMessagesThatMultiply(t *testing.T) {
	var messages []*descriptorpb.DescriptorProto
	for i := range 10 {
		m := &descriptorpb.DescriptorProto{Name: proto.String(fmt.Sprintf("M%d", i))}
		for f := range int32(10) {
			m.Field = append(m.Field, descriptorField(f+1, tMessage, fmt.Sprintf(".M%d", (i+1)%10)))
		}
		messages = append(messages, m)
	}
	ops, report, err := gwafgrpc.Compile(service(messages...), gwafgrpc.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range ops {
		if n := len(op.Body); n < 10 || n > 1024 {
			t.Errorf("%s has %d fields", op.Path, n)
		}
		if f := op.Body[len(op.Body)-1]; f.Kind != schema.KindObject || strings.Count(f.Name, ".") != 1 {
			t.Errorf("the last field is %+v, want the last of the second level", f)
		}
	}
	if !strings.Contains(report.String(), "too many fields") {
		t.Errorf("the report does not say that levels were left out:\n%s", report)
	}
}
