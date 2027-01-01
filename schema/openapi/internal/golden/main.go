// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

// Command golden records what this package makes of documents, for the Rust port
// to match. It is apart from `gwaf golden` because this module is.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"strings"

	"github.com/gsoultan/gwaf/schema"
	"github.com/gsoultan/gwaf/schema/openapi"
	"gopkg.in/yaml.v3"
)

func main() {
	out := flag.String("o", "openapi.txt", "the file to write")
	n := flag.Int("n", 2500, "how many documents to make up")
	flag.Parse()
	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	w := bufio.NewWriter(f)
	fmt.Fprintln(w, "gwaf-golden-openapi 1")
	for _, doc := range written {
		record(w, []byte(doc), openapi.Options{})
		record(w, []byte(doc), openapi.Options{Strict: true, AssumeNoBody: true})
	}
	g := gen{rand.New(rand.NewPCG(1, 2))}
	for range *n {
		record(w, g.document(), openapi.Options{Strict: g.one(2), AssumeNoBody: g.one(3)})
	}
	if err := errors.Join(w.Flush(), f.Close()); err != nil {
		log.Fatal(err)
	}
}

func record(w *bufio.Writer, doc []byte, opts openapi.Options) {
	fmt.Fprintf(w, "D %t %t %x\n", opts.Strict, opts.AssumeNoBody, doc)
	ops, report, err := openapi.Compile(doc, opts)
	switch {
	case errors.Is(err, openapi.ErrNotOpenAPI):
		fmt.Fprintln(w, "error not_openapi")
		return
	case errors.Is(err, openapi.ErrUnsupportedVersion):
		fmt.Fprintln(w, "error version")
		return
	case errors.Is(err, openapi.ErrTooComplex):
		fmt.Fprintln(w, "error complex")
		return
	case err != nil:
		fmt.Fprintln(w, "error document")
		return
	}
	for _, op := range ops {
		fmt.Fprintf(w, "o %s %x %t %t %t\n", op.Method, op.Path, op.Strict, op.NoBody, op.OptionalBody)
		fields(w, "q", op.Query)
		fields(w, "b", op.Body)
	}
	fmt.Fprintf(w, "r %d %d %d\n", report.Operations, report.Fields, report.Inert)
	for _, s := range report.Skipped {
		fmt.Fprintf(w, "s %s\n", s)
	}
}

func fields(w *bufio.Writer, place string, all []schema.Field) {
	for _, f := range all {
		fmt.Fprintf(w, "%s %x %s %s %t %t %d", place, f.Name, f.Kind, f.Format, f.Required, f.Nullable, f.MaxLength)
		for _, v := range f.Enum {
			fmt.Fprintf(w, " %x", v)
		}
		fmt.Fprintln(w)
	}
}

// gen makes up documents out of what OpenAPI has and what people get wrong.
type gen struct{ *rand.Rand }

type object = map[string]any

func (g gen) one(in int) bool { return g.IntN(in) == 0 }

func pick[T any](g gen, from ...T) T { return from[g.IntN(len(from))] }

func (g gen) document() []byte {
	paths := object{}
	for range 1 + g.IntN(3) {
		item := object{}
		for range 1 + g.IntN(2) {
			item[pick(g, "get", "post", "put", "delete", "patch", "head", "options", "trace")] = g.operation()
		}
		if g.one(4) {
			item["parameters"] = g.parameters()
		}
		if g.one(12) {
			item["$ref"] = "#/components/pathItems/a"
		}
		if g.one(5) {
			item["summary"] = "a thing"
		}
		paths[pick(g, "/a", "/a/{id}", "b", "/c/*", "", "/é")] = item
	}
	components := object{}
	schemas, params, bodies := object{}, object{}, object{}
	for i := range 6 {
		schemas[fmt.Sprintf("S%d", i)] = g.schema(0)
		params[fmt.Sprintf("P%d", i)] = g.parameter()
		bodies[fmt.Sprintf("B%d", i)] = g.body()
	}
	components["schemas"], components["parameters"], components["requestBodies"] = schemas, params, bodies
	if g.one(4) {
		components["securitySchemes"] = object{
			"k": object{"type": "apiKey", "in": pick(g, "query", "header"), "name": pick(g, "api_key", "a", "")},
			"l": object{"type": pick(g, "http", "apiKey"), "in": "query", "name": "key"},
		}
	}
	doc := object{"openapi": pick[any](g, "3.0.3", "3.1.0", "3.1.0", 3.1, "3."), "paths": paths, "components": components}
	if g.one(10) {
		doc["webhooks"] = object{"w": object{"post": g.operation()}}
	}
	if g.one(40) {
		doc["openapi"] = pick[any](g, nil, "2.0", "4.0.0", "")
	}
	if g.one(40) {
		doc["swagger"] = "2.0"
	}
	if g.one(3) {
		out, err := json.MarshalIndent(doc, "", pick(g, "", "  ", "\t"))
		if err != nil {
			log.Fatal(err)
		}
		return out
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		log.Fatal(err)
	}
	return out
}

func (g gen) operation() object {
	op := object{"operationId": "x"}
	if !g.one(3) {
		op["parameters"] = g.parameters()
	}
	if !g.one(3) {
		op["requestBody"] = g.body()
	}
	return op
}

func (g gen) parameters() []any {
	out := []any{}
	for range g.IntN(5) {
		out = append(out, g.parameter())
	}
	return out
}

func (g gen) parameter() object {
	if g.one(5) {
		return object{"$ref": g.ref("parameters", "P")}
	}
	p := object{
		"name": pick(g, "a", "b", "ids[]", "page", "status", "X-Trace"),
		"in":   pick(g, "query", "query", "query", "Query", "header", "path", "cookie", "body"),
	}
	switch g.IntN(8) {
	case 0:
		p["content"] = object{"application/json": object{"schema": g.schema(2)}}
	case 1:
	default:
		p["schema"] = g.schema(1)
	}
	if g.one(3) {
		p["required"] = g.one(2)
	}
	if g.one(4) {
		p["style"] = pick(g, "deepObject", "form", "pipeDelimited")
	}
	return p
}

func (g gen) body() object {
	if g.one(5) {
		return object{"$ref": g.ref("requestBodies", "B")}
	}
	content := object{}
	for range g.IntN(3) {
		media := object{}
		if !g.one(8) {
			media["schema"] = g.schema(0)
		}
		content[pick(g, "application/json", "application/json", "application/json; charset=utf-8",
			"application/x-www-form-urlencoded", "multipart/form-data", "application/vnd.api+json",
			"application/problem+json", "text/json", "application/xml", "text/plain")] = media
	}
	b := object{"content": content}
	if g.one(2) {
		b["required"] = g.one(2)
	}
	return b
}

func (g gen) ref(section, prefix string) string {
	if g.one(12) {
		return pick(g, "https://example.com/x.yaml#/Foo", "#/components/"+section+"/", "#/components/"+section+"/a/b",
			"#/components/"+section+"/Missing", "#/definitions/A")
	}
	return fmt.Sprintf("#/components/%s/%s%d", section, prefix, g.IntN(6))
}

func (g gen) schema(depth int) object {
	s := object{}
	if g.one(4) {
		s["$ref"] = g.ref("schemas", "S")
		if g.one(5) {
			s["nullable"] = true
		}
		return s
	}
	if depth < 3 && g.one(5) {
		parts := []any{}
		for range 1 + g.IntN(3) {
			if g.one(4) {
				parts = append(parts, object{"type": "null"})
				continue
			}
			parts = append(parts, g.schema(depth+1))
		}
		s[pick(g, "allOf", "allOf", "anyOf", "oneOf")] = parts
		if g.one(2) {
			return s
		}
	}
	if depth < 2 && g.one(2) {
		s["type"] = "object"
		props := object{}
		for range g.IntN(5) {
			props[pick(g, "id", "name", "note", "when", "tags", "ünï", "a.b", "yes", "10")] = g.schema(depth + 1)
		}
		s["properties"] = props
		if g.one(2) {
			s["required"] = []string{pick(g, "id", "name"), pick(g, "note", "tags", "id")}
		}
		if g.one(4) {
			s["additionalProperties"] = pick[any](g, true, false, object{}, object{"type": "string"})
		}
		return s
	}
	switch g.IntN(8) {
	case 0:
	case 1:
		s["type"] = []string{pick(g, "string", "integer"), pick(g, "null", "number")}
	default:
		s["type"] = pick(g, "string", "string", "string", "integer", "number", "boolean", "array", "object", "null", "file")
	}
	if g.one(3) {
		s["format"] = pick(g, "uuid", "date-time", "date", "email", "byte", "base64", "ipv4", "int64", "password", "UUID")
	}
	if g.one(6) {
		s["maxLength"] = pick(g, 0, 1, 10, 500)
	}
	if g.one(6) {
		s["nullable"] = g.one(2)
	}
	if g.one(8) {
		s["readOnly"] = true
	}
	if g.one(10) {
		s["pattern"] = "^[a-z]+$"
	}
	if g.one(5) {
		values := []any{}
		for range g.IntN(4) {
			values = append(values, pick[any](g, "a", "b c", "1.0", 1, 1.5, 2.0, -3, 1e21, 1e-7, true, false, nil, "null", "",
				"true", "2026-01-01", "0x10", "é", 1000000.0, 123456789012345678))
		}
		if g.one(12) {
			values = append(values, pick[any](g, object{"a": 1}, []int{1}))
		}
		s["enum"] = values
	}
	return s
}

// written are documents with what an encoder does not write.
var written = []string{
	"", "{}", "[]", "null", "openapi: 3.1.0", "openapi: 3.1.0\npaths: [1]", "a: b: c", "openapi: \"3.1.0", "\ufeffopenapi: 3.0.1\n",
	"swagger: '2.0'", "openapi: 3.1.0\npaths: {}\npaths: {}\n", "openapi: \xff", "openapi: 3.1.0\npaths: {/a: {get: *nowhere}}",
	strings.Repeat("[", 5000), strings.Repeat("{a: ", 5000), strings.Repeat("- ", 5000),
	"openapi: 3.1.0\npaths: {/a: {get: {parameters: [{name: 1, in: query, schema: {type: integer, maxLength: 0x10}}]}}}",
	"openapi: 3.1.0\npaths: {/a: {get: {parameters: [{name: a, in: query, schema: {type: integer, maxLength: x}}]}}}",
	"---\nopenapi: 3.1.0\npaths: {/a: {get: {}}}\n---\nopenapi: 4\n",
	`
openapi: 3.1.0
x-common: &page
  name: page
  in: query
  schema: &int {type: integer}
paths:
  /anchors:
    get:
      parameters:
        - *page
        - <<: *page
          name: limit
        - {<<: [*page, {required: true}], name: offset}
    post: &post
      requestBody:
        required: yes
        content:
          application/json:
            schema:
              type: object
              properties: {n: *int, m: *int, o: {<<: *int, nullable: true}}
    put: *post
  /enums:
    get:
      parameters:
        - {name: a, in: query, schema: {enum: [1.0, 1.10, 010, 0o10, 0x1F, 0b11, 1_000, +5, -0, .5, 5., 1e3, 1E-9, 089]}}
        - {name: b, in: query, schema: {enum: [yes, No, on, True, FALSE, ~, Null, '1.0', "a\tb", 2026-01-01, 2026-01-01T00:00:00Z]}}
        - {name: c, in: query, schema: {enum: [.inf, -.INF, .nan, 1e400, 12345678901234567890, 123456789012345678901234567890, "", ]}}
        - {name: d, in: query, schema: {enum: [!!str 1.0, !!int "7", ! x, 1:30, 1.2.3, 0x, 1e, '~']}}
        - name: e
          in: query
          schema:
            type: string
            enum:
              - |
                block
              - >-
                folded
                text
              - plain
                text
`,
}
