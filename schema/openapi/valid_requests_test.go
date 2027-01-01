// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package openapi_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gsoultan/gwaf"
	"github.com/gsoultan/gwaf/schema"
	"github.com/gsoultan/gwaf/schema/openapi"
)

const everyShape = `
openapi: 3.1.0
components:
  securitySchemes:
    key: {type: apiKey, in: query, name: api_key}
  schemas:
    Address: {type: object, required: [city], properties: {city: {type: string}}}
    Base:
      type: object
      required: [id, count, items, address]
      properties:
        id: {type: integer, readOnly: true}
        count: {type: integer}
        items: {type: array, items: {type: integer}}
        address: {$ref: '#/components/schemas/Address'}
        maybe: {type: [integer, "null"]}
        either: {type: [integer, string]}
        perhaps: {anyOf: [{type: integer}, {type: "null"}]}
        other: {oneOf: [{type: integer}, {type: string}]}
        version: {enum: [1.0, 1.10, 1e6, 2026-01-01, yes, null]}
        name: {type: string, maxLength: 4}
        when: {type: string, format: date, nullable: true}
paths:
  /things:
    post:
      parameters:
        - {name: q, in: query, schema: {anyOf: [{type: integer}, {type: string}]}}
        - {name: at, in: query, schema: {type: string, format: date-time}}
        - {name: user_id, in: query, schema: {type: integer}}
        - {name: filter, in: query, style: deepObject, schema: {type: object}}
      requestBody: {content: {application/json: {schema: {$ref: '#/components/schemas/Base'}}}}
  /open:
    post:
      parameters:
        - {name: where, in: query, schema: {type: object, properties: {a: {type: string}}}}
      requestBody:
        required: true
        content:
          application/json:
            schema:
              allOf:
                - $ref: '#/components/schemas/Base'
                - {oneOf: [{properties: {cat: {type: string}}}, {properties: {dog: {type: string}}}]}
  /forms:
    post:
      requestBody:
        content:
          application/json: {schema: {type: object, properties: {n: {type: integer}}}}
          multipart/form-data: {schema: {type: object, properties: {n: {type: string}}}}
  /xml:
    post:
      requestBody:
        content:
          application/json: {schema: {$ref: '#/components/schemas/Address'}}
          application/xml: {schema: {$ref: '#/components/schemas/Address'}}
`

// TestValidRequestsPass sends requests the document allows, with every option
// that refuses more switched on. A schema that refuses one of them is switched
// off by whoever runs it.
func TestValidRequestsPass(t *testing.T) {
	s, _, err := openapi.Parse([]byte(everyShape), openapi.Options{Strict: true, AssumeNoBody: true})
	if err != nil {
		t.Fatal(err)
	}
	waf, err := gwaf.New(gwaf.WithSchema(s), gwaf.WithOrigins("api.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	with := func(more string) string {
		return `{"count":1,"items":[1,2],"address":{"city":"Oslo"}` + more + `}`
	}
	send := func(query, path, contentType, body string) (gwaf.Decision, schema.Violation, string) {
		tx := waf.NewTransaction()
		defer tx.Close()
		tx.SetRequestLine("POST", path+query, "HTTP/1.1")
		tx.AddRequestHeader("Content-Type", contentType)
		tx.ProcessRequestHeaders()
		tx.SetRequestBody([]byte(body))
		d := tx.ProcessRequestBody()
		v, at := tx.SchemaViolation()
		return d, v, at
	}

	for _, c := range []struct{ name, path, query, contentType, body string }{
		{"a read-only field left out", "/things", "", "", with("")},
		{"an empty list and object", "/things", "", "", `{"count":1,"items":[],"address":{}}`},
		{"no body where it is optional", "/things", "", "", ""},
		{"null in a nullable field", "/things", "", "", with(`,"maybe":null,"when":null,"perhaps":null,"version":null`)},
		{"more than one type", "/things", "", "", with(`,"either":"x","other":"y"`)},
		{"a number as written", "/things", "", "", with(`,"version":1.10`)},
		{"a number as it is usually printed", "/things", "", "", with(`,"version":1.1`)},
		{"a large number in an enum", "/things", "", "", with(`,"version":1000000`)},
		{"a date in an enum", "/things", "", "", with(`,"version":"2026-01-01"`)},
		{"a length in characters", "/things", "", "", with(`,"name":"日本語で"`)},
		{"a parameter of any kind", "/things", "?q=abc&api_key=k&filter%5Ba%5D=1", "", with("")},
		{"encoded parameters", "/things", "?at=2026-01-01T10%3A00%3A00%2B02%3A00&user%5Fid=%31", "", with("")},
		{"an object spread over the query", "/open", "?a=1", "", with("")},
		{"a field of one alternative", "/open", "", "", with(`,"cat":"Tom"`)},
		{"another content type", "/forms", "", "application/x-www-form-urlencoded", "n=abc"},
		{"fields that are not read", "/xml", "", "application/xml", "<a><city>Oslo</city></a>"},
	} {
		if c.contentType == "" {
			c.contentType = "application/json"
		}
		if d, v, at := send(c.query, c.path, c.contentType, c.body); d.Blocked() || v != schema.ViolationNone {
			t.Errorf("%s: %s at %q: %s", c.name, v, at, c.body)
		}
	}

	for _, c := range []struct {
		name, path, query, body string
		want                    schema.Violation
	}{
		{"text for an integer", "/things", "", with(`,"maybe":"x"`), schema.ViolationType},
		{"text for the one type besides null", "/things", "", with(`,"perhaps":"x"`), schema.ViolationType},
		{"a value the enum lacks", "/things", "", with(`,"version":2`), schema.ViolationEnum},
		{"too many characters", "/things", "", with(`,"name":"日本語です"`), schema.ViolationLength},
		{"a field nobody declared", "/things", "", with(`,"admin":true`), schema.ViolationUndeclared},
		{"a parameter nobody declared", "/things", "?debug=1", with(""), schema.ViolationUndeclared},
		{"an encoded name", "/things", "?user%5Fid=x", with(""), schema.ViolationType},
		{"a missing field", "/things", "", `{"items":[]}`, schema.ViolationMissing},
		{"no body where there must be one", "/open", "", "", schema.ViolationMissing},
	} {
		if d, v, _ := send(c.query, c.path, "application/json", c.body); !d.Blocked() || v != c.want {
			t.Errorf("%s: got %s, want %s: %s", c.name, v, c.want, c.body)
		}
	}
}

// TestReferencesThatDoubleEndEarly covers a document in which every schema
// refers twice to the next. Following 32 levels of it is four billion steps.
func TestReferencesThatDoubleEndEarly(t *testing.T) {
	var b strings.Builder
	b.WriteString("openapi: 3.1.0\npaths: {/a: {post: {parameters: " +
		"[{name: q, in: query, schema: {$ref: '#/components/schemas/A0'}}]}}}\n" +
		"components:\n  schemas:\n")
	for i := range 10 {
		next := fmt.Sprintf("{$ref: '#/components/schemas/A%d'}", (i+1)%10)
		fmt.Fprintf(&b, "    A%d: {allOf: [%s, %s]}\n", i, next, next)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := openapi.Parse([]byte(b.String()), openapi.Options{})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, openapi.ErrTooComplex) {
			t.Errorf("err = %v, want ErrTooComplex", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("a document of %d bytes keeps the parser busy", b.Len())
	}
}
