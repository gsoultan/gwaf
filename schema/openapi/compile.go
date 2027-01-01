// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package openapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/gsoultan/gwaf/schema"
	"gopkg.in/yaml.v3"
)

// Errors a caller may want to distinguish.
var (
	// ErrNotOpenAPI reports input that is not an OpenAPI document at all.
	ErrNotOpenAPI = errors.New("openapi: no openapi version field")

	// ErrTooComplex is returned for a document whose references expand without end.
	ErrTooComplex = errors.New("openapi: the references in the document expand to too much")

	// ErrUnsupportedVersion reports Swagger 2.0 or a future major version.
	ErrUnsupportedVersion = errors.New("openapi: unsupported version")
)

var (
	errNotOpenAPI         = ErrNotOpenAPI
	errUnsupportedVersion = ErrUnsupportedVersion
)

// maxRefDepth bounds $ref following.
//
// A document may reference itself — a Node with a list of Nodes is the ordinary
// case — and a compiler that follows references without a ceiling does not
// terminate. This is a build-time tool, but a build that hangs on a hostile
// document is still a denial of service against whoever runs it.
const maxRefDepth = 32

// maxWork bounds how many properties are looked at while references are
// followed. Depth alone does not: two references to a schema that holds two
// references double the work at every level, so a page of them would run for
// years. Real documents need a few thousand.
const maxWork = 1 << 21

type compiler struct {
	doc    *document
	opts   Options
	report Report
	work   int

	// reported holds what is in report.Skipped.
	reported map[string]bool
	// keys are the query parameters that carry an API key.
	keys []string

	// unknownNames is set while an operation is compiled if it accepts
	// parameters or properties whose names could not be found out.
	unknownNames bool
}

func (c *compiler) run() ([]schema.Operation, Report, error) {
	paths := make([]string, 0, len(c.doc.Paths)+len(c.doc.Webhooks))
	for p := range c.doc.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	c.reported = map[string]bool{}
	c.keys = c.credentials()
	var ops []schema.Operation
	for _, path := range paths {
		item := c.doc.Paths[path]
		if item.Ref != "" {
			c.skip(fmt.Sprintf("path %q is a $ref: its operations are not read", path))
		}
		for _, m := range item.byMethod() {
			if m.op == nil {
				continue
			}
			ops = append(ops, c.operation(path, m.method, item, m.op))
			if c.work > maxWork {
				return nil, c.report, ErrTooComplex
			}
		}
	}

	// Webhooks describe requests an *origin* sends outward, so they constrain
	// nothing an attacker sends to the protected service. Reported rather than
	// dropped in silence.
	if n := len(c.doc.Webhooks); n > 0 {
		c.skip(fmt.Sprintf("%d webhook definition(s): describe outbound requests, "+
			"not traffic reaching this service", n))
	}

	c.report.Operations = len(ops)
	return ops, c.report, nil
}

func (c *compiler) skip(reason string) {
	if !c.reported[reason] {
		c.reported[reason] = true
		c.report.Skipped = append(c.report.Skipped, reason)
	}
}

// operation compiles one method on one path.
func (c *compiler) operation(path, method string, item pathItem, op *operation) schema.Operation {
	out := schema.Operation{
		Method: method,
		Path:   normalizePath(path),
		Strict: c.opts.Strict,
	}

	// Path-level parameters apply to every method, and the method may override
	// one by name; the operation's own list wins.
	c.unknownNames = false
	params := append(slices.Clone(item.Parameters), op.Parameters...)
	seen := map[string]bool{}
	for i := len(params) - 1; i >= 0; i-- {
		p := c.resolveParameter(params[i], 0)
		if p.Name == "" {
			c.unknownNames = true
			continue
		}
		key := p.In + "\x00" + p.Name
		if seen[key] {
			continue
		}
		seen[key] = true

		f := c.field(p)
		if f.Kind == schema.KindObject && !strings.EqualFold(p.Style, "deepObject") {
			// By default each property of the object is a parameter of its own.
			c.unknownNames = true
		}
		switch strings.ToLower(p.In) {
		case "query":
			out.Query = append(out.Query, f)
		case "header":
			c.skip("header parameters: not yet checked")
			out.Headers = append(out.Headers, f)
		case "path":
			// A path parameter is already constrained by the route template,
			// and gwaf matches routes rather than extracting segments, so the
			// declaration adds nothing it can enforce.
			c.skip("path parameters: constrained by the route template itself")
		case "cookie":
			c.skip("cookie parameters: not yet a schema target")
		default:
			c.skip(fmt.Sprintf("parameter in %q: unknown location", p.In))
		}
	}
	// Restore document order after the reverse walk above.
	slices.Reverse(out.Query)
	slices.Reverse(out.Headers)
	c.work += len(params) + len(c.keys)
	declared := map[string]bool{}
	for i := range out.Query {
		declared[out.Query[i].Name] = true
	}
	for _, name := range c.keys {
		if !declared[name] {
			out.Query = append(out.Query, schema.Field{Name: name})
		}
	}
	if c.opts.Strict && c.unknownNames {
		out.Query = append(out.Query, schema.Field{})
	}

	body := c.resolveBody(op.RequestBody, 0)
	switch {
	case body == nil:
		// A reference that leads nowhere still says there is a body.
		out.NoBody = c.opts.AssumeNoBody && op.RequestBody == nil
	default:
		c.unknownNames = false
		out.Body = c.bodyFields(body)
		out.OptionalBody = !body.Required
		if c.opts.Strict && c.unknownNames && len(out.Body) > 0 {
			out.Body = append(out.Body, schema.Field{})
		}
	}

	for _, f := range [][]schema.Field{out.Query, out.Body} {
		for _, x := range f {
			if x.Kind != schema.KindUnknown {
				c.report.Fields++
			}
			if x.Inert() {
				c.report.Inert++
			}
		}
	}
	return out
}

// bodyFields flattens the request body's top-level properties.
//
// Only JSON-ish media types are read: gwaf's body parser emits fields from JSON
// and form encodings, so a constraint on anything else could never be checked.
func (c *compiler) bodyFields(b *requestBody) []schema.Field {
	c.work += len(b.Content)
	contentTypes := make([]string, 0, len(b.Content))
	for ct := range b.Content {
		contentTypes = append(contentTypes, ct)
	}
	sort.Strings(contentTypes)

	// A request may use any of the content types, so a constraint has to hold
	// for all those whose fields gwaf sees.
	var chosen *schemaObject
	isOnlyFields := true
	for _, ct := range contentTypes {
		mt := b.Content[ct]
		if !hasFields(ct) {
			isOnlyFields = false
			continue
		}
		if mt.Schema == nil {
			continue
		}
		if chosen != nil && (chosen.Ref == "" || chosen.Ref != mt.Schema.Ref) {
			c.skip("request bodies described differently for each content type: " +
				"gwaf cannot tell which description a field belongs to")
			return nil
		}
		chosen = mt.Schema
	}
	if chosen == nil {
		if len(b.Content) > 0 {
			c.skip(fmt.Sprintf("request bodies of type %s: gwaf inspects JSON and "+
				"form encodings as fields, so nothing else can be constrained",
				strings.Join(contentTypes, ", ")))
		}
		return nil
	}

	obj := c.resolveSchema(chosen, 0)
	if obj == nil {
		return nil
	}
	obj = c.flatten(obj, 0)

	if obj.Type.primary() != "object" && len(obj.Properties) == 0 {
		c.skip("request bodies that are not objects: gwaf constrains named fields")
		return nil
	}

	names := make([]string, 0, len(obj.Properties))
	for n := range obj.Properties {
		names = append(names, n)
	}
	sort.Strings(names)

	c.unknownNames = obj.hasMore() || !isOnlyFields
	required := map[string]bool{}
	for _, r := range obj.Required {
		required[r] = true
	}

	out := make([]schema.Field, 0, len(names))
	for _, n := range names {
		p := obj.Properties[n]
		out = append(out, c.fieldFromSchema(n, &p, required[n] && isOnlyFields))
	}
	return out
}

// hasFields reports whether gwaf reads a body of this type as named fields.
func hasFields(contentType string) bool {
	ct, _, _ := strings.Cut(strings.ToLower(contentType), ";")
	ct = strings.TrimSpace(ct)
	return ct == "application/json" || ct == "text/json" || strings.HasSuffix(ct, "+json") ||
		ct == "application/x-www-form-urlencoded" || ct == "multipart/form-data"
}

// credentials returns the query parameters that carry an API key. They are
// declared apart from the parameters of the operations.
func (c *compiler) credentials() []string {
	var names []string
	for _, s := range c.doc.Components.Security {
		if s.Type == "apiKey" && s.In == "query" && s.Name != "" {
			names = append(names, s.Name)
		}
	}
	sort.Strings(names)
	return slices.Compact(names)
}

// field compiles a parameter into a schema.Field.
func (c *compiler) field(p parameter) schema.Field {
	if p.Schema == nil {
		if len(p.Content) > 0 {
			c.skip(fmt.Sprintf("parameter %q uses `content`: only `schema` is compiled", p.Name))
		}
		return schema.Field{Name: p.Name, Required: p.Required}
	}
	return c.fieldFromSchema(p.Name, p.Schema, p.Required)
}

// fieldFromSchema is where an OpenAPI type becomes something the engine can
// use, and where the value of the whole package is decided.
//
// A field compiled to KindInteger, KindBoolean, an enum, or a UUID is provably
// inert once validated: no sequence of digits is a SQL injection. The engine
// then skips rule evaluation for it entirely, which is why the Report counts
// inert fields separately — that count, not the field count, predicts how much
// work disappears.
//
// A field it can say nothing about is still returned, without a kind, so that
// its name is known.
func (c *compiler) fieldFromSchema(name string, s *schemaObject, required bool) schema.Field {
	f := schema.Field{Name: name, Required: required}
	s = c.resolveSchema(s, 0)
	if s == nil {
		return f
	}
	s = c.flatten(s, 0)

	// The server fills in such a field, and a request may leave it out.
	f.Required = required && !s.ReadOnly
	f.Nullable = s.Nullable || s.Type.nullable()
	if s.MaxLength != nil && *s.MaxLength > 0 {
		f.MaxLength = *s.MaxLength
	}

	c.work += len(s.Enum)
	if len(s.Enum) > 0 {
		values, isNullable, ok := enumValues(s.Enum)
		f.Nullable = f.Nullable || isNullable
		switch {
		case !ok:
			c.skip("`enum` values that are lists or objects: gwaf compares single values")
		case len(values) > 0:
			f.Kind, f.Enum = schema.KindEnum, values
		}
		return f
	}

	if s.Type.several() {
		c.skip("properties of more than one type: one field cannot express it")
		return f
	}
	switch s.Type.primary() {
	case "integer":
		f.Kind = schema.KindInteger
	case "number":
		f.Kind = schema.KindNumber
	case "boolean":
		f.Kind = schema.KindBoolean
	case "array":
		f.Kind = schema.KindArray
	case "object":
		f.Kind = schema.KindObject
	case "string":
		f.Kind = schema.KindString
		f.Format = formatOf(s.Format)
	case "":
		// A property with no declared type constrains nothing. Common in real
		// documents and worth reporting once rather than per field.
		c.skip("properties with no declared `type`: nothing to constrain")
	default:
		c.skip(fmt.Sprintf("type %q: not a JSON Schema type gwaf models", s.Type.primary()))
	}

	// A `pattern` is a constraint gwaf could enforce and deliberately does not:
	// compiling attacker-adjacent regexes out of a document is how a schema
	// frontend becomes a ReDoS surface, and RE2 would change the semantics the
	// document's author tested against.
	if s.Pattern != "" && f.Format == schema.FormatNone {
		c.skip("`pattern` constraints: not compiled, since importing regexes " +
			"from a document is a denial-of-service surface")
	}
	return f
}

// enumValues returns the values as a request may write them. An unquoted 1.10
// is a number, so a client may send 1.10 or 1.1.
func enumValues(nodes []yaml.Node) (values []string, isNullable, ok bool) {
	add := func(v string) {
		if !slices.Contains(values, v) {
			values = append(values, v)
		}
	}
	for i := range nodes {
		n := &nodes[i]
		if n.Kind == yaml.AliasNode {
			n = n.Alias
		}
		if n.Kind != yaml.ScalarNode {
			return nil, false, false
		}
		switch n.ShortTag() {
		case "!!null":
			isNullable = true
			continue
		case "!!int", "!!float", "!!bool":
			var v any
			add(n.Value)
			if n.Decode(&v) == nil {
				// As JSON, where a million is 1000000 and not 1e+06.
				if printed, err := json.Marshal(v); err == nil {
					add(string(printed))
				}
			}
		default:
			add(n.Value)
		}
	}
	return values, isNullable, true
}

// formatOf maps an OpenAPI format onto a gwaf format.
//
// Only formats with a decidable grammar are mapped. "password" and "binary"
// describe intent rather than shape and constrain nothing.
func formatOf(s string) schema.Format {
	switch strings.ToLower(s) {
	case "uuid":
		return schema.FormatUUID
	case "date-time":
		return schema.FormatDateTime
	case "date":
		return schema.FormatDate
	case "email", "idn-email":
		return schema.FormatEmail
	case "byte", "base64":
		return schema.FormatBase64
	case "ipv4":
		return schema.FormatIPv4
	default:
		return schema.FormatNone
	}
}

// flatten merges allOf, and drops what anyOf and oneOf say.
//
// allOf is a conjunction, so merging is exact. anyOf and oneOf are disjunctions
// and cannot be represented by one field; taking a branch would *narrow* the
// schema and reject valid traffic, so the type is dropped instead and the field
// carries only what every branch agrees on. Wrong in the safe direction. The
// exception is a choice between one schema and null, which is how a nullable
// field is usually written since 3.1.
func (c *compiler) flatten(s *schemaObject, depth int) *schemaObject {
	c.work += 1 + len(s.Properties) + len(s.Required) + len(s.AllOf) + len(s.AnyOf) + len(s.OneOf)
	if depth > maxRefDepth || c.work > maxWork {
		return s
	}
	parts, isNullable := s.AllOf, false
	choices := slices.Concat(s.AnyOf, s.OneOf)
	if len(choices) > 0 {
		one := slices.DeleteFunc(choices, func(s schemaObject) bool {
			return s.Ref == "" && len(s.Type.values) == 1 && s.Type.nullable()
		})
		if len(one) == 1 && len(one) < len(s.AnyOf)+len(s.OneOf) {
			parts, isNullable = slices.Concat(parts, one), true
			choices = nil
		}
	}
	if len(parts) == 0 && len(choices) == 0 {
		return s
	}

	merged := *s
	merged.AllOf, merged.AnyOf, merged.OneOf = nil, nil, nil
	merged.Nullable = s.Nullable || isNullable
	merged.Properties = maps.Clone(s.Properties)
	merged.Required = slices.Clone(s.Required)
	if merged.Properties == nil {
		merged.Properties = map[string]schemaObject{}
	}
	for i := range parts {
		part := c.resolveSchema(&parts[i], depth+1)
		if part == nil {
			merged.incomplete = true
			continue
		}
		part = c.flatten(part, depth+1)
		if merged.Type.primary() == "" {
			merged.Type = part.Type
		}
		if merged.Format == "" {
			merged.Format = part.Format
		}
		if len(merged.Enum) == 0 {
			merged.Enum = part.Enum
		}
		if merged.MaxLength == nil {
			merged.MaxLength = part.MaxLength
		}
		for k, v := range part.Properties {
			if _, ok := merged.Properties[k]; !ok {
				merged.Properties[k] = v
			}
		}
		c.work += len(part.Properties) + len(part.Required)
		merged.Required = append(merged.Required, part.Required...)
		merged.Nullable = merged.Nullable || part.Nullable || part.Type.nullable()
		merged.ReadOnly = merged.ReadOnly || part.ReadOnly
		merged.incomplete = merged.incomplete || part.hasMore()
	}
	if len(choices) > 0 {
		c.skip("anyOf/oneOf: a disjunction cannot narrow to one field type, " +
			"so the constraint is dropped rather than guessed")
		merged.Type = typeField{}
		merged.incomplete = true
	}
	return &merged
}

// resolveSchema follows a local $ref into components/schemas.
func (c *compiler) resolveSchema(s *schemaObject, depth int) *schemaObject {
	if s == nil || depth > maxRefDepth {
		return s
	}
	if s.Ref == "" {
		return s
	}
	name, ok := refName(s.Ref, "schemas")
	if !ok {
		c.skip(fmt.Sprintf("external or unrecognised $ref %q: only local "+
			"#/components refs are resolved", s.Ref))
		return nil
	}
	next, ok := c.doc.Components.Schemas[name]
	if !ok {
		c.skip(fmt.Sprintf("$ref %q: not present in components/schemas", s.Ref))
		return nil
	}
	// The specification ignores what stands beside a $ref in 3.0, and people
	// write it all the same.
	next.Nullable = next.Nullable || s.Nullable
	next.ReadOnly = next.ReadOnly || s.ReadOnly
	return c.resolveSchema(&next, depth+1)
}

func (c *compiler) resolveParameter(p parameter, depth int) parameter {
	if p.Ref == "" || depth > maxRefDepth {
		return p
	}
	name, ok := refName(p.Ref, "parameters")
	if !ok {
		c.skip(fmt.Sprintf("external or unrecognised $ref %q", p.Ref))
		return parameter{}
	}
	next, ok := c.doc.Components.Parameters[name]
	if !ok {
		c.skip(fmt.Sprintf("$ref %q: not present in components/parameters", p.Ref))
		return parameter{}
	}
	return c.resolveParameter(next, depth+1)
}

func (c *compiler) resolveBody(b *requestBody, depth int) *requestBody {
	if b == nil || b.Ref == "" || depth > maxRefDepth {
		return b
	}
	name, ok := refName(b.Ref, "requestBodies")
	if !ok {
		c.skip(fmt.Sprintf("external or unrecognised $ref %q", b.Ref))
		return nil
	}
	next, ok := c.doc.Components.Bodies[name]
	if !ok {
		c.skip(fmt.Sprintf("$ref %q: not present in components/requestBodies", b.Ref))
		return nil
	}
	return c.resolveBody(&next, depth+1)
}

// refName extracts the component name from "#/components/<section>/<name>".
func refName(ref, section string) (string, bool) {
	prefix := "#/components/" + section + "/"
	if !strings.HasPrefix(ref, prefix) {
		return "", false
	}
	name := ref[len(prefix):]
	if name == "" || strings.Contains(name, "/") {
		return "", false
	}
	return name, true
}

// normalizePath converts an OpenAPI template to gwaf's, which is the same
// syntax, and guarantees a leading slash.
func normalizePath(p string) string {
	if p == "" {
		return "/"
	}
	if p[0] != '/' {
		return "/" + p
	}
	return p
}
