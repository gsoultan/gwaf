// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Turns a document into the routes and fields gwaf checks.

use std::collections::{BTreeMap, HashSet};
use std::rc::Rc;

use gwaf::schema::{Field, Format, Kind, Operation};

use crate::document::{self, Document, Parameter, PathItem, RequestBody, SchemaObject};
use crate::yaml::{Node, Scalar};
use crate::{Api, Error, MAX_WORK, Options};

/// How far references are followed. A document may refer to itself: a node with
/// a list of nodes is common.
const MAX_DEPTH: usize = 32;

pub(crate) fn compile(document: &Document, options: Options) -> Result<Api, Error> {
    let mut compiler = Compiler {
        document,
        options,
        api: Api::default(),
        reported: HashSet::new(),
        work: 0,
        has_unknown_names: false,
    };
    for (path, item) in &document.paths {
        if item.is_reference {
            compiler.skip(format!(
                "path {path:?} is a $ref: its operations are not read"
            ));
        }
        for (method, operation) in &item.operations {
            let operation = compiler.operation(path, method, item, operation);
            compiler.api.operations.push(operation);
            if compiler.work > MAX_WORK {
                return Err(Error::TooComplex);
            }
        }
    }
    if document.webhooks > 0 {
        compiler.skip(format!(
            "{} webhook definition(s): describe outbound requests, not traffic reaching this \
             service",
            document.webhooks
        ));
    }
    Ok(compiler.api)
}

struct Compiler<'a> {
    document: &'a Document,
    options: Options,
    api: Api,
    /// What is in `api.skipped`.
    reported: HashSet<String>,
    work: usize,
    /// Set while an operation is compiled if it accepts parameters or properties
    /// whose names could not be found out.
    has_unknown_names: bool,
}

impl<'a> Compiler<'a> {
    fn skip(&mut self, reason: impl Into<String>) {
        let reason = reason.into();
        if !self.reported.contains(&reason) {
            self.reported.insert(reason.clone());
            self.api.skipped.push(reason);
        }
    }

    fn operation(
        &mut self,
        path: &str,
        method: &str,
        item: &'a PathItem,
        operation: &'a document::Operation,
    ) -> Operation {
        let slash = if path.starts_with('/') { "" } else { "/" };
        let mut out = Operation {
            method: method.to_ascii_uppercase(),
            path: format!("{slash}{path}"),
            strict: self.options.strict,
            ..Operation::default()
        };
        self.has_unknown_names = false;
        self.query(&mut out, item, operation);
        match self.body(operation.body.as_ref()) {
            Some(body) => {
                self.has_unknown_names = false;
                out.body = self.body_fields(body);
                out.optional_body = !body.required;
                if self.options.strict && self.has_unknown_names && !out.body.is_empty() {
                    out.body.push(Field::default());
                }
            }
            // One that could not be resolved is still a body.
            None => out.no_body = self.options.assume_no_body && operation.body.is_none(),
        }
        for field in out.query.iter().chain(&out.body) {
            self.api.fields += usize::from(field.kind != Kind::Unknown);
            self.api.inert += usize::from(field.is_inert());
        }
        out
    }

    fn query(&mut self, out: &mut Operation, item: &'a PathItem, op: &'a document::Operation) {
        self.work += item.parameters.len() + op.parameters.len() + self.document.api_keys.len();
        let mut seen = HashSet::new();
        // From the end, since the parameters of an operation override those of
        // its path.
        for p in item.parameters.iter().chain(&op.parameters).rev() {
            let Some(p) = self.parameter(p).filter(|p| !p.name.is_empty()) else {
                self.has_unknown_names = true;
                continue;
            };
            if !seen.insert((&p.place, &p.name)) {
                continue;
            }
            let field = self.parameter_field(p);
            // Its members are sent as parameters of their own, without its name.
            if field.kind == Kind::Object && !p.style.eq_ignore_ascii_case("deepObject") {
                self.has_unknown_names = true;
            }
            match p.place.to_ascii_lowercase().as_str() {
                "query" => out.query.push(field),
                "header" => self.skip("header parameters: not yet checked"),
                "path" => self.skip("path parameters: constrained by the route template itself"),
                "cookie" => self.skip("cookie parameters: not yet a schema target"),
                _ => self.skip(format!("parameter in {:?}: unknown location", p.place)),
            }
        }
        out.query.reverse();
        let declared: HashSet<String> = out.query.iter().map(|f| f.name.clone()).collect();
        for name in &self.document.api_keys {
            if !declared.contains(name) {
                out.query.push(Field::new(name, Kind::Unknown));
            }
        }
        if self.options.strict && self.has_unknown_names {
            out.query.push(Field::default());
        }
    }

    fn parameter_field(&mut self, p: &Parameter) -> Field {
        if let Some(schema) = &p.schema {
            return self.field(&p.name, schema, p.required);
        }
        if p.has_content {
            self.skip(format!(
                "parameter {:?} uses `content`: only `schema` is compiled",
                p.name
            ));
        }
        Field {
            required: p.required,
            ..Field::new(&p.name, Kind::Unknown)
        }
    }

    fn body_fields(&mut self, body: &'a RequestBody) -> Vec<Field> {
        self.work += body.content.len();
        // A request may use any of the content types, so a constraint has to
        // hold for all of them.
        let mut chosen: Option<&Rc<SchemaObject>> = None;
        let mut is_only_fields = true;
        for (content_type, schema) in &body.content {
            if !has_fields(content_type) {
                is_only_fields = false;
                continue;
            }
            let Some(schema) = schema else {
                continue;
            };
            if chosen.is_some_and(|c| c.reference.is_empty() || c.reference != schema.reference) {
                self.skip(
                    "request bodies described differently for each content type: gwaf cannot \
                     tell which description a field belongs to",
                );
                return Vec::new();
            }
            chosen = Some(schema);
        }
        let Some(chosen) = chosen else {
            if !body.content.is_empty() {
                let types: Vec<_> = body.content.keys().map(String::as_str).collect();
                self.skip(format!(
                    "request bodies of type {}: gwaf inspects JSON and form encodings as \
                     fields, so nothing else can be constrained",
                    types.join(", ")
                ));
            }
            return Vec::new();
        };
        let Some(object) = self.resolve(chosen, 0) else {
            return Vec::new();
        };
        let object = self.flatten(object, 0);
        if object.primary_type() != "object" && object.properties.is_empty() {
            self.skip("request bodies that are not objects: gwaf constrains named fields");
            return Vec::new();
        }
        self.has_unknown_names = object.has_more || !is_only_fields;
        let required: HashSet<&str> = object.required.iter().map(String::as_str).collect();
        let properties = object.properties.iter();
        properties
            .map(|(name, schema)| {
                let is_required = is_only_fields && required.contains(name.as_str());
                self.field(name, schema, is_required)
            })
            .collect()
    }

    fn field(&mut self, name: &str, schema: &Rc<SchemaObject>, required: bool) -> Field {
        let mut field = Field {
            required,
            ..Field::new(name, Kind::Unknown)
        };
        let Some(schema) = self.resolve(schema, 0) else {
            return field;
        };
        let schema = self.flatten(schema, 0);
        // The server makes up a read-only value, so a request leaves it out.
        field.required = required && !schema.read_only;
        field.nullable = schema.allows_null();
        field.max_length = schema.max_length.unwrap_or(0);

        self.work += schema.values.len();
        if !schema.values.is_empty() {
            match enum_values(&schema.values) {
                Some((values, has_null)) => {
                    field.nullable |= has_null;
                    if !values.is_empty() {
                        field.kind = Kind::Enum(values);
                    }
                }
                None => self
                    .skip("`enum` values that are lists or objects: gwaf compares single values"),
            }
            return field;
        }
        if schema.real_types().nth(1).is_some() {
            self.skip("properties of more than one type: one field cannot express it");
            return field;
        }
        field.kind = match schema.primary_type() {
            "integer" => Kind::Integer,
            "number" => Kind::Number,
            "boolean" => Kind::Boolean,
            "array" => Kind::Array,
            "object" => Kind::Object,
            "string" => Kind::String(format_of(&schema.format)),
            "" => {
                self.skip("properties with no declared `type`: nothing to constrain");
                Kind::Unknown
            }
            other => {
                self.skip(format!(
                    "type {other:?}: not a JSON Schema type gwaf models"
                ));
                Kind::Unknown
            }
        };
        let has_format = matches!(field.kind, Kind::String(f) if f != Format::Any);
        if schema.has_pattern && !has_format {
            self.skip(
                "`pattern` constraints: not compiled, since importing regexes from a document \
                 is a denial-of-service surface",
            );
        }
        field
    }

    /// Merges the schemas a schema is made of into one.
    ///
    /// What `allOf` lists holds all at once, so merging it is exact. Of `anyOf`
    /// and `oneOf` only one has to hold, and taking a branch would refuse what
    /// the others allow, so the type is dropped. The exception is a choice
    /// between one schema and null, which is how 3.1 writes a nullable field.
    fn flatten(&mut self, schema: Rc<SchemaObject>, depth: usize) -> Rc<SchemaObject> {
        self.work += 1
            + schema.properties.len()
            + schema.required.len()
            + schema.all_of.len()
            + schema.any_of.len();
        if depth > MAX_DEPTH || self.work > MAX_WORK {
            return schema;
        }
        if schema.all_of.is_empty() && schema.any_of.is_empty() {
            return schema;
        }
        let mut merged = (*schema).clone();
        let mut parts = std::mem::take(&mut merged.all_of);
        let mut choices = std::mem::take(&mut merged.any_of);
        let all = choices.len();
        choices.retain(|s| !(s.reference.is_empty() && matches!(&s.types[..], [t] if t == "null")));
        let is_nullable_one = choices.len() == 1 && all > 1;
        if is_nullable_one {
            parts.append(&mut choices);
            merged.nullable = true;
        }
        for part in &parts {
            let Some(part) = self.resolve(part, depth + 1) else {
                merged.has_more = true;
                continue;
            };
            let part = self.flatten(part, depth + 1);
            self.work += part.properties.len() + part.required.len();
            merge(&mut merged, &part);
        }
        if all > 0 && !is_nullable_one {
            self.skip(
                "anyOf/oneOf: a disjunction cannot narrow to one field type, so the constraint \
                 is dropped rather than guessed",
            );
            merged.types.clear();
            merged.has_more = true;
        }
        Rc::new(merged)
    }

    /// Follows the references of a schema. What is written beside one holds too.
    fn resolve(&mut self, schema: &Rc<SchemaObject>, depth: usize) -> Option<Rc<SchemaObject>> {
        let (mut nullable, mut read_only) = (false, false);
        let mut schema = schema;
        for _ in depth..=MAX_DEPTH {
            if schema.reference.is_empty() {
                break;
            }
            nullable |= schema.nullable;
            read_only |= schema.read_only;
            let all = &self.document.schemas;
            match lookup(all, &schema.reference, "schemas") {
                Ok(next) => schema = next,
                Err(reason) => {
                    let note = ": only local #/components refs are resolved";
                    let is_external = reason.starts_with("external");
                    self.skip(reason + if is_external { note } else { "" });
                    return None;
                }
            }
        }
        if (nullable && !schema.nullable) || (read_only && !schema.read_only) {
            self.work += schema.properties.len() + schema.required.len() + schema.values.len();
            let mut changed = (**schema).clone();
            changed.nullable |= nullable;
            changed.read_only |= read_only;
            return Some(Rc::new(changed));
        }
        Some(Rc::clone(schema))
    }

    fn parameter(&mut self, mut p: &'a Parameter) -> Option<&'a Parameter> {
        for _ in 0..=MAX_DEPTH {
            if p.reference.is_empty() {
                break;
            }
            let next = lookup(&self.document.parameters, &p.reference, "parameters");
            p = next.map_err(|reason| self.skip(reason)).ok()?;
        }
        Some(p)
    }

    fn body(&mut self, body: Option<&'a RequestBody>) -> Option<&'a RequestBody> {
        let mut body = body?;
        for _ in 0..=MAX_DEPTH {
            if body.reference.is_empty() {
                break;
            }
            let next = lookup(&self.document.bodies, &body.reference, "requestBodies");
            body = next.map_err(|reason| self.skip(reason)).ok()?;
        }
        Some(body)
    }
}

/// Adds what `part` says and `merged` does not.
fn merge(merged: &mut SchemaObject, part: &SchemaObject) {
    if merged.primary_type().is_empty() {
        merged.types.clone_from(&part.types);
    }
    if merged.format.is_empty() {
        merged.format.clone_from(&part.format);
    }
    if merged.values.is_empty() {
        merged.values.clone_from(&part.values);
    }
    merged.max_length = merged.max_length.or(part.max_length);
    for (name, schema) in &part.properties {
        if !merged.properties.contains_key(name) {
            merged.properties.insert(name.clone(), Rc::clone(schema));
        }
    }
    merged.required.extend_from_slice(&part.required);
    merged.nullable |= part.allows_null();
    merged.read_only |= part.read_only;
    merged.has_more |= part.has_more;
}

/// Finds what a reference names, or says why it cannot.
fn lookup<'a, T>(
    all: &'a BTreeMap<String, T>,
    reference: &str,
    section: &str,
) -> Result<&'a T, String> {
    let name = reference
        .strip_prefix("#/components/")
        .and_then(|r| r.strip_prefix(section)?.strip_prefix('/'))
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .ok_or_else(|| format!("external or unrecognised $ref {reference:?}"))?;
    all.get(name)
        .ok_or_else(|| format!("$ref {reference:?}: not present in components/{section}"))
}

/// Whether gwaf reads bodies of this type as fields.
fn has_fields(content_type: &str) -> bool {
    let content_type = content_type.to_ascii_lowercase();
    let name = content_type.split(';').next().unwrap_or_default().trim();
    name.ends_with("+json")
        || matches!(
            name,
            "application/json"
                | "text/json"
                | "application/x-www-form-urlencoded"
                | "multipart/form-data"
        )
}

fn format_of(name: &str) -> Format {
    // The names gwaf has beyond those of OpenAPI mean nothing in a document.
    match name.to_ascii_lowercase().as_str() {
        "uuid" | "date-time" | "date" | "email" | "idn-email" | "byte" | "base64" | "ipv4" => {
            Format::parse(name).unwrap_or_default()
        }
        _ => Format::Any,
    }
}

/// The values of an enum as a request may spell them, and whether null is one.
/// A number is taken both as it is written and as it is usually printed.
fn enum_values(nodes: &[Rc<Node>]) -> Option<(Vec<String>, bool)> {
    let mut values = Vec::new();
    let mut seen = HashSet::new();
    let mut has_null = false;
    for node in nodes {
        let (text, scalar) = node.scalar()?;
        let printed = match scalar {
            Scalar::Null => {
                has_null = true;
                continue;
            }
            Scalar::Text => None,
            Scalar::Bool(b) => Some(b.to_string()),
            Scalar::Int(n) => Some(n.to_string()),
            Scalar::Float(f) => print(f),
        };
        for value in [Some(text.to_owned()), printed].into_iter().flatten() {
            if seen.insert(value.clone()) {
                values.push(value);
            }
        }
    }
    Some((values, has_null))
}

/// Prints a number as JSON encoders do, with an exponent if it is very large or
/// very small. JSON has no way to write infinity.
fn print(f: f64) -> Option<String> {
    if !f.is_finite() {
        return None;
    }
    let short = format!("{f:e}");
    let (digits, exponent) = short.split_once('e')?;
    match exponent.parse::<i32>() {
        Ok(e) if e >= 21 => Some(format!("{digits}e+{e}")),
        Ok(e) if e < -6 => Some(short),
        _ => Some(f.to_string()),
    }
}
