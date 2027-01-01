// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Sends requests to a firewall that got its schema from a document.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fmt::Write as _;

use gwaf::Waf;
use gwaf::schema::{Kind, Violation};
use gwaf_openapi::{Error, Options, parse};

const EVERY_SHAPE: &str = r##"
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
"##;

fn with(more: &str) -> String {
    format!(r#"{{"count":1,"items":[1,2],"address":{{"city":"Oslo"}}{more}}}"#)
}

/// Sends a request, and returns whether it was blocked and what was wrong.
fn send(waf: &Waf, target: &str, kind: &str, body: &str) -> (bool, Option<Violation>) {
    let mut tx = waf.transaction();
    tx.set_request_line("POST", target, "HTTP/1.1");
    tx.add_request_header("Content-Type", kind);
    tx.process_request_headers();
    tx.set_request_body(body.as_bytes());
    let is_blocked = tx.process_request_body().is_blocked();
    (is_blocked, tx.schema_violation().map(|(v, _)| v))
}

/// A schema that refuses a request the document allows is switched off by
/// whoever runs it, so every option that refuses more is on here.
fn strict() -> Waf {
    let options = Options {
        strict: true,
        assume_no_body: true,
    };
    let api = parse(EVERY_SHAPE, options).unwrap();
    Waf::builder()
        .schema(api.schema().unwrap())
        .build()
        .unwrap()
}

const JSON: &str = "application/json";

#[test]
fn valid_requests_pass() {
    let waf = strict();
    #[rustfmt::skip]
    let cases: &[(&str, &str, &str, &str)] = &[
        ("a read-only field left out", "/things", JSON, &with("")),
        ("an empty list and object", "/things", JSON, r#"{"count":1,"items":[],"address":{}}"#),
        ("no body where it is optional", "/things", JSON, ""),
        ("null in a nullable field", "/things", JSON, &with(r#","maybe":null,"when":null,"perhaps":null,"version":null"#)),
        ("more than one type", "/things", JSON, &with(r#","either":"x","other":"y""#)),
        ("a number as written", "/things", JSON, &with(r#","version":1.10"#)),
        ("a number as it is usually printed", "/things", JSON, &with(r#","version":1.1"#)),
        ("a large number in an enum", "/things", JSON, &with(r#","version":1000000"#)),
        ("a date in an enum", "/things", JSON, &with(r#","version":"2026-01-01""#)),
        ("a length in characters", "/things", JSON, &with(r#","name":"日本語で""#)),
        ("a parameter of any kind", "/things?q=abc&api_key=k&filter%5Ba%5D=1", JSON, &with("")),
        ("encoded parameters", "/things?at=2026-01-01T10%3A00%3A00%2B02%3A00&user%5Fid=%31", JSON, &with("")),
        ("an object spread over the query", "/open?a=1", JSON, &with("")),
        ("a field of one alternative", "/open", JSON, &with(r#","cat":"Tom""#)),
        ("another content type", "/forms", "application/x-www-form-urlencoded", "n=abc"),
        ("fields that are not read", "/xml", "application/xml", "<a><city>Oslo</city></a>"),
    ];
    for &(name, target, kind, body) in cases {
        assert_eq!(
            send(&waf, target, kind, body),
            (false, None),
            "{name}: {body}"
        );
    }
}

#[test]
fn invalid_requests_do_not() {
    let waf = strict();
    #[rustfmt::skip]
    let cases: &[(&str, &str, &str, Violation)] = &[
        ("text for an integer", "/things", &with(r#","maybe":"x""#), Violation::Type),
        ("text for the one type besides null", "/things", &with(r#","perhaps":"x""#), Violation::Type),
        ("a value the enum lacks", "/things", &with(r#","version":2"#), Violation::Enum),
        ("too many characters", "/things", &with(r#","name":"日本語です""#), Violation::Length),
        ("a field nobody declared", "/things", &with(r#","admin":true"#), Violation::Undeclared),
        ("a parameter nobody declared", "/things?debug=1", &with(""), Violation::Undeclared),
        ("an encoded name", "/things?user%5Fid=x", &with(""), Violation::Type),
        ("a missing field", "/things", r#"{"items":[]}"#, Violation::Missing),
        ("no body where there must be one", "/open", "", Violation::Missing),
    ];
    for &(name, target, body, want) in cases {
        assert_eq!(
            send(&waf, target, JSON, body),
            (true, Some(want)),
            "{name}: {body}"
        );
    }
}

#[test]
fn json_is_read_whatever_it_escapes() {
    let document = r#"{"openapi": "3.1.0", "info": {"title": "\ud83d\ude00 \/ \\ud83d \ud83d"}, "paths": {
        "\/a": {"get": {"parameters": [{"name": "\uD83D\uDE00\u00e9\\", "in": "query", "schema": {"type": "integer"}}]}}}}"#;
    let api = parse(document, Options::default()).unwrap();
    let operation = api.operations.first().unwrap();
    assert_eq!(operation.path, "/a");
    let field = operation.query.first().unwrap();
    assert_eq!((&*field.name, &field.kind), ("😀é\\", &Kind::Integer));
}

#[test]
fn a_document_that_grows_as_it_is_read_is_refused() {
    let start = "openapi: 3.1.0\npaths: {/a: {post: {parameters: [{name: q, in: query, schema: \
                 {$ref: '#/components/schemas/A0'}}]}}}\ncomponents:\n  schemas:\n";
    // Every schema refers twice to the next: four billion steps in 32 levels.
    let mut doubling = start.to_owned();
    for i in 0..10 {
        let next = format!("{{$ref: '#/components/schemas/A{}'}}", (i + 1) % 10);
        writeln!(doubling, "    A{i}: {{allOf: [{next}, {next}]}}").unwrap();
    }
    assert_eq!(
        parse(&doubling, Options::default()).unwrap_err(),
        Error::TooComplex
    );

    // Two hundred refer to one with twenty thousand choices.
    let choices = "{type: string}, ".repeat(20_000);
    let users = "{$ref: '#/components/schemas/B'}, ".repeat(200);
    let wide = format!("{start}    B: {{anyOf: [{choices}]}}\n    A0: {{allOf: [{users}]}}\n");
    assert_eq!(
        parse(&wide, Options::default()).unwrap_err(),
        Error::TooComplex
    );
}

#[test]
fn aliases_do_not_multiply() {
    // Each list holds the one before it ten times.
    let mut bomb = String::from("openapi: 3.1.0\nx0: &x0 {type: string}\n");
    for i in 1..200 {
        let part = format!("*x{}", i - 1);
        let parts = vec![part; 10].join(", ");
        writeln!(bomb, "x{i}: &x{i} {{allOf: [{parts}]}}").unwrap();
    }
    bomb += "paths: {/a: {get: {parameters: [{name: q, in: query, schema: *x199}]}}}\n";
    assert_eq!(
        parse(&bomb, Options::default()).unwrap_err(),
        Error::TooComplex
    );

    let mut merges = String::from("openapi: 3.1.0\nx: &x {");
    (0..5000).for_each(|i| write!(merges, "k{i}: 1, ").unwrap());
    merges += "}\ny: [";
    merges += &"{<<: *x}, ".repeat(5000);
    merges += "]\n";
    assert!(matches!(
        parse(&merges, Options::default()),
        Err(Error::Syntax(_))
    ));
}
