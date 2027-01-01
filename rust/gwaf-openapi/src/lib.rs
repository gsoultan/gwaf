// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Reads what an API accepts from its `OpenAPI` 3 document.
//!
//! ```
//! let document = r#"
//! openapi: 3.1.0
//! paths:
//!   /orders/{id}:
//!     get:
//!       parameters:
//!         - {name: page, in: query, schema: {type: integer}}
//! "#;
//! let api = gwaf_openapi::parse(document, gwaf_openapi::Options::default())?;
//! let waf = gwaf::Waf::builder().schema(api.schema()?).build()?;
//!
//! let mut tx = waf.transaction();
//! tx.set_request_line("GET", "/orders/17?page=two", "HTTP/1.1");
//! assert!(tx.process_request_headers().is_blocked());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Much of a document says nothing gwaf can check, and [`Api::skipped`] lists
//! what that was. A document that is read without an error can still turn out to
//! constrain next to nothing.

#![forbid(unsafe_code)]

mod compile;
mod document;
mod yaml;

use std::fmt;

use gwaf::schema::{Operation, Schema, SchemaError};

/// How many parts of a document are looked at before giving up. Real documents
/// need a few thousand, but two references to a schema with two references
/// double the work at every level, so a page of them would take years.
const MAX_WORK: usize = 1 << 21;

/// What to conclude from what a document does not say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Options {
    /// Refuse parameters and fields the document does not name. Most documents
    /// leave some out, so try it with
    /// [`SchemaMode::Observe`](gwaf::SchemaMode::Observe) first.
    pub strict: bool,
    /// Refuse a body where the document describes none.
    pub assume_no_body: bool,
}

/// What a document describes.
#[derive(Debug, Clone, PartialEq, Default)]
#[non_exhaustive]
pub struct Api {
    /// The routes, for changing or combining before they become a [`Schema`].
    pub operations: Vec<Operation>,
    /// How many parameters and fields have something to check.
    pub fields: usize,
    /// How many of those cannot hold an attack once they are valid, so that no
    /// rule has to look at them.
    pub inert: usize,
    /// What could not be used, and why.
    pub skipped: Vec<String>,
}

impl Api {
    /// The schema of these routes.
    pub fn schema(self) -> Result<Schema, SchemaError> {
        Schema::new(self.operations)
    }
}

impl fmt::Display for Api {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} operations, {} fields ({} provably inert)",
            self.operations.len(),
            self.fields,
            self.inert
        )?;
        if !self.skipped.is_empty() {
            f.write_str("\nnot usable as a constraint:")?;
        }
        self.skipped
            .iter()
            .try_for_each(|reason| write!(f, "\n  {reason}"))
    }
}

/// Why a document cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// It is not YAML or JSON.
    Syntax(String),
    /// Something in it is of the wrong kind, such as text for a list.
    Invalid(String),
    /// It does not say that it is `OpenAPI`.
    NotOpenApi,
    /// It is of a version other than 3, which is given.
    UnsupportedVersion(String),
    /// Its references lead to more than any real document holds.
    TooComplex,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(e) => write!(f, "the document is not valid YAML or JSON: {e}"),
            Self::Invalid(e) => write!(f, "the document is not valid OpenAPI: {e}"),
            Self::NotOpenApi => f.write_str("the document has no openapi version"),
            Self::UnsupportedVersion(v) => {
                write!(f, "the document is of version {v}; only OpenAPI 3 is read")
            }
            Self::TooComplex => {
                f.write_str("the references in the document expand to too much to read")
            }
        }
    }
}

impl std::error::Error for Error {}

/// Reads a YAML or JSON document.
pub fn parse(document: impl AsRef<[u8]>, options: Options) -> Result<Api, Error> {
    let text = std::str::from_utf8(document.as_ref()).map_err(|e| Error::Syntax(e.to_string()))?;
    let root = yaml::parse(text).map_err(Error::Syntax)?;
    compile::compile(&document::Document::read(&root)?, options)
}
