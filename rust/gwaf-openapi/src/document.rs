// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The parts of an `OpenAPI` document that constrain a request.

use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

use crate::yaml::{Map, Node, Scalar};
use crate::{Error, MAX_WORK};

pub(crate) const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

#[derive(Debug, Default)]
pub(crate) struct Document {
    pub(crate) paths: BTreeMap<String, PathItem>,
    pub(crate) webhooks: usize,
    pub(crate) schemas: BTreeMap<String, Rc<SchemaObject>>,
    pub(crate) parameters: BTreeMap<String, Parameter>,
    pub(crate) bodies: BTreeMap<String, RequestBody>,
    /// The query parameters that carry an API key.
    pub(crate) api_keys: Vec<String>,
}

#[derive(Debug, Default)]
pub(crate) struct PathItem {
    pub(crate) is_reference: bool,
    pub(crate) parameters: Vec<Parameter>,
    /// By method, in the order of [`METHODS`].
    pub(crate) operations: Vec<(&'static str, Operation)>,
}

#[derive(Debug, Default)]
pub(crate) struct Operation {
    pub(crate) parameters: Vec<Parameter>,
    pub(crate) body: Option<RequestBody>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Parameter {
    pub(crate) reference: String,
    pub(crate) name: String,
    pub(crate) place: String,
    pub(crate) style: String,
    pub(crate) required: bool,
    pub(crate) schema: Option<Rc<SchemaObject>>,
    pub(crate) has_content: bool,
}

#[derive(Debug, Default)]
pub(crate) struct RequestBody {
    pub(crate) reference: String,
    pub(crate) required: bool,
    /// By content type.
    pub(crate) content: BTreeMap<String, Option<Rc<SchemaObject>>>,
}

/// A JSON schema.
#[derive(Debug, Clone, Default)]
pub(crate) struct SchemaObject {
    pub(crate) reference: String,
    pub(crate) types: Vec<String>,
    pub(crate) format: String,
    pub(crate) values: Vec<Rc<Node>>,
    pub(crate) max_length: Option<usize>,
    pub(crate) properties: BTreeMap<String, Rc<Self>>,
    pub(crate) required: Vec<String>,
    pub(crate) has_pattern: bool,
    pub(crate) nullable: bool,
    pub(crate) read_only: bool,
    pub(crate) all_of: Vec<Rc<Self>>,
    pub(crate) any_of: Vec<Rc<Self>>,
    /// Whether an object may have properties that `properties` does not name.
    pub(crate) has_more: bool,
}

impl SchemaObject {
    pub(crate) fn primary_type(&self) -> &str {
        self.real_types().next().unwrap_or_default()
    }

    /// The types besides null, which describes that there is no value.
    pub(crate) fn real_types(&self) -> impl Iterator<Item = &str> {
        let types = self.types.iter().map(String::as_str);
        types.filter(|t| !matches!(*t, "" | "null"))
    }

    pub(crate) fn allows_null(&self) -> bool {
        self.nullable || self.types.iter().any(|t| t == "null")
    }

    fn read(node: &Node, reader: &mut Reader) -> Result<Self, Error> {
        // `true` is the schema that everything fits, and `false` is in no request.
        if let Some((_, Scalar::Bool(_))) = node.scalar() {
            return Ok(Self::default());
        }
        let map = Fields::of(node, "a schema")?;
        let types = match map.get("type") {
            Some(Node::List(list)) => list
                .iter()
                .map(|t| text(t, "a type"))
                .collect::<Result<_, _>>()?,
            Some(node) => vec![text(node, "type")?],
            None => Vec::new(),
        };
        let max_length = match map.get("maxLength").map(Node::scalar) {
            None => None,
            Some(Some((_, Scalar::Int(n)))) => Some(usize::try_from(n).unwrap_or(0)),
            Some(Some((_, Scalar::Float(n)))) if n.fract() == 0.0 => Some(n as usize),
            Some(_) => return Err(wrong("maxLength", "a whole number")),
        };
        let more = map.get("additionalProperties");
        Ok(Self {
            reference: map.text("$ref")?,
            types,
            format: map.text("format")?,
            values: map.list("enum")?.to_vec(),
            max_length,
            properties: map.read_each("properties", |n| reader.schema(n))?,
            required: map
                .list("required")?
                .iter()
                .map(|n| text(n, "required"))
                .collect::<Result<_, _>>()?,
            has_pattern: !map.text("pattern")?.is_empty(),
            nullable: map.bool("nullable")?,
            read_only: map.bool("readOnly")?,
            all_of: reader.schemas(map.list("allOf")?)?,
            any_of: reader.schemas(&[map.list("anyOf")?, map.list("oneOf")?].concat())?,
            has_more: more.is_some_and(|n| {
                matches!(n, Node::Map(_)) || matches!(n.scalar(), Some((_, Scalar::Bool(true))))
            }),
        })
    }
}

impl Document {
    pub(crate) fn read(root: &Node) -> Result<Self, Error> {
        if root.is_null() {
            return Err(Error::NotOpenApi);
        }
        let root = Fields::of(root, "the document")?;
        let swagger = root.text("swagger")?;
        let version = root.text("openapi")?;
        if !swagger.is_empty() {
            return Err(Error::UnsupportedVersion(swagger));
        }
        if version.is_empty() {
            return Err(Error::NotOpenApi);
        }
        if !version.starts_with("3.") {
            return Err(Error::UnsupportedVersion(version));
        }
        let components = root.fields("components")?;
        let mut reader = Reader::default();
        let mut api_keys = Vec::new();
        for scheme in components.each("securitySchemes")? {
            let scheme = Fields::of(scheme.1, "a security scheme")?;
            let name = scheme.text("name")?;
            if scheme.text("type")? == "apiKey" && scheme.text("in")? == "query" && !name.is_empty()
            {
                api_keys.push(name);
            }
        }
        api_keys.sort();
        api_keys.dedup();
        Ok(Self {
            paths: root.read_each("paths", |n| PathItem::read(n, &mut reader))?,
            webhooks: root.each("webhooks")?.count(),
            schemas: components.read_each("schemas", |n| reader.schema(n))?,
            parameters: components.read_each("parameters", |n| Parameter::read(n, &mut reader))?,
            bodies: components.read_each("requestBodies", |n| RequestBody::read(n, &mut reader))?,
            api_keys,
        })
    }
}

impl PathItem {
    fn read(node: &Node, reader: &mut Reader) -> Result<Self, Error> {
        reader.step()?;
        let map = Fields::of(node, "a path")?;
        let mut operations = Vec::new();
        for method in METHODS {
            if let Some(node) = map.get(method) {
                operations.push((method, Operation::read(node, reader)?));
            }
        }
        Ok(Self {
            is_reference: !map.text("$ref")?.is_empty(),
            parameters: Parameter::read_list(&map, reader)?,
            operations,
        })
    }
}

impl Operation {
    fn read(node: &Node, reader: &mut Reader) -> Result<Self, Error> {
        reader.step()?;
        let map = Fields::of(node, "an operation")?;
        Ok(Self {
            parameters: Parameter::read_list(&map, reader)?,
            body: map
                .get("requestBody")
                .map(|n| RequestBody::read(n, reader))
                .transpose()?,
        })
    }
}

impl Parameter {
    fn read_list(map: &Fields<'_>, reader: &mut Reader) -> Result<Vec<Self>, Error> {
        let list = map.list("parameters")?;
        list.iter().map(|n| Self::read(n, reader)).collect()
    }

    fn read(node: &Node, reader: &mut Reader) -> Result<Self, Error> {
        reader.step()?;
        let map = Fields::of(node, "a parameter")?;
        Ok(Self {
            reference: map.text("$ref")?,
            name: map.text("name")?,
            place: map.text("in")?,
            style: map.text("style")?,
            required: map.bool("required")?,
            schema: reader.schema_in(&map)?,
            has_content: map.each("content")?.count() > 0,
        })
    }
}

impl RequestBody {
    fn read(node: &Node, reader: &mut Reader) -> Result<Self, Error> {
        reader.step()?;
        let map = Fields::of(node, "a request body")?;
        Ok(Self {
            reference: map.text("$ref")?,
            required: map.bool("required")?,
            content: map.read_each("content", |media| {
                let media = Fields::of(media, "a media type")?;
                reader.step()?;
                reader.schema_in(&media)
            })?,
        })
    }
}

/// Reads the parts that a document can repeat by alias.
#[derive(Default)]
struct Reader {
    /// The schemas read so far, by where they are in the document. One that is
    /// repeated is read once.
    schemas: HashMap<*const Node, Rc<SchemaObject>>,
    /// How many other parts were read. Those are read each time.
    steps: usize,
}

impl Reader {
    const fn step(&mut self) -> Result<(), Error> {
        self.steps += 1;
        if self.steps > MAX_WORK {
            return Err(Error::TooComplex);
        }
        Ok(())
    }

    fn schema(&mut self, node: &Rc<Node>) -> Result<Rc<SchemaObject>, Error> {
        let key = Rc::as_ptr(node);
        if let Some(schema) = self.schemas.get(&key) {
            return Ok(Rc::clone(schema));
        }
        let schema = Rc::new(SchemaObject::read(node, self)?);
        self.schemas.insert(key, Rc::clone(&schema));
        Ok(schema)
    }

    fn schemas(&mut self, list: &[Rc<Node>]) -> Result<Vec<Rc<SchemaObject>>, Error> {
        list.iter().map(|n| self.schema(n)).collect()
    }

    fn schema_in(&mut self, map: &Fields<'_>) -> Result<Option<Rc<SchemaObject>>, Error> {
        map.node("schema").map(|n| self.schema(n)).transpose()
    }
}

/// The entries of a mapping. One that is null counts as not there.
struct Fields<'a>(Option<&'a Map>);

impl<'a> Fields<'a> {
    fn of(node: &'a Node, what: &str) -> Result<Self, Error> {
        match node {
            Node::Map(map) => Ok(Self(Some(map))),
            _ if node.is_null() => Ok(Self(None)),
            _ => Err(wrong(what, "a mapping")),
        }
    }

    fn get(&self, key: &str) -> Option<&'a Node> {
        self.node(key).map(|n| &**n)
    }

    fn node(&self, key: &str) -> Option<&'a Rc<Node>> {
        self.0?.get(key).filter(|n| !n.is_null())
    }

    fn text(&self, key: &str) -> Result<String, Error> {
        self.get(key)
            .map_or_else(|| Ok(String::new()), |n| text(n, key))
    }

    fn bool(&self, key: &str) -> Result<bool, Error> {
        let Some(node) = self.get(key) else {
            return Ok(false);
        };
        let word = text(node, key)?.to_ascii_lowercase();
        match word.as_str() {
            "true" | "yes" | "on" | "y" => Ok(true),
            "false" | "no" | "off" | "n" => Ok(false),
            _ => Err(wrong(key, "true or false")),
        }
    }

    fn list(&self, key: &str) -> Result<&'a [Rc<Node>], Error> {
        match self.get(key) {
            None => Ok(&[]),
            Some(Node::List(list)) => Ok(list),
            Some(_) => Err(wrong(key, "a list")),
        }
    }

    fn fields(&self, key: &str) -> Result<Self, Error> {
        self.get(key).map_or(Ok(Self(None)), |n| Self::of(n, key))
    }

    fn each(&self, key: &str) -> Result<impl Iterator<Item = (&'a String, &'a Rc<Node>)>, Error> {
        Ok(self.fields(key)?.0.into_iter().flatten())
    }

    fn read_each<T>(
        &self,
        key: &str,
        mut read: impl FnMut(&Rc<Node>) -> Result<T, Error>,
    ) -> Result<BTreeMap<String, T>, Error> {
        self.each(key)?
            .map(|(k, node)| Ok((k.clone(), read(node)?)))
            .collect()
    }
}

fn text(node: &Node, what: &str) -> Result<String, Error> {
    match node.scalar() {
        Some((text, _)) => Ok(text.to_owned()),
        None => Err(wrong(what, "text")),
    }
}

fn wrong(what: &str, want: &str) -> Error {
    Error::Invalid(format!("{what} is not {want}"))
}
