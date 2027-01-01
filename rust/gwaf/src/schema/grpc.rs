// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Reads what gRPC services accept from their compiled descriptors.
//!
//! `protoc --include_imports --descriptor_set_out=api.pb` writes them. A build
//! makes them anyway, so a service needs nothing more to have its calls checked.
//!
//! Names are not sent in gRPC, so a field is known by its number here, and one
//! inside a message by both: `7.1`.

use std::collections::{HashMap, HashSet};
use std::fmt;

use super::{Api, Field, Kind, Operation};
use crate::body::varint;

/// How deep messages are described if nothing else is asked for.
const DEFAULT_DEPTH: usize = 6;
/// How deep the fields of a request are read.
const MAX_DEPTH: usize = 16;
/// The most fields of one method. A message with ten fields of a type with ten
/// fields is a hundred of them, and each is compared with every request.
const MAX_FIELDS: usize = 1024;
/// How deep the types in a descriptor may be nested.
const MAX_NESTED_TYPES: usize = 100;

/// What to conclude from what a descriptor does not say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Options {
    /// Refuse fields the descriptor does not declare. Services keep and pass on
    /// fields they do not know, so this says more than it does for JSON, but a
    /// client with a newer version of the service sends such fields too.
    pub strict: bool,
    /// Refuse fields in a request whose message has none, even if not strict.
    pub assume_no_body: bool,
    /// How many messages deep fields are described, 16 at most. Zero means six.
    pub max_depth: usize,
}

/// The input is not a `FileDescriptorSet`, or has no files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotDescriptorSet;

impl fmt::Display for NotDescriptorSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a FileDescriptorSet, which protoc writes with --descriptor_set_out")
    }
}

impl std::error::Error for NotDescriptorSet {}

/// Reads a `FileDescriptorSet`.
pub fn parse(descriptor_set: &[u8], options: Options) -> Result<Api, NotDescriptorSet> {
    let mut files = Vec::new();
    each_field(descriptor_set, |number, value| {
        if let (1, Value::Bytes(file)) = (number, value) {
            files.push(File::read(file)?);
        }
        Ok(())
    })?;
    if files.is_empty() {
        return Err(NotDescriptorSet);
    }
    let max_depth = match options.max_depth {
        0 => DEFAULT_DEPTH,
        n => n.min(MAX_DEPTH),
    };
    let mut messages = HashMap::new();
    for file in &files {
        index(&mut messages, &file.scope(), &file.messages);
    }
    let mut compiler = Compiler {
        options: Options {
            max_depth,
            ..options
        },
        messages,
        api: Api::default(),
        reported: HashSet::new(),
        room: 0,
    };
    for file in &files {
        for service in &file.services {
            for method in &service.methods {
                let scope = file.scope();
                let service = format!("{scope}.{}", service.name);
                compiler.method(service.trim_start_matches('.'), method);
            }
        }
    }
    let mut api = compiler.api;
    api.operations.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(api)
}

/// Enters messages by their whole name, which starts with a dot.
fn index<'a>(all: &mut HashMap<String, &'a Message>, scope: &str, messages: &'a [Message]) {
    for message in messages {
        let name = format!("{scope}.{}", message.name);
        index(all, &name, &message.nested);
        all.insert(name, message);
    }
}

struct Compiler<'a> {
    options: Options,
    messages: HashMap<String, &'a Message>,
    api: Api,
    /// What is in `api.skipped`.
    reported: HashSet<String>,
    /// How many more fields the current method may have.
    room: usize,
}

impl Compiler<'_> {
    fn skip(&mut self, reason: impl Into<String>) {
        let reason = reason.into();
        if !self.reported.contains(&reason) {
            self.reported.insert(reason.clone());
            self.api.skipped.push(reason);
        }
    }

    fn method(&mut self, service: &str, method: &Method) {
        let mut op = Operation {
            method: "POST".into(),
            path: format!("/{service}/{}", method.name),
            strict: self.options.strict,
            ..Operation::default()
        };
        let Some(&request) = self.messages.get(&method.input) else {
            self.skip(format!(
                "{}: request type {:?} is not in the descriptor set",
                op.path, method.input
            ));
            self.api.operations.push(op);
            return;
        };
        let mut depth = self.options.max_depth;
        loop {
            // The outermost message is described whatever its size.
            self.room = if depth == 0 { usize::MAX } else { MAX_FIELDS };
            op.body.clear();
            if self.fields(&mut op.body, request, "", depth) {
                break;
            }
            depth -= 1;
        }
        if depth < self.options.max_depth {
            self.skip(format!(
                "{}: too many fields below level {} of its messages",
                op.path,
                depth + 1
            ));
        }
        self.api.fields += op.body.len();
        self.api.inert += op.body.iter().filter(|f| f.is_inert()).count();
        if request.fields.is_empty() && (self.options.strict || self.options.assume_no_body) {
            // Without any fields the body would count as not described. No field
            // has the number zero, so this one describes that there are none.
            op.strict = true;
            op.body.push(Field::new("0", Kind::Unknown));
        }
        self.api.operations.push(op);
    }

    /// Adds the fields of a message and of the messages inside it. Returns false
    /// when there is no room for all of them.
    fn fields(&mut self, out: &mut Vec<Field>, of: &Message, prefix: &str, depth: usize) -> bool {
        for field in &of.fields {
            let Some(room) = self.room.checked_sub(1) else {
                return false;
            };
            self.room = room;
            let name = format!("{prefix}{}", field.number);
            let kind = self.kind(&name, field);
            let nested = self.messages.get(&field.type_name).copied();
            let nested = nested.filter(|_| kind == Kind::Object && depth > 0);
            // A missing field is for the service to refuse, where that matters.
            out.push(Field::new(&name, kind));
            if let Some(nested) = nested
                && !self.fields(out, nested, &format!("{name}."), depth - 1)
            {
                return false;
            }
        }
        true
    }

    /// What can be held against a field. Numbers are sent as such and are not
    /// looked at, so it is bytes where a number belongs that are refused.
    fn kind(&mut self, name: &str, field: &MessageField) -> Kind {
        let kind = match field.kind {
            // A group or a message.
            10 | 11 if self.messages.contains_key(&field.type_name) => return Kind::Object,
            10 | 11 => {
                self.skip(format!(
                    "field {name}: message type {:?} is not in the descriptor set",
                    field.type_name
                ));
                return Kind::Unknown;
            }
            // Nothing tells text from a message on the wire, so some of it is
            // read as both, and bytes often are a message.
            9 | 12 => return Kind::Unknown,
            1 | 2 => Kind::Number,
            8 => Kind::Boolean,
            _ => Kind::Integer,
        };
        if field.is_repeated {
            self.skip("repeated numbers: sent together as bytes, so any bytes are accepted");
            return Kind::Unknown;
        }
        kind
    }
}

// What a descriptor set holds, as far as it is needed.

#[derive(Default)]
struct File {
    package: String,
    messages: Vec<Message>,
    services: Vec<Service>,
}

#[derive(Default)]
struct Message {
    name: String,
    fields: Vec<MessageField>,
    nested: Vec<Self>,
}

struct MessageField {
    number: i32,
    kind: u64,
    type_name: String,
    is_repeated: bool,
}

#[derive(Default)]
struct Service {
    name: String,
    methods: Vec<Method>,
}

#[derive(Default)]
struct Method {
    name: String,
    input: String,
}

impl File {
    fn read(data: &[u8]) -> Result<Self, NotDescriptorSet> {
        let mut out = Self::default();
        each_field(data, |number, value| {
            match (number, value) {
                (2, Value::Bytes(v)) => out.package = text(v),
                (4, Value::Bytes(v)) => out.messages.push(Message::read(v, 0)?),
                (6, Value::Bytes(v)) => out.services.push(Service::read(v)?),
                _ => {}
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// What the names of its messages start with.
    fn scope(&self) -> String {
        match self.package.as_str() {
            "" => String::new(),
            package => format!(".{package}"),
        }
    }
}

impl Message {
    fn read(data: &[u8], depth: usize) -> Result<Self, NotDescriptorSet> {
        if depth > MAX_NESTED_TYPES {
            return Err(NotDescriptorSet);
        }
        let mut out = Self::default();
        each_field(data, |number, value| {
            match (number, value) {
                (1, Value::Bytes(v)) => out.name = text(v),
                (2, Value::Bytes(v)) => out.fields.push(MessageField::read(v)?),
                (3, Value::Bytes(v)) => out.nested.push(Self::read(v, depth + 1)?),
                _ => {}
            }
            Ok(())
        })?;
        Ok(out)
    }
}

impl MessageField {
    fn read(data: &[u8]) -> Result<Self, NotDescriptorSet> {
        let mut out = Self {
            number: 0,
            kind: 1,
            type_name: String::new(),
            is_repeated: false,
        };
        each_field(data, |number, value| {
            match (number, value) {
                (3, Value::Number(v)) => out.number = v as i32,
                // Values the format does not have are ignored.
                (4, Value::Number(v @ 1..=3)) => out.is_repeated = v == 3,
                (5, Value::Number(v @ 1..=18)) => out.kind = v,
                (6, Value::Bytes(v)) => out.type_name = text(v),
                _ => {}
            }
            Ok(())
        })?;
        Ok(out)
    }
}

impl Service {
    fn read(data: &[u8]) -> Result<Self, NotDescriptorSet> {
        let mut out = Self::default();
        each_field(data, |number, value| {
            match (number, value) {
                (1, Value::Bytes(v)) => out.name = text(v),
                (2, Value::Bytes(v)) => out.methods.push(Method::read(v)?),
                _ => {}
            }
            Ok(())
        })?;
        Ok(out)
    }
}

impl Method {
    fn read(data: &[u8]) -> Result<Self, NotDescriptorSet> {
        let mut out = Self::default();
        each_field(data, |number, value| {
            match (number, value) {
                (1, Value::Bytes(v)) => out.name = text(v),
                (2, Value::Bytes(v)) => out.input = text(v),
                _ => {}
            }
            Ok(())
        })?;
        Ok(out)
    }
}

fn text(v: &[u8]) -> String {
    String::from_utf8_lossy(v).into_owned()
}

/// The value of a field in the protobuf encoding. Those of fixed size are left
/// out, since a descriptor has none that matter here.
enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

/// Calls `f` with each field of an encoded message.
fn each_field<'a>(
    mut data: &'a [u8],
    mut f: impl FnMut(u64, Value<'a>) -> Result<(), NotDescriptorSet>,
) -> Result<(), NotDescriptorSet> {
    while !data.is_empty() {
        let (key, rest) = varint(data).ok_or(NotDescriptorSet)?;
        let number = key >> 3;
        if !(1..1 << 29).contains(&number) {
            return Err(NotDescriptorSet);
        }
        data = match key & 7 {
            0 => {
                let (value, rest) = varint(rest).ok_or(NotDescriptorSet)?;
                f(number, Value::Number(value))?;
                rest
            }
            2 => {
                let (len, rest) = varint(rest).ok_or(NotDescriptorSet)?;
                let len = usize::try_from(len).map_err(|_| NotDescriptorSet)?;
                let (value, rest) = rest.split_at_checked(len).ok_or(NotDescriptorSet)?;
                f(number, Value::Bytes(value))?;
                rest
            }
            1 => rest.get(8..).ok_or(NotDescriptorSet)?,
            5 => rest.get(4..).ok_or(NotDescriptorSet)?,
            // Groups, which descriptors do not use.
            _ => return Err(NotDescriptorSet),
        };
    }
    Ok(())
}
