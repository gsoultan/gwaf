// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! A YAML or JSON document as a tree.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::rc::Rc;

use saphyr_parser::{Event, Parser, ScalarStyle};

/// How many entries `<<` may copy. Each use of one can copy all of another, so a
/// short document could otherwise ask for a long one's worth many times over.
const MAX_MERGED: usize = 1 << 20;

/// A part of the document. An alias is the part it names, not a copy.
#[derive(Debug)]
pub(crate) enum Node {
    Scalar {
        text: String,
        /// Whether its text decides what it is, rather than quotes or a tag.
        is_plain: bool,
    },
    List(Vec<Rc<Node>>),
    Map(Map),
}

pub(crate) type Map = BTreeMap<String, Rc<Node>>;

/// What a plain scalar is.
pub(crate) enum Scalar {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Text,
}

/// Reads the first document in `input`.
pub(crate) fn parse(input: &str) -> Result<Rc<Node>, String> {
    let input = with_plain_escapes(input);
    let mut parser = Parser::new_from_str(&input);
    let mut tree = Builder::default();
    while let Some(event) = parser.next_event() {
        let (event, _) = event.map_err(|e| e.to_string())?;
        match event {
            Event::Scalar(text, style, anchor, tag) => {
                // Of the tags only "a string" matters, since the others say what
                // a plain scalar would be taken for anyway.
                let is_text = tag.is_some_and(|t| !t.is_yaml_core_schema() || t.suffix == "str");
                let scalar = Node::Scalar {
                    text: text.into_owned(),
                    is_plain: style == ScalarStyle::Plain && !is_text,
                };
                tree.add(scalar, anchor)?;
            }
            Event::SequenceStart(anchor, _) => tree.open(Node::List(Vec::new()), anchor),
            Event::MappingStart(anchor, _) => tree.open(Node::Map(Map::new()), anchor),
            Event::SequenceEnd | Event::MappingEnd => tree.close()?,
            Event::Alias(anchor) => tree.alias(anchor)?,
            Event::DocumentEnd => break,
            _ => {}
        }
    }
    Ok(tree.root.unwrap_or_else(|| Rc::new(Node::null())))
}

#[derive(Default)]
struct Builder {
    root: Option<Rc<Node>>,
    open: Vec<Open>,
    anchors: BTreeMap<usize, Rc<Node>>,
    merged: usize,
}

struct Open {
    node: Node,
    anchor: usize,
    /// The key of a mapping whose value comes next.
    key: Option<String>,
    /// What `<<` names, to be added where the mapping has nothing of its own.
    merges: Vec<Rc<Node>>,
}

impl Builder {
    fn open(&mut self, node: Node, anchor: usize) {
        self.open.push(Open {
            node,
            anchor,
            key: None,
            merges: Vec::new(),
        });
    }

    fn close(&mut self) -> Result<(), String> {
        let Some(mut open) = self.open.pop() else {
            return Ok(());
        };
        if let Node::Map(map) = &mut open.node {
            for from in &open.merges {
                let maps = match &**from {
                    Node::List(list) => list.iter().collect(),
                    _ => vec![from],
                };
                for from in maps {
                    let Node::Map(from) = &**from else {
                        return Err("only a mapping can be merged with <<".into());
                    };
                    self.merged += from.len();
                    if self.merged > MAX_MERGED {
                        return Err("too much is merged with <<".into());
                    }
                    for (key, value) in from {
                        map.entry(key.clone()).or_insert_with(|| Rc::clone(value));
                    }
                }
            }
        }
        self.add(open.node, open.anchor)
    }

    fn alias(&mut self, anchor: usize) -> Result<(), String> {
        let node = self.anchors.get(&anchor).cloned();
        self.place(node.ok_or("an alias to something that contains it")?)
    }

    fn add(&mut self, node: Node, anchor: usize) -> Result<(), String> {
        let node = Rc::new(node);
        if anchor != 0 {
            self.anchors.insert(anchor, Rc::clone(&node));
        }
        self.place(node)
    }

    fn place(&mut self, node: Rc<Node>) -> Result<(), String> {
        let Some(open) = self.open.last_mut() else {
            self.root = Some(node);
            return Ok(());
        };
        let map = match &mut open.node {
            Node::List(list) => {
                list.push(node);
                return Ok(());
            }
            Node::Map(map) => map,
            Node::Scalar { .. } => return Ok(()),
        };
        match (open.key.take(), &*node) {
            (None, Node::Scalar { text, .. }) => open.key = Some(text.clone()),
            (None, _) => return Err("a key that is a list or a mapping".into()),
            (Some(key), _) if key == "<<" => open.merges.push(node),
            (Some(key), _) => match map.entry(key) {
                Entry::Vacant(e) => {
                    e.insert(node);
                }
                Entry::Occupied(e) => return Err(format!("{:?} is there twice", e.key())),
            },
        }
        Ok(())
    }
}

impl Node {
    const fn null() -> Self {
        Self::Scalar {
            text: String::new(),
            is_plain: true,
        }
    }

    pub(crate) fn scalar(&self) -> Option<(&str, Scalar)> {
        let Self::Scalar { text, is_plain } = self else {
            return None;
        };
        let value = if *is_plain { plain(text) } else { Scalar::Text };
        Some((text, value))
    }

    pub(crate) fn is_null(&self) -> bool {
        matches!(self.scalar(), Some((_, Scalar::Null)))
    }
}

/// Says what an unquoted scalar is.
fn plain(text: &str) -> Scalar {
    match text {
        "" | "~" | "null" | "Null" | "NULL" => return Scalar::Null,
        "true" | "True" | "TRUE" => return Scalar::Bool(true),
        "false" | "False" | "FALSE" => return Scalar::Bool(false),
        ".nan" | ".NaN" | ".NAN" => return Scalar::Float(f64::NAN),
        _ => {}
    }
    if !text.starts_with(|c: char| matches!(c, '0'..='9' | '+' | '-' | '.')) {
        return Scalar::Text;
    }
    let number = text.replace('_', "");
    let (is_negative, digits) = match number.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, number.strip_prefix('+').unwrap_or(&number)),
    };
    if matches!(digits, ".inf" | ".Inf" | ".INF") {
        let sign = if is_negative { -1.0 } else { 1.0 };
        return Scalar::Float(f64::INFINITY * sign);
    }
    let (radix, int) = match digits.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, digits.get(2..)),
        [b'0', b'o' | b'O', ..] => (8, digits.get(2..)),
        [b'0', b'b' | b'B', ..] => (2, digits.get(2..)),
        [b'0', _, ..] => (8, digits.get(1..)),
        _ => (10, Some(digits)),
    };
    let int = int.filter(|d| d.bytes().all(|c| c.is_ascii_alphanumeric()));
    let limit = if is_negative {
        1 << 63
    } else {
        u64::MAX.into()
    };
    if let Some(n) = int
        .and_then(|d| i128::from_str_radix(d, radix).ok())
        .filter(|n| *n <= limit)
    {
        return Scalar::Int(if is_negative { -n } else { n });
    }
    let is_float = digits
        .bytes()
        .all(|c| matches!(c, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'));
    match number.parse() {
        Ok(f) if is_float => Scalar::Float(f),
        _ => Scalar::Text,
    }
}

/// Writes characters JSON has to spell as two `\u` escapes as themselves, since
/// YAML has another way to write them and does not accept this one.
fn with_plain_escapes(input: &str) -> Cow<'_, str> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    if !input.trim_start().starts_with(['{', '[']) || !input.contains(r"\u") {
        return Cow::Borrowed(input);
    }
    let unit = |s: &str| {
        let digits = s.strip_prefix(r"\u")?.get(..4)?;
        u16::from_str_radix(digits, 16).ok()
    };
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(i) = rest.find('\\') {
        let (before, escape) = rest.split_at(i);
        out.push_str(before);
        let first = unit(escape).filter(|u| (0xd800..0xe000).contains(u));
        if let Some(first) = first {
            let second = escape.get(6..).and_then(unit);
            let pair = [first, second.unwrap_or(0)];
            let c = char::decode_utf16(pair).next().and_then(Result::ok);
            out.push(c.unwrap_or(char::REPLACEMENT_CHARACTER));
            rest = escape.get(if c.is_some() { 12 } else { 6 }..).unwrap_or("");
        } else {
            // The backslash and what it escapes, which may be another backslash.
            let len = 1 + escape.chars().nth(1).map_or(0, char::len_utf8);
            let (pair, after) = escape.split_at(len);
            out.push_str(pair);
            rest = after;
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}
