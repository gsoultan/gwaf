// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Finds text a pattern cannot match without.
//!
//! This is what keeps a rule from running on traffic it cannot match, and the one
//! place where a mistake is silent: a literal that a match does not contain
//! switches the rule off for it. So whatever is not understood here counts as
//! requiring nothing, which costs time and misses nothing.

/// Three bytes is where a literal starts to exclude more than it costs. With a
/// shorter one almost every value is worth a look.
const MIN_LITERAL: usize = 3;

/// How many alternatives a piece of text may be continued with.
const MAX_ALTERNATIVES: usize = 16;

/// How deep a pattern is looked into.
const MAX_DEPTH: usize = 24;

/// Returns literals of which every match of `pattern` contains at least one, in
/// any case, or nothing if there are none. The pattern must be a valid one.
pub(crate) fn required(pattern: &str) -> Vec<String> {
    let mut found = required_by(&Parser::new(pattern).alternation(&mut Flags::default()), 0);
    // Leaving out only the short ones would claim that the others are enough.
    if found.iter().any(|l| l.len() < MIN_LITERAL) {
        found.clear();
    }
    // A value with ".aspx" in it has ".asp" in it.
    found.sort_by_key(String::len);
    let mut needed: Vec<String> = Vec::new();
    for literal in found {
        if !needed.iter().any(|n| literal.contains(&**n)) {
            needed.push(literal);
        }
    }
    needed
}

/// A part of a pattern, as far as the text it requires is concerned.
enum Node {
    /// Text, its ASCII letters in lower case.
    Text(String),
    /// One of these ASCII characters, a bit for each.
    OneOf(u128),
    Concat(Vec<Node>),
    Either(Vec<Node>),
    /// Once or more.
    Some(Box<Node>),
    Group(Box<Node>),
    /// Something that requires nothing.
    Unknown,
}

fn required_by(node: &Node, depth: usize) -> Vec<String> {
    if depth > MAX_DEPTH {
        return Vec::new();
    }
    match node {
        Node::Text(text) => vec![text.clone()],
        Node::Group(sub) | Node::Some(sub) => required_by(sub, depth + 1),
        // What any one part requires will do, so the most selective one is taken.
        Node::Concat(parts) => {
            let mut best = Vec::new();
            let mut consider = |found: Vec<String>| {
                if selectivity(&found) > selectivity(&best) {
                    best = found;
                }
            };
            for (i, part) in parts.iter().enumerate() {
                if let Node::Text(text) = part {
                    // "ph" and then "(p|tml)" is "php" or "phtml".
                    let next = parts
                        .get(i + 1)
                        .map_or_else(Vec::new, |n| starts(n, depth + 1));
                    let longer = continued(text, next);
                    if !longer.is_empty() {
                        consider(longer);
                        continue;
                    }
                }
                consider(required_by(part, depth + 1));
            }
            best
        }
        // Text is required only if every alternative requires some.
        Node::Either(branches) => {
            all_of(branches.iter().map(|b| required_by(b, depth + 1))).unwrap_or_default()
        }
        Node::OneOf(_) | Node::Unknown => Vec::new(),
    }
}

/// Returns what every match of `node` starts with one of, or nothing.
fn starts(node: &Node, depth: usize) -> Vec<String> {
    if depth > MAX_DEPTH {
        return Vec::new();
    }
    let mut found = match node {
        Node::Text(text) => vec![text.clone()],
        Node::OneOf(set) => (0x21..0x7f_u8)
            .filter(|c| set >> c & 1 == 1)
            .map(|c| char::from(c.to_ascii_lowercase()).to_string())
            .collect(),
        Node::Group(sub) | Node::Some(sub) => starts(sub, depth + 1),
        Node::Concat(parts) => {
            let mut parts = parts.iter();
            let first = parts.next().map_or_else(Vec::new, |n| starts(n, depth + 1));
            // Only text is used up by what it starts with. Anything else may be
            // longer, and the next part then does not follow directly.
            match (parts.next(), &*first) {
                (Some(next), [text]) if matches!(node.first(), Some(Node::Text(_))) => {
                    let longer = continued(text, starts(next, depth + 1));
                    if longer.is_empty() { first } else { longer }
                }
                _ => first,
            }
        }
        Node::Either(branches) => {
            all_of(branches.iter().map(|b| starts(b, depth + 1))).unwrap_or_default()
        }
        Node::Unknown => Vec::new(),
    };
    if found.len() > MAX_ALTERNATIVES {
        found.clear();
    }
    found
}

impl Node {
    fn first(&self) -> Option<&Self> {
        match self {
            Self::Concat(parts) => parts.first(),
            _ => None,
        }
    }
}

fn all_of(branches: impl Iterator<Item = Vec<String>>) -> Option<Vec<String>> {
    let mut all = Vec::new();
    for found in branches {
        if found.is_empty() {
            return None;
        }
        all.extend(found);
    }
    Some(all)
}

fn continued(text: &str, with: Vec<String>) -> Vec<String> {
    with.into_iter().map(|w| format!("{text}{w}")).collect()
}

/// Any one of the literals lets a value through, so the shortest decides, and
/// then how many there are.
fn selectivity(literals: &[String]) -> i64 {
    let as_number = |n: usize| i64::try_from(n).unwrap_or(i64::MAX / 16);
    match literals.iter().map(String::len).min() {
        Some(shortest) => as_number(shortest) * 8 - as_number(literals.len()),
        None => i64::MIN,
    }
}

#[derive(Clone, Copy, Default)]
struct Flags {
    any_case: bool,
}

/// Reads the syntax of Go's `regexp`, which has accepted the pattern before.
struct Parser<'a> {
    rest: &'a str,
    /// Between `\Q` and `\E`.
    is_quoted: bool,
}

impl<'a> Parser<'a> {
    const fn new(pattern: &'a str) -> Self {
        Self {
            rest: pattern,
            is_quoted: false,
        }
    }

    fn eat(&mut self, prefix: &str) -> bool {
        match self.rest.strip_prefix(prefix) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn next(&mut self) -> Option<char> {
        let mut chars = self.rest.chars();
        let c = chars.next();
        self.rest = chars.as_str();
        c
    }

    /// Takes everything up to `end`, and `end` itself.
    fn until(&mut self, end: char) -> &'a str {
        let (taken, rest) = self.rest.split_once(end).unwrap_or((self.rest, ""));
        self.rest = rest;
        taken
    }

    /// Reads up to the end of the group or the pattern.
    ///
    /// Flags set in one alternative hold in those after it, so they are shared.
    fn alternation(&mut self, flags: &mut Flags) -> Node {
        let mut branches = vec![self.concatenation(flags)];
        while self.eat("|") {
            branches.push(self.concatenation(flags));
        }
        if branches.len() == 1 {
            return branches.pop().unwrap_or(Node::Unknown);
        }
        Node::Either(branches)
    }

    fn concatenation(&mut self, flags: &mut Flags) -> Node {
        let mut parts = Vec::new();
        loop {
            if self.is_quoted {
                if self.eat(r"\E") {
                    self.is_quoted = false;
                    continue;
                }
            } else if self.rest.starts_with(['|', ')']) {
                break;
            }
            if self.rest.is_empty() {
                break;
            }
            if let Some(atom) = self.atom(flags) {
                let atom = self.repeated(atom);
                push(&mut parts, atom);
            }
        }
        if parts.len() == 1 {
            return parts.pop().unwrap_or(Node::Unknown);
        }
        // Nothing at all requires nothing.
        if parts.is_empty() {
            return Node::Unknown;
        }
        Node::Concat(parts)
    }

    fn atom(&mut self, flags: &mut Flags) -> Option<Node> {
        let c = self.next()?;
        if self.is_quoted {
            return Some(text(c, *flags));
        }
        Some(match c {
            '.' | '^' | '$' => Node::Unknown,
            '[' => self.class(*flags),
            '(' => return self.group(flags),
            '\\' => match self.escape()? {
                Escape::Char(c) => text(c, *flags),
                Escape::OneOf(set) => Node::OneOf(set),
                Escape::Unknown => Node::Unknown,
                Escape::Quote => {
                    self.is_quoted = true;
                    return None;
                }
            },
            c => text(c, *flags),
        })
    }

    /// Reads a group after its `(`, or flags for the rest of the one around it.
    fn group(&mut self, flags: &mut Flags) -> Option<Node> {
        let mut inner = *flags;
        let mut is_capture = true;
        if self.eat("?P<") || self.eat("?<") {
            self.until('>');
        } else if self.eat("?") {
            is_capture = false;
            let mut on = true;
            loop {
                match self.next()? {
                    ':' => break,
                    ')' => {
                        *flags = inner;
                        return None;
                    }
                    '-' => on = false,
                    'i' => inner.any_case = on,
                    _ => {}
                }
            }
        }
        let node = self.alternation(&mut inner);
        self.eat(")");
        Some(if is_capture {
            Node::Group(Box::new(node))
        } else {
            node
        })
    }

    /// Applies what follows an atom and says how often it occurs.
    fn repeated(&mut self, mut atom: Node) -> Node {
        if self.is_quoted && !self.eat(r"\E") {
            return atom;
        }
        self.is_quoted = false;
        loop {
            atom = if self.eat("*") || self.eat("?") {
                Node::Unknown
            } else if self.eat("+") {
                Node::Some(Box::new(atom))
            } else {
                match self.counts() {
                    Some((0, _)) => Node::Unknown,
                    Some((1, Some(1))) => atom,
                    Some((n, max)) => times(atom, n, max == Some(n)),
                    None => return atom,
                }
            };
        }
    }

    /// Reads `{n}`, `{n,}` or `{n,m}`. Any other brace is text.
    fn counts(&mut self) -> Option<(usize, Option<usize>)> {
        let (inside, rest) = self.rest.strip_prefix('{')?.split_once('}')?;
        let number = |s: &str| {
            let is_number =
                s.bytes().all(|c| c.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
            is_number.then(|| s.parse().ok()).flatten()
        };
        let counts = match inside.split_once(',') {
            None => (number(inside)?, Some(number(inside)?)),
            Some((min, "")) => (number(min)?, None),
            Some((min, max)) => (number(min)?, Some(number(max)?)),
        };
        self.rest = rest;
        Some(counts)
    }

    /// Reads what follows a backslash.
    fn escape(&mut self) -> Option<Escape> {
        let c = self.next()?;
        Some(match c {
            'Q' => Escape::Quote,
            'd' => Escape::OneOf(range('0', '9')),
            'p' | 'P' => {
                if self.eat("{") {
                    self.until('}');
                } else {
                    self.next();
                }
                Escape::Unknown
            }
            'A' | 'b' | 'B' | 'z' | 'w' | 'W' | 's' | 'S' | 'D' | 'C' => Escape::Unknown,
            'a' => Escape::Char('\x07'),
            'f' => Escape::Char('\x0c'),
            'n' => Escape::Char('\n'),
            'r' => Escape::Char('\r'),
            't' => Escape::Char('\t'),
            'v' => Escape::Char('\x0b'),
            'x' => {
                let digits = if self.eat("{") {
                    self.until('}')
                } else {
                    let (digits, rest) = self.rest.split_at_checked(2)?;
                    self.rest = rest;
                    digits
                };
                number(digits, 16)
            }
            '0'..='7' => {
                let mut digits = c.to_string();
                while digits.len() < 3 && self.rest.starts_with(|c| matches!(c, '0'..='7')) {
                    digits.extend(self.next());
                }
                number(&digits, 8)
            }
            c => Escape::Char(c),
        })
    }

    /// Reads a character class after its `[`.
    fn class(&mut self, flags: Flags) -> Node {
        let is_negated = self.eat("^");
        let mut set = 0;
        let mut is_known = !is_negated;
        let mut is_first = true;
        while is_first || !self.eat("]") {
            is_first = false;
            if self.eat("[:") {
                self.until(']');
                is_known = false;
                continue;
            }
            let Some(from) = self.class_member() else {
                break;
            };
            let Escape::Char(from) = from else {
                match from {
                    Escape::OneOf(more) => set |= more,
                    _ => is_known = false,
                }
                continue;
            };
            let mut to = from;
            if self.rest.starts_with('-') && !self.rest.starts_with("-]") {
                self.next();
                match self.class_member() {
                    Some(Escape::Char(c)) => to = c,
                    _ => is_known = false,
                }
            }
            if to.is_ascii() {
                set |= range(from, to);
            } else {
                is_known = false;
            }
        }
        if flags.any_case {
            // These two have a third form outside ASCII.
            let more = [
                range('k', 'k'),
                range('K', 'K'),
                range('s', 's'),
                range('S', 'S'),
            ];
            is_known &= more.iter().all(|m| set & m == 0);
            let upper = range('A', 'Z');
            set |= (set & upper) << 32 | (set >> 32) & upper;
        }
        // What cannot be seen would make a poor literal.
        if !is_known || set & !range('!', '~') != 0 {
            return Node::Unknown;
        }
        Node::OneOf(set)
    }

    fn class_member(&mut self) -> Option<Escape> {
        match self.next()? {
            '\\' => self.escape(),
            c => Some(Escape::Char(c)),
        }
    }
}

/// What a backslash and what follows it stand for.
enum Escape {
    Char(char),
    OneOf(u128),
    Quote,
    /// Something that requires no text.
    Unknown,
}

fn number(digits: &str, radix: u32) -> Escape {
    u32::from_str_radix(digits, radix)
        .ok()
        .and_then(char::from_u32)
        .map_or(Escape::Unknown, Escape::Char)
}

/// The bits of the ASCII characters from `from` to `to`.
fn range(from: char, to: char) -> u128 {
    (0..128_u8)
        .filter(|&c| (from..=to).contains(&char::from(c)))
        .fold(0, |set, c| set | 1 << c)
}

fn text(c: char, flags: Flags) -> Node {
    // Only the case of ASCII letters is ignored when literals are looked for. And
    // the replacement character also matches any byte that is not UTF-8.
    if c == char::REPLACEMENT_CHARACTER || flags.any_case && !c.is_ascii() {
        return Node::Unknown;
    }
    Node::Text(c.to_ascii_lowercase().to_string())
}

/// Adds a part, joining text with text.
fn push(parts: &mut Vec<Node>, part: Node) {
    match (parts.last_mut(), part) {
        (Some(Node::Text(before)), Node::Text(after)) => before.push_str(&after),
        (_, Node::Concat(more)) => more.into_iter().for_each(|p| push(parts, p)),
        (_, part) => parts.push(part),
    }
}

/// `atom` at least `n` times.
fn times(atom: Node, n: usize, is_exact: bool) -> Node {
    match atom {
        Node::Text(text) => {
            let text = Node::Text(text.repeat(n));
            if is_exact {
                text
            } else {
                Node::Concat(vec![text, Node::Unknown])
            }
        }
        // What one of them requires is as good as what two do.
        other => Node::Some(Box::new(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::required;

    /// Patterns, and what is required with "," between.
    const CASES: &[(&str, &str)] = &[
        (r"union\s+select", "select"),
        (r"(?i)UNION\s+SELECT", "select"),
        (r"\.(php[345]?|phtml|aspx?)$", ".php,.asp,.phtml"),
        (r"(?:foo|bar)+baz", "baz"),
        (r"(?:foo|bar)+ba", "foo,bar"),
        (r"(foo)?barbaz", "barbaz"),
        (r"(?:foo){0,2}", ""),
        (r"(?:foo){2}", "foofoo"),
        (r"(?:foo){2,}x", "foofoo"),
        (r"a{4}b", "aaaab"),
        (r"ab{2,3}cd", "abb"),
        (r"x{,2}y", "x{,2}y"),
        (r"foo|ab", ""),
        (r"foo|", ""),
        (r"foo|(?:)", ""),
        (r"^$", ""),
        (r"\Qa.b|c\Ed+", "a.b|cd"),
        (r"\Qabc\E*def", "def"),
        (r"\x41\x{42}\103", "abc"),
        (r"\.\.\/", "../"),
        (r"p[ly]thon", "thon"),
        (r"np[ly]", "npl,npy"),
        (r"id[^a]abc", "abc"),
        (r"id[]a]", "id],ida"),
        (r"id[a\-c]!", "id-,ida,idc"),
        (
            r"ver\d",
            "ver0,ver1,ver2,ver3,ver4,ver5,ver6,ver7,ver8,ver9",
        ),
        (r"[[:alpha:]]foo", "foo"),
        (r"(?i:FOO)Bar", "foobar"),
        (r"a(?i)b(?-i)c", "abc"),
        (r"(?P<name>abc)d", "abc"),
        (r"\pNabc\p{Greek}", "abc"),
        // Only ASCII letters are looked for in either case, and these have a
        // third form.
        ("\u{c9}t\u{e9}", "\u{c9}t\u{e9}"),
        ("(?i)\u{c9}xyz", "xyz"),
        ("(?i)v[ks]z", ""),
        // This also matches a byte that is not UTF-8.
        (r"\x{fffd}abc", "abc"),
    ];

    #[test]
    fn what_a_pattern_requires() {
        for (pattern, want) in CASES {
            assert!(kinex::Regex::new(pattern).is_ok(), "{pattern}");
            assert_eq!(required(pattern).join(","), *want, "{pattern}");
        }
    }
}
