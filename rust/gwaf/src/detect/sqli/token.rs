// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Splits a value into SQL tokens, starting inside a quote when asked to.

use crate::detect::Lower;

/// How many tokens one pass reads. Longer values take several passes.
pub(super) const MAX_TOKENS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Kind {
    #[default]
    Other,
    Number,
    String,
    Unterminated,
    Ident,
    Keyword,
    Operator,
    Logic,
    Comment,
    Semi,
    LParen,
    RParen,
    Comma,
    Dot,
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Token<'a> {
    pub kind: Kind,
    pub word: Word,
    pub text: &'a [u8],
    pub off: usize,
}

/// The words the scorer asks about by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Name {
    #[default]
    Unnamed,
    All,
    Analyse,
    Case,
    Delay,
    Distinct,
    Exists,
    From,
    Having,
    In,
    Into,
    Like,
    Not,
    Null,
    Outfile,
    Procedure,
    Program,
    Select,
    Then,
    To,
    Union,
    Values,
    Waitfor,
    When,
    Where,
}

/// What is known about a word. It is worked out once, when the token is read,
/// so the scorer never compares text.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Word {
    pub name: Name,
    flags: u8,
}

impl Word {
    const KEYWORD: u8 = 1;
    const LOGIC: u8 = 2;
    /// Starts a statement worth stacking.
    const DML: u8 = 4;
    /// Dangerous when called from within an expression.
    const DANGER: u8 = 8;
    /// Dangerous wherever it is called: it reaches the system under the database.
    const OS_ACCESS: u8 = 16;

    pub fn is_dml(self) -> bool {
        self.flags & Self::DML != 0
    }

    pub fn is_danger(self) -> bool {
        self.flags & Self::DANGER != 0
    }

    pub fn is_os_access(self) -> bool {
        self.flags & Self::OS_ACCESS != 0
    }

    fn kind(self) -> Kind {
        if self.flags & Self::LOGIC != 0 {
            Kind::Logic
        } else if self.flags & Self::KEYWORD != 0 {
            Kind::Keyword
        } else {
            Kind::Ident
        }
    }

    fn of(text: &[u8]) -> Self {
        let (name, flags) = classify(Lower::of(text).bytes());
        Self { name, flags }
    }
}

/// The functions that reach the system under the database.
pub(super) const OS_ACCESS: [&str; 45] = [
    "ctxsys",
    "dbms_ldap",
    "dbms_lock",
    "dbms_xmlgen",
    "drithsx",
    "edit",
    "extractvalue_",
    "fts3_tokenizer",
    "gtid_subset",
    "gtid_subtract",
    "json_arrayagg",
    "lo_export",
    "lo_import",
    "load_extension",
    "load_file",
    "name_const",
    "opendatasource",
    "openquery",
    "openrowset",
    "pg_file_read",
    "pg_logdir_ls",
    "pg_ls_dir",
    "pg_read_binary_file",
    "pg_read_file",
    "pg_sleep",
    "pg_stat_file",
    "randomblob",
    "readfile",
    "sqlite_compileoption_get",
    "sqlite_compileoption_used",
    "sqlite_source_id",
    "sys_eval",
    "sys_exec",
    "utl_file",
    "utl_http",
    "utl_inaddr",
    "utl_smtp",
    "writefile",
    "xmltype",
    "xp_cmdshell",
    "xp_dirtree",
    "xp_fileexist",
    "xp_regread",
    "xp_regwrite",
    "xp_subdirs",
];

fn classify(lower: &[u8]) -> (Name, u8) {
    use Name as N;
    const K: u8 = Word::KEYWORD;
    const DML: u8 = Word::KEYWORD | Word::DML;
    const D: u8 = Word::DANGER;
    const OS: u8 = Word::OS_ACCESS;
    match lower {
        b"or" | b"and" | b"xor" => (N::Unnamed, Word::LOGIC),

        b"all" => (N::All, K),
        b"case" => (N::Case, K),
        b"delay" => (N::Delay, K),
        b"distinct" => (N::Distinct, K),
        b"exists" => (N::Exists, K),
        b"from" => (N::From, K),
        b"having" => (N::Having, K),
        b"in" => (N::In, K),
        b"into" => (N::Into, K),
        b"like" => (N::Like, K),
        b"not" => (N::Not, K),
        b"null" => (N::Null, K),
        b"outfile" | b"dumpfile" => (N::Outfile, K),
        b"procedure" => (N::Procedure, K),
        b"select" => (N::Select, DML),
        b"then" => (N::Then, K),
        b"union" => (N::Union, K),
        b"values" => (N::Values, K),
        b"waitfor" => (N::Waitfor, K | D),
        b"when" => (N::When, K),
        b"where" => (N::Where, K),

        b"table"
        | b"database"
        | b"set"
        | b"group"
        | b"order"
        | b"by"
        | b"limit"
        | b"declare"
        | b"cast"
        | b"convert"
        | b"else"
        | b"end"
        | b"information_schema"
        | b"sysobjects"
        | b"is"
        | b"between" => (N::Unnamed, K),
        b"insert" | b"update" | b"delete" | b"drop" | b"create" | b"alter" | b"truncate"
        | b"grant" | b"shutdown" => (N::Unnamed, DML),
        b"exec" | b"execute" => (N::Unnamed, DML | D),
        b"sleep" | b"benchmark" => (N::Unnamed, K | D),
        b"load_file" => (N::Unnamed, K | D | OS),

        b"analyse" | b"analyze" => (N::Analyse, 0),
        b"program" => (N::Program, 0),
        b"to" => (N::To, 0),

        b"extractvalue"
        | b"updatexml"
        | b"dbms_pipe"
        | b"char"
        | b"chr"
        | b"polygon"
        | b"multipoint"
        | b"linestring"
        | b"multilinestring"
        | b"geometrycollection"
        | b"multipolygon"
        | b"exp"
        | b"substring"
        | b"substr"
        | b"mid"
        | b"ascii"
        | b"ord"
        | b"hex"
        | b"unhex"
        | b"group_concat"
        | b"string_agg"
        | b"find_in_set"
        | b"starts_with"
        | b"json_build_object"
        | b"jsonb_build_object"
        | b"row_to_json"
        | b"jsonb_pretty"
        | b"jsonb_object_keys"
        | b"query_to_xml"
        | b"database_to_xml" => (N::Unnamed, D),
        _ if OS_ACCESS.iter().any(|f| f.as_bytes() == lower) => (N::Unnamed, OS),
        _ => (N::Unnamed, 0),
    }
}

/// Where in a query a value lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Context {
    Bare,
    Single,
    Double,
    Backtick,
}

impl Context {
    pub const ALL: [Self; 4] = [Self::Bare, Self::Single, Self::Double, Self::Backtick];

    pub const fn quote(self) -> Option<u8> {
        match self {
            Self::Bare => None,
            Self::Single => Some(b'\''),
            Self::Double => Some(b'"'),
            Self::Backtick => Some(b'`'),
        }
    }
}

/// Fills `out` with the tokens of `src` and returns how many there were. A
/// quoted context starts after the quote that closes it.
pub(super) fn tokenize<'a>(out: &mut [Token<'a>], src: &'a [u8], ctx: Context) -> usize {
    let mut i = match ctx.quote() {
        None => 0,
        Some(q) => match close_quote(src, q) {
            Some(i) => i,
            None => return 0,
        },
    };
    let mut n = 0;
    while let Some(slot) = out.get_mut(n) {
        let Some(rest) = src.get(i..).filter(|r| !r.is_empty()) else {
            break;
        };
        let (kind, len) = next(rest);
        if let Some(kind) = kind {
            let (text, kind, word) = match kind {
                // A string's text leaves its quotes out.
                Kind::String => {
                    let text = rest.get(1..len - 1).unwrap_or_default();
                    (text, kind, Word::of(text))
                }
                Kind::Ident => {
                    let text = rest.get(..len).unwrap_or_default();
                    let word = Word::of(text);
                    (text, word.kind(), word)
                }
                _ => (rest.get(..len).unwrap_or_default(), kind, Word::default()),
            };
            *slot = Token {
                kind,
                word,
                text,
                off: i,
            };
            n += 1;
        }
        i += len;
    }
    n
}

/// The token at the start of `rest` and its length, or only how much to skip.
fn next(rest: &[u8]) -> (Option<Kind>, usize) {
    let run = |f: fn(u8) -> bool| rest.iter().take_while(|&&c| f(c)).count();
    match *rest {
        [c, ..] if is_space(c) => (None, 1),
        // A no-break space in UTF-8.
        [0xc2, 0xa0, ..] => (None, 2),
        [b'-', b'-', ..] | [b'#', ..] => (Some(Kind::Comment), run(|c| c != b'\n' && c != b'\r')),
        // MySQL runs what is inside /*! */, so the comment is transparent.
        [b'/', b'*', b'!', ref body @ ..] => (
            None,
            3 + body.iter().take_while(|c| c.is_ascii_digit()).count(),
        ),
        [b'*', b'/', ..] => (None, 2),
        [b'/', b'*', ref body @ ..] => (
            Some(Kind::Comment),
            body.windows(2)
                .position(|w| w == b"*/")
                .map_or(rest.len(), |end| end + 4),
        ),
        [q @ (b'\'' | b'"' | b'`'), ref body @ ..] => match close_doubled_quote(body, q) {
            Some(end) => (Some(Kind::String), end + 2),
            None => (Some(Kind::Unterminated), rest.len()),
        },
        [b'0'..=b'9', ..] => (
            Some(Kind::Number),
            run(|c| c.is_ascii_hexdigit() || matches!(c, b'.' | b'x' | b'X')),
        ),
        [c, ..] if is_ident_start(c) => (
            Some(Kind::Ident),
            run(|c| is_ident_start(c) || c.is_ascii_digit()),
        ),
        [b';', ..] => (Some(Kind::Semi), 1),
        [b'(', ..] => (Some(Kind::LParen), 1),
        [b')', ..] => (Some(Kind::RParen), 1),
        [b',', ..] => (Some(Kind::Comma), 1),
        [b'.', ..] => (Some(Kind::Dot), 1),
        [b'|', b'|', ..] => (Some(Kind::Logic), 2),
        [c, ..] if is_operator(c) => (Some(Kind::Operator), run(is_operator)),
        _ => (Some(Kind::Other), 1),
    }
}

/// The offset just after the first unescaped `q`.
fn close_quote(src: &[u8], q: u8) -> Option<usize> {
    let mut i = 0;
    while let Some(&c) = src.get(i) {
        match c {
            b'\\' => i += 1,
            _ if c == q => return Some(i + 1),
            _ => {}
        }
        i += 1;
    }
    None
}

/// The offset of the `q` that closes a string, where `qq` is an escaped quote.
fn close_doubled_quote(src: &[u8], q: u8) -> Option<usize> {
    let mut i = 0;
    while let Some(&c) = src.get(i) {
        match c {
            b'\\' => i += 1,
            _ if c == q => {
                if src.get(i + 1) != Some(&q) {
                    return Some(i);
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Databases also read a Latin-1 no-break space as space.
pub(super) const fn is_space(c: u8) -> bool {
    crate::text::is_space(c) || c == 0xa0
}

const fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || matches!(c, b'_' | b'@' | b'$')
}

const fn is_operator(c: u8) -> bool {
    matches!(
        c,
        b'=' | b'<' | b'>' | b'!' | b'+' | b'-' | b'*' | b'/' | b'%' | b'|' | b'&' | b'^' | b'~'
    )
}
