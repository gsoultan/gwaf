// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Rules about files: reading what is not meant to be read, and running what was
//! uploaded.

use std::borrow::Cow;

use super::parameters::matches_parameter;
use crate::cost;
use crate::op::{self, ContainsAny, Func};
use crate::rule::{EvalContext, Operator};
use crate::rulesets::test;
use crate::text::{contains_fold, ends_with_any, occurrences, strip_prefix_fold};
use crate::types::{Span, TargetKind};

/// Files worth reading through a traversal, as an attacker's list would have
/// them. Each is a fragment that a sentence does not contain: "etc" is a word and
/// `etc/passwd` is not.
const SENSITIVE_FILES: [&str; 25] = [
    "etc/passwd",
    "etc/shadow",
    "etc/group",
    "etc/gshadow",
    "etc/hosts",
    "etc/hostname",
    "etc/os-release",
    "etc/crontab",
    "proc/self/environ",
    "proc/self/cmdline",
    "proc/self/cwd",
    "proc/version",
    "windows/win.ini",
    "winnt/win.ini",
    "windows/system.ini",
    "windows/system32/config",
    "windows/system32/drivers/etc/hosts",
    "boot.ini",
    ".ssh/id_rsa",
    ".ssh/id_dsa",
    ".ssh/id_ecdsa",
    ".ssh/id_ed25519",
    ".ssh/authorized_keys",
    ".aws/credentials",
    ".docker/config.json",
];

pub(super) fn sensitive_file() -> ContainsAny {
    op::contains_any(SENSITIVE_FILES)
}

/// Two steps up in a row. One `../` is an ordinary relative reference; no browser
/// or client library writes two inside one parameter.
pub(super) fn repeated_traversal() -> Func {
    test(
        "repeated_traversal",
        climbs_twice,
        &["../..", r"..\..", "..%2f..", "..%5c..", "..;"],
    )
}

fn climbs_twice(v: &[u8]) -> bool {
    let mut steps = 0;
    let mut i = 0;
    while let Some(rest @ [_, _, ..]) = v.get(i..) {
        if let [b'.', b'.', after @ ..] = rest {
            // Some servers read "..." and longer as "..".
            let starts = v.get(..i).is_some_and(starts_segment);
            let dots = after.iter().take_while(|&&c| starts && c == b'.').count();
            let after = after.get(dots..).unwrap_or_default();
            let separator = separator_len(after);
            if separator > 0 || (after.is_empty() && starts) {
                steps += 1;
                if steps == 2 {
                    return true;
                }
                i += 2 + dots + separator;
                continue;
            }
        }
        steps = 0;
        i += 1;
    }
    false
}

fn starts_segment(before: &[u8]) -> bool {
    matches!(
        before,
        [] | [.., b'/' | b'\\'] | [.., b'%', b'2', b'f'] | [.., b'%', b'5', b'c']
    )
}

/// The length of the separator `v` starts with, or 0. Java servers drop what
/// follows a ';' in a segment, so `..;x/` is a step up as well.
fn separator_len(v: &[u8]) -> usize {
    match v {
        [b'/' | b'\\', ..] => 1,
        [b'%', b'2', b'f', ..] | [b'%', b'5', b'c', ..] => 3,
        [b';', rest @ ..] => match rest.iter().position(|c| matches!(c, b'/' | b'\\' | b';')) {
            Some(at) if rest.get(at) != Some(&b';') => at + 2,
            _ => 0,
        },
        _ => 0,
    }
}

/// A step up that ends at a configuration file. Either half is ordinary: relative
/// paths have one `../`, and people write about `wp-config.php`. Together they
/// read the database password.
pub(super) fn config_file_traversal() -> Func {
    const NAMES: [&str; 13] = [
        "wp-config.php",
        "configuration.php",
        "config.php",
        "settings.php",
        "config.inc.php",
        "database.php",
        "local.xml",
        "parameters.yml",
        ".env",
        "web.config",
        "app.config",
        "settings.py",
        "secrets.yml",
    ];
    let f = |v: &[u8]| {
        v.windows(3)
            .any(|w| matches!(w, [b'.', b'.', b'/' | b'\\']))
            && contains_fold(v, &NAMES)
    };
    test("config_file_traversal", f, &NAMES)
}

/// The path of a request target, without its query.
fn path_of(v: &[u8]) -> &[u8] {
    v.split(|c| matches!(c, b'?' | b'#')).next().unwrap_or(v)
}

/// Whether `path` names a file with one of `extensions`, also when a path follows
/// it, which the interpreter ignores.
fn runs_script(path: &[u8], extensions: &[&str]) -> bool {
    let mut path = path_of(path);
    // Windows drops these from the end of a name.
    while let [head @ .., b'.' | b' '] = path {
        path = head;
    }
    ends_with_any(path, extensions)
        || extensions
            .iter()
            .any(|e| occurrences(path, e.as_bytes()).any(|(_, after)| after.starts_with(b"/")))
}

/// A script run out of a directory that exists to hold uploads. An application
/// that does this on purpose is describing a compromise. It also finds the file
/// that arrived some other way, which no rule about uploads can.
pub(super) fn script_in_upload_path() -> Func {
    const DIRECTORIES: [&str; 14] = [
        "/wp-content/uploads/",
        "/wp-content/upgrade/",
        "/wp-content/cache/",
        "/uploads/",
        "/upload/",
        "/userfiles/",
        "/media/uploads/",
        "/sites/default/files/",
        "/assets/uploads/",
        "/storage/uploads/",
        "/public/uploads/",
        "/static/uploads/",
        "/attachments/",
        "/avatars/",
    ];
    const EXTENSIONS: [&str; 23] = [
        ".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phps", ".phtml", ".pht", ".phar",
        ".inc", ".jsp", ".jspx", ".jsw", ".asp", ".aspx", ".ashx", ".asmx", ".cgi", ".pl", ".py",
        ".rb", ".sh",
    ];
    let f = |v: &[u8]| contains_fold(v, &DIRECTORIES) && runs_script(v, &EXTENSIONS);
    test("script_in_upload_path", f, &DIRECTORIES)
}

pub(super) fn php_under_wp_content() -> Func {
    const CONTENT: [&str; 1] = ["/wp-content/"];
    const EXTENSIONS: [&str; 11] = [
        ".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phps", ".phtml", ".pht", ".phar",
        ".inc",
    ];
    let f = |v: &[u8]| contains_fold(v, &CONTENT) && runs_script(v, &EXTENSIONS);
    test("php_under_wp_content", f, &CONTENT)
}

/// A copy of a file the application serves, such as `index.php.bak`. A backup of
/// a user's own, such as `notes.bak`, has no source extension in front.
pub(super) fn backup_artifact() -> Func {
    const COPIES: [&str; 11] = [
        ".bak", ".backup", ".old", ".orig", ".save", ".swp", ".swo", ".tmp", ".copy", ".rej",
        ".dist",
    ];
    const SOURCES: [&str; 32] = [
        ".php",
        ".phtml",
        ".asp",
        ".aspx",
        ".jsp",
        ".js",
        ".ts",
        ".py",
        ".rb",
        ".pl",
        ".sh",
        ".go",
        ".java",
        ".cs",
        ".c",
        ".cpp",
        ".sql",
        ".conf",
        ".config",
        ".cfg",
        ".ini",
        ".env",
        ".yml",
        ".yaml",
        ".toml",
        ".json",
        ".xml",
        ".properties",
        ".htaccess",
        ".htpasswd",
        ".pem",
        ".key",
    ];
    const DUMPS: [&str; 4] = [".sql", ".sql.gz", ".dump", ".mdb"];
    const DUMP_DIRECTORIES: [&str; 10] = [
        "/backup/",
        "/backups/",
        "/dump/",
        "/dumps/",
        "/db/",
        "/database/",
        "/sql/",
        "/_backup/",
        "/old/",
        "/archive/",
    ];
    let f = |v: &[u8]| {
        let path = path_of(v);
        let copied = COPIES
            .iter()
            .chain(&["~"])
            .find_map(|c| path.strip_suffix(c.as_bytes()));
        match copied {
            Some(original) => ends_with_any(original, &SOURCES),
            None => ends_with_any(path, &DUMPS) && contains_fold(path, &DUMP_DIRECTORIES),
        }
    };
    let literals = [&COPIES[..], &[".sql", ".dump", ".mdb", "~"]].concat();
    test("backup_artifact", f, &literals)
}

/// An extension that runs, hidden behind one that does not: `shell.php.jpg`,
/// `x.php.`, `a.asp;.jpg`, `b.php%00.png`. The upload filter reads the last one and
/// the server finds the first.
pub(super) fn double_extension() -> Func {
    const DELIMITERS: [&str; 10] = [".", ";", "/", "\\", " ", "\t", "%", "\0", ":", ","];
    let literals: Vec<String> = RUNS
        .iter()
        .flat_map(|e| DELIMITERS.iter().map(move |d| format!("{e}{d}")))
        .collect();
    let literals: Vec<&str> = literals.iter().map(String::as_str).collect();
    test("double_extension", hides_extension, &literals)
}

const RUNS: [&str; 35] = [
    ".php",
    ".php3",
    ".php4",
    ".php5",
    ".php7",
    ".php8",
    ".phps",
    ".phtml",
    ".pht",
    ".phar",
    ".inc",
    ".asp",
    ".aspx",
    ".asa",
    ".asax",
    ".ashx",
    ".asmx",
    ".cer",
    ".jsp",
    ".jspx",
    ".jsw",
    ".jsv",
    ".jspf",
    ".cgi",
    ".pl",
    ".py",
    ".rb",
    ".sh",
    ".bash",
    ".exe",
    ".dll",
    ".so",
    ".shtml",
    ".swf",
    ".htaccess",
];

fn hides_extension(v: &[u8]) -> bool {
    let path = path_of(v);
    for (_, after) in RUNS.iter().flat_map(|e| occurrences(path, e.as_bytes())) {
        match after {
            [b'\\' | b'%' | 0 | b'/', ..] => return true,
            [b';' | b' ' | b'\t' | b':' | b',', b'.' | b'$', ..]
            | [b';' | b' ' | b'\t' | b':' | b',', b':', b'$', ..] => {
                return true;
            }
            [b'.'] => return true,
            [b'.', rest @ ..] => {
                // A version or a date, as in "libfoo.so.1.2".
                let next = rest.split(|c| matches!(c, b'.' | b'/')).next();
                if next.is_some_and(|n| n.iter().all(u8::is_ascii_digit)) {
                    continue;
                }
                // It runs by its last extension as well, so nothing is hidden.
                if RUNS.iter().any(|e| ends_with_fold(path, e)) {
                    return false;
                }
                if looks_like_extension(rest) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn ends_with_fold(v: &[u8], suffix: &str) -> bool {
    v.len()
        .checked_sub(suffix.len())
        .and_then(|at| v.get(at..))
        .is_some_and(|end| end.eq_ignore_ascii_case(suffix.as_bytes()))
}

fn looks_like_extension(rest: &[u8]) -> bool {
    const LONGEST: usize = 5;
    let end = rest.iter().position(|c| !c.is_ascii_alphanumeric());
    match end.unwrap_or(rest.len()) {
        ..LONGEST => true,
        LONGEST => matches!(rest.get(LONGEST), None | Some(b'.' | b'/' | b'\\')),
        _ => false,
    }
}

/// A `?` that arrived encoded, next to a file the server runs. `x.php%3fy.jpg` is
/// one path to what checks it and a script with a query to what serves it.
#[derive(Debug)]
pub(super) struct EncodedQuery;

impl Operator for EncodedQuery {
    fn name(&self) -> Cow<'_, str> {
        "encoded_query_in_path".into()
    }

    fn eval(&self, _: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        let marks = value.iter().enumerate().filter(|(_, c)| **c == b'?');
        marks
            .map(|(at, _)| at)
            .find(|&at| {
                let (before, after) = value.split_at_checked(at).unwrap_or_default();
                let after = after.get(1..).unwrap_or_default();
                is_server_side(last_extension(tail(before)))
                    || is_server_side(last_extension(segment(after)))
            })
            .map(|at| Span::new(at, 1))
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        vec![Cow::Borrowed(b"?")]
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH
    }
}

/// The end of `v`, as much as an extension and its dot can take.
fn tail(v: &[u8]) -> &[u8] {
    v.get(v.len().saturating_sub(9)..).unwrap_or(v)
}

fn segment(v: &[u8]) -> &[u8] {
    v.split(|c| matches!(c, b'/' | b'?')).next().unwrap_or(v)
}

fn last_extension(name: &[u8]) -> &[u8] {
    let dot = name.iter().rposition(|c| matches!(c, b'.' | b'/'));
    dot.filter(|&at| name.get(at) == Some(&b'.'))
        .and_then(|at| name.get(at + 1..))
        .unwrap_or_default()
}

fn is_server_side(extension: &[u8]) -> bool {
    const EXTENSIONS: [&str; 32] = [
        "php", "php3", "php4", "php5", "php7", "php8", "phtml", "phar", "pht", "phps", "cgi", "pl",
        "py", "rb", "jsp", "jspx", "asp", "aspx", "ashx", "asmx", "shtml", "cfm", "yml", "yaml",
        "env", "ini", "conf", "config", "cfg", "inc", "htaccess", "htpasswd",
    ];
    EXTENSIONS.iter().any(|e| e.as_bytes() == extension)
}

/// A NUL in the name of an uploaded file, where C code stops reading.
#[derive(Debug)]
pub(super) struct NulInFilename;

impl Operator for NulInFilename {
    fn name(&self) -> Cow<'_, str> {
        "raw_null_in_filename".into()
    }

    fn eval(&self, _: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        Some(Span::new(value.iter().position(|&c| c == 0)?, 1))
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        vec![Cow::Borrowed(b"\0")]
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH
    }
}

/// A sensitive file in two arguments: `path=/etc/&target=passwd`. Each is
/// harmless alone, and the application joins them.
#[derive(Debug)]
pub(super) struct SplitPath;

impl Operator for SplitPath {
    fn name(&self) -> Cow<'_, str> {
        "split_path".into()
    }

    fn eval(&self, ctx: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        const DIRECTORIES: [&str; 6] = [
            "etc/",
            "proc/self/",
            "windows/system32/",
            "root/.ssh/",
            "/.ssh/",
            "/.aws/",
        ];
        if ctx.target == TargetKind::ArgNames
            || !DIRECTORIES.iter().any(|d| ends_with_directory(value, d))
        {
            return None;
        }
        ctx.siblings().nth(1)?;
        let completes = |directory: &str, file: &str| {
            ends_with_directory(value, directory)
                && ctx.siblings().any(|(key, other)| {
                    key != ctx.key && strip_prefix_fold(other, file.as_bytes()).is_some()
                })
        };
        SENSITIVE_FILES
            .iter()
            .any(|f| {
                f.match_indices('/')
                    .filter_map(|(at, _)| f.split_at_checked(at + 1))
                    .any(|(directory, file)| completes(directory, file))
            })
            .then(|| Span::new(0, value.len()))
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        vec![Cow::Borrowed(b"/")]
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH * 4
    }
}

/// Whether `v` ends with `directory`, with or without its last slash.
fn ends_with_directory(v: &[u8], directory: &str) -> bool {
    let bare = directory.strip_suffix('/').unwrap_or(directory);
    v.strip_suffix(b"/").unwrap_or(v).ends_with(bare.as_bytes())
}

/// A single step up, or a local file URL, in a parameter whose name says it is a
/// path.
#[derive(Debug)]
pub(super) struct PathSink;

impl Operator for PathSink {
    fn name(&self) -> Cow<'_, str> {
        "path_sink_traversal".into()
    }

    fn eval(&self, ctx: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        const PARAMETERS: [&str; 28] = [
            "path",
            "filepath",
            "file_path",
            "fpath",
            "filename",
            "file_name",
            "file",
            "dir",
            "directory",
            "folder",
            "resourcepath",
            "resource_path",
            "template",
            "include",
            "doc",
            "docpath",
            "savepath",
            "save_path",
            "uploadpath",
            "upload_path",
            "downloadpath",
            "download_path",
            "source",
            "src",
            "load",
            "read",
            "attachment",
            "mailattach",
        ];
        let is_attack = matches_parameter(ctx, &PARAMETERS)
            && (contains_fold(value, &["file://"])
                || value
                    .split(|c| matches!(c, b'/' | b'\\'))
                    .any(|segment| segment == b".."));
        is_attack.then(|| Span::new(0, value.len()))
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        vec![Cow::Borrowed(b".."), Cow::Borrowed(b"file://")]
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH
    }
}
