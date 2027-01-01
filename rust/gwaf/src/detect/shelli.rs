// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Shell command injection, found by reading a value as a shell would.
//!
//! A command's name is an ordinary word. What convicts is its position, right
//! after something that ends one command and starts another, or an expansion
//! nobody writes unless the name itself has to be hidden.

use std::borrow::Cow;

use super::{
    Detector, Marks, THRESHOLD, Verdict, from, head, is_word, literals, skip, starts_with,
};
use crate::cost;
use crate::readings::fold_best_fit_if_present;
use crate::rule::{EvalContext, Operator};
use crate::text::{is_alpha, is_space, positions};
use crate::transform::Transform;
use crate::types::{Span, TargetKind};

/// What a shell, or a system under attack, would run. Sorted.
const COMMANDS: [&str; 137] = [
    "aptitude",
    "arp",
    "ash",
    "at",
    "awk",
    "base32",
    "base64",
    "bash",
    "bcdboot",
    "bitsadmin",
    "bridge",
    "busybox",
    "cat",
    "certutil",
    "chmod",
    "chown",
    "cmd",
    "column",
    "comm",
    "cp",
    "cpulimit",
    "crontab",
    "cscript",
    "csh",
    "curl",
    "cut",
    "dash",
    "dig",
    "dir",
    "echo",
    "egrep",
    "env",
    "eval",
    "exec",
    "find",
    "flock",
    "fold",
    "ftp",
    "gdb",
    "grep",
    "head",
    "hexdump",
    "host",
    "hostname",
    "htop",
    "icm",
    "id",
    "iex",
    "ifconfig",
    "installutil",
    "irb",
    "irm",
    "iwmi",
    "iwr",
    "kill",
    "killall",
    "ksh",
    "last",
    "lastlog",
    "less",
    "ln",
    "ls",
    "lsof",
    "lua",
    "md5sum",
    "mkfifo",
    "mknod",
    "more",
    "msbuild",
    "mshta",
    "mv",
    "nc",
    "ncat",
    "netcat",
    "netstat",
    "nl",
    "node",
    "nohup",
    "nslookup",
    "od",
    "perl",
    "php",
    "ping",
    "powershell",
    "printenv",
    "printf",
    "ps",
    "pwsh",
    "python",
    "python2",
    "python3",
    "regedit",
    "regsvr32",
    "rm",
    "route",
    "rsync",
    "ruby",
    "rundll32",
    "schtasks",
    "scp",
    "sed",
    "sh",
    "sha1sum",
    "shuf",
    "sleep",
    "socat",
    "sort",
    "ss",
    "ssh",
    "strings",
    "su",
    "sudo",
    "tac",
    "tail",
    "tclsh",
    "tcsh",
    "tee",
    "telnet",
    "tftp",
    "touch",
    "tr",
    "uconv",
    "uname",
    "uniq",
    "uudecode",
    "vim",
    "visudo",
    "vssadmin",
    "w",
    "wget",
    "who",
    "whoami",
    "wmic",
    "wscript",
    "xargs",
    "xxd",
    "zsh",
];

/// The shells and languages that turn text into execution.
const INTERPRETERS: [&str; 18] = [
    "ash", "bash", "busybox", "csh", "dash", "ksh", "nc", "ncat", "netcat", "node", "perl", "php",
    "python", "python2", "python3", "ruby", "sh", "zsh",
];

const SENSITIVE_PATHS: [&str; 10] = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/proc/self/environ",
    "/proc/self/cmdline",
    "/root/.ssh",
    "/.aws/credentials",
    "/.ssh/id_rsa",
    "/etc/hosts",
    "/var/log/auth.log",
];

/// Options whose value a program runs: `ssh -oProxyCommand=`, `tar
/// --checkpoint-action=`. Each with the `=` that gives it one.
const DANGEROUS_OPTIONS: [&str; 8] = [
    "proxycommand=",
    "sshcommand=",
    "fsmonitor=",
    "upload-pack=",
    "receive-pack=",
    "checkpoint-action=",
    "use-compress-program=",
    "unzip-command=",
];

signals! {
    /// What a value does in a shell.
    Signal:
    /// A command where the shell expects one.
    COMMAND_POSITION = 0, "command_position", 5;
    /// A shell or language under a binary directory.
    INTERPRETER_PATH = 1, "interpreter_path", 5;
    /// `$IFS` standing in for a space.
    IFS_SEPARATOR = 2, "ifs_separator", 5;
    /// `${VAR:0:1}`, which spells a name one letter at a time.
    SUBSTRING_EXPANSION = 3, "substring_expansion", 5;
    /// `$'\x63'`, which spells a name in escapes.
    ANSI_QUOTING = 4, "ansi_quoting", 5;
    /// A command named by wildcards: `/???/c?t`.
    GLOB_COMMAND = 5, "glob_command", 5;
    /// A variable where a command belongs.
    VARIABLE_COMMAND = 6, "variable_command", 3;
    /// A file worth stealing.
    SENSITIVE_PATH = 7, "sensitive_path", 3;
    /// An option whose value is run.
    OPTION_INJECTION = 8, "option_injection", 5;
}

fn is_command(word: &[u8]) -> bool {
    COMMANDS
        .binary_search_by(|c| c.as_bytes().cmp(word))
        .is_ok()
}

fn is_interpreter(word: &[u8]) -> bool {
    INTERPRETERS.iter().any(|i| i.as_bytes() == word)
}

/// Finds shell command injection.
#[derive(Debug, Clone, Copy, Default)]
pub struct Shelli;

impl Detector for Shelli {
    type Signals = Signal;
    const NAME: &'static str = "detect_shelli";
    const WINDOW: usize = 64 << 10;
    const COST: u64 = 7;

    fn analyze(&self, value: &[u8]) -> Verdict<Signal> {
        analyze(value, false)
    }

    fn literals(&self, threshold: i32) -> Vec<Cow<'static, [u8]>> {
        let mut out = literals([
            [
                ";", "|", "&", "`", "\n", "${", "$'", "$(", "$IFS", "/sh", "/bash", "/zsh", "/ksh",
                "/csh", "/dash", "/ash", "/busybox", "/python", "/perl", "/ruby", "/php", "/node",
                "/nc", "/ncat", "/netcat",
            ]
            .as_slice(),
            &DANGEROUS_OPTIONS,
        ]);
        // Mentioning such a file does not convict on its own, so looking for
        // them is only worth it at a threshold where it does.
        if threshold <= Signal::SENSITIVE_PATH.score() {
            out.extend(literals([SENSITIVE_PATHS.as_slice()]));
        }
        out
    }
}

impl Shelli {
    /// Scores a value that the application is known to hand to a shell. There
    /// the whole value is a command line, so it needs nothing to break out of.
    #[must_use]
    pub fn analyze_command(&self, value: &[u8]) -> Verdict<Signal> {
        analyze(value, true)
    }
}

fn analyze(value: &[u8], command_sink: bool) -> Verdict<Signal> {
    let src = head(value, Shelli::WINDOW);
    let mut marks = Marks::default();
    scan_expansions(src, &mut marks);
    scan_paths(src, &mut marks);
    scan_options(src, &mut marks);
    if command_sink || !is_stored_command_line(src) {
        scan_command_positions(src, command_sink, &mut marks);
    }
    if command_sink {
        let start = skip(src, 0, is_space);
        let (word, end) = command_word(src, start);
        if src.get(end).is_none_or(|&c| is_space(c)) && is_command(word.bytes()) {
            marks.mark(Signal::COMMAND_POSITION, start, end - start);
        }
    }
    marks.verdict()
}

/// Looks for the expansions that have no ordinary reading.
fn scan_expansions(src: &[u8], marks: &mut Marks<Signal>) {
    let mut last_escape = None;
    for i in positions(src, |c| c == b'$') {
        match from(src, i + 1) {
            [b'I', b'F', b'S', ..] | [b'{', b'I', b'F', b'S', b'}', ..] => {
                marks.mark(Signal::IFS_SEPARATOR, i, 4);
            }
            // An escape is required: "$'text'" is ordinary.
            [b'\'', ..] => {
                let last = *last_escape
                    .get_or_insert_with(|| src.iter().rposition(|&c| c == b'\\').unwrap_or(0));
                if last >= i + 2 {
                    marks.mark(Signal::ANSI_QUOTING, i, 2);
                }
            }
            // A digit is required: "${VAR:-default}" is documentation.
            [b'{', rest @ ..] => {
                let name = skip(rest, 0, is_word);
                if let (1.., [b':', b'0'..=b'9', ..]) = (name, from(rest, name)) {
                    marks.mark(Signal::SUBSTRING_EXPANSION, i, name + 3);
                }
            }
            _ => {}
        }
    }
}

/// Finds each separator and reads the token after it.
///
/// Several separators can lead to the same token, such as every line break of a
/// run, and one token can hold many, such as `$($($(`. What has been read is
/// remembered, or reading it again for each would cost the square of the value's
/// length.
fn scan_command_positions(src: &[u8], command_sink: bool, marks: &mut Marks<Signal>) {
    let mut glob = GlobCounter::default();
    let mut blank_end = 0;
    let mut seen: Option<(usize, bool)> = None;
    let mut i = 0;
    while i < src.len() {
        let Some((len, backtick)) = separator(src, i) else {
            i += 1;
            continue;
        };
        if i + len > blank_end {
            blank_end = skip(src, i + len, is_space);
        }
        i += 1;
        // A brace opens a command position too: ";{cat,/etc/passwd}".
        let at = blank_end + usize::from(src.get(blank_end) == Some(&b'{'));
        let Some(&first) = src.get(at) else { return };
        // A backtick is held to a higher bar, so a token read after one is read
        // again after anything else.
        if seen.is_some_and(|(s, after_backtick)| s == at && (backtick || !after_backtick)) {
            continue;
        }
        seen = Some((at, backtick));

        let hidden = glob
            .is_hidden_command(src, at)
            .or_else(|| globbed_command(src, at));
        if let Some(end) = hidden {
            marks.mark(Signal::GLOB_COMMAND, at, end - at);
            i = end;
            continue;
        }
        // The full path runs the command as its name does. Only here, after a
        // separator, is the last part of a path taken for a command: a URL such
        // as /api/v1/ping is untouched.
        if let Some(end) = command_path(src, at) {
            marks.mark(Signal::COMMAND_POSITION, at, end - at);
            i = end;
            continue;
        }
        let (word, end) = command_word(src, at);
        if word.bytes().is_empty() {
            if first == b'$' {
                marks.mark(Signal::VARIABLE_COMMAND, at, 2);
            }
        } else if is_command(word.bytes()) {
            // "&dir=desc" assigns to a variable and runs nothing, and a pair of
            // backticks around one word is Markdown. Neither holds in a value
            // that is known to reach a shell.
            let ordinary =
                src.get(end) == Some(&b'=') || backtick && !is_invocation(from(src, end));
            if ordinary && !command_sink {
                continue;
            }
            marks.mark(Signal::COMMAND_POSITION, at, end - at);
        }
        if end > at {
            i = end;
        }
    }
}

/// The length of the command separator at `i`, and whether it is a backtick.
fn separator(src: &[u8], i: usize) -> Option<(usize, bool)> {
    match from(src, i) {
        [a @ (b';' | b'\n' | b'|' | b'&'), b, ..] if a == b => Some((2, false)),
        [b';', ..] if is_media_type_parameter(src, i) => None,
        [b';' | b'\n' | b'|' | b'&', ..] => Some((1, false)),
        [b'`', ..] => Some((1, true)),
        [b'$', b'(', ..] => Some((2, false)),
        _ => None,
    }
}

/// Whether the `;` at `i` separates a media type from its parameter, as in
/// `image/svg+xml;base64` and `text/html; charset=utf-8`.
fn is_media_type_parameter(src: &[u8], i: usize) -> bool {
    /// The registry is closed and has not grown in years.
    const TOP_LEVEL: [&[u8]; 11] = [
        b"application",
        b"audio",
        b"font",
        b"example",
        b"image",
        b"message",
        b"model",
        b"multipart",
        b"text",
        b"video",
        b"haptics",
    ];
    fn split_last(s: &[u8], f: impl Fn(u8) -> bool) -> (&[u8], &[u8]) {
        let n = s.iter().rev().take_while(|&&c| f(c)).count();
        s.split_at_checked(s.len() - n).unwrap_or_default()
    }
    let before = src.get(..i).unwrap_or_default();
    let (before, _) = split_last(before, is_space);
    let (before, subtype) = split_last(before, |c| is_word(c) || matches!(c, b'.' | b'+' | b'-'));
    let Some(before) = before.strip_suffix(b"/") else {
        return false;
    };
    let (_, top) = split_last(before, is_word);
    if subtype.is_empty() || !TOP_LEVEL.iter().any(|t| top.eq_ignore_ascii_case(t)) {
        return false;
    }
    let start = skip(src, i + 1, is_space);
    let end = skip(src, start, |c| is_word(c) || c == b'-');
    let name = src.get(start..end).unwrap_or_default();
    match src.get(end) {
        Some(b'=') => !name.is_empty(),
        None | Some(b',' | b';') => name.eq_ignore_ascii_case(b"base64"),
        Some(_) => false,
    }
}

/// Whether something follows a command inside backticks.
fn is_invocation(rest: &[u8]) -> bool {
    rest.iter()
        .find(|&&c| c == b'`' || is_word(c) || matches!(c, b'/' | b'-' | b';' | b'|' | b'&' | b'$'))
        .is_some_and(|&c| c != b'`')
}

/// A command's name as the shell makes it out, without the quotes and
/// backslashes it removes. A longer name than any command's is cut off.
#[derive(Default)]
struct Name {
    buf: [u8; 32],
    len: usize,
}

impl Name {
    fn push(&mut self, c: u8) {
        if let Some(b) = self.buf.get_mut(self.len) {
            *b = c.to_ascii_lowercase();
            self.len += 1;
        }
    }

    fn bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }
}

const fn is_shell_quote(c: u8) -> bool {
    matches!(c, b'\'' | b'"' | b'\\')
}

/// The word at `i` and where it ends.
fn command_word(src: &[u8], i: usize) -> (Name, usize) {
    let mut name = Name::default();
    let end = skip(src, i, |c| {
        if is_word(c) {
            name.push(c);
            return true;
        }
        is_shell_quote(c)
    });
    (name, end)
}

/// Where the absolute path at `i` ends, if it names a command.
fn command_path(src: &[u8], i: usize) -> Option<usize> {
    if src.get(i) != Some(&b'/') {
        return None;
    }
    let mut name = Name::default();
    let end = skip(src, i, |c| match c {
        b'/' => {
            name.len = 0;
            true
        }
        _ if is_word(c) || matches!(c, b'.' | b'-') => {
            name.push(c);
            true
        }
        _ => is_shell_quote(c),
    });
    is_command(name.bytes()).then_some(end)
}

const fn ends_token(c: u8) -> bool {
    is_space(c) || matches!(c, b';' | b'|' | b'&' | b'`')
}

/// Counts what the token around a position is made of. Asked again further along
/// the same token, it takes off what was passed instead of counting what remains.
#[derive(Default)]
struct GlobCounter {
    at: usize,
    end: usize,
    wildcards: usize,
    letters: usize,
    slashes: usize,
}

impl GlobCounter {
    fn counter(&mut self, c: u8) -> Option<&mut usize> {
        match c {
            b'?' | b'*' => Some(&mut self.wildcards),
            b'/' => Some(&mut self.slashes),
            _ if is_word(c) => Some(&mut self.letters),
            _ => None,
        }
    }

    /// Where the token at `i` ends, if it is a path made mostly of wildcards: a
    /// command whose name was deliberately not typed.
    ///
    /// It takes a slash, because a glob without one is matched against the
    /// working directory and finds no command there, and passwords contain such
    /// runs. It takes a letter, because "*/*" is a media range.
    fn is_hidden_command(&mut self, src: &[u8], i: usize) -> Option<usize> {
        if i < self.at || i >= self.end {
            *self = Self {
                at: i,
                end: i,
                ..Self::default()
            };
            for &c in from(src, i).iter().take_while(|&&c| !ends_token(c)) {
                if let Some(n) = self.counter(c) {
                    *n += 1;
                }
                self.end += 1;
            }
        }
        for &c in src.get(self.at..i).unwrap_or_default() {
            if let Some(n) = self.counter(c) {
                *n -= 1;
            }
        }
        self.at = i;
        (self.slashes > 0
            && self.letters > 0
            && self.wildcards >= 2
            && self.wildcards * 4 >= self.end - i)
            .then_some(self.end)
    }
}

/// Where the path at `i` ends, if its directory is written out and its name is a
/// glob that matches a command: `/usr/bin/wh??m?`.
fn globbed_command(src: &[u8], i: usize) -> Option<usize> {
    /// No command is longer, and a bound keeps the matching from being quadratic.
    const LONGEST: usize = 24;
    const fn is_wildcard(c: u8) -> bool {
        matches!(c, b'?' | b'*')
    }
    if src.get(i) != Some(&b'/') {
        return None;
    }
    let mut base = i + 1;
    let mut end = base;
    while let Some(&c) = src.get(end).filter(|&&c| !ends_token(c)) {
        if c == b'/' {
            let directory = src.get(base..end)?;
            if !directory
                .iter()
                .all(|&c| is_word(c) || is_wildcard(c) || matches!(c, b'.' | b'-'))
            {
                return None;
            }
            base = end + 1;
        }
        end += 1;
    }
    let name = src.get(base..end)?;
    (name.len() <= LONGEST
        && name.iter().all(|&c| is_word(c) || is_wildcard(c))
        && name.iter().any(|&c| is_wildcard(c))
        && name.iter().any(|&c| is_word(c))
        && COMMANDS.iter().any(|c| glob_matches(name, c.as_bytes())))
    .then_some(end)
}

fn glob_matches(pattern: &[u8], word: &[u8]) -> bool {
    let (mut p, mut w) = (0, 0);
    let mut star = None;
    while let Some(&c) = word.get(w) {
        match pattern.get(p) {
            Some(&b'*') => {
                star = Some((p + 1, w));
                p += 1;
            }
            Some(&x) if x == b'?' || x.to_ascii_lowercase() == c => {
                p += 1;
                w += 1;
            }
            _ => match &mut star {
                // The last '*' takes one more byte.
                Some((after, taken)) => {
                    *taken += 1;
                    (p, w) = (*after, *taken);
                }
                None => return false,
            },
        }
    }
    from(pattern, p).iter().all(|&c| c == b'*')
}

/// Whether the whole value is a command line, as an application that stores them
/// receives: `bash -c "..."` in a job definition. A separator in one of those is
/// its author's, not an intruder's.
fn is_stored_command_line(src: &[u8]) -> bool {
    let start = skip(src, 0, is_space);
    if src.get(start) == Some(&b'/') {
        let end = skip(src, start, |c| !is_space(c));
        let path = src.get(start..end).unwrap_or_default();
        return path
            .rsplit(|&c| c == b'/')
            .next()
            .is_some_and(is_interpreter);
    }
    let (word, end) = command_word(src, start);
    src.get(end).is_none_or(|&c| is_space(c)) && is_command(word.bytes())
}

fn scan_paths(src: &[u8], marks: &mut Marks<Signal>) {
    for i in positions(src, |c| c == b'/') {
        let end = skip(src, i + 1, is_word);
        // "/php/..." is a directory and "/sh.html" is a file.
        if matches!(src.get(end), Some(b'.' | b'/')) {
            continue;
        }
        let name = src.get(i + 1..end).unwrap_or_default();
        if is_interpreter(name) && is_binary_dir(src.get(..i).unwrap_or_default()) {
            marks.mark(Signal::INTERPRETER_PATH, i, end - i);
        }
    }
    // All of them start with a slash, so one pass looks for all. The one shown is
    // the first in the list, wherever in the value it is.
    let sensitive = positions(src, |c| c == b'/')
        .filter_map(|at| {
            let here = from(src, at);
            let known = |path: &&str| starts_with(here, path.as_bytes());
            Some((SENSITIVE_PATHS.iter().position(known)?, at))
        })
        .min();
    if let Some((which, at)) = sensitive {
        let len = SENSITIVE_PATHS.get(which).map_or(0, |path| path.len());
        marks.mark(Signal::SENSITIVE_PATH, at, len);
    }
}

/// Whether `path` ends in a directory of binaries.
fn is_binary_dir(path: &[u8]) -> bool {
    [&b"bin"[..], b"sbin"].into_iter().any(|dir| {
        path.strip_suffix(dir)
            .is_some_and(|p| matches!(p.last(), None | Some(b'/')))
    })
}

fn scan_options(src: &[u8], marks: &mut Marks<Signal>) {
    for eq in positions(src, |c| c == b'=') {
        let found = DANGEROUS_OPTIONS.iter().find_map(|o| {
            let start = (eq + 1).checked_sub(o.len())?;
            starts_with(from(src, start), o.as_bytes()).then_some((start, o.len()))
        });
        let Some((start, len)) = found else { continue };
        // The name has to start there: after nothing, after punctuation, or
        // after a one letter option it is joined to, as in "-oProxyCommand=".
        let starts = match src.get(..start).unwrap_or_default() {
            [] => true,
            [.., c] if !is_word(*c) => true,
            [.., b'-', c] => is_alpha(*c),
            _ => false,
        };
        if starts {
            marks.mark(Signal::OPTION_INJECTION, start, len);
        }
    }
}

/// Names of parameters an application hands to a shell. Sorted.
const COMMAND_PARAMETERS: [&str; 16] = [
    "cmd",
    "cmdline",
    "command",
    "commands",
    "do_cmd",
    "exec",
    "execute",
    "host_cmd",
    "ping",
    "popen",
    "proc",
    "run_cmd",
    "shell",
    "shell_exec",
    "spawn",
    "system",
];

/// Finds a command in a parameter whose name says it is run: `?cmd=id`.
///
/// It belongs on [`TargetKind::ArgNames`], where the prefilter sees the name.
#[derive(Debug, Clone, Copy, Default)]
pub struct CommandSink;

impl Operator for CommandSink {
    fn name(&self) -> Cow<'_, str> {
        "shelli_command_sink".into()
    }

    fn eval(&self, ctx: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        if ctx.target != TargetKind::ArgNames || !is_command_parameter(ctx.key) {
            return None;
        }
        let command = ctx.sibling(ctx.key).filter(|v| !v.is_empty())?;
        let convicts = |v: &[u8]| Shelli.analyze_command(v).score >= THRESHOLD;
        // The name was matched without the value's other readings, so the two
        // that hide a command are made here.
        ctx.with_scratch(|decoded| {
            convicts(command)
                || command.iter().any(|c| matches!(c, b'%' | b'+'))
                    && Transform::UrlDecode.apply(command, decoded)
                    && convicts(decoded)
                || {
                    decoded.clear();
                    fold_best_fit_if_present(command, decoded) && convicts(decoded)
                }
        })
        .then(|| Span::new(0, value.len()))
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        literals([COMMAND_PARAMETERS.as_slice()])
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH * 7
    }
}

fn is_command_parameter(key: &[u8]) -> bool {
    if key.len() > 32 {
        return false;
    }
    // PHP reads "cmd[]" as an array called cmd.
    let name = match key {
        [_, .., b'[', b']'] => key.strip_suffix(b"[]").unwrap_or(key),
        _ => key,
    };
    COMMAND_PARAMETERS
        .iter()
        .any(|p| name.eq_ignore_ascii_case(p.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::values::{Value, Values};

    fn sink(key: &str, value: &str) -> bool {
        let buf = [key, value].concat();
        let key_at = Span::new(0, key.len());
        let items = [
            (TargetKind::ArgNames, key_at),
            (TargetKind::Args, Span::new(key.len(), value.len())),
        ]
        .map(|(kind, data)| Value {
            kind,
            key: key_at,
            data,
            inert: false,
        });
        let ctx = EvalContext {
            key: key.as_bytes(),
            values: Values {
                items: &items,
                buf: buf.as_bytes(),
            },
            ..EvalContext::new(TargetKind::ArgNames)
        };
        CommandSink.eval(&ctx, key.as_bytes()).is_some()
    }

    #[test]
    fn a_command_parameter_is_read_as_a_command() {
        for (key, value) in [
            ("cmd", "nslookup oast.example.com"),
            // CVE-2023-45878: only the space makes it a command.
            ("cmd", "nslookup%20oast.example.com"),
            ("CMD[]", "nslookup+oast.example.com"),
            ("exec", "1.1.1.1\u{ff40}whoami\u{ff40}"),
        ] {
            assert!(sink(key, value), "{key}={value}");
        }
        for (key, value) in [
            ("cmd", ""),
            ("cmd", "save"),
            ("q", "nslookup oast.example.com"),
            ("command", "open the door"),
        ] {
            assert!(!sink(key, value), "{key}={value}");
        }
    }
}
