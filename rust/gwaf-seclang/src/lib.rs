// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Turns `ModSecurity` rules into rules for gwaf.
//!
//! ```
//! use gwaf::{Confidence, Waf};
//! use gwaf_seclang::{Options, Source, parse};
//!
//! let source = Source {
//!     name: "local.conf",
//!     data: br#"SecRule ARGS:file "@rx \.\./" "id:1,phase:2,deny,msg:'Path traversal'""#,
//! };
//! let imported = parse(&[source], &Options::new(Confidence::High))?;
//! let waf = Waf::builder().rules(imported.into_rules()).build()?;
//!
//! let mut tx = waf.transaction();
//! tx.set_request_line("GET", "/?file=../etc/passwd", "HTTP/1.1");
//! tx.process_request_headers();
//! assert!(tx.process_request_body().is_blocked());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! gwaf looks at one value at a time and remembers nothing between requests, and
//! much of `SecLang` is about more than that. What has no equivalent is left out
//! and listed in [`Imported::skipped`] with the reason, since a rule that looks
//! for less than it did is worse than none: whoever runs it believes that they
//! have it.

#![forbid(unsafe_code)]

mod compile;
mod parse;
mod source;

use std::fmt;

use gwaf::{Confidence, Exception, Rule};

/// Reads a file by the name a rule gives it.
pub type ReadFile<'a> = &'a dyn Fn(&str) -> std::io::Result<Vec<u8>>;

/// How to import rules.
#[derive(Clone, Copy)]
pub struct Options<'a> {
    /// How sure the matches of the rules are. `SecLang` says how bad a match is
    /// and not how often it is wrong, so this has to be stated. Rules between
    /// the markers of a paranoia level get the confidence of that level.
    pub confidence: Confidence,
    /// Added to the ID of every rule, to keep them apart from others.
    pub prefix: u32,
    /// Fail on the first thing that has no equivalent.
    pub strict: bool,
    /// The most bytes of source.
    pub max_source_len: usize,
    /// The most rules.
    pub max_rules: usize,
    /// The longest argument of an operator. Rules with a longer one are skipped.
    pub max_pattern_len: usize,
    /// Reads the file that `@pmFromFile` names. Without it such rules are
    /// skipped, as a library should not open files because a text says so.
    pub read_file: Option<ReadFile<'a>>,
}

impl Options<'_> {
    /// Options with limits no real rule set comes near.
    #[must_use]
    pub const fn new(confidence: Confidence) -> Self {
        Self {
            confidence,
            prefix: 0,
            strict: false,
            max_source_len: 32 << 20,
            max_rules: 100_000,
            max_pattern_len: 64 << 10,
            read_file: None,
        }
    }
}

impl fmt::Debug for Options<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("confidence", &self.confidence)
            .field("prefix", &self.prefix)
            .field("strict", &self.strict)
            .finish_non_exhaustive()
    }
}

/// A file of rules.
#[derive(Debug, Clone, Copy)]
pub struct Source<'a> {
    /// What reports call it.
    pub name: &'a str,
    /// Its contents.
    pub data: &'a [u8],
}

/// What came out of an import.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Imported {
    rules: Vec<Rule>,
    /// How each of `rules` is written in source.
    tests: Vec<compile::Test>,
    /// The exclusions of the rules, such as `!ARGS:comment`. They have to be
    /// given to the [`Builder`](gwaf::Builder) with the rules, which are too
    /// strict without them.
    pub exceptions: Vec<Exception>,
    /// What was left out.
    pub skipped: Vec<Skipped>,
    /// How many directives there were.
    pub directives: usize,
    /// How many of those left out were chains of rules.
    pub chains: usize,
}

impl Imported {
    /// The rules.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// The rules, without the rest.
    #[must_use]
    pub fn into_rules(self) -> Vec<Rule> {
        self.rules
    }

    /// How many rules only run on values that hold a text they look for.
    #[must_use]
    pub fn prefiltered(&self) -> usize {
        let rules = self.rules.iter();
        rules.filter(|r| !r.op.literals().is_empty()).count()
    }
}

impl fmt::Display for Imported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (rules, prefiltered) = (self.rules.len(), self.prefiltered());
        write!(
            f,
            "{} directives made {rules} rules. {} chains of rules were left out.",
            self.directives, self.chains
        )?;
        if rules > prefiltered {
            write!(
                f,
                "\n{} rules have no text to look for first, and run on every value they target.",
                rules - prefiltered
            )?;
        }
        if !self.skipped.is_empty() {
            write!(f, "\n{} not translated:", self.skipped.len())?;
        }
        self.skipped.iter().try_for_each(|s| write!(f, "\n  {s}"))
    }
}

/// Something that was left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// The name of its file.
    pub file: String,
    /// Its line.
    pub line: usize,
    /// The ID of the rule it belongs to, if it has one.
    pub rule: Option<u32>,
    /// What it is.
    pub what: String,
    /// Why there is no equivalent.
    pub why: String,
}

impl fmt::Display for Skipped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: ", named(&self.file), self.line)?;
        if let Some(rule) = self.rule {
            write!(f, "rule {rule}: ")?;
        }
        write!(f, "{}: {}", self.what, self.why)
    }
}

fn named(file: &str) -> &str {
    if file.is_empty() { "<input>" } else { file }
}

/// Why rules cannot be imported.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A quote is not closed.
    Syntax {
        /// The name of the file.
        file: String,
        /// The line.
        line: usize,
        /// The quote.
        quote: char,
    },
    /// There are more bytes of source than [`Options::max_source_len`].
    TooLong(usize),
    /// There are more rules than [`Options::max_rules`].
    TooManyRules(usize),
    /// Something has no equivalent, and [`Options::strict`] is set.
    Untranslatable(Box<Skipped>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { file, line, quote } => {
                write!(f, "{}:{line}: a {quote} is not closed", named(file))
            }
            Self::TooLong(len) => write!(
                f,
                "{len} bytes of source are more than Options::max_source_len"
            ),
            Self::TooManyRules(n) => write!(f, "{n} rules are more than Options::max_rules"),
            Self::Untranslatable(what) => write!(f, "no faithful translation: {what}"),
        }
    }
}

impl std::error::Error for Error {}

/// Imports the rules of some files. They are read in order and as one, so that
/// markers and removals in one reach the others.
pub fn parse(sources: &[Source<'_>], options: &Options<'_>) -> Result<Imported, Error> {
    let len = sources.iter().map(|s| s.data.len()).sum();
    if len > options.max_source_len {
        return Err(Error::TooLong(len));
    }
    let mut directives = Vec::new();
    for source in sources {
        directives.append(&mut parse::directives(source)?);
    }
    let mut imported = compile::compile(&directives, options);
    if imported.rules.len() > options.max_rules {
        return Err(Error::TooManyRules(imported.rules.len()));
    }
    if options.strict && !imported.skipped.is_empty() {
        let first = imported.skipped.swap_remove(0);
        return Err(Error::Untranslatable(Box::new(first)));
    }
    Ok(imported)
}
