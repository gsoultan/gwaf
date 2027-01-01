// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Converts `SecLang`.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use gwaf::Confidence;
use gwaf_seclang::{Options, Source, parse};

use crate::args::Args;
use crate::commands::{Done, note};

pub(crate) fn convert(args: &[String], out: &mut impl Write, generate: bool) -> Done {
    let args = Args::parse(args, &["conf", "prefix"], &["strict"])?;
    if args.rest.is_empty() {
        return Err("name the files to read".into());
    }
    let conf = args.get("conf").unwrap_or_default().to_ascii_lowercase();
    let confidence = Confidence::ALL.into_iter().find(|c| c.name() == conf);
    let confidence = confidence.ok_or(
        "-conf has to be heuristic, low, medium, high or certain: how often imported rules are \
         wrong has not been measured, so there is no default",
    )?;
    let mut files = Vec::new();
    for name in &args.rest {
        let data = fs::read(name).map_err(|e| format!("{name}: {e}"))?;
        files.push((name, data));
    }
    // Lists of phrases are beside the rules that name them.
    let mut dirs: Vec<PathBuf> = Vec::new();
    for name in &args.rest {
        let dir = Path::new(name).parent().unwrap_or(Path::new(""));
        if !dirs.iter().any(|d| d == dir) {
            dirs.push(dir.to_owned());
        }
    }
    let read_file = |name: &str| {
        let mut found = dirs.iter().filter_map(|dir| fs::read(dir.join(name)).ok());
        let missing = || io::Error::new(io::ErrorKind::NotFound, "it is not beside the rules");
        found.next().ok_or_else(missing)
    };
    let options = Options {
        prefix: args.number("prefix", 0)?,
        strict: args.has("strict"),
        read_file: Some(&read_file),
        ..Options::new(confidence)
    };
    let sources: Vec<_> = files
        .iter()
        .map(|(name, data)| Source { name, data })
        .collect();
    let imported = parse(&sources, &options)?;
    if generate {
        note(&format!("{imported}"));
        out.write_all(imported.to_source().as_bytes())?;
    } else {
        writeln!(out, "{imported}")?;
    }
    Ok(())
}
