// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The `gwaf` command, for those who write rules or choose which to run.
//!
//! None of it is for inspecting traffic. What it does is in the libraries.

#![forbid(unsafe_code)]

mod args;
mod commands;
mod rules;

use std::io::{self, BufWriter, Write as _};
use std::process::ExitCode;

const USAGE: &str = "\
gwaf measures, explains and converts the rules of gwaf.

Usage: gwaf <command> [options]

  calibrate   Count how many harmless requests each rule matches.
                -corpus <file>   The requests. [testdata/corpus/benign.jsonl]
                -v               List every rule, and not only those that fail.
  lint        Say what the rules cost and which cannot work as configured.
                -corpus <file>   Count how many requests each rule runs on.
                -max-unconditional <n>   Fail if more rules run on everything. [0]
                -max-selectivity <share> Fail if a rule runs on more than this.
  explain     Describe a rule, or say what becomes of a request.
                <id>
                -method, -target, -arg name=value, -header name:value, -body,
                -content-type [application/json]
  tune        Suggest exceptions for the harmless requests that rules match.
                -corpus <file>   The requests. [testdata/corpus/benign.jsonl]
                -force           Do so even if there seem to be attacks in them.
                -schema          Draft an OpenAPI document from them instead.
                -min-samples <n> How often a route has to be seen for it. [20]
  report      Say what of SecLang files can be converted.
  convert     Convert SecLang files to Rust source.
                -conf <tier>     How sure the rules are: heuristic, low, medium,
                                 high or certain. Nobody has measured it, so it
                                 has to be stated.
                -prefix <n>      Add this to the ID of each rule.
                -strict          Fail if anything cannot be converted.
                <files>

tune and convert print code to review. An exception is a hole in a firewall, and
what a conversion leaves out is not looked for any more.
";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_default();
    let args: Vec<String> = args.collect();
    let mut out = BufWriter::new(io::stdout().lock());
    let done = match command.as_str() {
        "calibrate" => commands::calibrate(&args, &mut out),
        "lint" => commands::lint(&args, &mut out),
        "explain" => commands::explain(&args, &mut out),
        "tune" => commands::tune(&args, &mut out),
        "report" => rules::convert(&args, &mut out, false),
        "convert" => rules::convert(&args, &mut out, true),
        "help" | "-h" | "--help" => out.write_all(USAGE.as_bytes()).map_err(Into::into),
        _ => {
            commands::note(USAGE);
            return ExitCode::from(2);
        }
    };
    match done.and_then(|()| Ok(out.flush()?)) {
        Ok(()) => ExitCode::SUCCESS,
        // Whoever read the output has seen enough, as `head` does.
        Err(e) if is_closed_pipe(&*e) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = out.flush();
            commands::note(&format!("gwaf: {e}"));
            ExitCode::FAILURE
        }
    }
}

fn is_closed_pipe(e: &(dyn std::error::Error + 'static)) -> bool {
    let e = e.downcast_ref::<io::Error>();
    e.is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
}
