// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! `gwaf-proxy` stands in front of an HTTP server and refuses attacks.

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let help = |arg: &String| matches!(arg.as_str(), "-h" | "-help" | "--help");
    if args.iter().any(help) {
        let _ = std::io::stdout().write_all(gwaf_proxy::USAGE.as_bytes());
        return ExitCode::SUCCESS;
    }
    let outcome = gwaf_proxy::Options::parse(&args).and_then(|options| gwaf_proxy::run(&options));
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            let _ = writeln!(std::io::stderr(), "gwaf-proxy: {why}");
            ExitCode::FAILURE
        }
    }
}
