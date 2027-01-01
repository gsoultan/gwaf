// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Reads options: `-name value`, `-name=value` and the same with two dashes.

use std::collections::BTreeMap;
use std::str::FromStr;

/// The options and the other arguments of a command.
pub(crate) struct Args {
    options: BTreeMap<String, String>,
    pub(crate) rest: Vec<String>,
}

impl Args {
    /// Reads options that have a value and `flags` that have none.
    pub(crate) fn parse(args: &[String], options: &[&str], flags: &[&str]) -> Result<Self, String> {
        let mut out = Self {
            options: BTreeMap::new(),
            rest: Vec::new(),
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            if arg == "--" {
                out.rest.extend(args.cloned());
                break;
            }
            let option = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'));
            let Some(option) = option.filter(|o| !o.is_empty()) else {
                out.rest.push(arg.clone());
                continue;
            };
            let (name, value) = match option.split_once('=') {
                Some((name, value)) => (name, Some(value.to_owned())),
                None => (option, None),
            };
            let value = if options.contains(&name) {
                let value = value.or_else(|| args.next().cloned());
                value.ok_or_else(|| format!("-{name} needs a value"))?
            } else if flags.contains(&name) && value.is_none() {
                String::new()
            } else {
                return Err(format!("unknown option {arg}"));
            };
            out.options.insert(name.to_owned(), value);
        }
        Ok(out)
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        self.options.contains_key(name)
    }

    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.options.get(name).map(String::as_str)
    }

    pub(crate) fn number<T: FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        let Some(value) = self.get(name) else {
            return Ok(default);
        };
        let number = value.parse();
        number.map_err(|_| format!("-{name} {value} is not a number it can be"))
    }
}
