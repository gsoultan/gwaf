// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Writes imported rules as Rust.

use std::fmt::Write as _;

use gwaf::{Rule, Target};

use crate::Imported;
use crate::compile::Test;

impl Imported {
    /// The rules and their exceptions as a Rust module that depends on `gwaf` and
    /// `gwaf-patterns`, with a function for each.
    ///
    /// The rules are then reviewed and versioned as code is, and a program does
    /// not read `SecLang` when it starts. What was left out is listed at the end.
    #[must_use]
    pub fn to_source(&self) -> String {
        let mut out = String::from(HEADER);
        for (rule, test) in self.rules.iter().zip(&self.tests) {
            write_rule(&mut out, rule, test);
        }
        out.push_str(BETWEEN);
        for e in &self.exceptions {
            let (rule, target) = (e.rule.unwrap_or_default().0, e.target);
            let key = e
                .key
                .as_ref()
                .map(|k| format!("b\"{}\".to_vec()", k.escape_ascii()));
            let key = key.map_or_else(|| "None".to_owned(), |k| format!("Some({k})"));
            let target =
                target.map_or_else(|| "None".to_owned(), |t| format!("Some(TargetKind::{t:?})"));
            let _ = write!(
                out,
                "        Exception {{\n            rule: Some(RuleId({rule})),\n            \
                 target: {target},\n            key: {key},\n            note: {:?}.into(),\n            \
                 ..Exception::default()\n        }},\n",
                e.note
            );
        }
        out.push_str("    ]\n}\n");
        if !self.skipped.is_empty() {
            out.push_str("\n// Not translated:\n//\n");
        }
        for skipped in &self.skipped {
            // One that holds a line break would end the comment.
            let text = skipped.to_string().replace(['\n', '\r'], " ");
            let _ = writeln!(out, "// {text}");
        }
        out
    }
}

const HEADER: &str = "\
// @generated from SecLang by gwaf-seclang.

//! Rules converted from SecLang. What could not be is listed at the end.
//!
//! How sure their matches are was stated when they were converted and has not been
//! measured. Try them on recorded traffic before they block.

use std::sync::Arc;

use gwaf::{
    Action, Confidence, Exception, Phase, Rule, RuleId, Severity, Target, TargetKind, Transform,
};
use gwaf_patterns::{Pattern, PatternError};

/// The rules.
#[rustfmt::skip]
#[allow(clippy::all)]
pub fn rules() -> Result<Vec<Rule>, PatternError> {
    Ok(vec![
";

const BETWEEN: &str = "    ])
}

/// What the rules are not applied to. They are too strict without these.
#[rustfmt::skip]
#[must_use]
pub fn exceptions() -> Vec<Exception> {
    vec![
";

fn write_rule(out: &mut String, rule: &Rule, test: &Test) {
    let list = |items: Vec<String>| items.join(", ");
    let targets = rule.targets.iter().map(write_target).collect();
    let transforms = rule.transforms.iter().map(|t| format!("Transform::{t:?}"));
    let actions = rule.actions.iter().map(|a| format!("Action::{a:?}"));
    let tags = rule.tags.iter().map(|t| format!("{t:?}.into()"));
    let _ = write!(
        out,
        "        Rule {{
            id: RuleId({}),
            derived_from: None,
            phase: Phase::{:?},
            targets: vec![{}],
            transforms: vec![{}],
            op: Arc::new({}),
            actions: vec![{}],
            severity: Severity::{:?},
            confidence: Confidence::{:?},
            msg: {:?}.into(),
            tags: vec![{}],
        }},
",
        rule.id,
        rule.phase,
        list(targets),
        list(transforms.collect()),
        write_test(test),
        list(actions.collect()),
        rule.severity,
        rule.confidence,
        rule.msg,
        list(tags.collect()),
    );
}

fn write_target(target: &Target) -> String {
    if target.name.is_empty() {
        return format!("Target::all(TargetKind::{:?})", target.kind);
    }
    format!(
        "Target::named(TargetKind::{:?}, {:?})",
        target.kind, target.name
    )
}

fn write_test(test: &Test) -> String {
    match test {
        Test::Pattern {
            pattern,
            is_negated: false,
        } => format!("Pattern::new({pattern:?})?"),
        Test::Pattern { pattern, .. } => format!("Pattern::negated({pattern:?})?"),
        Test::Contains(s) => format!("gwaf::op::contains({s:?})"),
        Test::ContainsAny(all) => {
            let all = all
                .iter()
                .map(|p| format!("b\"{}\".as_slice()", p.escape_ascii()));
            format!(
                "gwaf::op::contains_any([{}])",
                all.collect::<Vec<_>>().join(", ")
            )
        }
        Test::Equals(s) => format!("gwaf::op::equals({s:?}.as_bytes())"),
        Test::HasPrefix(s) => format!("gwaf::op::has_prefix({s:?}.as_bytes())"),
        Test::Sqli => "gwaf::detect::Detector::operator(gwaf::detect::sqli::Sqli)".into(),
        Test::Xss => "gwaf::detect::Detector::operator(gwaf::detect::xss::Xss)".into(),
    }
}
