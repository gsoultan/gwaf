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
        Rule {
            id: RuleId(1),
            derived_from: None,
            phase: Phase::RequestBody,
            targets: vec![Target::all(TargetKind::Args)],
            transforms: vec![Transform::UrlDecode, Transform::Lowercase, Transform::CompressWhitespace],
            op: Arc::new(Pattern::new("(?i)union\\s+select")?),
            actions: vec![Action::Block],
            severity: Severity::Critical,
            confidence: Confidence::High,
            msg: "SQL \"union\"".into(),
            tags: vec!["local".into(), "seclang".into()],
        },
        Rule {
            id: RuleId(2),
            derived_from: None,
            phase: Phase::RequestHeaders,
            targets: vec![Target::all(TargetKind::RequestMethod)],
            transforms: vec![],
            op: Arc::new(Pattern::negated("^(?:GET|POST)$")?),
            actions: vec![Action::Block],
            severity: Severity::Warning,
            confidence: Confidence::High,
            msg: "Method".into(),
            tags: vec!["local".into(), "seclang".into()],
        },
        Rule {
            id: RuleId(3),
            derived_from: None,
            phase: Phase::RequestHeaders,
            targets: vec![Target::named(TargetKind::RequestHeaders, "User-Agent")],
            transforms: vec![],
            op: Arc::new(gwaf::op::contains_any([b"sqlmap".as_slice(), b"nikto".as_slice()])),
            actions: vec![Action::Block],
            severity: Severity::Error,
            confidence: Confidence::High,
            msg: "imported SecLang rule".into(),
            tags: vec!["local".into(), "seclang".into()],
        },
        Rule {
            id: RuleId(4),
            derived_from: None,
            phase: Phase::RequestBody,
            targets: vec![Target::all(TargetKind::RequestCookies)],
            transforms: vec![Transform::UrlDecode],
            op: Arc::new(gwaf::op::contains("\" + \"")),
            actions: vec![Action::Score],
            severity: Severity::Warning,
            confidence: Confidence::High,
            msg: "imported SecLang rule".into(),
            tags: vec!["local".into(), "seclang".into()],
        },
        Rule {
            id: RuleId(5),
            derived_from: None,
            phase: Phase::RequestHeaders,
            targets: vec![Target::all(TargetKind::RequestPath)],
            transforms: vec![],
            op: Arc::new(gwaf::op::equals("/old".as_bytes())),
            actions: vec![Action::Allow],
            severity: Severity::Warning,
            confidence: Confidence::High,
            msg: "imported SecLang rule".into(),
            tags: vec!["local".into(), "seclang".into()],
        },
        Rule {
            id: RuleId(6),
            derived_from: None,
            phase: Phase::RequestHeaders,
            targets: vec![Target::all(TargetKind::RequestUri)],
            transforms: vec![],
            op: Arc::new(gwaf::op::has_prefix("/\\\\admin".as_bytes())),
            actions: vec![Action::Score],
            severity: Severity::Notice,
            confidence: Confidence::High,
            msg: "imported SecLang rule".into(),
            tags: vec!["local".into(), "seclang".into()],
        },
        Rule {
            id: RuleId(7),
            derived_from: None,
            phase: Phase::RequestBody,
            targets: vec![Target::all(TargetKind::Args)],
            transforms: vec![Transform::UrlDecode],
            op: Arc::new(gwaf::detect::Detector::operator(gwaf::detect::sqli::Sqli)),
            actions: vec![Action::Block],
            severity: Severity::Warning,
            confidence: Confidence::High,
            msg: "imported SecLang rule".into(),
            tags: vec!["local".into(), "seclang".into()],
        },
        Rule {
            id: RuleId(8),
            derived_from: None,
            phase: Phase::ResponseBody,
            targets: vec![Target::all(TargetKind::ResponseBody)],
            transforms: vec![],
            op: Arc::new(gwaf::detect::Detector::operator(gwaf::detect::xss::Xss)),
            actions: vec![Action::Block],
            severity: Severity::Warning,
            confidence: Confidence::High,
            msg: "imported SecLang rule".into(),
            tags: vec!["local".into(), "seclang".into()],
        },
        Rule {
            id: RuleId(9),
            derived_from: None,
            phase: Phase::RequestBody,
            targets: vec![Target::all(TargetKind::Args)],
            transforms: vec![Transform::UrlDecode],
            op: Arc::new(gwaf::op::contains_any([b"etc/passwd".as_slice(), b"\xff\"\\".as_slice()])),
            actions: vec![Action::Score],
            severity: Severity::Warning,
            confidence: Confidence::High,
            msg: "imported SecLang rule".into(),
            tags: vec!["local".into(), "seclang".into()],
        },
        Rule {
            id: RuleId(11),
            derived_from: None,
            phase: Phase::RequestBody,
            targets: vec![Target::all(TargetKind::ArgNames)],
            transforms: vec![Transform::UrlDecode],
            op: Arc::new(Pattern::new("\\.php$")?),
            actions: vec![Action::Block],
            severity: Severity::Warning,
            confidence: Confidence::Medium,
            msg: "imported SecLang rule".into(),
            tags: vec!["local".into(), "seclang".into()],
        },
    ])
}

/// What the rules are not applied to. They are too strict without these.
#[rustfmt::skip]
#[must_use]
pub fn exceptions() -> Vec<Exception> {
    vec![
        Exception {
            rule: Some(RuleId(7)),
            target: Some(TargetKind::Args),
            key: Some(b"sql".to_vec()),
            note: "SecRuleUpdateTargetById 7".into(),
            ..Exception::default()
        },
        Exception {
            rule: Some(RuleId(7)),
            target: Some(TargetKind::Args),
            key: Some(b"comment".to_vec()),
            note: "SecRuleUpdateTargetById 7".into(),
            ..Exception::default()
        },
        Exception {
            rule: Some(RuleId(1)),
            target: Some(TargetKind::Args),
            key: Some(b"comment".to_vec()),
            note: "SecLang !comment exclusion on rule 1".into(),
            ..Exception::default()
        },
    ]
}

// Not translated:
//
// rules.conf:15: rule 12: SecRule variables: counting a collection (&ARGS) is not a value gwaf inspects
