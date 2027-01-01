// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! The commands about rules as they are.

use std::borrow::Cow;
use std::error::Error;
use std::fs;
use std::io::Write;

use gwaf::schema::infer::{Learner, Limits, to_openapi};
use gwaf::{Confidence, Reading, Rule, RuleId, Waf};
use gwaf_tools::{Report, Request, RuleResult, load, measure, requests_needed, selectivity, waf};

use crate::args::Args;

pub(crate) type Done = Result<(), Box<dyn Error>>;

const CORPUS: &str = "testdata/corpus/benign.jsonl";

/// From which share of requests on a rule is listed as one that runs often.
const OFTEN: f64 = 0.05;

/// Tells the user something that is not part of the output.
pub(crate) fn note(text: &str) {
    // That nobody listens is no reason to stop, which `eprintln` would.
    let _ = writeln!(std::io::stderr(), "{text}");
}

fn read_corpus(path: &str) -> Result<Vec<Request>, Box<dyn Error>> {
    let text = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let corpus = load(&text).map_err(|e| format!("{path}: {e}"))?;
    if corpus.is_empty() {
        return Err(format!("{path}: there are no requests in it").into());
    }
    Ok(corpus)
}

#[expect(clippy::cast_precision_loss, reason = "a share needs no more")]
fn share(n: usize, of: usize) -> f64 {
    n as f64 / of.max(1) as f64
}

pub(crate) fn calibrate(args: &[String], out: &mut impl Write) -> Done {
    let args = Args::parse(args, &["corpus"], &["v"])?;
    let report = measure(&waf()?, &read_corpus(args.get("corpus").unwrap_or(CORPUS))?);
    let (requests, rules) = (report.requests, &report.rules);
    let quiet = rules.iter().filter(|r| r.hits == 0).count();
    writeln!(out, "{requests} harmless requests")?;
    writeln!(out, "{} rules, of which {quiet} matched none", rules.len())?;
    let resolution = report.resolution() * 100.0;
    writeln!(out, "{resolution:.4}% is the smallest rate this can show")?;

    let unproven = report.unproven_tiers();
    if !unproven.is_empty() {
        writeln!(out, "\nThere are too few requests to confirm these tiers:")?;
    }
    for tier in &unproven {
        let (tier, needed) = (tier.name(), requests_needed(*tier));
        writeln!(out, "  {tier:<10} takes {needed}")?;
    }
    writeln!(out)?;

    let failed = rules.iter().filter(|r| !r.is_within_tier()).count();
    for rule in rules {
        if args.has("v") || !rule.is_within_tier() {
            write_result(out, rule, requests)?;
        }
    }
    if failed > 0 {
        return Err(format!("{failed} rules match more often than their confidence allows").into());
    }
    writeln!(out, "Every rule is as sure as it claims to be.")?;
    Ok(())
}

fn write_result(out: &mut impl Write, rule: &RuleResult, requests: usize) -> Done {
    let status = if rule.is_within_tier() {
        "ok  "
    } else {
        "FAIL"
    };
    let (id, tier, msg) = (rule.id.0, rule.confidence, &rule.msg);
    let (rate, limit) = (rule.rate * 100.0, tier.max_false_positive_rate() * 100.0);
    let tier = tier.name();
    writeln!(
        out,
        "{status}  {id:<8} {tier:<10} {rate:.4}% of at most {limit:.4}%  {msg}"
    )?;
    if rule.is_within_tier() {
        if rule.hits > 0 {
            writeln!(out, "      matched {} requests", rule.hits)?;
        }
        return Ok(());
    }
    writeln!(out, "      matched {} of {requests} requests:", rule.hits)?;
    for s in &rule.samples {
        write!(out, "        {:<28} {}", s.request, s.target)?;
        if !s.key.is_empty() {
            write!(out, ":{}", s.key.escape_ascii())?;
        }
        if s.reading != Reading::VERBATIM {
            write!(out, "  (found under {})", s.reading)?;
        }
        writeln!(out)?;
    }
    let tier = rule.measured_confidence().name();
    writeln!(out, "      fix the rule, or claim no more than {tier}")?;
    Ok(())
}

pub(crate) fn lint(args: &[String], out: &mut impl Write) -> Done {
    let options = ["corpus", "max-unconditional", "max-selectivity"];
    let args = Args::parse(args, &options, &[])?;
    let most_unconditional: usize = args.number("max-unconditional", 0)?;
    let most_runs: f64 = args.number("max-selectivity", 1.0)?;
    let waf = waf()?;
    let rules = waf.rules();
    let report = rules.report();
    let unconditional = &report.unconditional;
    writeln!(
        out,
        "{} rules, of which {} run only on values with a text they look for",
        report.rules, report.prefiltered
    )?;
    writeln!(
        out,
        "{} texts are looked for at once, in {} KiB",
        report.literals,
        report.prefilter_bytes / 1024
    )?;
    if !unconditional.is_empty() {
        writeln!(out, "\nThese run on every value they target:")?;
    }
    for rule in unconditional {
        let (id, operator, phase) = (rule.id.0, &rule.operator, rule.phase.name());
        writeln!(out, "  {id:<8} {operator:<20} {phase}")?;
    }
    if !waf.diagnostics().is_empty() {
        writeln!(out, "\nThese do nothing, or less than they seem to:")?;
    }
    for d in waf.diagnostics() {
        writeln!(out, "  {:<8} {}", d.id.0, d.msg)?;
        writeln!(out, "           {}", d.problem)?;
    }
    writeln!(out, "\nConfidence:")?;
    for tier in Confidence::ALL.into_iter().rev() {
        let n = rules
            .rules()
            .iter()
            .filter(|r| r.confidence == tier)
            .count();
        if n > 0 {
            writeln!(out, "  {:<10} {n}", tier.name())?;
        }
    }
    let mut too_often = 0;
    if let Some(path) = args.get("corpus") {
        too_often = write_selectivity(out, &waf, &read_corpus(path)?, most_runs)?;
    }
    if unconditional.len() > most_unconditional {
        let n = unconditional.len();
        return Err(format!("{n} rules run on every value, more than {most_unconditional}").into());
    }
    if too_often > 0 {
        let share = most_runs * 100.0;
        return Err(format!("{too_often} rules run on more than {share:.0}% of requests").into());
    }
    Ok(())
}

/// Lists the rules that run often, and returns how many do so too often.
fn write_selectivity(
    out: &mut impl Write,
    waf: &Waf,
    corpus: &[Request],
    most: f64,
) -> Result<usize, Box<dyn Error>> {
    let n = corpus.len();
    let rules = selectivity(waf, corpus);
    writeln!(
        out,
        "\nThe rules that run on most of {n} harmless requests:"
    )?;
    for rule in &rules {
        let runs = share(rule.requests, n);
        if runs < OFTEN {
            break;
        }
        let why = rule.literals.first().map_or("it has no text".into(), |l| {
            let text = l.literal.escape_ascii();
            format!("\"{text}\" {:.0}%", share(l.requests, n) * 100.0)
        });
        let (id, runs, msg) = (rule.id.0, runs * 100.0, &rule.msg);
        writeln!(out, "  {id:<8} {runs:5.1}%  {why:<26} {msg}")?;
    }
    let is_too_often = |r: &&gwaf_tools::Selectivity| share(r.requests, n) > most;
    Ok(rules.iter().filter(is_too_often).count())
}

pub(crate) fn explain(args: &[String], out: &mut impl Write) -> Done {
    let options = ["method", "target", "arg", "header", "body", "content-type"];
    let args = Args::parse(args, &options, &[])?;
    if let [id, ..] = args.rest.as_slice() {
        let id = id
            .parse()
            .map_err(|_| format!("{id} is not the ID of a rule"))?;
        let waf = waf()?;
        let rules = waf.rules();
        let rule = rules.get(RuleId(id));
        return describe(out, rule.ok_or(format!("there is no core rule {id}"))?);
    }
    if !["target", "arg", "header", "body"]
        .iter()
        .any(|o| args.has(o))
    {
        return Err("name a rule, or give a request with -target, -arg, -header or -body".into());
    }
    let waf = Waf::builder().build()?;
    let mut tx = waf.transaction();
    let get = |name, default| args.get(name).unwrap_or(default);
    tx.set_request_line(get("method", "GET"), get("target", "/"), "HTTP/1.1");
    if let Some(header) = args.get("header") {
        let (name, value) = header.split_once(':').unwrap_or((header, ""));
        tx.add_request_header(name.trim(), value.trim());
    }
    if let Some(arg) = args.get("arg") {
        let (name, value) = arg.split_once('=').unwrap_or((arg, ""));
        tx.add_argument(name, value);
    }
    if args.has("body") {
        tx.add_request_header("Content-Type", get("content-type", "application/json"));
    }
    let mut matched: Vec<String> = Vec::new();
    let mut decision = tx.process_request_headers();
    let mut add = |tx: &gwaf::Transaction| {
        matched.extend(
            tx.matches()
                .map(|m| format!("  rule {}: {}", m.rule.id, m.rule.msg)),
        );
    };
    add(&tx);
    if !decision.is_blocked() {
        if let Some(body) = args.get("body") {
            tx.set_request_body(body);
        }
        decision = tx.process_request_body();
        add(&tx);
    }
    if decision.is_blocked() {
        writeln!(out, "blocked: {decision}")?;
        if let Some(finding) = decision.finding() {
            writeln!(out, "{finding}")?;
            let exception = exception_source(
                finding.rule().id,
                Some(&String::from_utf8_lossy(finding.path())),
                Some(finding.target()),
                Some(finding.key()),
                "why this is harmless",
                "  ",
            );
            writeln!(out, "  To let only this pass:\n{exception}")?;
        }
        return Ok(());
    }
    let (reason, n) = (decision.reason().name(), decision.rules_evaluated());
    writeln!(
        out,
        "allowed: {reason}, {n} rules ran, score {}",
        decision.score()
    )?;
    if !matched.is_empty() {
        writeln!(out, "matched without a block:\n{}", matched.join("\n"))?;
    }
    Ok(())
}

fn describe(out: &mut impl Write, rule: &Rule) -> Done {
    let list = |items: Vec<Cow<'_, str>>, between| items.join(between);
    writeln!(out, "rule {}: {}", rule.id, rule.msg)?;
    writeln!(out, "  phase:      {}", rule.phase.name())?;
    writeln!(out, "  severity:   {}", rule.severity.name())?;
    writeln!(out, "  confidence: {}", rule.confidence.name())?;
    writeln!(out, "  tags:       {}", list(rule.tags.clone(), ", "))?;
    let targets = rule.targets.iter().map(|t| t.to_string().into());
    writeln!(out, "  targets:    {}", list(targets.collect(), ", "))?;
    let transforms = rule.transforms.iter().map(|t| t.name().into());
    writeln!(out, "  transforms: {}", list(transforms.collect(), " → "))?;
    writeln!(out, "  operator:   {}", rule.op.name())?;
    let literals = rule.op.literals();
    if literals.is_empty() {
        writeln!(
            out,
            "  looks for:  nothing first, so it runs on every value"
        )?;
    } else {
        let first = literals.iter().take(6);
        let first = first.map(|l| l.escape_ascii().to_string().into());
        let first = list(first.collect(), " ");
        write!(out, "  looks for:  {first}")?;
        match literals.len().saturating_sub(6) {
            0 => writeln!(out)?,
            more => writeln!(out, " and {more} more")?,
        }
    }
    writeln!(
        out,
        "  cost:       {} fuel each time it runs",
        rule.op.cost()
    )?;
    Ok(())
}

pub(crate) fn tune(args: &[String], out: &mut impl Write) -> Done {
    let args = Args::parse(args, &["corpus", "min-samples"], &["force", "schema"])?;
    let min_samples = args.number("min-samples", Limits::default().min_samples)?;
    let path = args.get("corpus").unwrap_or(CORPUS);
    let corpus = read_corpus(path)?;
    let report = measure(&waf()?, &corpus);
    if report.has_attacks() && !args.has("force") {
        return Err(format!(
            "{} of {} requests match a rule that is wrong at most once in a thousand, so there \
             are attacks among them, and an exception for one would let it pass.\n\
             Keep only requests that the application answered with success and that no other \
             firewall flagged. `gwaf calibrate -corpus {path} -v` lists the rules. With -force \
             this goes on.",
            report.blocking, report.requests
        )
        .into());
    }
    if args.has("schema") {
        return draft(out, &corpus, min_samples);
    }
    suggest(out, &report)
}

fn suggest(out: &mut impl Write, report: &Report) -> Done {
    let matched: Vec<_> = report.rules.iter().filter(|r| r.hits > 0).collect();
    let (requests, n) = (report.requests, matched.len());
    writeln!(
        out,
        "// {n} rules match some of {requests} harmless requests."
    )?;
    if matched.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "//\n// Review each of these. An exception is a hole in a firewall, and that these\n\
         // requests are harmless does not mean that all others it covers will be.\n\
         vec!["
    )?;
    for rule in matched {
        let mut names: Vec<&str> = rule.samples.iter().map(|s| s.request.as_str()).collect();
        names.dedup();
        let names = names.join("; ");
        let scope = &rule.scope;
        if scope.path.is_none() && scope.key.is_none() {
            writeln!(
                out,
                "    // Rule {} matches {} requests that have no path or name in common. Fix it\n    \
                 // or do without it. Some are: {}",
                rule.id,
                rule.hits,
                names.escape_debug()
            )?;
            continue;
        }
        let exception = exception_source(
            rule.id,
            scope.path.as_deref(),
            scope.target,
            scope.key.as_deref(),
            &format!("harmless: {names}"),
            "    ",
        );
        writeln!(out, "{exception},")?;
    }
    writeln!(out, "]")?;
    Ok(())
}

/// Writes an exception as Rust, for what is known of its scope.
fn exception_source(
    rule: RuleId,
    path: Option<&str>,
    target: Option<gwaf::TargetKind>,
    key: Option<&[u8]>,
    note: &str,
    indent: &str,
) -> String {
    let mut lines = vec![format!("    rule: Some(RuleId({rule})),")];
    lines.extend(path.map(|p| format!("    path: Some({p:?}.into()),")));
    lines.extend(target.map(|t| format!("    target: Some(TargetKind::{t:?}),")));
    let key = key.map(|k| format!("    key: Some(b\"{}\".to_vec()),", k.escape_ascii()));
    lines.extend(key);
    lines.push(format!("    note: {note:?}.into(),"));
    lines.push("    ..Exception::default()".into());
    let lines = lines.join(&format!("\n{indent}"));
    format!("{indent}Exception {{\n{indent}{lines}\n{indent}}}")
}

fn draft(out: &mut impl Write, corpus: &[Request], min_samples: u64) -> Done {
    if min_samples == 0 {
        return Err("-min-samples has to be at least 1".into());
    }
    let mut learner = Learner::new(Limits {
        min_samples,
        ..Limits::default()
    });
    for request in corpus {
        let (path, query) = request.split_target();
        let query = query.split('&').filter(|p| !p.is_empty());
        let query = query.map(|p| p.split_once('=').unwrap_or((p, "")));
        let query: Vec<_> = query.map(|(n, v)| (decode(n), decode(v))).collect();
        let query = query.iter().map(|(n, v)| (n.as_str(), v.as_str()));
        let args = request.args.iter().map(|(n, v)| (n.as_str(), v.as_str()));
        learner.observe(request.method(), path, query.chain(args));
    }
    let (operations, stats) = (learner.draft(), learner.stats());
    note(&format!(
        "{} operations from {} of {} requests, each seen {min_samples} times or more.\n\
         Left out were {} requests and {} parameters, for their name or because there were too \
         many.\n\
         Review it. It describes these requests and not the API.",
        operations.len(),
        stats.observed,
        corpus.len(),
        stats.dropped_operations,
        stats.dropped_fields
    ));
    if operations.is_empty() {
        return Err(format!("no route was seen {min_samples} times").into());
    }
    out.write_all(to_openapi("Draft learned from traffic", &operations).as_bytes())?;
    Ok(())
}

fn decode(encoded: &str) -> String {
    let mut out = Vec::new();
    let is_changed = gwaf::Transform::UrlDecode.apply(encoded.as_bytes(), &mut out);
    if !is_changed {
        return encoded.to_owned();
    }
    String::from_utf8_lossy(&out).into_owned()
}
