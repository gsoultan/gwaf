// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Runs a phase of a ruleset over the values of a request.

use crate::exception::{Exception, Subject};
use std::cell::RefCell;

use crate::fuel::{Exhausted, FuelMeter, cost};
use crate::prefilter::{Scratch, Transformed};
use crate::readings::{Reading, Readings};
use crate::rule::{EvalContext, Outcome};
use crate::ruleset::{Group, Ruleset};
use crate::types::{Phase, Severity, Span, TargetKind};
use crate::values::{Values, View};

/// One match.
#[derive(Debug, Clone)]
pub(crate) struct Hit {
    /// The rule's place in the ruleset.
    pub(crate) rule: u32,
    pub(crate) outcome: Outcome,
    pub(crate) kind: TargetKind,
    /// The key, in the transaction's buffer.
    pub(crate) key: Span,
    /// Where in the transformed value it matched.
    pub(crate) span: Span,
    /// Whether the value was transformed, so that the span does not apply to
    /// what was sent.
    pub(crate) transformed: bool,
    pub(crate) reading: Reading,
    /// What matched, in [`Findings::bytes`].
    pub(crate) matched: Span,
}

/// How many matches one phase keeps. A rule that only scores can match every
/// value there is, and past this many the reader learns nothing new.
const MAX_HITS: usize = 256;

/// How much of a match is kept for showing.
const MAX_MATCHED: usize = 4 << 10;

/// What does not change while a phase is evaluated.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Scope<'a> {
    pub(crate) origins: &'a [String],
    pub(crate) exceptions: &'a [Exception],
    /// The request path, by which exceptions are limited.
    pub(crate) path: &'a [u8],
}

/// What a phase found.
#[derive(Debug, Default)]
pub(crate) struct Findings {
    pub(crate) hits: Vec<Hit>,
    pub(crate) bytes: Vec<u8>,
    worst: Severity,
    pub(crate) score: i32,
    /// Set when the last hit ended evaluation.
    pub(crate) terminal: bool,
    /// How many operators ran.
    pub(crate) evaluated: u64,
}

impl Findings {
    pub(crate) fn clear(&mut self) {
        self.hits.clear();
        self.bytes.clear();
        self.worst = Severity::default();
        self.score = 0;
        self.terminal = false;
        self.evaluated = 0;
    }

    /// The bytes held for reuse.
    pub(crate) fn retained(&self) -> usize {
        self.hits.capacity() * size_of::<Hit>() + self.bytes.capacity()
    }

    /// Keeps a match. With no room left, one that ends evaluation or is worse
    /// than all before it takes the last place, so that the rule a refusal names
    /// is always among them.
    fn push(&mut self, severity: Severity, hit: Hit, matched: &[u8]) {
        if self.hits.len() >= MAX_HITS {
            if !hit.outcome.is_terminal() && severity <= self.worst {
                return;
            }
            self.hits.pop();
        }
        self.worst = self.worst.max(severity);
        let shown = matched.get(..MAX_MATCHED).unwrap_or(matched);
        let span = Span::new(self.bytes.len(), shown.len());
        self.bytes.extend_from_slice(shown);
        self.hits.push(Hit {
            matched: span,
            ..hit
        });
    }
}

/// Memory an evaluation reuses. One transaction uses it at a time.
#[derive(Debug, Default)]
pub(crate) struct Evaluator {
    readings: Readings,
    scratch: Scratch,
    /// What operators rewrite values in.
    rewritten: RefCell<Vec<u8>>,
}

/// Why a group's visit ended evaluation early.
pub(crate) enum Stop {
    Exhausted,
    Terminal,
}

impl From<Exhausted> for Stop {
    fn from(Exhausted: Exhausted) -> Self {
        Self::Exhausted
    }
}

impl Evaluator {
    /// Evaluates one phase. An error means only part of the ruleset was applied,
    /// and the caller must treat the request by its fail mode.
    pub(crate) fn eval(
        &mut self,
        rules: &Ruleset,
        phase: Phase,
        values: Values<'_>,
        scope: &Scope<'_>,
        meter: &mut FuelMeter,
        out: &mut Findings,
    ) -> Result<(), Exhausted> {
        for v in values.iter() {
            if v.inert {
                continue;
            }
            match self.eval_value(rules, phase, v, values, scope, meter, out) {
                Ok(()) => {}
                Err(Stop::Terminal) => return Ok(()),
                Err(Stop::Exhausted) => return Err(Exhausted),
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_value(
        &mut self,
        rules: &Ruleset,
        phase: Phase,
        v: View<'_>,
        values: Values<'_>,
        scope: &Scope<'_>,
        meter: &mut FuelMeter,
        out: &mut Findings,
    ) -> Result<(), Stop> {
        let Some(plan) = rules.phase(phase).filter(|p| !p.groups.is_empty()) else {
            return Ok(());
        };
        self.readings.build(v.data);
        meter.spend(v.data.len() as u64 * cost::PER_BYTE_SCANNED)?;

        let ctx = EvalContext {
            target: v.kind,
            key: v.key,
            origins: scope.origins,
            values,
            scratch: Some(&self.rewritten),
        };
        let visit = Visit {
            rules,
            scope,
            ctx,
            key: v.key_span,
        };
        for (reading, bytes) in self.readings.iter(v.data) {
            let wants = |g: usize| plan.groups.get(g).is_some_and(|g| g.reads(v.kind));
            plan.prefilter.run(
                bytes,
                meter,
                &mut self.scratch,
                wants,
                |g, t, found, meter| {
                    let Some(group) = plan.groups.get(g) else {
                        return Ok(());
                    };
                    let mut one = |place| visit.rule(group, place, t, reading, meter, out);
                    // A rule without literals sees the value as sent. Running it on
                    // every reading would multiply a cost nothing bounds.
                    if reading == Reading::VERBATIM {
                        group.unconditional.iter().copied().try_for_each(&mut one)?;
                    }
                    found.iter().try_for_each(one)
                },
            )?;
        }
        Ok(())
    }

    /// The bytes held for reuse.
    pub(crate) fn retained(&self) -> usize {
        self.readings.retained() + self.scratch.retained() + self.rewritten.borrow().capacity()
    }
}

/// One value on its way through a phase.
struct Visit<'a> {
    rules: &'a Ruleset,
    scope: &'a Scope<'a>,
    ctx: EvalContext<'a>,
    key: Span,
}

impl Visit<'_> {
    fn rule(
        &self,
        group: &Group,
        place: u32,
        value: Transformed<'_>,
        reading: Reading,
        meter: &mut FuelMeter,
        out: &mut Findings,
    ) -> Result<(), Stop> {
        let ctx = &self.ctx;
        let Some(&index) = group.rules.get(place as usize) else {
            return Ok(());
        };
        let Some(rule) = self.rules.rule(index) else {
            return Ok(());
        };
        if !rule.targets.iter().any(|t| t.matches(ctx.target, ctx.key)) {
            return Ok(());
        }
        meter.spend(cost::RULE_DISPATCH)?;
        meter.spend(rule.op.cost())?;
        out.evaluated += 1;
        let Some(span) = rule.op.eval(ctx, value.data) else {
            return Ok(());
        };
        // Before the rule acts: an excepted match must neither score nor keep
        // the values after it from being read.
        let subject = Subject {
            rule: rule.id,
            derived_from: rule.derived_from,
            path: self.scope.path,
            target: ctx.target,
            key: ctx.key,
        };
        if self.scope.exceptions.iter().any(|x| x.covers(&subject)) {
            return Ok(());
        }

        for action in rule.effective_actions() {
            let outcome = action.run(ctx, span);
            let hit = Hit {
                rule: index,
                outcome,
                kind: ctx.target,
                key: self.key,
                span,
                transformed: value.changed,
                reading,
                matched: Span::default(),
            };
            out.push(rule.severity, hit, matched(value.data, span));
            if let Outcome::Score(points) = outcome {
                out.score = out.score.saturating_add(points_of(points, rule.severity));
            }
            if outcome.is_terminal() {
                out.terminal = true;
                return Err(Stop::Terminal);
            }
        }
        Ok(())
    }
}

/// What a match adds to the score.
pub(crate) const fn points_of(points: Option<i32>, severity: Severity) -> i32 {
    match points {
        None | Some(0) => severity.score(),
        Some(n) => n,
    }
}

/// The bytes a match points at. A custom operator may point past the end.
fn matched(data: &[u8], span: Span) -> &[u8] {
    data.get(span.off as usize..span.end().min(data.len()))
        .unwrap_or_default()
}
