// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Runs a phase of a ruleset over the values of a request.

use crate::fuel::{Exhausted, FuelMeter, cost};
use crate::prefilter::{Scratch, Transformed};
use crate::readings::{Reading, Readings};
use crate::rule::{EvalContext, Outcome};
use crate::ruleset::{Group, Ruleset};
use crate::types::{Phase, Span, TargetKind};
use crate::values::{Values, View};

/// One match.
#[derive(Debug, Clone)]
pub(crate) struct Hit {
    /// The rule's place in the ruleset.
    pub(crate) rule: u32,
    pub(crate) outcome: Outcome,
    pub(crate) kind: TargetKind,
    pub(crate) key: Box<[u8]>,
    /// Where in the transformed value it matched.
    pub(crate) span: Span,
    /// Whether the value was transformed, so that the span does not apply to
    /// what was sent.
    pub(crate) transformed: bool,
    pub(crate) reading: Reading,
    pub(crate) matched: Box<[u8]>,
}

/// What a phase found.
#[derive(Debug, Default)]
pub(crate) struct Findings {
    pub(crate) hits: Vec<Hit>,
    pub(crate) score: i32,
    /// Set when the last hit ended evaluation.
    pub(crate) terminal: bool,
    /// How many operators ran.
    pub(crate) evaluated: u64,
}

impl Findings {
    pub(crate) fn clear(&mut self) {
        self.hits.clear();
        self.score = 0;
        self.terminal = false;
        self.evaluated = 0;
    }
}

/// Memory an evaluation reuses. One transaction uses it at a time.
#[derive(Debug, Default)]
pub(crate) struct Evaluator {
    readings: Readings,
    scratch: Scratch,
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
        origins: &[String],
        meter: &mut FuelMeter,
        out: &mut Findings,
    ) -> Result<(), Exhausted> {
        for v in values.iter() {
            if v.inert {
                continue;
            }
            match self.eval_value(rules, phase, v, values, origins, meter, out) {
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
        origins: &[String],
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
            origins,
            values,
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
                    let mut one =
                        |place| eval_rule(rules, group, place, &ctx, t, reading, meter, out);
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
        self.readings.retained() + self.scratch.retained()
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_rule(
    rules: &Ruleset,
    group: &Group,
    place: u32,
    ctx: &EvalContext<'_>,
    value: Transformed<'_>,
    reading: Reading,
    meter: &mut FuelMeter,
    out: &mut Findings,
) -> Result<(), Stop> {
    let Some(&index) = group.rules.get(place as usize) else {
        return Ok(());
    };
    let Some(rule) = rules.rule(index) else {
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

    for action in rule.effective_actions() {
        let outcome = action.run(ctx, span);
        out.hits.push(Hit {
            rule: index,
            outcome,
            kind: ctx.target,
            key: ctx.key.into(),
            span,
            transformed: value.changed,
            reading,
            matched: matched(value.data, span).into(),
        });
        if let Outcome::Score(points) = outcome {
            out.score = out.score.saturating_add(match points {
                None | Some(0) => rule.severity.score(),
                Some(n) => n,
            });
        }
        if outcome.is_terminal() {
            out.terminal = true;
            return Err(Stop::Terminal);
        }
    }
    Ok(())
}

/// The bytes a match points at. A custom operator may point past the end.
fn matched(data: &[u8], span: Span) -> &[u8] {
    data.get(span.off as usize..span.end().min(data.len()))
        .unwrap_or_default()
}
