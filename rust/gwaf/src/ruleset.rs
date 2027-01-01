// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Turns a set of rules into a plan that evaluates them.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use crate::prefilter::{Prefilter, PrefilterBuilder};
use crate::rule::{Operator, Rule};
use crate::types::{Namespace, Phase, RuleId, TargetKind};

/// A set of rules compiled for evaluation. It never changes, so any number of
/// threads and WAFs can share one.
#[derive(Debug)]
pub struct Ruleset {
    rules: Vec<Rule>,
    by_id: HashMap<RuleId, u32>,
    phases: [PhasePlan; Phase::ALL.len()],
    report: Report,
}

#[derive(Debug)]
pub(crate) struct PhasePlan {
    pub(crate) prefilter: Prefilter,
    pub(crate) groups: Vec<Group>,
    targets: u64,
    resolvers: HashSet<String>,
    mirrors_only: bool,
}

/// Rules of one phase that share a transform chain.
#[derive(Debug, Default)]
pub(crate) struct Group {
    /// Places in the ruleset, in ascending ID order.
    pub(crate) rules: Vec<u32>,
    /// The places in `rules` of those without literals.
    pub(crate) unconditional: Vec<u32>,
    targets: u64,
}

impl Group {
    pub(crate) const fn reads(&self, kind: TargetKind) -> bool {
        self.targets & kind.bit() != 0
    }
}

/// What compiling found out.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// How many rules there are.
    pub rules: usize,
    /// How many of them only run on values holding one of their literals.
    pub prefiltered: usize,
    /// The ones that run on every value they target.
    pub unconditional: Vec<UnconditionalRule>,
    /// How many distinct literals are searched for.
    pub literals: usize,
    /// How many distinct transform chains there are, counted per phase.
    pub chain_groups: usize,
    /// The bytes the compiled prefilters occupy.
    pub prefilter_bytes: usize,
}

/// A rule that costs every request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnconditionalRule {
    /// The rule.
    pub id: RuleId,
    /// When it runs.
    pub phase: Phase,
    /// Its operator.
    pub operator: String,
}

/// Why rules did not compile: everything wrong with them, not only the first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileError(pub Vec<RuleError>);

/// One thing wrong with a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    /// The rule.
    pub id: RuleId,
    /// What is wrong.
    pub kind: RuleErrorKind,
}

/// The ways a rule can be wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuleErrorKind {
    /// The ID is zero.
    ZeroId,
    /// Another rule has the ID.
    DuplicateId,
    /// The ID is in a range that is not the embedder's.
    ReservedId(Namespace),
    /// It reads nothing.
    NoTargets,
    /// It reads something that is not known until a later phase.
    TargetNotReady(TargetKind, Phase),
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rule {}: ", self.id)?;
        match &self.kind {
            RuleErrorKind::ZeroId => f.write_str("IDs must not be zero; yours start at 1000000"),
            RuleErrorKind::DuplicateId => f.write_str("another rule has this ID"),
            RuleErrorKind::ReservedId(n) => {
                write!(
                    f,
                    "the ID is in the {} range; use 1000000 or above",
                    n.name()
                )
            }
            RuleErrorKind::NoTargets => {
                f.write_str("it has no targets, so it reads nothing and can never match")
            }
            RuleErrorKind::TargetNotReady(t, p) => write!(
                f,
                "{t} has no value until the {} phase, but the rule runs in {}",
                t.phase().name(),
                p.name()
            ),
        }
    }
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, e) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str("\n")?;
            }
            e.fmt(f)?;
        }
        Ok(())
    }
}

impl std::error::Error for CompileError {}

impl Ruleset {
    /// Compiles `rules`.
    pub fn compile(rules: Vec<Rule>) -> Result<Self, CompileError> {
        Self::build(rules, false)
    }

    /// Compiles an embedder's rules, which may only use the embedder's IDs.
    pub fn compile_user_rules(rules: Vec<Rule>) -> Result<Self, CompileError> {
        Self::build(rules, true)
    }

    fn build(mut rules: Vec<Rule>, user_only: bool) -> Result<Self, CompileError> {
        validate(&rules, user_only)?;
        rules.sort_by_key(|r| (r.phase, r.id));
        let by_id: HashMap<RuleId, u32> = (0..).zip(&rules).map(|(i, r)| (r.id, i)).collect();

        let mut report = Report {
            rules: rules.len(),
            ..Report::default()
        };
        let mut literals = HashSet::new();
        let phases = Phase::ALL.map(|phase| {
            let plan = PhasePlan::build(phase, &rules, &by_id, &mut report, &mut literals);
            report.chain_groups += plan.groups.len();
            report.prefilter_bytes += plan.prefilter.memory();
            plan
        });
        report.literals = literals.len();
        Ok(Self {
            rules,
            by_id,
            phases,
            report,
        })
    }

    pub(crate) fn phase(&self, phase: Phase) -> Option<&PhasePlan> {
        self.phases.get(phase.index())
    }

    pub(crate) fn rule(&self, index: u32) -> Option<&Rule> {
        self.rules.get(index as usize)
    }

    /// The rules in evaluation order.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Finds a rule.
    #[must_use]
    pub fn get(&self, id: RuleId) -> Option<&Rule> {
        self.rule(*self.by_id.get(&id)?)
    }

    /// What compiling found out.
    #[must_use]
    pub const fn report(&self) -> &Report {
        &self.report
    }

    /// Whether any rule reads `kind`.
    #[must_use]
    pub fn reads(&self, kind: TargetKind) -> bool {
        self.phases.iter().any(|p| p.targets & kind.bit() != 0)
    }

    /// Whether a rule of `phase` reads the resolver called `name`.
    pub(crate) fn needs_resolver(&self, phase: Phase, name: &str) -> bool {
        self.phase(phase)
            .is_some_and(|p| p.resolvers.contains(name) || p.resolvers.contains(""))
    }

    /// Whether every rule of `phase` is a copy of one that ran earlier, so that
    /// values seen then need not be evaluated again.
    pub(crate) fn mirrors_only(&self, phase: Phase) -> bool {
        self.phase(phase).is_some_and(|p| p.mirrors_only)
    }
}

fn validate(rules: &[Rule], user_only: bool) -> Result<(), CompileError> {
    let mut errors = Vec::new();
    let mut seen = HashSet::new();
    for r in rules {
        let mut fail = |kind| errors.push(RuleError { id: r.id, kind });
        if r.id.0 == 0 {
            fail(RuleErrorKind::ZeroId);
            continue;
        }
        if !seen.insert(r.id) {
            fail(RuleErrorKind::DuplicateId);
            continue;
        }
        if user_only && r.id.namespace() != Namespace::User {
            fail(RuleErrorKind::ReservedId(r.id.namespace()));
        }
        if r.targets.is_empty() {
            fail(RuleErrorKind::NoTargets);
        }
        for t in &r.targets {
            if t.kind.phase() > r.phase {
                fail(RuleErrorKind::TargetNotReady(t.kind, r.phase));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(CompileError(errors))
    }
}

impl PhasePlan {
    fn build(
        phase: Phase,
        rules: &[Rule],
        by_id: &HashMap<RuleId, u32>,
        report: &mut Report,
        literals: &mut HashSet<Vec<u8>>,
    ) -> Self {
        let mut mine: Vec<(u32, &Rule)> =
            (0..).zip(rules).filter(|(_, r)| r.phase == phase).collect();
        let mirrors_only = !mine.is_empty() && mine.iter().all(|(_, r)| is_mirror(r, rules, by_id));

        // Neighbouring chains share work, so they are ordered by what they
        // start with. The sort is stable and keeps rules in ID order.
        mine.sort_by(|(_, a), (_, b)| names(a).cmp(names(b)));

        let mut builder = PrefilterBuilder::default();
        let mut groups = Vec::new();
        for same in mine.chunk_by(|(_, a), (_, b)| a.transforms == b.transforms) {
            let mut group = Group::default();
            let mut wanted = Vec::with_capacity(same.len());
            for (place, &(index, r)) in (0..).zip(same) {
                let lits: Vec<Vec<u8>> =
                    r.op.literals()
                        .into_iter()
                        .map(std::borrow::Cow::into_owned)
                        .collect();
                if lits.is_empty() {
                    group.unconditional.push(place);
                    report.unconditional.push(UnconditionalRule {
                        id: r.id,
                        phase,
                        operator: r.op.name().into_owned(),
                    });
                } else {
                    report.prefiltered += 1;
                }
                literals.extend(lits.iter().filter(|l| !l.is_empty()).cloned());
                wanted.push(lits);
                group.rules.push(index);
                group.targets |= r.targets.iter().fold(0, |bits, t| bits | t.kind.bit());
            }
            if let Some((_, r)) = same.first() {
                builder.group(&r.transforms, wanted);
            }
            groups.push(group);
        }
        let resolvers = mine
            .iter()
            .flat_map(|(_, r)| &r.targets)
            .filter(|t| t.kind == TargetKind::Resolved)
            .map(|t| t.name.split('.').next().unwrap_or_default().to_owned())
            .collect();
        Self {
            prefilter: builder.build(),
            targets: groups.iter().fold(0, |bits, g: &Group| bits | g.targets),
            groups,
            resolvers,
            mirrors_only,
        }
    }
}

fn names(r: &Rule) -> impl Iterator<Item = &str> {
    r.transforms.iter().map(|t| t.name())
}

/// Whether `r` is an earlier phase's rule again, test and normalisation both.
fn is_mirror(r: &Rule, rules: &[Rule], by_id: &HashMap<RuleId, u32>) -> bool {
    let origin = r
        .derived_from
        .and_then(|id| by_id.get(&id))
        .and_then(|&i| rules.get(i as usize));
    origin.is_some_and(|o| {
        o.phase < r.phase && same_operator(&o.op, &r.op) && o.transforms == r.transforms
    })
}

fn same_operator(a: &Arc<dyn Operator>, b: &Arc<dyn Operator>) -> bool {
    std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::op;
    use crate::types::Target;

    fn rule(id: u32) -> Rule {
        Rule::new(
            id,
            Phase::RequestHeaders,
            TargetKind::Args,
            op::contains("x"),
        )
    }

    #[test]
    fn every_problem_is_reported() {
        let mut late = rule(3);
        late.targets = vec![TargetKind::ResponseBody.into()];
        let mut empty = rule(4);
        empty.targets.clear();
        let err = Ruleset::compile(vec![rule(0), rule(2), rule(2), late, empty]).map(|_| ());
        let kinds = err.map_err(|e| {
            e.0.into_iter()
                .map(|e| (e.id.0, e.kind))
                .collect::<Vec<_>>()
        });
        assert_eq!(
            kinds,
            Err(vec![
                (0, RuleErrorKind::ZeroId),
                (2, RuleErrorKind::DuplicateId),
                (
                    3,
                    RuleErrorKind::TargetNotReady(TargetKind::ResponseBody, Phase::RequestHeaders)
                ),
                (4, RuleErrorKind::NoTargets),
            ])
        );
        assert!(Ruleset::compile_user_rules(vec![rule(7)]).is_err());
        assert!(Ruleset::compile_user_rules(vec![rule(1_000_000)]).is_ok());
    }

    #[test]
    fn a_rule_without_literals_is_reported() {
        let mut r = rule(1);
        r.op = Arc::new(op::func("slow", |_| false));
        let report = Ruleset::compile(vec![r, rule(2)]).map(|rs| rs.report().clone());
        let report = report.unwrap_or_default();
        assert_eq!(
            (report.rules, report.prefiltered, report.literals),
            (2, 1, 1)
        );
        assert_eq!(report.unconditional.first().map(|u| u.id.0), Some(1));
    }

    #[test]
    fn resolver_targets_match_their_first_segment() {
        let mut r = rule(1);
        r.targets = vec![Target::named(TargetKind::Resolved, "geo.country")];
        let rs = Ruleset::compile(vec![r]);
        assert!(rs.is_ok_and(|rs| {
            rs.needs_resolver(Phase::RequestHeaders, "geo")
                && !rs.needs_resolver(Phase::RequestHeaders, "ip")
                && !rs.needs_resolver(Phase::RequestBody, "geo")
        }));
    }
}
