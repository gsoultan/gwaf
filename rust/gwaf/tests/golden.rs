// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Holds the port to the Go engine's recorded answers.
//!
//! `make rust-golden` writes the file, from today's Go code. A missing file fails
//! this test: skipping would report a comparison that did not happen.
//! The format is described in `internal/golden/golden.go`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{Phase, fnv1a, golden_lines, number, parse_phases, unhex};
use gwaf::testing::{Scratch, readings};
use gwaf::{Exhausted, FuelMeter, Transform};

/// What the Go engine said about one value.
#[derive(Default)]
struct Recorded {
    line: usize,
    limit: u64,
    value: Vec<u8>,
    transforms: Vec<String>,
    readings: Vec<String>,
    groups: Vec<String>,
}

#[test]
fn matches_the_go_engine() {
    let text = golden_lines();
    let mut lines = text.lines().enumerate().peekable();
    let phases = parse_phases(&mut lines);
    assert_eq!(phases.len(), 4, "phases with rules");

    let mut port = Port::new(&phases);
    let mut current: Option<Recorded> = None;
    let (mut values, mut exhausted) = (0usize, 0usize);
    for (n, line) in lines {
        let (kind, rest) = line.split_once(' ').unwrap();
        if matches!(kind, "value" | "set")
            && let Some(r) = current.take()
        {
            port.check(&r);
        }
        match kind {
            "set" => {}
            "value" => {
                values += 1;
                let (limit, hex) = rest.split_once(' ').unwrap();
                current = Some(Recorded {
                    line: n + 1,
                    limit: limit.parse().unwrap(),
                    value: unhex(hex),
                    ..Recorded::default()
                });
            }
            "t" => current.as_mut().unwrap().transforms.push(line.into()),
            "r" => current.as_mut().unwrap().readings.push(line.into()),
            "g" | "x" => {
                exhausted += usize::from(kind == "x");
                current.as_mut().unwrap().groups.push(line.into());
            }
            other => panic!("line {}: unknown record {other:?}", n + 1),
        }
    }
    port.check(&current.expect("no values recorded"));

    // Agreement over a handful of values would prove nothing.
    assert!(values > 50_000, "only {values} values recorded");
    assert!(exhausted > 1_000, "only {exhausted} values ran out of fuel");
    for (t, n) in Transform::ALL.iter().zip(port.changed) {
        assert!(n > 100, "{} changed only {n} values", t.name());
    }
    assert!(
        port.candidates > 10_000,
        "only {} candidates",
        port.candidates
    );
}

struct Port<'a> {
    phases: &'a [Phase],
    scratch: Scratch,
    buf: Vec<u8>,
    changed: [usize; Transform::ALL.len()],
    readings: [usize; 11],
    candidates: usize,
}

impl<'a> Port<'a> {
    fn new(phases: &'a [Phase]) -> Self {
        Self {
            phases,
            scratch: Scratch::default(),
            buf: Vec::new(),
            changed: [0; Transform::ALL.len()],
            readings: [0; 11],
            candidates: 0,
        }
    }

    fn check(&mut self, want: &Recorded) {
        let mut transforms = Vec::new();
        for (i, t) in Transform::ALL.iter().enumerate() {
            self.buf = Vec::new();
            let bound = t.max_output_len(want.value.len());
            if t.apply(&want.value, &mut self.buf) {
                self.changed[i] += 1;
                assert!(self.buf.len() <= bound, "{} passed its bound", t.name());
                transforms.push(format!("t {i} {} {:x}", self.buf.len(), fnv1a(&self.buf)));
            }
        }
        let show = || {
            format!(
                "line {}: {:?}",
                want.line,
                String::from_utf8_lossy(&want.value)
            )
        };
        assert_eq!(transforms, want.transforms, "{}", show());

        let got: Vec<String> = readings(&want.value)
            .into_iter()
            .map(|(kind, b)| {
                self.readings[kind.trailing_zeros() as usize] += 1;
                format!("r {kind} {} {:x}", b.len(), fnv1a(&b))
            })
            .collect();
        assert_eq!(got, want.readings, "{}", show());

        let mut groups = Vec::new();
        for phase in self.phases {
            // The recorder gives each phase its own budget.
            let mut meter = FuelMeter::new(want.limit);
            let mut next = phase.first_group;
            let done: Result<(), Exhausted> = phase.prefilter.run(
                &want.value,
                &mut meter,
                &mut self.scratch,
                |_| true,
                |i, out, candidates, meter| {
                    let ids: Vec<String> = candidates.iter().map(|r| r.to_string()).collect();
                    self.candidates += ids.len();
                    next = phase.first_group + i;
                    groups.push(format!(
                        "g {next} {} {} {:x} {} {}",
                        u8::from(out.changed),
                        out.data.len(),
                        fnv1a(out.data),
                        meter.spent(),
                        if ids.is_empty() {
                            "-".into()
                        } else {
                            ids.join(",")
                        },
                    ));
                    next += 1;
                    Ok(())
                },
            );
            if done.is_err() {
                groups.push(format!("x {next}"));
            }
        }
        assert_eq!(groups, want.groups, "{}", show());
    }
}

#[test]
fn transforms_are_numbered_as_the_recorder_numbers_them() {
    let text = golden_lines();
    let names: Vec<(usize, &str)> = text
        .lines()
        .filter_map(|l| l.strip_prefix("transform "))
        .map(|l| l.split_once(' ').unwrap())
        .map(|(i, name)| (number(i), name))
        .collect();
    let want: Vec<_> = Transform::ALL
        .iter()
        .map(|t| t.name())
        .enumerate()
        .collect();
    assert_eq!(names, want);
}
