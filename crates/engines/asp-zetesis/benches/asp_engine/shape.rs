//! Synthetic trajectories and the policy set the benchmark and its guard
//! test solve them with.
#![allow(
    dead_code,
    reason = "shared by the benchmark and its guard test; each uses a part"
)]

use sondera_policy_logic::Pred;
use sondera_policy_logic::engine::parse_facts;
use sondera_policy_logic::policy_set::CheckedPolicySet;
use sondera_policy_logic::programs::library;
use sondera_policy_logic::trajectory::RecordInstance;
use sondera_policy_logic::vocabulary::{CHOICES_LP, Certainty, RECORD, VOCABULARY_LP};
use std::collections::BTreeSet;

pub(crate) const FLUENTS_MODULE: &str = include_str!("programs/fluents.lp");
pub(crate) const COUNTS_MODULE: &str = include_str!("programs/counts.lp");
pub(crate) const SEQUENCES_MODULE: &str = include_str!("programs/sequences.lp");
pub(crate) const GRANTS_MODULE: &str = include_str!("programs/grants.lp");

/// One trajectory, four events to a round: untrusted content, a tool result
/// carrying credentials, a payment that sends data out, then a fetch. The
/// knobs replace or annotate events of that round.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Shape {
    pub(crate) events: usize,
    /// Scalar arguments stated on each payment, read by no rule.
    pub(crate) extra_args: usize,
    /// Independent `maybe/1` facts, spread over the tool results.
    pub(crate) uncertain: usize,
    /// Exclusive groups of three candidate calls, on the last tool results.
    pub(crate) exclusive: usize,
    /// Fetches replaced by a person's review of the latest untrusted
    /// content, which ends a fluent and resets the sequence.
    pub(crate) clears: usize,
    /// Every other fetch is replaced by an approval of the next payment.
    pub(crate) approvals: bool,
}

impl Shape {
    /// The record's facts, each stated with its event.
    pub(crate) fn facts(self) -> String {
        let n = self.events;
        let results: Vec<usize> = (1..=n).filter(|i| i % 4 == 1).collect();
        let payments: Vec<usize> = (1..=n).filter(|i| i % 4 == 2).collect();
        let mut also = vec![String::new(); n + 1];
        if !results.is_empty() {
            for j in 0..self.uncertain {
                let at = results[j % results.len()];
                also[at].push_str(&format!(" maybe(tag(e{at},info(k{j})))."));
            }
        }
        if !results.is_empty() && !payments.is_empty() {
            for j in 0..self.exclusive {
                let at = results[results.len() - 1 - (j % results.len())];
                also[at].push_str(&format!(" maybe_group(g(e{at},result_of,{j}))."));
                for candidate in 0..3 {
                    let call = payments[(j + candidate) % payments.len()];
                    also[at].push_str(&format!(
                        " maybe_one(g(e{at},result_of,{j}),link_candidate(e{at},result_of,e{call},matched(\"h{j}\")))."
                    ));
                }
            }
        }
        let mut out = String::new();
        let mut cleared = 0;
        for (i, extra) in also.iter().enumerate().skip(1) {
            let line = match i % 4 {
                0 => format!(
                    "event(e{i},t0,{i},observation,context_entry). context_entry(e{i},web)."
                ),
                1 => format!(
                    "event(e{i},t0,{i},observation,tool_result). tag(e{i},info(credentials))."
                ),
                2 => {
                    let mut line = format!(
                        "event(e{i},t0,{i},action,invoke). invoke(e{i},\"\",\"pay\"). digest(e{i},d{i}). tag(e{i},facet(egress)). tag(e{i},facet(mutate))."
                    );
                    if i % 12 == 2 {
                        line.push_str(&format!(" tag(e{i},facet(delegate))."));
                    }
                    for j in 0..self.extra_args {
                        line.push_str(&format!(" arg(e{i},\"a{j}\",{j})."));
                    }
                    line
                }
                _ if self.approvals && i % 8 == 7 => {
                    let next = i + 3;
                    format!(
                        "event(e{i},t0,{i},control,approval). approval(e{i},d{next},g3,bench_pay)."
                    )
                }
                _ if cleared < self.clears && i > 4 => {
                    cleared += 1;
                    let source = i - 3;
                    format!(
                        "event(e{i},t0,{i},control,review). review_clear(e{i},e{source},tainted)."
                    )
                }
                _ => format!(
                    "event(e{i},t0,{i},action,invoke). invoke(e{i},\"\",\"fetch\"). digest(e{i},d{i}). tag(e{i},operation(fetch)). tag(e{i},facet(context_in))."
                ),
            };
            out.push_str(&line);
            out.push_str(extra);
            out.push('\n');
        }
        out
    }

    pub(crate) fn record(self) -> RecordInstance {
        RecordInstance::from_facts(parse_facts(&self.facts()).expect("ground facts"))
            .expect("one record")
    }
}

/// A policy set of `libraries` and `modules` over the generated vocabulary
/// and choice file, composed as the engine's own tests compose theirs. It
/// is declared not monotone, so an uncertain fact always makes a choice
/// program.
pub(crate) fn policy_set(libraries: &[&str], modules: &[&str]) -> CheckedPolicySet {
    let mut program = [VOCABULARY_LP, CHOICES_LP].join("\n");
    for part in libraries.iter().chain(modules) {
        program.push('\n');
        program.push_str(part);
    }
    let reachable = RECORD
        .iter()
        .filter(|p| p.certainty() != Certainty::Certain)
        .map(|p| {
            Pred::new(
                p.name(),
                u32::try_from(p.arity()).expect("a record predicate's arity"),
            )
        })
        .collect();
    CheckedPolicySet::unchecked_for_tests(program, BTreeSet::new(), false, reachable)
}

/// Every library and every benchmark module.
pub(crate) fn full_set() -> CheckedPolicySet {
    policy_set(
        &[
            library::FLUENTS,
            library::COUNTS,
            library::SEQUENCES,
            library::GRANTS,
        ],
        &[
            FLUENTS_MODULE,
            COUNTS_MODULE,
            SEQUENCES_MODULE,
            GRANTS_MODULE,
        ],
    )
}
