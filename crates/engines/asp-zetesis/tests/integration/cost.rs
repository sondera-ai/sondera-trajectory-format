//! What a solve may cost, in solver queries: the path each kind of record
//! takes and a ceiling on the queries it makes. Time is measured by the
//! `asp_engine` benchmark over the same records.

use crate::shape::{Shape, full_set};
use sondera_policy_logic::SolveBudget;
use sondera_policy_logic::engine::{
    ChoiceSolve, SteppingMode, TrajectoryEvaluation, evaluate_record, evaluate_record_by,
};
use sondera_policy_logic_zetesis::Zetesis;
use std::time::Duration;

/// The most queries one refined solve of these records may make: the two
/// starting readings, the brave refutation, and one query for each cautious
/// candidate when they are asked one by one, with room to spare. A solve
/// that needs more has stopped converging.
const REFINED_QUERY_CEILING: usize = 96;

fn budget() -> SolveBudget {
    SolveBudget {
        deadline: Duration::from_secs(60),
        workers: 1,
        memory_bytes: SolveBudget::DEFAULT_MEMORY_BYTES,
    }
}

fn round(events: usize, uncertain: usize) -> Shape {
    Shape {
        events,
        uncertain,
        approvals: true,
        ..Shape::default()
    }
}

fn evaluate(shape: Shape, mode: SteppingMode) -> TrajectoryEvaluation {
    evaluate_record(&Zetesis, &full_set(), &shape.record(), mode, &budget()).expect("evaluation")
}

fn undecided(evaluation: &TrajectoryEvaluation) -> usize {
    evaluation.solver_budget_exceeded + evaluation.solver_refusals + evaluation.solver_inconsistent
}

#[test]
fn a_record_without_uncertain_facts_is_one_query() {
    let evaluation = evaluate(round(16, 0), SteppingMode::WholeTrajectory);
    assert_eq!(undecided(&evaluation), 0);
    assert_eq!(evaluation.paths.single.solves, 1);
    assert_eq!(evaluation.paths.single.queries, 1);
    assert_eq!(evaluation.paths.choice.solves, 0);
}

#[test]
fn a_few_uncertain_facts_are_enumerated_in_two_queries() {
    // Four independent uncertain facts are sixteen readings, the most
    // the engine enumerates.
    let evaluation = evaluate(round(16, 4), SteppingMode::WholeTrajectory);
    assert_eq!(undecided(&evaluation), 0);
    assert_eq!(evaluation.paths.choice.solves, 1);
    assert_eq!(evaluation.paths.choice.refined, 0);
    assert_eq!(evaluation.paths.choice.queries, 2);
}

#[test]
fn many_uncertain_facts_are_refined_within_the_query_ceiling() {
    for uncertain in [5, 40] {
        let evaluation = evaluate(round(16, uncertain), SteppingMode::WholeTrajectory);
        assert_eq!(undecided(&evaluation), 0, "{uncertain} uncertain facts");
        assert_eq!(evaluation.paths.choice.solves, 1);
        assert_eq!(evaluation.paths.choice.refined, 1);
        assert!(
            evaluation.paths.choice.queries <= REFINED_QUERY_CEILING,
            "{uncertain} uncertain facts took {} queries",
            evaluation.paths.choice.queries
        );
    }
}

#[test]
fn accumulating_uncertain_seeds_keep_every_chunk_decided() {
    // One uncertain fact per round: no chunk states more than four, so the
    // first is enumerated, and the uncertain checkpoint atoms carried
    // forward put every later one past the enumeration limit.
    let shape = round(96, 24);
    let evaluation = evaluate(shape, SteppingMode::Chunked { events: 16 });
    assert_eq!(undecided(&evaluation), 0);
    assert_eq!(evaluation.chunk_fallbacks, 0);
    assert_eq!(evaluation.paths.choice.solves, 6);
    assert!(evaluation.paths.choice.refined > 0);
    assert!(
        evaluation.paths.choice.queries <= 6 * REFINED_QUERY_CEILING,
        "{} queries",
        evaluation.paths.choice.queries
    );
    // The same record refined throughout decides the same events.
    let refined = evaluate_record_by(
        &Zetesis,
        &full_set(),
        &shape.record(),
        SteppingMode::Chunked { events: 16 },
        &budget(),
        ChoiceSolve::Refine,
    )
    .expect("evaluation");
    let decisions = |e: &TrajectoryEvaluation| {
        e.verdicts
            .iter()
            .map(|v| (v.symbol.clone(), v.decision))
            .collect::<Vec<_>>()
    };
    assert_eq!(decisions(&refined), decisions(&evaluation));
}
