//! The zetesis backend on its own: answers, failures and optimization.
//! The library, checker, engine and record each have their own module.

mod admission;
mod analysis;
mod bundle;
mod checker;
mod cli;
mod clingo_parity;
mod cost;
mod demo;
mod engine_e2e;
mod library;
mod replay;
mod select;
mod sets;
// The benchmark's trajectories and policy set, so the guard in `cost` pins
// what the benchmark measures.
#[path = "../../benches/asp_engine/shape.rs"]
mod shape;

use sondera_policy_logic::{
    FactSet, LogicBackend, LogicProgram, Optimum, Reasoning, SolveBudget, SolveContext, Solved,
    Stop,
};
use sondera_policy_logic_zetesis::Zetesis;
use std::collections::BTreeSet;
use std::time::Duration;

fn budget() -> SolveBudget {
    SolveBudget {
        deadline: Duration::from_secs(30),
        workers: 2,
        memory_bytes: SolveBudget::DEFAULT_MEMORY_BYTES,
    }
}

fn cx() -> SolveContext {
    SolveContext::new(budget())
}

#[test]
fn an_inconsistent_program_has_no_answer() {
    let program = LogicProgram::new("inconsistent", "p. :- p. q :- p.");
    let answer = Zetesis
        .consequences(&program, &FactSet::default(), Reasoning::Brave, &cx())
        .unwrap();
    assert_eq!(answer, Solved::Inconsistent);
}

#[test]
fn an_expired_deadline_is_stopped() {
    let program = LogicProgram::new(
        "choices",
        "n(1..12). { pick(X) } :- n(X). q :- pick(1), pick(12).",
    );
    let zero_cx = SolveContext::new(SolveBudget {
        deadline: Duration::ZERO,
        workers: 1,
        memory_bytes: SolveBudget::DEFAULT_MEMORY_BYTES,
    });
    let answer = Zetesis
        .consequences(&program, &FactSet::default(), Reasoning::Cautious, &zero_cx)
        .unwrap();
    assert_eq!(answer, Solved::Stopped(Stop::Deadline));
}

#[test]
fn optimization_returns_the_cheapest_answer_sets() {
    let program = LogicProgram::new(
        "cheapest",
        "item(a,3). item(b,1). item(c,1). 1 { take(X) : item(X,_) } 1. \
         :~ take(X), item(X,C). [C@1,X] #show take/1.",
    );
    let answer = Zetesis
        .optimize(&program, &FactSet::default(), &cx())
        .unwrap();
    let Solved::Found(Optimum::Proved {
        models: best,
        total_ties,
    }) = answer
    else {
        panic!("{answer:?}");
    };
    assert_eq!(total_ties, Some(2));
    let atoms: Vec<_> = best.iter().map(|m| m.atoms.clone()).collect();
    assert_eq!(
        atoms,
        [
            BTreeSet::from(["take(b)".to_owned()]),
            BTreeSet::from(["take(c)".to_owned()]),
        ]
    );
}

/// The deadline starts when the query is asked, so one that has passed by
/// the time admission returns leaves even a trivial program stopped.
#[test]
fn a_deadline_spent_by_the_end_of_admission_is_stopped() {
    let program = LogicProgram::new("trivial", "a.");
    let zero_cx = SolveContext::new(SolveBudget {
        deadline: Duration::ZERO,
        ..SolveBudget::default()
    });
    assert_eq!(
        Zetesis
            .consequences(&program, &FactSet::default(), Reasoning::Brave, &zero_cx)
            .unwrap(),
        Solved::Stopped(Stop::Deadline)
    );
    assert_eq!(
        Zetesis
            .consequences(&program, &FactSet::default(), Reasoning::Cautious, &zero_cx)
            .unwrap(),
        Solved::Stopped(Stop::Deadline)
    );
    assert_eq!(
        Zetesis
            .models(&program, &FactSet::default(), None, &zero_cx)
            .unwrap(),
        Solved::Stopped(Stop::Deadline)
    );
    assert_eq!(
        Zetesis
            .optimize(&program, &FactSet::default(), &zero_cx)
            .unwrap(),
        Solved::Stopped(Stop::Deadline)
    );
}
