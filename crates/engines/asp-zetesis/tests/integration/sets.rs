//! Brave and cautious sets: the union and intersection of the answer sets,
//! decided over the whole family or not at all.

use sondera_policy_logic::{
    AnswerSet, Consequences, FactSet, LogicBackend, LogicProgram, Reasoning, SolveBudget,
    SolveContext, Solved, Stop,
};
use sondera_policy_logic_zetesis::Zetesis;
use std::collections::BTreeSet;
use std::time::Duration;

const CHOICES: &str = "\
    event(e1). event(e2).
    { flagged(E) } :- event(E).
    deny(E) :- flagged(E), event(E).
    seen(E) :- event(E).
    quiet :- not flagged(e1).
";

fn ask_consequences(
    source: &str,
    reasoning: Reasoning,
    budget: &SolveBudget,
) -> Solved<Consequences> {
    Zetesis
        .consequences(
            &LogicProgram::new("sets", source),
            &FactSet::default(),
            reasoning,
            &SolveContext::new(budget.clone()),
        )
        .unwrap()
}

fn models(source: &str) -> Vec<AnswerSet> {
    match Zetesis
        .models(
            &LogicProgram::new("sets", source),
            &FactSet::default(),
            None,
            &SolveContext::default(),
        )
        .unwrap()
    {
        Solved::Found(models) => models,
        other => panic!("{other:?}"),
    }
}

fn set(source: &str, reasoning: Reasoning) -> BTreeSet<String> {
    match ask_consequences(source, reasoning, &SolveBudget::default()) {
        Solved::Found(consequences) => consequences.atoms,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_brave_set_is_the_union_of_the_answer_sets() {
    let union: BTreeSet<String> = models(CHOICES).into_iter().flatten().collect();
    assert_eq!(set(CHOICES, Reasoning::Brave), union);
    assert!(union.contains("deny(e2)"));
}

#[test]
fn the_cautious_set_is_the_intersection_of_the_answer_sets() {
    let models = models(CHOICES);
    assert_eq!(models.len(), 4);
    let intersection: BTreeSet<String> = models[0]
        .iter()
        .filter(|atom| models.iter().all(|m| m.contains(*atom)))
        .cloned()
        .collect();
    assert_eq!(set(CHOICES, Reasoning::Cautious), intersection);
    assert!(intersection.contains("seen(e1)"));
    assert!(!intersection.contains("deny(e1)"));
}

#[test]
fn sets_report_only_shown_atoms() {
    let shown = format!("{CHOICES}\n#show deny/1.");
    assert_eq!(
        set(&shown, Reasoning::Brave),
        BTreeSet::from(["deny(e1)".to_owned(), "deny(e2)".to_owned()])
    );
    assert_eq!(set(&shown, Reasoning::Cautious), BTreeSet::new());
}

#[test]
fn a_set_over_one_answer_set_is_exhausted() {
    let answer = ask_consequences(
        "p(1). q(X) :- p(X).",
        Reasoning::Brave,
        &SolveBudget::default(),
    );
    assert_eq!(
        answer,
        Solved::Found(Consequences {
            atoms: BTreeSet::from(["p(1)".to_owned(), "q(1)".to_owned()]),
            exhausted: true,
        })
    );
}

#[test]
fn a_search_stopped_by_its_deadline_is_stopped_not_a_partial_set() {
    // 2^40 answer sets: no deadline below lets the fold finish.
    let program = "n(1..40). { pick(X) } :- n(X).";
    let budget = SolveBudget {
        deadline: Duration::from_millis(20),
        workers: 1,
        memory_bytes: SolveBudget::DEFAULT_MEMORY_BYTES,
    };
    for reasoning in [Reasoning::Brave, Reasoning::Cautious] {
        assert_eq!(
            ask_consequences(program, reasoning, &budget),
            Solved::Stopped(Stop::Deadline),
            "{reasoning:?}"
        );
    }
}

#[test]
fn an_inconsistent_program_has_no_set() {
    for reasoning in [Reasoning::Brave, Reasoning::Cautious] {
        assert_eq!(
            ask_consequences("p. :- p. q :- p.", reasoning, &SolveBudget::default()),
            Solved::Inconsistent,
            "{reasoning:?}"
        );
    }
}
