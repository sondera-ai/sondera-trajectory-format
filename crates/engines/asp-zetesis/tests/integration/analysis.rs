//! `analyze`: the solver's safety, stratification and dependency graph, and
//! the written statements the checker reads.

use sondera_policy_logic::analysis::{
    Argument, Edge, EdgeKind, LiteralSign, ProgramAnalysis, Signature, StatementKind,
};
use sondera_policy_logic::{
    AdmissionKind, LogicBackend, LogicProgram, SolveBudget, SolveContext, Solved, Stop,
};
use sondera_policy_logic_zetesis::Zetesis;
use std::time::Duration;

fn analyze(source: &str) -> ProgramAnalysis {
    match Zetesis
        .analyze(
            &LogicProgram::new("analyzed", source),
            &SolveContext::default(),
        )
        .unwrap()
    {
        Solved::Found(analysis) => analysis,
        other => panic!("expected analysis, got {other:?}"),
    }
}

fn sig(name: &str, arity: u32) -> Signature {
    Signature::new(name, arity)
}

fn has_edge(analysis: &ProgramAnalysis, from: &str, kind: EdgeKind, to: &str) -> bool {
    analysis.edges.iter().any(
        |Edge {
             from: f,
             kind: k,
             to: t,
         }| { f.name == from && *k == kind && t.name == to },
    )
}

const MODULE: &str = r#"invoke(e1, "pay", "refund"). arg(e1, "amount", 900).
counted(E, big_refund) :- invoke(E, _, "refund"), arg(E, "amount", A), A > 500.
defer(E, "refund-limit", count(N)) :-
    counted(E, big_refund), N = #count { F : counted(F, big_refund) }, N >= 1.
lift(E, "refund-limit", payment) :- counted(E, _), not -blocked(E).
"#;

#[test]
fn a_stratified_module_is_analyzed_exactly() {
    let analysis = analyze(MODULE);
    assert!(analysis.exact);
    assert_eq!(analysis.refusal, None);
    assert!(analysis.finite && analysis.stratified);
    assert!(!analysis.uses_choice && !analysis.uses_disjunction);
    assert!(analysis.predicates.contains(&sig("invoke", 3)));
    assert!(analysis.predicates.contains(&Signature {
        name: "blocked".to_owned(),
        arity: 1,
        negated: true,
    }));
}

#[test]
fn statements_describe_heads_bodies_and_locations() {
    let analysis = analyze(MODULE);
    let kinds: Vec<_> = analysis.statements.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        [
            StatementKind::Fact,
            StatementKind::Fact,
            StatementKind::Rule,
            StatementKind::Rule,
            StatementKind::Rule,
        ]
    );
    let counted = &analysis.statements[2];
    assert_eq!(counted.location.map(|l| l.line), Some(2));
    assert_eq!(counted.heads[0].predicate, sig("counted", 2));
    assert_eq!(
        counted.heads[0].arguments,
        [
            Argument::Variable("E".to_owned()),
            Argument::Constant("big_refund".to_owned())
        ]
    );
    let invoke = &counted.body[0];
    assert_eq!(invoke.atom.predicate, sig("invoke", 3));
    assert_eq!(invoke.sign, LiteralSign::Positive);
    assert_eq!(invoke.atom.arguments[1], Argument::Anonymous);
    assert!(invoke.atom.strings.contains("refund"));
    assert_eq!(invoke.atom.variables(), ["E"].into());

    let defer = &analysis.statements[3];
    assert_eq!(defer.location.map(|l| l.line), Some(3));
    assert_eq!(
        defer.heads[0].arguments[1],
        Argument::String("refund-limit".to_owned())
    );
    assert!(matches!(
        &defer.heads[0].arguments[2],
        Argument::Compound { functor: Some(f), variables } if f == "count" && variables.contains("N")
    ));
    let aggregated: Vec<_> = defer
        .body
        .iter()
        .filter(|l| l.sign == LiteralSign::Aggregate { negated: false })
        .map(|l| l.atom.variables())
        .collect();
    assert_eq!(aggregated, [["F"].into()]);

    let lift = &analysis.statements[4];
    let blocked = lift
        .body
        .iter()
        .find(|l| l.atom.predicate.name == "blocked")
        .unwrap();
    assert_eq!(blocked.sign, LiteralSign::Negated);
    assert!(blocked.atom.predicate.negated);
}

#[test]
fn edges_run_from_head_to_body_tagged_by_how_the_body_reads() {
    let analysis = analyze(
        "q(1). r(1). s(1, 2).
         p(X) :- q(X), not r(X), #count { Y : s(X, Y) } > 0.
         t(X) :- q(X), not #count { Y : s(X, Y) } > 1.",
    );
    assert!(has_edge(&analysis, "p", EdgeKind::Positive, "q"));
    assert!(has_edge(&analysis, "p", EdgeKind::Negative, "r"));
    assert!(has_edge(&analysis, "p", EdgeKind::Aggregate, "s"));
    assert!(!has_edge(&analysis, "p", EdgeKind::Negative, "s"));
    assert!(has_edge(&analysis, "t", EdgeKind::Aggregate, "s"));
    assert!(has_edge(&analysis, "t", EdgeKind::Negative, "s"));
    assert!(!has_edge(&analysis, "q", EdgeKind::Positive, "p"));
    assert_eq!(
        analysis
            .edges_from(&sig("p", 1))
            .map(|e| (e.kind, e.to.name.as_str()))
            .collect::<Vec<_>>(),
        [
            (EdgeKind::Positive, "q"),
            (EdgeKind::Negative, "r"),
            (EdgeKind::Aggregate, "s"),
        ]
    );
    let t = &analysis.statements[4];
    assert!(
        t.body
            .iter()
            .any(|l| l.sign == LiteralSign::Aggregate { negated: true })
    );
}

#[test]
fn recursion_through_negation_is_not_stratified() {
    let analysis = analyze("a :- not b. b :- not a.");
    assert!(analysis.safe);
    assert!(!analysis.stratified);
    let cycle: Vec<_> = analysis
        .unstratified_cycle
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(cycle, ["a", "b"]);
}

#[test]
fn recursion_through_an_aggregate_is_not_stratified() {
    let analysis = analyze("n(1). p(X) :- n(X), #count { Y : p(Y) } >= 0.");
    assert!(!analysis.stratified);
}

#[test]
fn an_unsafe_program_is_analyzed_from_its_parse_and_names_the_variable() {
    let analysis = analyze("q(1).\np(X) :- not q(X).\n");
    assert!(!analysis.exact);
    assert_eq!(
        analysis.refusal.as_ref().map(|r| r.kind),
        Some(AdmissionKind::Unsafe)
    );
    assert!(!analysis.safe);
    assert_eq!(analysis.unsafe_statements.len(), 1);
    let unsafe_statement = &analysis.unsafe_statements[0];
    assert_eq!(unsafe_statement.statement, Some(1));
    assert_eq!(unsafe_statement.unbound, ["X"]);
    assert_eq!(unsafe_statement.location.map(|l| l.line), Some(2));
}

#[test]
fn an_aggregate_assignment_is_admitted_though_themelios_finds_it_unbound() {
    let analysis = analyze("q(1).\np(N) :- q(_), N = #count { F : q(F) }.");
    assert_eq!(analysis.refusal, None);
    assert!(analysis.exact);
    assert!(!analysis.safe);
    assert_eq!(analysis.unsafe_statements[0].statement, Some(1));
    assert_eq!(analysis.unsafe_statements[0].unbound, ["N"]);
}

#[test]
fn a_choice_over_atoms_is_analyzed_exactly() {
    let analysis = analyze("event(e1). { flagged(E) } :- event(E). deny(E) :- flagged(E).");
    assert!(analysis.exact);
    assert!(analysis.uses_choice);
    let choice = &analysis.statements[1];
    assert_eq!(choice.kind, StatementKind::Choice);
    assert_eq!(choice.heads[0].predicate, sig("flagged", 1));
    assert_eq!(choice.body[0].atom.predicate, sig("event", 1));
}

#[test]
fn a_choice_element_that_is_not_an_atom_leaves_only_a_projection() {
    let analysis = analyze("n(1). { p(X) : n(X) ; #true }. q :- p(1).");
    assert!(!analysis.exact);
    assert_eq!(analysis.refusal, None);
    assert!(analysis.uses_choice);
}

#[test]
fn constraints_and_directives_are_typed_statements() {
    let analysis = analyze("p. :- p, not q. #show p/0. #defined q/0.");
    let kinds: Vec<_> = analysis.statements.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        [
            StatementKind::Fact,
            StatementKind::Constraint,
            StatementKind::Show,
            StatementKind::Defined,
        ]
    );
}

#[test]
fn a_program_that_does_not_parse_is_refused() {
    let solved = Zetesis
        .analyze(
            &LogicProgram::new("broken", "p :- q("),
            &SolveContext::default(),
        )
        .unwrap();
    assert!(
        matches!(&solved, Solved::Refused(d) if d.kind == AdmissionKind::Syntax),
        "{solved:?}"
    );
}

#[test]
fn an_analysis_out_of_time_is_stopped() {
    let solved = Zetesis
        .analyze(
            &LogicProgram::new("late", MODULE),
            &SolveContext::new(SolveBudget {
                deadline: Duration::ZERO,
                ..SolveBudget::default()
            }),
        )
        .unwrap();
    assert_eq!(solved, Solved::Stopped(Stop::Deadline));
}
