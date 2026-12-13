//! Refusals come back typed and located in the program text.

use sondera_policy_logic::{
    AdmissionKind, FactSet, LogicBackend, LogicProgram, SolveContext, Solved,
};
use sondera_policy_logic_zetesis::Zetesis;

fn refusal(source: &str) -> (AdmissionKind, Option<(u32, u32)>) {
    let solved = Zetesis
        .models(
            &LogicProgram::new("refused", source),
            &FactSet::default(),
            None,
            &SolveContext::default(),
        )
        .unwrap();
    let Solved::Refused(diagnostic) = solved else {
        panic!("expected a refusal: {solved:?}");
    };
    (
        diagnostic.kind,
        diagnostic.location.map(|l| (l.line, l.column)),
    )
}

#[test]
fn a_parse_error_is_a_located_syntax_refusal() {
    let (kind, location) = refusal("a.\nb :- p(.\n");
    assert_eq!(kind, AdmissionKind::Syntax);
    assert_eq!(location.map(|(line, _)| line), Some(2));
}

#[test]
fn an_unbound_variable_is_an_unsafe_refusal_at_its_statement() {
    let (kind, location) = refusal("q(1).\np(X) :- not q(X).\n");
    assert_eq!(kind, AdmissionKind::Unsafe);
    assert_eq!(location.map(|(line, _)| line), Some(2));
}

#[test]
fn binding_through_arithmetic_is_an_unsafe_refusal() {
    let (kind, _) = refusal("q(2). p(X) :- q(X + 1).");
    assert_eq!(kind, AdmissionKind::Unsafe);
}

#[test]
fn a_construct_outside_the_language_is_unsupported() {
    let (kind, _) = refusal("#external e. p :- e.");
    assert_eq!(kind, AdmissionKind::Unsupported);
}
