//! A bundle ([`sondera_policy_logic::bundle`]) solved again by the command
//! line: `zetesis solve set.lp <instance> --all --json` gives, for every
//! solve of the worked example whole and stepped, the brave and cautious
//! verdict atoms the engine read.

use super::cli::{self, predicate};
use super::engine_e2e::{
    EXAMPLE_MODULES, EXAMPLE_TRAJECTORY, EXPECTED_VERDICTS, budget, check_modules, expected,
    record_of, verdicts,
};
use sondera_policy_logic::SolveContext;
use sondera_policy_logic::bundle::{BundleIndex, BundleWriter, INDEX};
use sondera_policy_logic::engine::{
    SolvePath, SteppingMode, VERDICT_PREDICATES, evaluate_record_with_context, parse_facts,
    parse_term,
};
use sondera_policy_logic::fact::Term;
use sondera_policy_logic_zetesis::{ZETESIS_COMMIT, Zetesis};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

/// Evaluates the worked example by `mode` into a bundle in `dir`, checks
/// the verdicts are the example's, and returns the bundle's index.
fn write_bundle(dir: &Path, mode: SteppingMode) -> BundleIndex {
    let set = check_modules(&EXAMPLE_MODULES);
    let record = record_of(EXAMPLE_TRAJECTORY);
    let writer = Arc::new(BundleWriter::new(dir, ZETESIS_COMMIT));
    let cx = SolveContext::new(budget()).with_sink(writer.clone());
    let evaluation =
        evaluate_record_with_context(&Zetesis, &set, &record, mode, &cx).expect("evaluation");
    assert_eq!(verdicts(&evaluation), expected(EXPECTED_VERDICTS));
    writer.finish().expect("the bundle is written");
    serde_json::from_slice(&std::fs::read(dir.join(INDEX)).expect("the index")).expect("an index")
}

fn terms(atoms: &[String]) -> BTreeSet<Term> {
    atoms
        .iter()
        .map(|a| parse_term(a).unwrap_or_else(|| panic!("{a}")))
        .collect()
}

/// Solves every instance of the bundle in `dir` again with the command line
/// and asserts the engine's brave and cautious verdict atoms.
fn replay(dir: &Path, index: &BundleIndex) {
    for solve in &index.solves {
        assert_eq!(solve.failed, None, "{}", solve.instance);
        let run = cli::solve(
            &[&dir.join(&solve.program), &dir.join(&solve.instance)],
            &["--all"],
        );
        assert_eq!(run.outcome["completion"], "exhausted", "{}", solve.instance);
        let verdict = |t: &Term| VERDICT_PREDICATES.contains(&predicate(t));
        let brave: BTreeSet<Term> = run
            .answer_sets
            .iter()
            .flatten()
            .filter(|t| verdict(t))
            .cloned()
            .collect();
        let cautious: BTreeSet<Term> = brave
            .iter()
            .filter(|t| solve.cautious_predicates.iter().any(|p| p == predicate(t)))
            .filter(|t| run.answer_sets.iter().all(|set| set.contains(*t)))
            .cloned()
            .collect();
        assert_eq!(brave, terms(&solve.brave), "brave, {}", solve.instance);
        assert_eq!(
            cautious,
            terms(&solve.cautious),
            "cautious, {}",
            solve.instance
        );
    }
}

#[test]
fn the_command_line_reproduces_the_worked_example_bundle_whole() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let index = write_bundle(dir.path(), SteppingMode::WholeTrajectory);
    let [solve] = index.solves.as_slice() else {
        panic!("one whole solve, not {}", index.solves.len());
    };
    assert_eq!(solve.path, SolvePath::Choice);
    assert!(
        solve.cautious.iter().any(|a| a.starts_with("deny(")),
        "the example denies in every reading"
    );
    replay(dir.path(), &index);
}

#[test]
fn the_command_line_reproduces_the_worked_example_bundle_stepped() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let index = write_bundle(dir.path(), SteppingMode::Chunked { events: 5 });
    assert!(index.solves.len() > 1);
    assert!(index.solves.iter().all(|s| s.stepped));
    let seeded = index.solves.iter().any(|s| {
        let text = std::fs::read_to_string(dir.path().join(&s.instance)).expect("an instance");
        parse_facts(&text)
            .expect("ground facts")
            .iter()
            .any(|f| f.atom().signature().is_some_and(|(name, _)| name == "seed"))
    });
    assert!(seeded, "a later chunk starts from its checkpoint's seeds");
    replay(dir.path(), &index);
}
