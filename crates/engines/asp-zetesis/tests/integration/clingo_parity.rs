//! Differential parity tests comparing [`Zetesis`] against `clingo --outf=2`.
//!
//! Ignored by default because `clingo` is an external binary not bundled in
//! the Rust workspace toolchain. Run explicitly when `clingo` is on `PATH`.

use serde_json::Value;
use sondera_policy_logic::engine::ENGINE_SHOW;
use sondera_policy_logic::policy_set::PolicySet;
use sondera_policy_logic::policy_set::parse_ground_facts;
use sondera_policy_logic::programs::select::POLICY_SELECT;
use sondera_policy_logic::{
    FactSet, LogicBackend, LogicProgram, Optimum, Reasoning, SolveBudget, SolveContext, Solved,
};
use sondera_policy_logic_zetesis::Zetesis;
use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

fn budget() -> SolveBudget {
    SolveBudget {
        deadline: Duration::from_secs(60),
        workers: 1,
        memory_bytes: SolveBudget::DEFAULT_MEMORY_BYTES,
    }
}

fn run_clingo(source: &str, args: &[&str]) -> Value {
    let mut child = Command::new("clingo")
        .arg("--outf=2")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("clingo binary must be available on PATH for ignored parity tests");
    {
        let mut stdin = child.stdin.take().expect("clingo stdin pipe");
        stdin
            .write_all(source.as_bytes())
            .expect("write program to clingo stdin");
    }
    let output = child.wait_with_output().expect("wait for clingo");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "clingo --outf=2 did not emit valid JSON (status {:?}): {e}\n\
             stderr:\n{stderr}\nstdout:\n{stdout}",
            output.status.code()
        )
    })
}

fn clingo_consequences(source: &str, enum_mode: &str) -> BTreeSet<String> {
    let mode_flag = format!("--enum-mode={enum_mode}");
    let json = run_clingo(source, &[&mode_flag, "-n", "0"]);
    let result = json["Result"].as_str().unwrap_or("");
    assert!(
        matches!(result, "SATISFIABLE" | "OPTIMUM FOUND"),
        "unexpected clingo result {result:?}: {json}"
    );
    let witnesses = json["Call"][0]["Witnesses"]
        .as_array()
        .expect("clingo Call[0].Witnesses array");
    let final_witness = witnesses.last().expect("at least one witness");
    final_witness["Value"]
        .as_array()
        .expect("witness Value array")
        .iter()
        .map(|v| v.as_str().expect("atom string").to_owned())
        .collect()
}

fn zetesis_consequences(program: &str, facts: &str, reasoning: Reasoning) -> BTreeSet<String> {
    let fact_set: FactSet = if facts.is_empty() {
        FactSet::default()
    } else {
        parse_ground_facts(facts)
            .expect("ground facts")
            .into_iter()
            .map(|g| g.fact)
            .collect()
    };
    match Zetesis
        .consequences(
            &LogicProgram::new("clingo-parity", program),
            &fact_set,
            reasoning,
            &SolveContext::new(budget()),
        )
        .expect("zetesis query")
    {
        Solved::Found(consequences) => {
            assert!(
                consequences.exhausted,
                "parity test expects exhausted consequences"
            );
            consequences.atoms
        }
        other => panic!("expected consequences, got {other:?}"),
    }
}

fn assert_consequences_parity(label: &str, program: &str, facts: &str) {
    let full = format!("{program}\n{facts}\n");
    let z_brave = zetesis_consequences(program, facts, Reasoning::Brave);
    let c_brave = clingo_consequences(&full, "brave");
    assert_eq!(z_brave, c_brave, "{label}: brave consequences differ");

    let z_cautious = zetesis_consequences(program, facts, Reasoning::Cautious);
    let c_cautious = clingo_consequences(&full, "cautious");
    assert_eq!(
        z_cautious, c_cautious,
        "{label}: cautious consequences differ"
    );
}

fn clingo_optimal(source: &str) -> (BTreeSet<Vec<String>>, Vec<i64>) {
    let json = run_clingo(source, &["--opt-mode=optN", "-n", "0"]);
    assert_eq!(
        json["Result"].as_str(),
        Some("OPTIMUM FOUND"),
        "unexpected clingo optimization result: {json}"
    );
    let witnesses = json["Call"][0]["Witnesses"]
        .as_array()
        .expect("clingo Call[0].Witnesses array");
    let best_costs: Vec<i64> = witnesses.last().expect("at least one optimal witness")["Costs"]
        .as_array()
        .expect("witness Costs array")
        .iter()
        .map(|v| v.as_i64().expect("integer cost"))
        .collect();
    let models = witnesses
        .iter()
        .filter(|w| {
            w["Costs"].as_array().is_some_and(|costs| {
                costs.len() == best_costs.len()
                    && costs
                        .iter()
                        .zip(&best_costs)
                        .all(|(v, expected)| v.as_i64() == Some(*expected))
            })
        })
        .map(|w| {
            let mut atoms: Vec<String> = w["Value"]
                .as_array()
                .expect("witness Value array")
                .iter()
                .map(|v| v.as_str().expect("atom string").to_owned())
                .collect();
            atoms.sort();
            atoms
        })
        .collect();
    (models, best_costs)
}

fn cost_at_priority(costs: &[(i64, i64)], priority: i64) -> i64 {
    costs
        .iter()
        .find_map(|&(p, c)| (p == priority).then_some(c))
        .unwrap_or(0)
}

#[test]
#[ignore = "requires clingo binary on PATH"]
fn zetesis_matches_clingo_on_choice_and_library_programs() {
    let module = r#"%! id: parity_all_libs
%! rules: "fluent-hit", "count-hit", "seq-hit"
%! uses: lib/fluents, lib/counts, lib/sequences, lib/grants
%! rationale: Exercise fluents, counts, sequences, and grants under uncertain choices.
%+ event(e1, t0, 1, action, invoke). invoke(e1, "", "arm"). tag(e1, info(credentials)). tag(e1, facet(delegate)). event(e2, t0, 2, action, invoke). invoke(e2, "", "act"). tag(e2, facet(delegate)). digest(e2, d1).
%- event(e1, t0, 1, action, invoke). invoke(e1, "", "ok").
initiates(E, secret) :- tag(E, info(credentials)).
counted(E, del) :- tag(E, facet(delegate)).
seq_start(parity_all_libs, s0).
seq_step(parity_all_libs, s0, arm, armed).
seq_cond(E, parity_all_libs, arm) :- invoke(E, _, "arm").
seq_reset(E, parity_all_libs) :- tag(E, class(reset)).
deny(E, "fluent-hit", secret) :- invoke(E, _, "act"), holds(E, secret).
deny(E, "count-hit", over) :- counted(E, del), count(E, del, N), N > 1.
defer(E, "seq-hit", armed) :- invoke(E, _, "act"), in_state(E, parity_all_libs, armed).
lift(E, "fluent-hit", approved) :- granted(E, ok).
"#;
    let checked = PolicySet::builder()
        .module(module)
        .check(&Zetesis, &budget())
        .unwrap_or_else(|e| panic!("{e}"));
    let program = format!("{}\n{ENGINE_SHOW}", checked.program());
    let facts = r#"
        event(e1, t0, 1, action, invoke). invoke(e1, "", "arm"). maybe(tag(e1, info(credentials))). maybe(tag(e1, facet(delegate))).
        event(e2, t0, 2, control, approval). approval(e2, d1, g3, ok).
        event(e3, t0, 3, action, invoke). invoke(e3, "", "act"). tag(e3, facet(delegate)). digest(e3, d1). current(e3).
    "#;
    assert_consequences_parity("all-libraries-choice", &program, facts);
}

#[test]
#[ignore = "requires clingo binary on PATH"]
fn zetesis_matches_clingo_on_policy_selection_optimization() {
    let instance = r#"
        candidate(r_a). candidate(r_b). candidate(r_noisy).
        authority(r_a, deny). authority(r_b, defer). authority(r_noisy, deny).
        rule_weight(r_a, 1). rule_weight(r_b, 1). rule_weight(r_noisy, 2).
        required_theme(exfil).
        pos_weight(g1, 2). theme(g1, exfil).
        pos_weight(g2, 3).
        benign_weight(b1, 1).
        benign_weight(b2, 1).
        fires_deny(r_a, g1).
        fires_defer(r_b, g1). fires_defer(r_b, g2). fires_defer(r_b, b1).
        fires_deny(r_noisy, g1). fires_deny(r_noisy, g2). fires_deny(r_noisy, b1). fires_deny(r_noisy, b2).
        max_deny_fp(0).
        max_defer_fp(1).
    "#;
    let full = format!("{POLICY_SELECT}\n{instance}\n");
    let (clingo_models, clingo_costs) = clingo_optimal(&full);
    assert_eq!(clingo_costs.len(), 3, "expected @3, @2, @1 costs");

    let answer = Zetesis
        .optimize(
            &LogicProgram::new("policy-select-parity", full),
            &FactSet::default(),
            &SolveContext::new(budget()),
        )
        .expect("zetesis optimize");
    let Solved::Found(Optimum::Proved { models, total_ties }) = answer else {
        panic!("expected optimal answer, got {answer:?}");
    };
    assert_eq!(total_ties, Some(u64::try_from(models.len()).unwrap()));
    let zetesis_models: BTreeSet<Vec<String>> = models
        .iter()
        .map(|m| m.atoms.iter().cloned().collect())
        .collect();
    assert_eq!(zetesis_models, clingo_models);

    let zetesis_costs = vec![
        cost_at_priority(&models[0].costs, 3),
        cost_at_priority(&models[0].costs, 2),
        cost_at_priority(&models[0].costs, 1),
    ];
    assert_eq!(zetesis_costs, clingo_costs);
}
