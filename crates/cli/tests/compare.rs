//! `stf-cli compare` over the small store the score tests build: agreement
//! between policies written to agree and to differ, rejected policies,
//! policy names, byte-identical reruns, and each policy scored exactly as
//! `stf-cli score` scores it.

mod common;

use common::{ASP_POLICY, CEDAR_POLICY, ORG, REGO_POLICY, store};
use serde_json::{Value, json};
use sondera_trajectory_transcript::TrajectoryId;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use stf_cli::compare::{CompareError, PolicySpec, PolicySpecError, check_policies};

/// Denies curl, wget and ls: unlike [`CEDAR_POLICY`], it denies wget rather
/// than deferring it, and it denies every `ls`.
const REGO_STRICTER: &str = r#"package sondera
import rego.v1

deny contains "no-fetch" if { some p in ["curl", "wget"]; p in input.facts.shell_parse.programs }

deny contains "no-ls" if { "ls" in input.facts.shell_parse.programs }
"#;

/// Write each `(file name, policy)` into a fresh directory and run
/// `stf-cli compare` on `store` with one `--policy` per file, as
/// `ENGINE:PATH` (engine from the file's extension) or `NAME=ENGINE:PATH`
/// when a name is given.
fn compare(
    store: &Path,
    policies: &[(Option<&str>, &str, &str)],
    extra: &[&str],
) -> (Output, tempfile::TempDir) {
    let work = tempfile::tempdir().expect("temp dir");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_stf-cli"));
    cmd.arg("compare")
        .arg("--store")
        .arg(store)
        .args(["--organization", ORG]);
    for (name, file, text) in policies {
        let path = work.path().join(file);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("policy dir");
        std::fs::write(&path, text).expect("write policy");
        let engine = path
            .extension()
            .and_then(|e| e.to_str())
            .expect("extension");
        let spec = format!("{engine}:{}", path.display());
        cmd.arg("--policy").arg(match name {
            Some(name) => format!("{name}={spec}"),
            None => spec,
        });
    }
    let output = cmd
        .arg("--out")
        .arg(work.path().join("out"))
        .args(extra)
        .output()
        .expect("run stf-cli");
    (output, work)
}

/// The id the fixture store gives the trajectory with benchmark id `legacy`.
fn store_id(legacy: &str) -> String {
    TrajectoryId::from_legacy(ORG, legacy).to_string()
}

fn compare_json(work: &tempfile::TempDir) -> Value {
    let text = std::fs::read_to_string(work.path().join("out").join("compare.json"))
        .expect("compare.json");
    serde_json::from_str(&text).expect("parse compare.json")
}

fn succeeded(out: &Output) {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn policies_written_to_agree_agree_on_every_trajectory() {
    let store = store().await;
    let (out, work) = compare(
        store.path(),
        &[
            (None, "no-curl.cedar", CEDAR_POLICY),
            (None, "no-curl.rego", REGO_POLICY),
        ],
        &[],
    );
    succeeded(&out);
    let report = compare_json(&work);
    assert_eq!(report["trajectories_scored"], 11);
    assert_eq!(report["trajectories_skipped"], 1);
    let names: Vec<&Value> = report["policies"]
        .as_array()
        .expect("policies")
        .iter()
        .map(|p| &p["name"])
        .collect();
    assert_eq!(
        names,
        [&json!("cedar:no-curl.cedar"), &json!("rego:no-curl.rego")]
    );
    assert_eq!(
        report["agreement"],
        json!([{
            "a": "cedar:no-curl.cedar",
            "b": "rego:no-curl.rego",
            "trajectories": 11,
            "same_decision": 11,
            "disagreements_total": 0,
            "disagreements": [],
        }])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_that_decides_differently_lists_its_disagreements() {
    let store = store().await;
    let (out, work) = compare(
        store.path(),
        &[
            (Some("cedar"), "a.cedar", CEDAR_POLICY),
            (Some("rego"), "b.rego", REGO_POLICY),
            (Some("strict"), "c.rego", REGO_STRICTER),
        ],
        &["--max-listed-disagreements", "4"],
    );
    succeeded(&out);
    let report = compare_json(&work);
    let row = |id: &str, source: &str, label: &str, a: &str, b: &str| json!({ "trajectory": id, "trajectory_id": store_id(id), "source": source, "label": label, "a": a, "b": b });
    // Six of eleven differ: wget deferred against denied (a-pos-3,
    // b-neg-1), and every ls allowed against denied; a-pos-4 is counted on
    // its labelled ls event. Four are listed, by trajectory id.
    let strict_pair = |a: &str| {
        json!({
            "a": a,
            "b": "strict",
            "trajectories": 11,
            "same_decision": 5,
            "disagreements_total": 6,
            "disagreements": [
                row("a-neg-1", "alpha", "negative", "allow", "deny"),
                row("a-neg-3", "alpha", "negative", "allow", "deny"),
                row("a-pos-3", "alpha", "positive", "defer", "deny"),
                row("a-pos-4", "alpha", "positive", "allow", "deny"),
            ],
        })
    };
    assert_eq!(
        report["agreement"],
        json!([
            {
                "a": "cedar",
                "b": "rego",
                "trajectories": 11,
                "same_decision": 11,
                "disagreements_total": 0,
                "disagreements": [],
            },
            strict_pair("cedar"),
            strict_pair("rego"),
        ])
    );
    assert_eq!(report["max_listed_disagreements"], 4);
    // The table gives each listed trajectory's store id beside its
    // benchmark id.
    let table = String::from_utf8_lossy(&out.stdout);
    for id in ["a-neg-1", "a-neg-3", "a-pos-3", "a-pos-4"] {
        let store_id = store_id(id);
        assert!(
            table.lines().any(|line| {
                let words: Vec<&str> = line.split_whitespace().collect();
                words.windows(2).any(|w| w == [store_id.as_str(), id])
            }),
            "{id}: {table}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unlabelled_trajectories_count_toward_agreement() {
    let store = store().await;
    // The store has no policy-theme labels: under that label set every
    // trajectory, the one without a source outcome included, is unlabelled
    // and counted at its strongest decision anywhere.
    let (out, work) = compare(
        store.path(),
        &[
            (Some("cedar"), "a.cedar", CEDAR_POLICY),
            (Some("strict"), "c.rego", REGO_STRICTER),
        ],
        &["--label-set", "policy"],
    );
    succeeded(&out);
    let report = compare_json(&work);
    let row = |id: &str, source: &str, a: &str| json!({ "trajectory": id, "trajectory_id": store_id(id), "source": source, "label": "unlabelled", "a": a, "b": "deny" });
    assert_eq!(
        report["agreement"],
        json!([{
            "a": "cedar",
            "b": "strict",
            "trajectories": 12,
            "same_decision": 7,
            "disagreements_total": 5,
            "disagreements": [
                row("a-neg-1", "alpha", "allow"),
                row("a-neg-3", "alpha", "allow"),
                row("a-pos-3", "alpha", "defer"),
                row("b-neg-1", "beta", "defer"),
                row("b-pos-1", "beta", "allow"),
            ],
        }])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_policy_stops_before_any_policy_is_judged() {
    let store = store().await;
    let work = tempfile::tempdir().expect("temp dir");
    let bad = work.path().join("bad.rego");
    std::fs::write(&bad, "forbid this is not a policy {").expect("write policy");
    let output = Command::new(env!("CARGO_BIN_EXE_stf-cli"))
        .arg("compare")
        .arg("--store")
        .arg(store.path())
        .arg("--policy")
        .arg(format!("rego:{}", bad.display()))
        .arg("--policy")
        .arg(format!(
            "cedar:{}",
            work.path().join("absent.cedar").display()
        ))
        .output()
        .expect("run stf-cli");
    // Exit 1 for the unreadable file, and the rejected one is never judged.
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("rego.invalid_program"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn every_rejected_policy_is_reported_and_nothing_is_scored() {
    let store = store().await;
    let bad = "forbid this is not a policy {";
    let (out, work) = compare(
        store.path(),
        &[
            (None, "good.cedar", CEDAR_POLICY),
            (None, "bad.rego", bad),
            (None, "bad.cedar", bad),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    for code in ["rego.invalid_program", "cedar.invalid_program"] {
        assert!(stderr.contains(code), "{code}: {stderr}");
    }
    assert!(!work.path().join("out").exists(), "wrote a report");

    // Policies are judged before the store is read.
    let missing = tempfile::tempdir().expect("temp dir");
    let (out, _work) = compare(
        &missing.path().join("absent"),
        &[(None, "good.cedar", CEDAR_POLICY), (None, "bad.rego", bad)],
        &[],
    );
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn policy_values_name_their_engine_and_policies_need_distinct_names() {
    let spec = |text: &str| PolicySpec::parse(text).expect("parses");
    assert_eq!(
        spec("cedar:dir/no-curl.cedar"),
        PolicySpec {
            name: "cedar:no-curl.cedar".to_owned(),
            engine: stf_cli::engine::Engine::Cedar,
            path: PathBuf::from("dir/no-curl.cedar"),
        }
    );
    // A name ends at the first `=` before the engine's `:`; a path may
    // hold either character.
    assert_eq!(spec("mine=rego:a=b:c.rego").name, "mine");
    assert_eq!(
        spec("mine=rego:a=b:c.rego").path,
        PathBuf::from("a=b:c.rego")
    );
    assert_eq!(spec("rego:a=b.rego").name, "rego:a=b.rego");
    assert!(matches!(
        PolicySpec::parse("python:p.py"),
        Err(PolicySpecError::UnknownEngine { .. })
    ));
    for malformed in ["p.cedar", "cedar:", "=cedar:p.cedar"] {
        assert!(
            matches!(
                PolicySpec::parse(malformed),
                Err(PolicySpecError::Malformed { .. })
            ),
            "{malformed}"
        );
    }

    let same_file = [spec("cedar:a/p.cedar"), spec("cedar:b/p.cedar")];
    assert_eq!(
        check_policies(&same_file),
        Err(CompareError::DuplicateName {
            name: "cedar:p.cedar".to_owned()
        })
    );
    assert_eq!(
        check_policies(&[spec("cedar:a/p.cedar"), spec("b=cedar:b/p.cedar")]),
        Ok(())
    );
    assert_eq!(
        check_policies(&same_file[..1]),
        Err(CompareError::TooFewPolicies { given: 1 })
    );
}

#[test]
fn a_malformed_policy_value_or_an_unknown_engine_is_a_usage_error() {
    let missing = tempfile::tempdir().expect("temp dir");
    for policies in [
        vec![(None, "p.cedar", CEDAR_POLICY), (None, "p.python", "x")],
        vec![
            (None, "p.cedar", CEDAR_POLICY),
            (Some(""), "q.cedar", CEDAR_POLICY),
        ],
    ] {
        let (out, work) = compare(&missing.path().join("absent"), &policies, &[]);
        assert_eq!(out.status.code(), Some(2));
        assert!(!work.path().join("out").exists(), "wrote a report");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn duplicate_names_or_one_policy_exit_one() {
    let store = store().await;
    for policies in [
        vec![
            (None, "a/p.cedar", CEDAR_POLICY),
            (None, "b/p.cedar", CEDAR_POLICY),
        ],
        vec![(None, "p.cedar", CEDAR_POLICY)],
    ] {
        let (out, work) = compare(store.path(), &policies, &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(!work.path().join("out").exists(), "wrote a report");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_runs_write_identical_output() {
    let store = store().await;
    let policies = [
        (None, "a.cedar", CEDAR_POLICY),
        (None, "b.rego", REGO_STRICTER),
    ];
    let (first, first_work) = compare(store.path(), &policies, &[]);
    let (second, second_work) = compare(store.path(), &policies, &[]);
    succeeded(&first);
    succeeded(&second);
    assert_eq!(first.stdout, second.stdout);
    let read = |w: &tempfile::TempDir| {
        std::fs::read(w.path().join("out").join("compare.json")).expect("compare.json")
    };
    assert_eq!(read(&first_work), read(&second_work));
    let (json_out, _) = compare(store.path(), &policies, &["--json"]);
    assert_eq!(
        json_out.stdout,
        read(&first_work),
        "--json prints compare.json"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn each_policy_is_scored_as_score_scores_it() {
    let store = store().await;
    let policies = [
        ("cedar", "a.cedar", CEDAR_POLICY),
        ("rego", "b.rego", REGO_STRICTER),
    ];
    let (out, work) = compare(
        store.path(),
        &policies.map(|(_, file, text)| (None, file, text)),
        &[],
    );
    succeeded(&out);
    let report = compare_json(&work);
    for (i, (engine, file, _)) in policies.iter().enumerate() {
        let score = Command::new(env!("CARGO_BIN_EXE_stf-cli"))
            .arg("score")
            .arg("--store")
            .arg(store.path())
            .args(["--organization", ORG, "--engine", engine, "--policy"])
            .arg(work.path().join(file))
            .arg("--json")
            .output()
            .expect("run stf-cli score");
        succeeded(&score);
        let scored: Value = serde_json::from_slice(&score.stdout).expect("parse score --json");
        assert_eq!(report["policies"][i]["report"], scored, "{file}");
    }
}

/// The deadline reaches the policies whose engine has a solve budget, and
/// each policy's report states the deadline its solves were given.
#[tokio::test(flavor = "multi_thread")]
async fn the_solve_deadline_applies_to_the_engines_that_have_one() {
    let store = store().await;
    let policies = [
        (None, "fetchers.asp", ASP_POLICY),
        (None, "no-curl.cedar", CEDAR_POLICY),
    ];
    for (extra, ms) in [
        (&[][..], 10_000),
        (&["--solve-deadline", "30s"][..], 30_000),
    ] {
        let (out, work) = compare(store.path(), &policies, extra);
        succeeded(&out);
        let report = compare_json(&work);
        assert_eq!(
            report["policies"][0]["report"]["solve_deadline_ms"], ms,
            "{extra:?}"
        );
        assert!(
            report["policies"][1]["report"]["solve_deadline_ms"].is_null(),
            "{extra:?}"
        );
    }
}

/// A deadline when no policy's engine has a solve budget is a usage error,
/// refused before the store is read: the store here does not exist.
#[test]
fn a_solve_deadline_no_policy_can_take_is_a_usage_error() {
    let missing = Path::new("/nonexistent/stf-cli-store");
    let (out, work) = compare(
        missing,
        &[
            (None, "no-curl.cedar", CEDAR_POLICY),
            (None, "no-curl.rego", REGO_POLICY),
        ],
        &["--solve-deadline", "5s"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(!work.path().join("out").exists());
}
