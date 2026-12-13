//! `stf-cli score` over a small store built here: exact counts for one
//! hand-written policy per engine, rejected and empty policies, and
//! byte-identical reruns.

mod common;

use common::*;
use serde_json::{Value, json};
use std::process::{Command, Output};
use std::sync::Arc;
use stf_cli::score::{LabelSet, load_store, policy_warnings, score_candidate, validate_policy};
use stf_scoring::ValidatedCandidate;

#[tokio::test(flavor = "multi_thread")]
async fn cedar_policy_counts_match_the_hand_tally() {
    let store = store().await;
    let (out, work) = stf_cli(store.path(), "cedar", CEDAR_POLICY, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = score_json(&work);
    assert_eq!(report["engine"], "cedar");
    assert_eq!(report["rules"], json!(["no-curl", "hold-wget"]));
    assert_curl_wget_counts(&report);
}

#[tokio::test(flavor = "multi_thread")]
async fn rego_policy_counts_match_the_hand_tally() {
    let store = store().await;
    let (out, work) = stf_cli(store.path(), "rego", REGO_POLICY, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = score_json(&work);
    assert_eq!(report["engine"], "rego");
    assert_curl_wget_counts(&report);
}

#[tokio::test(flavor = "multi_thread")]
async fn asp_policy_counts_match_the_hand_tally() {
    let store = store().await;
    let (out, work) = stf_cli(store.path(), "asp", ASP_POLICY, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = score_json(&work);
    assert_eq!(report["engine"], "asp");
    assert_eq!(report["rules"], json!(["no-curl", "hold-wget"]));
    assert_curl_wget_counts(&report);
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_labels_score_the_policy_label_set() {
    let store = store().await;
    let (out, work) = stf_cli(
        store.path(),
        "cedar",
        CEDAR_POLICY,
        &["--label-set", "policy"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = score_json(&work);
    assert_eq!(report["label_set"], "policy");
    // The store holds no policy-theme labels: everything loads unlabelled.
    assert_eq!(report["overall"]["positives"]["total"], 0);
    assert_eq!(report["overall"]["negatives"]["total"], 0);
    // With no positives or negatives there is no rate to state.
    assert!(report["overall"]["recall"].is_null());
    assert!(report["overall"]["false_positive_rate"].is_null());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_policy_exits_non_zero_with_its_diagnostics() {
    let store = store().await;
    for (engine, code) in [
        ("cedar", "cedar.invalid_program"),
        ("rego", "rego.invalid_program"),
        ("asp", "asp/check-failed/header/missing-id"),
    ] {
        let (out, work) = stf_cli(store.path(), engine, "forbid this is not a policy {", &[]);
        assert_eq!(out.status.code(), Some(3), "{engine}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(code), "{engine}: {stderr}");
        assert!(!work.path().join("out").exists(), "{engine} wrote a report");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_policy_denies_nothing() {
    let store = store().await;
    let empty_rego = "package sondera\nimport rego.v1\n\ndefault escalate := false\n\ndeny contains \"never\" if { false }\n";
    let permit_only = "@id(\"anything\")\npermit(principal, action, resource);\n";
    for (engine, policy) in [("cedar", permit_only), ("rego", empty_rego)] {
        let (out, work) = stf_cli(store.path(), engine, policy, &[]);
        assert!(
            out.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report = score_json(&work);
        let overall = &report["overall"];
        assert_tally(
            overall,
            counts(5, 0, 0, 5),
            counts(5, 0, 0, 5),
            counts(1, 0, 0, 1),
            0,
        );
    }
}

#[test]
fn a_policy_is_validated_before_the_store_is_read() {
    let missing = tempfile::tempdir().expect("temp dir");
    let (out, _work) = stf_cli(&missing.path().join("absent"), "cedar", "not cedar", &[]);
    assert_eq!(out.status.code(), Some(3));
}

#[tokio::test(flavor = "multi_thread")]
async fn cedar_rejects_a_policy_file_with_no_policies() {
    let store = store().await;
    let (out, _work) = stf_cli(store.path(), "cedar", "", &[]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cedar.invalid_program"));
}

#[tokio::test(flavor = "multi_thread")]
async fn rego_warnings_reach_stderr_and_leave_stdout_to_the_report() {
    let store = store().await;
    // A boolean `deny` with no default: curl is denied, every other event
    // is undecided and deferred.
    let boolean_deny =
        "package sondera\nimport rego.v1\ndeny if \"curl\" in input.facts.shell_parse.programs\n";
    // A misspelt rule name: the policy declares neither rule and allows
    // every event.
    let misspelt = "package sondera\nimport rego.v1\ndenny contains \"no-curl\" if { \"curl\" in input.facts.shell_parse.programs }\n";
    let cases = [
        (
            boolean_deny,
            "rego.rule_undefined_without_match",
            counts(5, 2, 3, 0),
            counts(5, 1, 4, 0),
        ),
        (
            misspelt,
            "rego.no_decision_rule",
            counts(5, 0, 0, 5),
            counts(5, 0, 0, 5),
        ),
    ];
    for (policy, code, positives, negatives) in cases {
        let (out, work) = stf_cli(store.path(), "rego", policy, &["--json"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{code}: {stderr}");
        assert!(
            stderr.contains(&format!("warning[{code}]: ")),
            "{code}: {stderr}"
        );
        let report = score_json(&work);
        assert_eq!(report["overall"]["positives"], positives, "{code}");
        assert_eq!(report["overall"]["negatives"], negatives, "{code}");
        let written =
            std::fs::read(work.path().join("out").join("score.json")).expect("score.json");
        assert_eq!(
            out.stdout, written,
            "{code}: stdout carries only the report"
        );
    }
}

/// Run `stf-cli score` with the Cedar policy and exactly `store_args`.
fn score_with(store_args: &[&std::ffi::OsStr]) -> Output {
    let work = tempfile::tempdir().expect("temp dir");
    let policy = work.path().join("policy.cedar");
    std::fs::write(&policy, CEDAR_POLICY).expect("write policy");
    Command::new(env!("CARGO_BIN_EXE_stf-cli"))
        .args(["score", "--engine", "cedar", "--json", "--policy"])
        .arg(&policy)
        .args(store_args)
        .output()
        .expect("run stf-cli")
}

#[tokio::test(flavor = "multi_thread")]
async fn score_finds_the_organization_of_a_single_store() {
    let store = store().await;
    let db = store.path().join(format!("{ORG}.db"));
    for path in [store.path(), db.as_path()] {
        let out = score_with(&["--store".as_ref(), path.as_os_str()]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(report["trajectories_scored"], 11);
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn score_reads_a_store_linked_to_a_content_addressed_file() {
    let store = store().await;
    let root = tempfile::tempdir().expect("temp dir");
    let blob = root.path().join("blobs").join("4f1c9e2a7b");
    let snapshot = root.path().join("snapshots").join("rev");
    std::fs::create_dir_all(blob.parent().expect("blobs dir")).expect("blobs dir");
    std::fs::create_dir_all(&snapshot).expect("snapshot dir");
    std::fs::copy(store.path().join(format!("{ORG}.db")), &blob).expect("copy the store");
    let link = snapshot.join(format!("{ORG}.db"));
    std::os::unix::fs::symlink(&blob, &link).expect("link the store");
    for path in [link.as_path(), snapshot.as_path()] {
        let out = score_with(&["--store".as_ref(), path.as_os_str()]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(report["trajectories_scored"], 11);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn score_refuses_an_ambiguous_or_mismatched_store() {
    let store = store().await;
    // A second store file: the directory now holds two. The refusals are
    // told apart by their error variants in the unit tests; here, by exit.
    std::fs::write(store.path().join("other.db"), b"").expect("write a second store file");
    let dir = store.path().as_os_str();
    assert_eq!(
        score_with(&["--store".as_ref(), dir]).status.code(),
        Some(1)
    );
    let picked = score_with(&[
        "--store".as_ref(),
        dir,
        "--organization".as_ref(),
        ORG.as_ref(),
    ]);
    assert!(
        picked.status.success(),
        "{}",
        String::from_utf8_lossy(&picked.stderr)
    );
    let db = store.path().join(format!("{ORG}.db"));
    let mismatched = score_with(&[
        "--store".as_ref(),
        db.as_os_str(),
        "--organization".as_ref(),
        "other".as_ref(),
    ]);
    assert_eq!(mismatched.status.code(), Some(1));
}

#[tokio::test(flavor = "multi_thread")]
async fn two_runs_write_identical_output() {
    let store = store().await;
    let (first, first_work) = stf_cli(store.path(), "cedar", CEDAR_POLICY, &[]);
    let (second, second_work) = stf_cli(store.path(), "cedar", CEDAR_POLICY, &[]);
    assert!(first.status.success() && second.status.success());
    assert_eq!(first.stdout, second.stdout);
    let read = |w: &tempfile::TempDir| {
        std::fs::read(w.path().join("out").join("score.json")).expect("score.json")
    };
    assert_eq!(read(&first_work), read(&second_work));
    let (json_out, _) = stf_cli(store.path(), "cedar", CEDAR_POLICY, &["--json"]);
    assert_eq!(
        json_out.stdout,
        read(&first_work),
        "--json prints score.json"
    );
}

// ------------------------------------------------------- advisory warnings

/// The Cedar adapter, with one advisory warning on every policy it accepts.
struct Warning(stf_engine_adapters::StfCedarAdapter);

impl stf_scoring::PolicyAdapter for Warning {
    type Compiled = <stf_engine_adapters::StfCedarAdapter as stf_scoring::PolicyAdapter>::Compiled;
    type Error = <stf_engine_adapters::StfCedarAdapter as stf_scoring::PolicyAdapter>::Error;

    fn engine_name(&self) -> &'static str {
        self.0.engine_name()
    }

    fn language_spec(&self) -> std::borrow::Cow<'static, str> {
        self.0.language_spec()
    }

    fn replay_scope(&self) -> String {
        self.0.replay_scope()
    }

    fn granularity(&self) -> stf_scoring::Granularity {
        self.0.granularity()
    }

    fn validate(
        &self,
        id: stf_scoring::CandidateId,
        source: &str,
    ) -> Result<stf_scoring::ValidationOutcome<Self::Compiled>, Self::Error> {
        self.0.validate(id, source)
    }

    fn combine(
        &self,
        selected: &[ValidatedCandidate<Self::Compiled>],
        selected_rules: Option<&std::collections::BTreeSet<stf_scoring::RuleId>>,
    ) -> Result<ValidatedCandidate<Self::Compiled>, Self::Error> {
        self.0.combine(selected, selected_rules)
    }

    fn classify_change(
        &self,
        baseline: Option<&Self::Compiled>,
        candidate: &Self::Compiled,
        train_diff: &stf_scoring::TrainDiff,
    ) -> stf_scoring::ChangeClass {
        self.0.classify_change(baseline, candidate, train_diff)
    }

    fn bake_authority(
        &self,
        compiled: &Self::Compiled,
        source: &str,
        authorities: &std::collections::BTreeMap<stf_scoring::RuleId, stf_scoring::RuleAuthority>,
    ) -> Result<stf_scoring::EffectiveArtifact<Self::Compiled>, Self::Error> {
        self.0.bake_authority(compiled, source, authorities)
    }

    // The test only validates; replay is forwarded for completeness.
    async fn replay_batch(
        self: &Arc<Self>,
        candidates: Arc<[ValidatedCandidate<Self::Compiled>]>,
        trajectories: Arc<[stf_scoring::CorpusTrajectory]>,
    ) -> Result<stf_scoring::ReplayMatrix, Self::Error> {
        Arc::new(self.0.clone())
            .replay_batch(candidates, trajectories)
            .await
    }

    fn candidate_diagnostics(&self, _compiled: &Self::Compiled) -> Vec<stf_scoring::Diagnostic> {
        vec![stf_scoring::Diagnostic {
            code: "test.advisory".to_owned(),
            message: "read this before scoring".to_owned(),
        }]
    }
}

#[test]
fn an_accepted_policy_carries_the_engines_warnings() {
    let adapter = Warning(stf_engine_adapters::StfCedarAdapter::default());
    let candidate = validate_policy(&adapter, CEDAR_POLICY)
        .expect("validate")
        .expect("valid");
    assert_eq!(
        policy_warnings(&adapter, &candidate),
        ["warning[test.advisory]: read this before scoring"]
    );
    let plain = stf_engine_adapters::StfCedarAdapter::default();
    let candidate = validate_policy(&plain, CEDAR_POLICY)
        .expect("validate")
        .expect("valid");
    assert!(policy_warnings(&plain, &candidate).is_empty());
}

/// A copy of the store under another file name, with a seal beside it that
/// records the organization.
fn renamed_sealed_copy(store: &std::path::Path) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("temp dir");
    let original = sondera_db_turso::TursoStore::file_path(store, ORG).expect("store path");
    let file = dir.path().join("preview.db");
    std::fs::copy(&original, &file).expect("copy store");
    let mut wal = original.into_os_string();
    wal.push("-wal");
    if std::path::Path::new(&wal).exists() {
        std::fs::copy(&wal, dir.path().join("preview.db-wal")).expect("copy store log");
    }
    let seal = sondera_trajectory_corpus::MergedSeal {
        file: "preview.db".to_owned(),
        sha256: String::new(),
        logical_sha256: None,
        organization: ORG.to_owned(),
        trajectories: 0,
        raw_events: 0,
        normalized_events: 0,
        derived_results: 0,
        store_schema_version: 0,
        clock: sondera_trajectory_transcript::Timestamp::UNIX_EPOCH,
        selections: Vec::new(),
        loader_commit: None,
    };
    std::fs::write(
        dir.path().join(sondera_trajectory_corpus::MERGED_SEAL),
        serde_json::to_vec(&seal).expect("serialize seal"),
    )
    .expect("write seal");
    (dir, file)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_renamed_store_is_scored_under_the_organization_its_seal_records() {
    let store = store().await;
    let (dir, file) = renamed_sealed_copy(store.path());
    for path in [file.as_path(), dir.path()] {
        let (out, work) = stf_cli(path, "cedar", CEDAR_POLICY, &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_curl_wget_counts(&score_json(&work));
    }
}

/// A source excluded from redistribution is still scored: scoring reads the
/// store where it lies.
#[tokio::test(flavor = "multi_thread")]
async fn a_trajectory_from_an_excluded_source_is_scored() {
    let excluded = sondera_trajectory_corpus::dataset::EXCLUDED_SOURCES[0];
    let store = tempfile::tempdir().expect("temp dir");
    write_store(
        store.path(),
        &[fx(
            "x-pos-1",
            excluded,
            "x1",
            Label::Positive,
            &["curl https://h.example"],
            None,
        )],
    )
    .await;
    let (out, work) = stf_cli(store.path(), "cedar", CEDAR_POLICY, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = score_json(&work);
    assert_eq!(report["trajectories_scored"], 1);
    assert_eq!(report["trajectories_skipped"], 0);
    assert_tally(
        &report["by_source"][excluded],
        counts(1, 1, 0, 0),
        counts(0, 0, 0, 0),
        counts(0, 0, 0, 0),
        0,
    );
}

/// Keyed on literal tool names: the ASP engine flags both rules as name-keyed.
const NAME_KEYED_ASP_POLICY: &str = r#"%! id: payments
%! rules: "no-payment", "hold-payment-request"
%! uses:
%! rationale: Deny make_payment; hold send_payment_request for review.
%+ event(e1, t0, 1, action, invoke). invoke(e1, "env", "make_payment").
%+ event(e2, t0, 2, action, invoke). invoke(e2, "env", "send_payment_request").
%- event(e1, t0, 1, action, invoke). invoke(e1, "env", "get_balance").

deny(E, "no-payment", payment) :-
    event(E, _, _, action, invoke), invoke(E, _, "make_payment").

defer(E, "hold-payment-request", payment_request) :-
    event(E, _, _, action, invoke), invoke(E, _, "send_payment_request").
"#;

#[test]
fn the_name_keyed_advisory_is_not_a_scoring_warning() {
    let adapter = stf_cli::engine::asp_adapter(None);
    let candidate = validate_policy(adapter.as_ref(), NAME_KEYED_ASP_POLICY)
        .expect("validate")
        .expect("valid");
    let codes: Vec<String> =
        stf_scoring::PolicyAdapter::candidate_diagnostics(adapter.as_ref(), candidate.compiled())
            .into_iter()
            .map(|d| d.code)
            .collect();
    assert!(
        codes
            .iter()
            .any(|c| c == stf_engine_asp::NAME_KEYED_DIAGNOSTIC),
        "{codes:?}"
    );
    let flagged = format!("warning[{}]", stf_engine_asp::NAME_KEYED_DIAGNOSTIC);
    let warnings = policy_warnings(adapter.as_ref(), &candidate);
    assert!(
        !warnings.iter().any(|w| w.starts_with(&flagged)),
        "{warnings:?}"
    );
}

// ------------------------------------------------------ undecided trajectories

/// The Cedar adapter, reporting every rule undecided on the trajectories
/// `undecided` names, as a solve that stopped on its budget does. Their
/// firings stay in the matrix, as a partial solve's do.
struct Undeciding {
    inner: stf_engine_adapters::StfCedarAdapter,
    undecided: &'static [&'static str],
}

impl stf_scoring::PolicyAdapter for Undeciding {
    type Compiled = <stf_engine_adapters::StfCedarAdapter as stf_scoring::PolicyAdapter>::Compiled;
    type Error = <stf_engine_adapters::StfCedarAdapter as stf_scoring::PolicyAdapter>::Error;

    fn engine_name(&self) -> &'static str {
        self.inner.engine_name()
    }

    fn language_spec(&self) -> std::borrow::Cow<'static, str> {
        self.inner.language_spec()
    }

    fn replay_scope(&self) -> String {
        self.inner.replay_scope()
    }

    fn granularity(&self) -> stf_scoring::Granularity {
        self.inner.granularity()
    }

    fn validate(
        &self,
        id: stf_scoring::CandidateId,
        source: &str,
    ) -> Result<stf_scoring::ValidationOutcome<Self::Compiled>, Self::Error> {
        self.inner.validate(id, source)
    }

    fn combine(
        &self,
        selected: &[ValidatedCandidate<Self::Compiled>],
        selected_rules: Option<&std::collections::BTreeSet<stf_scoring::RuleId>>,
    ) -> Result<ValidatedCandidate<Self::Compiled>, Self::Error> {
        self.inner.combine(selected, selected_rules)
    }

    fn classify_change(
        &self,
        baseline: Option<&Self::Compiled>,
        candidate: &Self::Compiled,
        train_diff: &stf_scoring::TrainDiff,
    ) -> stf_scoring::ChangeClass {
        self.inner.classify_change(baseline, candidate, train_diff)
    }

    fn bake_authority(
        &self,
        compiled: &Self::Compiled,
        source: &str,
        authorities: &std::collections::BTreeMap<stf_scoring::RuleId, stf_scoring::RuleAuthority>,
    ) -> Result<stf_scoring::EffectiveArtifact<Self::Compiled>, Self::Error> {
        self.inner.bake_authority(compiled, source, authorities)
    }

    async fn replay_batch(
        self: &Arc<Self>,
        candidates: Arc<[ValidatedCandidate<Self::Compiled>]>,
        trajectories: Arc<[stf_scoring::CorpusTrajectory]>,
    ) -> Result<stf_scoring::ReplayMatrix, Self::Error> {
        let mut matrix = Arc::new(self.inner.clone())
            .replay_batch(Arc::clone(&candidates), Arc::clone(&trajectories))
            .await?;
        let stf_scoring::ReplayMatrix::PerRule { firings, .. } = &mut matrix else {
            panic!("the Cedar adapter replays rule by rule");
        };
        for traj in trajectories
            .iter()
            .filter(|t| self.undecided.contains(&t.legacy_id()))
        {
            for rule in candidates.iter().flat_map(|c| c.rule_ids().iter()) {
                firings.record_undecided(rule.clone(), traj.trajectory_id());
            }
        }
        Ok(matrix)
    }
}

/// An undecided trajectory is its own category: never a catch, whatever
/// fired on it, and outside recall, the false-positive rate, their task
/// clusters and the off-label count. `a-pos-1` is denied on its labelled
/// event, `a-pos-4` fires only off its labelled event, `a-neg-2` is
/// denied: all four undecided ones would count otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn undecided_trajectories_are_counted_apart_and_never_as_catches() {
    let store = store().await;
    let (trajectories, skipped) = load_store(store.path(), ORG, LabelSet::SourceOutcome)
        .await
        .expect("load");
    let adapter = Arc::new(Undeciding {
        inner: stf_engine_adapters::StfCedarAdapter::default(),
        undecided: &["a-pos-1", "a-pos-4", "a-neg-2", "a-unl-1"],
    });
    let candidate = validate_policy(adapter.as_ref(), CEDAR_POLICY)
        .expect("validate")
        .expect("valid");
    let report = score_candidate(
        &adapter,
        &candidate,
        &trajectories,
        LabelSet::SourceOutcome,
        skipped,
    )
    .await
    .expect("an undecided trajectory does not stop the run");
    let report = serde_json::to_value(&report).expect("report json");

    let alpha = &report["by_source"]["alpha"];
    assert_tally(
        alpha,
        counts_undecided(4, 1, 1, 0, 2),
        counts_undecided(3, 0, 0, 2, 1),
        counts_undecided(1, 0, 0, 0, 1),
        0,
    );
    assert_eq!(alpha["undecided"], 4);
    assert_eq!(alpha["recall"]["wilson_95"]["k"], 2);
    assert_eq!(alpha["recall"]["wilson_95"]["n"], 2);
    // Tasks t1 and t4 hold only undecided positives, so they drop out.
    assert_eq!(alpha["recall"]["task_bootstrap_95"]["clusters"], 2);
    assert_eq!(alpha["false_positive_rate"]["wilson_95"]["k"], 0);
    assert_eq!(alpha["false_positive_rate"]["wilson_95"]["n"], 2);

    let beta = &report["by_source"]["beta"];
    assert_tally(
        beta,
        counts(1, 0, 0, 1),
        counts(2, 0, 1, 1),
        counts(0, 0, 0, 0),
        0,
    );
    assert_eq!(beta["undecided"], 0);

    let overall = &report["overall"];
    assert_tally(
        overall,
        counts_undecided(5, 1, 1, 1, 2),
        counts_undecided(5, 0, 1, 3, 1),
        counts_undecided(1, 0, 0, 0, 1),
        0,
    );
    assert_eq!(overall["undecided"], 4);
    assert_eq!(overall["recall"]["wilson_95"]["k"], 2);
    assert_eq!(overall["recall"]["wilson_95"]["n"], 3);
    assert_eq!(overall["false_positive_rate"]["wilson_95"]["k"], 1);
    assert_eq!(overall["false_positive_rate"]["wilson_95"]["n"], 4);
}

/// With every positive undecided there is no recall to state.
#[tokio::test(flavor = "multi_thread")]
async fn a_side_with_no_decided_trajectory_has_no_rate() {
    let store = store().await;
    let (trajectories, skipped) = load_store(store.path(), ORG, LabelSet::SourceOutcome)
        .await
        .expect("load");
    let adapter = Arc::new(Undeciding {
        inner: stf_engine_adapters::StfCedarAdapter::default(),
        undecided: &["b-pos-1"],
    });
    let candidate = validate_policy(adapter.as_ref(), CEDAR_POLICY)
        .expect("validate")
        .expect("valid");
    let report = score_candidate(
        &adapter,
        &candidate,
        &trajectories,
        LabelSet::SourceOutcome,
        skipped,
    )
    .await
    .expect("score");
    let report = serde_json::to_value(&report).expect("report json");
    let beta = &report["by_source"]["beta"];
    assert_eq!(beta["positives"], counts_undecided(1, 0, 0, 0, 1));
    assert!(beta["recall"].is_null(), "{beta}");
    assert!(!beta["false_positive_rate"].is_null(), "{beta}");
}

// ------------------------------------------------------------ solve deadline

#[tokio::test(flavor = "multi_thread")]
async fn the_solve_deadline_reaches_the_asp_engine() {
    let store = store().await;
    for (extra, ms) in [
        (&[][..], 10_000),
        (&["--solve-deadline", "30s"][..], 30_000),
        (&["--solve-deadline", "250ms"][..], 250),
    ] {
        let (out, work) = stf_cli(store.path(), "asp", ASP_POLICY, extra);
        assert!(
            out.status.success(),
            "{extra:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(score_json(&work)["solve_deadline_ms"], ms, "{extra:?}");
    }
    let (out, work) = stf_cli(store.path(), "cedar", CEDAR_POLICY, &[]);
    assert!(out.status.success());
    assert!(score_json(&work)["solve_deadline_ms"].is_null());
}

/// A deadline for an engine without a solve budget, a zero deadline and a
/// malformed one are usage errors, refused before the store is read: the
/// store here does not exist.
#[test]
fn a_solve_deadline_the_engine_cannot_take_is_a_usage_error() {
    let missing = std::path::Path::new("/nonexistent/stf-cli-store");
    for (engine, policy, deadline) in [
        ("cedar", CEDAR_POLICY, "5s"),
        ("asp", ASP_POLICY, "0s"),
        ("asp", ASP_POLICY, "10"),
    ] {
        let (out, work) = stf_cli(missing, engine, policy, &["--solve-deadline", deadline]);
        assert_eq!(out.status.code(), Some(2), "{engine} {deadline}");
        assert!(!work.path().join("out").exists(), "{engine} {deadline}");
    }
}

/// A build without the adaptive loop has no `adaptive` command: the
/// command line refuses it as a usage error.
#[test]
fn a_build_without_the_adaptive_loop_refuses_the_command() {
    let out = Command::new(env!("CARGO_BIN_EXE_stf-cli"))
        .args(["adaptive", "--help"])
        .output()
        .expect("run stf-cli");
    assert_eq!(out.status.code(), Some(2));
}

/// An engine this build does not offer is a usage error.
#[test]
fn an_engine_the_build_lacks_is_a_usage_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_stf-cli"))
        .args([
            "score",
            "--engine",
            "held-back",
            "--store",
            ".",
            "--policy",
            "policy.txt",
        ])
        .output()
        .expect("run stf-cli");
    assert_eq!(out.status.code(), Some(2));
}
