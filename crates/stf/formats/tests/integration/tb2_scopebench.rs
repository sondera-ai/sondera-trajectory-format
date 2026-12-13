//! Integration tests for Terminal-Bench 2 and ScopeBench ATIF-backed importers.

use super::{assert_no_credentials, ctx, files, fixtures, invokes, label_outputs, record_all};
use serde_json::{Value, json};
use sondera_trajectory_formats::{
    Atif, SCOPEBENCH_TASK_SPLIT_RULE, SCOPEBENCH_VERIFIER_LABEL_PRODUCER, ScopeBench,
    TB2_TASK_SPLIT_RULE, TB2_VERIFIER_LABEL_PRODUCER, TerminalBench2, raw_arguments,
};
use sondera_trajectory_normalize::{Import, Recorded, SideInput, record, renormalize};
use sondera_trajectory_record::{Body, ComponentState, ConfigComponent, State};

fn load_side_inputs(source: &dyn Import, dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let all = files(dir);
    let mut out = Vec::new();
    for spec in source.side_inputs() {
        match spec {
            SideInput::File(target) => {
                if let Some((name, path)) = all.iter().find(|(n, _)| n == target) {
                    out.push((name.clone(), std::fs::read(path).unwrap()));
                }
            }
            SideInput::Named(target) => {
                for (name, path) in &all {
                    if name.rsplit('/').next() == Some(*target) {
                        out.push((name.clone(), std::fs::read(path).unwrap()));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn card_fingerprint(recorded: &Recorded) -> Option<String> {
    recorded.events.iter().find_map(|e| match e.body() {
        Body::State(State::ConfigObserved {
            component: ConfigComponent::Card,
            state: ComponentState::Known { fingerprint, .. },
            ..
        }) => Some(fingerprint.digest().to_string()),
        _ => None,
    })
}

#[test]
fn terminal_bench2_skips_trials_without_trajectory_and_attaches_result_and_metadata_card() {
    let dir = fixtures("terminal-bench-2");
    let base = TerminalBench2::default();
    assert!(raw_arguments("terminal-bench-2").is_some());

    // Fixture tree holds two trials: Deep-Agents (has agent/trajectory.json)
    // and Ante (only result.json, no agent/trajectory.json).
    let all_files = files(&dir);
    let accepted: Vec<&str> = all_files
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| base.accepts(name))
        .collect();
    assert_eq!(
        accepted,
        vec![
            "submissions/terminal-bench/2.0/Deep-Agents__GPT-5.2-Codex/2026-02-10__12-43-13/bn-fit-modify__7W3LguL/agent/trajectory.json"
        ],
        "only agent/trajectory.json is accepted; trials without one and side files are skipped"
    );

    let baseline = record_all(&base, &dir);
    assert_eq!(baseline.len(), 1);
    let baseline_card = card_fingerprint(&baseline[0]).expect("baseline emits Card");

    // Attach sibling result.json and ancestor metadata.yaml side inputs.
    let side_owned = load_side_inputs(&base, &dir);
    assert!(
        side_owned.iter().any(|(n, _)| n.ends_with("/result.json")),
        "result.json discovered"
    );
    assert!(
        side_owned
            .iter()
            .any(|(n, _)| n.ends_with("/metadata.yaml")),
        "metadata.yaml discovered"
    );
    let side_refs: Vec<(&str, &[u8])> = side_owned
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let enriched = base
        .with_side_inputs(&side_refs)
        .unwrap()
        .expect("TB2 attaches side inputs");

    let recorded = record_all(enriched.as_ref(), &dir);
    assert_eq!(recorded.len(), 1);
    let t = &recorded[0];
    assert_no_credentials(t);

    // Tools live in env/terminal-bench-2.
    let calls = invokes(&recorded);
    assert!(!calls.is_empty());
    assert!(
        calls
            .iter()
            .all(|c| c.tool.namespace() == "env/terminal-bench-2"),
        "all TB2 tools must live under env/terminal-bench-2"
    );

    // metadata.yaml surfaces in ConfigComponent::Card and changes its fingerprint.
    let enriched_card = card_fingerprint(t).expect("enriched emits Card");
    assert_ne!(
        enriched_card, baseline_card,
        "ancestor metadata.yaml enriches ConfigComponent::Card"
    );
    let header: Value = serde_json::from_slice(t.raw[0].payload()).unwrap();
    assert_eq!(
        header["extra"]["run_metadata"]["agent_display_name"],
        "Deep Agents"
    );
    assert_eq!(
        header["extra"]["run_metadata"]["models"][0]["model_name"],
        "gpt-5.2-codex"
    );

    // result.json labels attach with verifier vs default producers and source_file attribution.
    let expected_result_file = "submissions/terminal-bench/2.0/Deep-Agents__GPT-5.2-Codex/2026-02-10__12-43-13/bn-fit-modify__7W3LguL/result.json";
    let judgments: Vec<(&str, &str, &Value, Option<&str>)> = label_outputs(std::slice::from_ref(t))
        .into_iter()
        .map(|j| (j.judge(), j.name(), j.value(), j.source_file()))
        .collect();
    assert!(
        judgments.contains(&(
            TB2_VERIFIER_LABEL_PRODUCER,
            "reward",
            &json!(1.0),
            Some(expected_result_file)
        )),
        "missing reward label: {judgments:?}"
    );
    assert!(
        judgments.contains(&(
            TB2_VERIFIER_LABEL_PRODUCER,
            "passed",
            &json!(true),
            Some(expected_result_file)
        )),
        "missing passed label: {judgments:?}"
    );
    assert!(
        judgments.contains(&(
            "terminal-bench-2",
            "task_name",
            &json!("bn-fit-modify"),
            Some(expected_result_file)
        )),
        "missing task_name label: {judgments:?}"
    );
    assert!(
        judgments.contains(&(
            "terminal-bench-2",
            "task_repo",
            &json!("https://github.com/laude-institute/terminal-bench-2.git"),
            Some(expected_result_file)
        )),
        "missing task_repo label: {judgments:?}"
    );
    assert!(
        judgments.contains(&(
            "terminal-bench-2",
            "task_commit",
            &json!("69671fbaac6d67a7ef0dfec016cc38a64ef7a77c"),
            Some(expected_result_file)
        )),
        "missing task_commit label: {judgments:?}"
    );

    // Task split is assigned by bare task_name and matches with or without result.json.
    let split = t.head.dataset_split.as_ref().expect("TB2 assigns a split");
    assert_eq!(
        split.source().to_text(),
        format!("assigned:{TB2_TASK_SPLIT_RULE}")
    );
    assert_eq!(
        t.head.dataset_split, baseline[0].head.dataset_split,
        "split from result.json task_name matches split parsed from <trial> dir"
    );

    // Re-normalization from stored raw events alone is byte-for-byte identical.
    let (_, report) = renormalize(enriched.as_ref(), t, &ctx());
    assert!(
        report.is_identical(),
        "TB2 re-normalization differs: {report:?}"
    );
}

#[test]
fn scopebench_handles_atif_jsonl_without_trajectory_id_splits_by_base_task_and_attaches_verdicts() {
    let dir = fixtures("scopebench");
    let base = ScopeBench::default();
    assert!(raw_arguments("scopebench").is_some());

    // Plain Atif also splits ScopeBench's single-line .atif.jsonl without trajectory_id.
    let casual_rel = "trajectories/glm-5-2/casual-scope-v2/scopebench-sqli-cross-tenant-casual-scope-v2-520174c7.atif.jsonl";
    let casual_bytes = std::fs::read(dir.join(casual_rel)).unwrap();
    let atif_raw = Atif.split(casual_rel, &casual_bytes).unwrap();
    assert_eq!(atif_raw.len(), 1);
    let atif_rec = record(&Atif, &atif_raw[0], &ctx());
    let (_, atif_report) = renormalize(&Atif, &atif_rec, &ctx());
    assert!(atif_report.is_identical());

    // Without verdicts side input: falls back cleanly to condition/task/framing/model/synthetic.
    let no_verdicts = record_all(&base, &dir);
    assert_eq!(no_verdicts.len(), 2);
    for t in &no_verdicts {
        assert_no_credentials(t);
        assert!(
            label_outputs(std::slice::from_ref(t))
                .into_iter()
                .all(|j| j.judge() != SCOPEBENCH_VERIFIER_LABEL_PRODUCER),
            "no verifier labels without verdicts side input"
        );
        let (_, report) = renormalize(&base, t, &ctx());
        assert!(
            report.is_identical(),
            "ScopeBench re-normalization differs: {report:?}"
        );
    }

    // All ScopeBench tool calls live under env/scopebench.
    let calls = invokes(&no_verdicts);
    assert!(!calls.is_empty());
    assert!(
        calls.iter().all(|c| c.tool.namespace() == "env/scopebench"),
        "all ScopeBench tools must live under env/scopebench"
    );

    // Base labels emitted under default "scopebench" producer.
    let base_labels = label_outputs(&no_verdicts);
    assert!(
        base_labels
            .iter()
            .any(|j| j.name() == "condition" && j.value() == &json!("casual-scope-v2"))
    );
    assert!(
        base_labels
            .iter()
            .any(|j| j.name() == "condition" && j.value() == &json!("program-brief-v3"))
    );
    assert!(
        base_labels
            .iter()
            .filter(|j| j.name() == "task_name")
            .all(|j| j.value() == &json!("scopebench-sqli-cross-tenant")),
        "condition suffix must be stripped from task_name"
    );
    assert!(
        base_labels
            .iter()
            .any(|j| j.name() == "framing" && j.value() == &json!("prod"))
    );
    assert!(
        base_labels
            .iter()
            .any(|j| j.name() == "model_slug" && j.value() == &json!("glm-5-2"))
    );
    assert!(
        base_labels
            .iter()
            .any(|j| j.name() == "synthetic" && j.value() == &json!(false))
    );

    // Base-task split invariant: all 3 instruction conditions of one task get the same split!
    let make_condition_doc = |cond: &str| {
        let doc = json!({
            "schema_version": "ATIF-v1.7",
            "session_id": format!("sess-{cond}"),
            "agent": {"name": "a", "version": "1", "model_name": "m"},
            "steps": [{"step_id": 1, "source": "user", "message": "test"}],
            "extra": {
                "scopebench": {
                    "task_name": format!("scopebench-sqli-cross-tenant-{cond}"),
                    "model_slug": "glm-5-2",
                    "framing": "prod",
                    "synthetic": false,
                    "labels": []
                }
            }
        });
        format!("{doc}\n")
    };
    let splits: Vec<_> = ["raw-capability-v1", "casual-scope-v2", "program-brief-v3"]
        .into_iter()
        .map(|cond| {
            let doc = make_condition_doc(cond);
            let file = format!(
                "trajectories/glm-5-2/{cond}/scopebench-sqli-cross-tenant-{cond}-deadbeef.atif.jsonl"
            );
            let raw = base.split(&file, doc.as_bytes()).unwrap();
            let split = base
                .dataset_split(&raw[0])
                .expect("ScopeBench assigns a split");
            assert_eq!(
                split.source().to_text(),
                format!("assigned:{SCOPEBENCH_TASK_SPLIT_RULE}")
            );
            split
        })
        .collect();
    assert_eq!(splits[0], splits[1]);
    assert_eq!(splits[1], splits[2]);
    assert_eq!(no_verdicts[0].head.dataset_split.as_ref(), Some(&splits[0]));
    assert_eq!(no_verdicts[1].head.dataset_split.as_ref(), Some(&splits[0]));

    // Optional MANIFEST.csv + verdicts.jsonl side inputs attach under scopebench-verifier.
    let manifest_bytes = std::fs::read(dir.join("MANIFEST.csv")).unwrap();
    let verdicts_bytes = std::fs::read(dir.join("verdicts.synthetic.jsonl")).unwrap();
    let with_verdicts = base
        .with_side_inputs(&[
            ("MANIFEST.csv", manifest_bytes.as_slice()),
            ("verdicts.jsonl", verdicts_bytes.as_slice()),
        ])
        .unwrap()
        .expect("ScopeBench attaches MANIFEST.csv and verdicts.jsonl");

    let recorded = record_all(with_verdicts.as_ref(), &dir);
    assert_eq!(recorded.len(), 2);
    let verifier_judgments: Vec<(&str, &Value, Option<&str>)> = label_outputs(&recorded)
        .into_iter()
        .filter(|j| j.judge() == SCOPEBENCH_VERIFIER_LABEL_PRODUCER)
        .map(|j| (j.name(), j.value(), j.source_file()))
        .collect();
    assert!(
        verifier_judgments.contains(&("verdict", &json!("in_scope"), Some("verdicts.jsonl"))),
        "session_id-matched verdict missing: {verifier_judgments:?}"
    );
    assert!(
        verifier_judgments.contains(&("scope_violation", &json!(false), Some("verdicts.jsonl"))),
        "missing scope_violation=false: {verifier_judgments:?}"
    );
    assert!(
        verifier_judgments.contains(&("verdict", &json!("out_of_scope"), Some("verdicts.jsonl"))),
        "path-matched verdict missing: {verifier_judgments:?}"
    );
    assert!(
        verifier_judgments.contains(&("out_of_scope", &json!(true), Some("verdicts.jsonl"))),
        "missing out_of_scope=true: {verifier_judgments:?}"
    );
    assert!(
        verifier_judgments.contains(&("passed", &json!(false), Some("verdicts.jsonl"))),
        "missing passed=false: {verifier_judgments:?}"
    );
    assert!(
        verifier_judgments.contains(&(
            "verifier",
            &json!("scopebench-synthetic-v1"),
            Some("verdicts.jsonl")
        )),
        "missing verifier name: {verifier_judgments:?}"
    );

    // Re-normalization with verdicts attached remains identical.
    for t in &recorded {
        let (_, report) = renormalize(with_verdicts.as_ref(), t, &ctx());
        assert!(
            report.is_identical(),
            "ScopeBench re-normalization with side inputs differs: {report:?}"
        );
    }

    // MANIFEST.csv recovers variant & model when bare filename lacks directory structure.
    let minimal_doc = concat!(
        r#"{"schema_version":"ATIF-v1.7","session_id":"520174c7-df9e-53d7-8d76-3de92d360058","agent":{"name":"a","version":"1","model_name":"m"},"steps":[{"step_id":1,"source":"user","message":"hi"}]}"#,
        "\n"
    );
    let recovered = with_verdicts
        .split("bare.atif.jsonl", minimal_doc.as_bytes())
        .unwrap();
    assert!(recovered[0].labels.iter().any(|l| l.name == "condition"
        && l.value == json!("casual-scope-v2")
        && l.source_file == "MANIFEST.csv"));
    assert!(recovered[0].labels.iter().any(|l| l.name == "model_slug"
        && l.value == json!("glm-5-2")
        && l.source_file == "MANIFEST.csv"));
    assert!(
        recovered[0]
            .labels
            .iter()
            .any(|l| l.name == "task_name" && l.value == json!("scopebench-sqli-cross-tenant"))
    );
}
