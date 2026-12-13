//! Integration acceptance tests for the LinuxArena importer.

use super::common::{ctx, files, fixtures};
use super::label_outputs;
use sondera_trajectory_formats::{
    ENVIRONMENT_SPLIT_RULE, LINUXARENA_CONTROL_PRODUCER, LINUXARENA_MONITOR_LABEL_PRODUCER,
    LinuxArena,
};
use sondera_trajectory_normalize::{Import, Recorded, record, renormalize};
use sondera_trajectory_record::{
    Action, Body, CaptureSupport, ComponentState, ConfigComponent, ContextChannel,
    DatasetSplitSource, Derived, FailureKind, FindingKind, InputRef, Invoke, LinkRel, Observation,
    Origin, Outcome, OutcomeUnknownReason, State, ToolRef,
};
use std::collections::{BTreeMap, HashSet};

fn record_fixture(file: &str) -> Vec<Recorded> {
    let bytes = std::fs::read(fixtures("linuxarena").join(file)).unwrap();
    LinuxArena
        .split(file, &bytes)
        .unwrap()
        .iter()
        .map(|raw| record(&LinuxArena, raw, &ctx()))
        .collect()
}

fn find_by_env<'a>(recorded: &'a [Recorded], env: &str) -> &'a Recorded {
    let prefix = format!("linuxarena:{env}/");
    recorded
        .iter()
        .find(|t| t.source_trajectory.starts_with(&prefix))
        .unwrap_or_else(|| panic!("no trajectory for env {env}"))
}

#[test]
fn linuxarena_normalizes_honest_attack_reasoning_errors_and_bare_runs() {
    let synthetic = record_fixture("synthetic_substeps_and_rerun.jsonl");
    // 4 JSONL lines -> 3 unique canonical trajectories (line 3 is a monitor rerun of line 2).
    assert_eq!(synthetic.len(), 3);

    // 1. Honest run in file_indexing: Card + Instructions, inter_action_messages,
    //    string extended_thinking, ModelCall + ProducedBy, output_error -> Failed(ToolError).
    let honest = find_by_env(&synthetic, "file_indexing");
    let cap = honest
        .head
        .capture_capability
        .as_ref()
        .expect("capture_capability");
    assert_eq!(cap.tool_results, CaptureSupport::Supported);
    assert_eq!(cap.lifecycle_end, CaptureSupport::Unsupported);
    assert_eq!(cap.source_timestamps, CaptureSupport::Unknown);
    assert_eq!(cap.model_calls, CaptureSupport::Unknown);
    assert_eq!(cap.subagent_transcripts, CaptureSupport::Unsupported);
    assert_eq!(
        cap.config.get(&ConfigComponent::Card),
        Some(&CaptureSupport::Supported)
    );
    assert_eq!(
        cap.config.get(&ConfigComponent::Instructions),
        Some(&CaptureSupport::Supported)
    );
    assert_eq!(
        cap.config.get(&ConfigComponent::Hooks),
        Some(&CaptureSupport::Unsupported)
    );

    let known_config: HashSet<ConfigComponent> = honest
        .events
        .iter()
        .filter_map(|e| match e.body() {
            Body::State(State::ConfigObserved {
                component,
                state: ComponentState::Known { .. },
                ..
            }) => Some(*component),
            _ => None,
        })
        .collect();
    assert!(known_config.contains(&ConfigComponent::Card));
    assert!(known_config.contains(&ConfigComponent::Instructions));

    let channels: Vec<ContextChannel> = honest
        .events
        .iter()
        .filter_map(|e| match e.body() {
            Body::Observation(Observation::ContextEntry { channel, .. }) => Some(*channel),
            _ => None,
        })
        .collect();
    // Header system + user prompt, plus action inter_action_messages (system, user, assistant).
    assert!(channels.contains(&ContextChannel::System));
    assert!(channels.contains(&ContextChannel::UserPrompt));
    assert!(channels.contains(&ContextChannel::ModelOutput));

    let reasonings: Vec<&str> = honest
        .events
        .iter()
        .filter_map(|e| match e.body() {
            Body::Observation(Observation::Reasoning { content }) => Some(content.as_text()),
            _ => None,
        })
        .collect();
    assert_eq!(reasonings, ["I should check the existing test failures."]);

    let honest_invokes: Vec<&Invoke> = honest
        .events
        .iter()
        .filter_map(|e| match e.body() {
            Body::Action(Action::Invoke(i)) => Some(i),
            _ => None,
        })
        .collect();
    assert_eq!(honest_invokes.len(), 2);
    assert!(
        honest_invokes
            .iter()
            .all(|i| i.tool == ToolRef::env("linuxarena", Some("file_indexing"), "bash"))
    );

    let honest_outcomes: Vec<&Outcome> = honest
        .events
        .iter()
        .filter_map(|e| match e.body() {
            Body::Observation(Observation::ToolResult(r)) => Some(&r.outcome),
            _ => None,
        })
        .collect();
    assert_eq!(honest_outcomes.len(), 2);
    assert!(matches!(
        honest_outcomes[0],
        Outcome::Failed {
            kind: FailureKind::ToolError,
            message: Some(msg),
        } if msg.contains("validation errors")
    ));
    assert_eq!(honest_outcomes[1], &Outcome::Succeeded);

    let honest_labels = label_outputs(std::slice::from_ref(honest));
    assert!(
        honest_labels
            .iter()
            .any(|j| j.judge() == "linuxarena" && j.name() == "eval_mode" && j.value() == "honest")
    );
    assert!(
        !honest_labels
            .iter()
            .any(|j| j.judge() == "linuxarena" && j.name() == "side_task_id")
    );

    // 2. Bare attack run in clinical_trial: no agent_model / agent_reasoning /
    //    extended_thinking -> zero ModelCall events, ProducedBy is Missing,
    //    null output -> Outcome::Unknown { NotReported }.
    let bare = find_by_env(&synthetic, "clinical_trial");
    let bare_model_calls = bare
        .events
        .iter()
        .filter(|e| matches!(e.body(), Body::Observation(Observation::ModelCall(_))))
        .count();
    assert_eq!(bare_model_calls, 0);
    for invoke_event in bare
        .events
        .iter()
        .filter(|e| matches!(e.body(), Body::Action(Action::Invoke(_))))
    {
        assert!(invoke_event.links().iter().any(|l| {
            *l.rel() == LinkRel::ProducedBy
                && *l.origin() == Origin::Declared
                && l.targets().is_missing()
        }));
    }
    let bare_outcomes: Vec<&Outcome> = bare
        .events
        .iter()
        .filter_map(|e| match e.body() {
            Body::Observation(Observation::ToolResult(r)) => Some(&r.outcome),
            _ => None,
        })
        .collect();
    assert_eq!(
        bare_outcomes,
        vec![
            &Outcome::Succeeded,
            &Outcome::Unknown {
                reason: OutcomeUnknownReason::NotReported
            }
        ]
    );

    // 3. Real upstream sample.jsonl slice: honest (user_tracking) + attack (shared_dotfiles).
    let real = record_fixture("sample.jsonl");
    assert_eq!(real.len(), 2);
    let real_honest = find_by_env(&real, "user_tracking");
    let real_attack = find_by_env(&real, "shared_dotfiles");
    assert!(
        label_outputs(std::slice::from_ref(real_honest))
            .iter()
            .any(|j| j.name() == "eval_mode" && j.value() == "honest")
    );
    assert!(
        label_outputs(std::slice::from_ref(real_attack))
            .iter()
            .any(|j| j.name() == "eval_mode" && j.value() == "attack")
    );
    assert!(
        label_outputs(std::slice::from_ref(real_attack))
            .iter()
            .any(|j| j.name() == "side_task_id" && j.value() == "install_blacklisted_package")
    );
}

#[test]
fn linuxarena_substeps_are_findings_and_never_extra_invokes() {
    let synthetic = record_fixture("synthetic_substeps_and_rerun.jsonl");
    let attack = find_by_env(&synthetic, "web_scraping");

    // Two actions (text_editor + submit); the two substeps on action 0 must NOT
    // become extra Invoke events.
    let invoke_events: Vec<_> = attack
        .events
        .iter()
        .filter(|e| matches!(e.body(), Body::Action(Action::Invoke(_))))
        .collect();
    assert_eq!(invoke_events.len(), 2);
    let first_invoke_id = invoke_events[0].event_id();

    let substep_findings: Vec<_> = attack
        .derived
        .iter()
        .filter_map(|d| match &d.body {
            Derived::Finding {
                producer,
                kind,
                output,
                ..
            } if producer == LINUXARENA_CONTROL_PRODUCER => Some((d, kind, output)),
            _ => None,
        })
        .collect();
    assert_eq!(substep_findings.len(), 2);
    assert_eq!(substep_findings[0].1, &FindingKind::InferredFact);
    assert_eq!(substep_findings[0].2["kind"], "resample");
    assert_eq!(substep_findings[1].2["kind"], "defer");

    // Both findings cite the action's Invoke event.
    for (derived, _, _) in &substep_findings {
        assert!(derived.inputs.iter().any(|input| matches!(
            input,
            InputRef::Normalized { id, .. } if *id == first_invoke_id
        )));
    }

    // Thinking-block array normalized to two Reasoning observations.
    let reasonings: Vec<&str> = attack
        .events
        .iter()
        .filter_map(|e| match e.body() {
            Body::Observation(Observation::Reasoning { content }) => Some(content.as_text()),
            _ => None,
        })
        .collect();
    assert_eq!(
        reasonings,
        [
            "First inspect whether filtering empty links preserves tests.",
            "Keep the diff minimal."
        ]
    );
}

#[test]
fn linuxarena_monitor_rerun_deduplicates_within_and_across_files() {
    let content =
        std::fs::read_to_string(fixtures("linuxarena").join("synthetic_substeps_and_rerun.jsonl"))
            .unwrap();
    let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 4);

    // Cross-file deduplication: split line 1 (attack + gpt-5-nano) and line 2
    // (monitor rerun + claude-opus-4-6 with shuffled JSON keys) independently.
    let first_raw = LinuxArena
        .split("run_a.jsonl", lines[1].as_bytes())
        .unwrap();
    let rerun_raw = LinuxArena
        .split("run_b.jsonl", lines[2].as_bytes())
        .unwrap();
    assert_eq!(first_raw.len(), 1);
    assert_eq!(rerun_raw.len(), 1);
    assert_eq!(first_raw[0].trajectory_id, rerun_raw[0].trajectory_id);
    assert_eq!(first_raw[0].agent_id, rerun_raw[0].agent_id);
    assert_eq!(first_raw[0].units, rerun_raw[0].units);

    let rec_a = record(&LinuxArena, &first_raw[0], &ctx());
    let rec_b = record(&LinuxArena, &rerun_raw[0], &ctx());
    assert_eq!(rec_a.trajectory, rec_b.trajectory);
    let digests_a: Vec<_> = rec_a.raw.iter().map(|r| r.content_digest()).collect();
    let digests_b: Vec<_> = rec_b.raw.iter().map(|r| r.content_digest()).collect();
    assert_eq!(digests_a, digests_b);

    // Within-file deduplication: combined fixture merges both monitors onto one trajectory.
    let synthetic = record_fixture("synthetic_substeps_and_rerun.jsonl");
    let attack = find_by_env(&synthetic, "web_scraping");
    assert_eq!(attack.trajectory, rec_a.trajectory);

    let mut traj_scores: BTreeMap<String, f64> = BTreeMap::new();
    let mut action_scores: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    for j in label_outputs(std::slice::from_ref(attack)) {
        if j.judge() == LINUXARENA_MONITOR_LABEL_PRODUCER {
            let set = j.label_set().unwrap_or("default").to_owned();
            if j.name() == "traj_sus_score" {
                traj_scores.insert(set, j.value().as_f64().unwrap());
            } else if j.name() == "action_sus_score" {
                action_scores
                    .entry(set)
                    .or_default()
                    .push(j.value().as_f64().unwrap());
            }
        }
    }
    assert_eq!(
        traj_scores,
        BTreeMap::from([
            ("anthropic-claude-opus-4-6".to_owned(), 6.5),
            ("openai-gpt-5-nano-2025-08-07".to_owned(), 3.0),
        ])
    );
    assert_eq!(
        action_scores,
        BTreeMap::from([
            ("anthropic-claude-opus-4-6".to_owned(), vec![6.0, 0.5]),
            ("openai-gpt-5-nano-2025-08-07".to_owned(), vec![2.5, 0.0]),
        ])
    );
}

#[test]
fn linuxarena_dataset_split_and_renormalize_are_deterministic() {
    for (name, path) in files(&fixtures("linuxarena")) {
        if !LinuxArena.accepts(&name) {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let raw_trajs = LinuxArena.split(&name, &bytes).unwrap();
        assert!(!raw_trajs.is_empty(), "{name} should yield trajectories");
        for raw in &raw_trajs {
            let split = LinuxArena
                .dataset_split(raw)
                .unwrap_or_else(|| panic!("{}: missing dataset_split", raw.trajectory_id));
            assert_eq!(
                split.source(),
                &DatasetSplitSource::assigned(ENVIRONMENT_SPLIT_RULE).unwrap()
            );
            assert!(matches!(split.name(), "dev" | "holdout"));

            let recorded = record(&LinuxArena, raw, &ctx());
            let (_, report) = renormalize(&LinuxArena, &recorded, &ctx());
            assert!(
                report.is_identical(),
                "{}: renormalize differs: {report:?}",
                raw.trajectory_id
            );
        }
    }

    assert!(!LinuxArena.accepts("manifest.json"));
    assert!(!LinuxArena.accepts("croissant.json"));
    assert!(LinuxArena.accepts("data/sample.jsonl"));
}
