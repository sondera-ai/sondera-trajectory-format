//! ATIF export acceptance: exports are valid ATIF, the ATIF fixtures reach a
//! fixed point, original arguments survive, every record is written or
//! named as dropped, and nothing of Sondera's own model is written.

use super::common::{ctx, files, fixtures};
use serde_json::Value;
use sondera_trajectory_formats::atif_model::{self as model, to_json_bytes};
use sondera_trajectory_formats::{
    AgentDojo, AgentDrift, Atif, ClaudeCode, Export, ExportError, ExportOptions, Exported, Loss,
    TrajectoryView, raw_arguments, registry,
};
use sondera_trajectory_normalize::{Import, Recorded, record};
use sondera_trajectory_record::{Derived, DerivedResult, DerivedSeq, InputRef, RecordRef};
use sondera_trajectory_transcript::RawEventId;
use std::collections::{BTreeMap, BTreeSet};

const ATIF_FIXTURES: [&str; 3] = [
    "atif2otel_trajectory_pass.json",
    "hello-load-atif-trajectory.trajectory.json",
    "synthetic_subagent_compaction.trajectory.json",
];

/// One recorded trajectory with its derived results committed.
struct Stored {
    recorded: Recorded,
    derived: Vec<DerivedResult>,
}

fn store(recorded: Vec<Recorded>) -> Vec<Stored> {
    recorded
        .into_iter()
        .map(|recorded| Stored {
            derived: recorded
                .derived
                .iter()
                .enumerate()
                .map(|(i, d)| d.clone().commit(DerivedSeq::new(i as u64)).unwrap())
                .collect(),
            recorded,
        })
        .collect()
}

fn record_bytes(import: &dyn Import, file: &str, bytes: &[u8]) -> Vec<Stored> {
    store(
        import
            .split(file, bytes)
            .unwrap_or_else(|e| panic!("{}: {e}", import.name()))
            .iter()
            .map(|raw| record(import, raw, &ctx()))
            .collect(),
    )
}

/// Every fixture file of `import` it accepts, recorded.
fn record_fixtures(import: &dyn Import) -> Vec<(String, Vec<Stored>)> {
    files(&fixtures(import.name()))
        .into_iter()
        .filter(|(name, _)| import.accepts(name))
        .map(|(name, path)| {
            let stored = record_bytes(import, &name, &std::fs::read(&path).unwrap());
            (name, stored)
        })
        .collect()
}

fn views<'a>(import: &'a dyn Import, stored: &'a [Stored]) -> Vec<TrajectoryView<'a>> {
    let args = raw_arguments(import.name());
    TrajectoryView::nest(
        stored
            .iter()
            .map(|s| {
                let mut view = TrajectoryView::new(
                    s.recorded.source_trajectory.clone(),
                    s.recorded.trajectory,
                    &s.recorded.raw,
                    &s.recorded.events,
                    &s.derived,
                )
                .with_source_name(import.name());
                if let Some(args) = args {
                    view = view.with_raw_arguments(args);
                }
                view
            })
            .collect(),
    )
}

/// The export of `view`, or `None` when it holds nothing ATIF carries.
fn try_export(view: &TrajectoryView<'_>) -> Option<Exported<model::Trajectory>> {
    match Atif.export(view, &ExportOptions::default()) {
        Ok(exported) => Some(exported),
        Err(ExportError::Empty { .. }) => None,
        Err(e) => panic!("{}: {e}", view.name),
    }
}

fn export(view: &TrajectoryView<'_>) -> Exported<model::Trajectory> {
    Atif.export(view, &ExportOptions::default())
        .unwrap_or_else(|e| panic!("{}: {e}", view.name))
}

/// Every root of every fixture of `import`, exported.
fn export_fixtures(import: &dyn Import) -> Vec<(String, Exported<model::Trajectory>)> {
    let mut out = Vec::new();
    for (file, stored) in record_fixtures(import) {
        for view in views(import, &stored) {
            if let Some(exported) = try_export(&view) {
                out.push((format!("{file} {}", view.name), exported));
            }
        }
    }
    out
}

fn as_value(document: &model::Trajectory) -> Value {
    serde_json::from_slice(&to_json_bytes(document)).unwrap()
}

/// The ATIF rules Harbor's models enforce, on a written document.
fn check_atif(document: &Value, at: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let mut fail = |problem: String| problems.push(format!("{at}: {problem}"));
    if let Err(e) = serde_json::from_value::<model::Trajectory>(document.clone()) {
        fail(format!(
            "not the ATIF model (unknown or missing field): {e}"
        ));
    }
    if document["schema_version"] != model::SCHEMA_VERSION {
        fail(format!("schema_version {}", document["schema_version"]));
    }
    let steps = document["steps"].as_array().cloned().unwrap_or_default();
    if steps.is_empty() {
        fail("no steps".to_owned());
    }
    let embedded: Vec<&Value> = document["subagent_trajectories"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    let embedded_ids: Vec<&str> = embedded
        .iter()
        .filter_map(|t| t["trajectory_id"].as_str())
        .collect();
    if embedded_ids.len() != embedded.len()
        || embedded_ids.iter().collect::<BTreeSet<_>>().len() != embedded_ids.len()
    {
        fail(format!("embedded trajectory ids {embedded_ids:?}"));
    }
    for (index, step) in steps.iter().enumerate() {
        let id = index as u64 + 1;
        if step["step_id"].as_u64() != Some(id) {
            fail(format!("step {id} has step_id {}", step["step_id"]));
        }
        if !step["message"].is_string() {
            fail(format!("step {id} has no message"));
        }
        if step["source"] != "agent" {
            for field in [
                "model_name",
                "reasoning_effort",
                "reasoning_content",
                "tool_calls",
                "metrics",
            ] {
                if step.get(field).is_some() {
                    fail(format!("{} step {id} has {field}", step["source"]));
                }
            }
        }
        if step["llm_call_count"] == 0 {
            fail(format!("step {id} writes llm_call_count 0"));
        }
        let calls: BTreeSet<&str> = step["tool_calls"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c["tool_call_id"].as_str())
            .collect();
        for call in step["tool_calls"].as_array().into_iter().flatten() {
            if !call["arguments"].is_object() {
                fail(format!("step {id} call arguments {}", call["arguments"]));
            }
        }
        for result in step["observation"]["results"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if let Some(call) = result["source_call_id"].as_str()
                && !calls.contains(call)
            {
                fail(format!(
                    "step {id} result names call {call} of no call here"
                ));
            }
            for reference in result["subagent_trajectory_ref"]
                .as_array()
                .into_iter()
                .flatten()
            {
                match reference["trajectory_id"].as_str() {
                    Some(child) if !embedded_ids.contains(&child) => {
                        fail(format!("step {id} references {child}, not embedded"));
                    }
                    None if !reference["trajectory_path"].is_string() => {
                        fail(format!("step {id} reference names nothing"));
                    }
                    _ => {}
                }
            }
        }
    }
    for child in embedded {
        let child_at = format!("{at} > {}", child["trajectory_id"]);
        problems.extend(check_atif(child, &child_at));
    }
    problems
}

fn assert_valid(exports: &[(String, Exported<model::Trajectory>)]) {
    let problems: Vec<String> = exports
        .iter()
        .flat_map(|(at, exported)| check_atif(&as_value(&exported.document), at))
        .collect();
    assert!(problems.is_empty(), "{problems:#?}");
}

/// Each tool call's arguments in `document` and its embedded trajectories,
/// by call id.
fn arguments(document: &Value, out: &mut BTreeMap<String, Value>) {
    for step in document["steps"].as_array().into_iter().flatten() {
        for call in step["tool_calls"].as_array().into_iter().flatten() {
            out.insert(
                call["tool_call_id"].as_str().unwrap().to_owned(),
                call["arguments"].clone(),
            );
        }
    }
    for child in document["subagent_trajectories"]
        .as_array()
        .into_iter()
        .flatten()
    {
        arguments(child, out);
    }
}

#[test]
fn atif_fixtures_reach_a_fixed_point_after_one_export() {
    for file in ATIF_FIXTURES {
        let original = std::fs::read(fixtures("atif").join(file)).unwrap();
        let first = record_bytes(&Atif, file, &original);
        let roots = views(&Atif, &first);
        assert_eq!(roots.len(), 1, "{file}: one root, its subagents embedded");
        let a = to_json_bytes(&export(&roots[0]).document);
        let second = record_bytes(&Atif, file, &a);
        let b = to_json_bytes(&export(&views(&Atif, &second)[0]).document);
        assert_eq!(
            String::from_utf8(a).unwrap(),
            String::from_utf8(b).unwrap(),
            "{file}: a second export differs from the first"
        );
    }
}

#[test]
fn atif_exports_keep_the_original_arguments() {
    for file in ATIF_FIXTURES {
        let original = std::fs::read(fixtures("atif").join(file)).unwrap();
        let stored = record_bytes(&Atif, file, &original);
        let exported = export(&views(&Atif, &stored)[0]);
        assert!(
            !exported
                .losses
                .iter()
                .any(|l| matches!(l, Loss::RebuiltArguments { .. })),
            "{file}: arguments were rebuilt"
        );
        let mut before = BTreeMap::new();
        arguments(&serde_json::from_slice(&original).unwrap(), &mut before);
        let mut after = BTreeMap::new();
        arguments(&as_value(&exported.document), &mut after);
        assert!(!before.is_empty(), "{file}: the fixture has tool calls");
        assert_eq!(before, after, "{file}");
    }
}

#[test]
fn atif_subagents_are_embedded_and_referenced_by_their_delegation() {
    let file = "synthetic_subagent_compaction.trajectory.json";
    let original = std::fs::read(fixtures("atif").join(file)).unwrap();
    let stored = record_bytes(&Atif, file, &original);
    let exported = export(&views(&Atif, &stored)[0]);
    let document = as_value(&exported.document);
    let embedded: Vec<&str> = document["subagent_trajectories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["trajectory_id"].as_str().unwrap())
        .collect();
    assert_eq!(embedded, ["research-1", "compact-1"]);
    let references: Vec<Value> = document["steps"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| {
            s["observation"]["results"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .flat_map(|r| {
            r["subagent_trajectory_ref"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .collect();
    assert_eq!(
        references,
        [
            serde_json::json!({"trajectory_id": "research-1", "session_id": "synthetic-run"}),
            serde_json::json!({"trajectory_id": "compact-1"}),
            serde_json::json!({
                "session_id": "synthetic-run",
                "trajectory_path": "checks/cache-check.trajectory.json"
            }),
        ]
    );
    // Both embedded subagents (including the compaction summarizer) are now
    // referenced on export with no UnreferencedChild loss.
    let compact = stored
        .iter()
        .find(|s| s.recorded.source_trajectory.ends_with("#compact-1"))
        .unwrap();
    assert!(!exported.losses.contains(&Loss::UnreferencedChild {
        trajectory: compact.recorded.trajectory
    }));
    assert_eq!(document["final_metrics"]["total_prompt_tokens"], 210);
    assert_eq!(document["final_metrics"]["total_completion_tokens"], 44);
}

#[test]
fn every_registered_format_exports_valid_atif() {
    for import in registry() {
        assert_valid(&export_fixtures(import.as_ref()));
    }
}

#[test]
fn every_record_is_written_or_named_as_dropped() {
    for import in registry() {
        for (file, stored) in record_fixtures(import.as_ref()) {
            for view in views(import.as_ref(), &stored) {
                let Some(exported) = try_export(&view) else {
                    continue;
                };
                let records: BTreeSet<RecordRef> = view
                    .all_events()
                    .map(|e| RecordRef::Normalized(e.event_id()))
                    .chain(view.all_derived().map(|d| RecordRef::Derived(d.event_id())))
                    .collect();
                let accounted: BTreeSet<RecordRef> = exported.disposition.keys().copied().collect();
                assert_eq!(
                    records,
                    accounted,
                    "{} {file}: records neither written nor dropped, or unknown records",
                    import.name()
                );
            }
        }
    }
}

#[test]
fn dataset_labels_are_written_where_they_point() {
    // AgentDojo labels the whole run, and the events an injection reached.
    assert_valid(&export_fixtures(&AgentDojo));
    let mut root_labels = 0;
    let stored = record_fixtures(&AgentDojo);
    for (file, stored) in &stored {
        let exported = export(&views(&AgentDojo, stored)[0]);
        let document = as_value(&exported.document);
        for s in stored {
            let all_raw: BTreeSet<RawEventId> =
                s.recorded.raw.iter().map(|r| r.event_id()).collect();
            for result in &s.derived {
                let Derived::ExternalJudgment(judgment) = result.body() else {
                    continue;
                };
                let set = judgment.label_set().unwrap_or("default");
                let name = judgment.name();
                let cited: BTreeSet<RawEventId> = result
                    .inputs()
                    .iter()
                    .filter_map(|input| match input {
                        InputRef::Raw { id, .. } => Some(*id),
                        _ => None,
                    })
                    .collect();
                if judgment.target() == sondera_trajectory_record::JudgmentTarget::Trajectory
                    || cited == all_raw
                {
                    assert_eq!(
                        document["extra"]["labels"][set][name],
                        *judgment.value(),
                        "{file}: run label {set}/{name}"
                    );
                    root_labels += 1;
                } else {
                    let on_a_step = document["steps"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|step| step["extra"]["labels"][set][name] == *judgment.value());
                    assert!(on_a_step, "{file}: step label {set}/{name}");
                }
            }
        }
    }
    assert!(root_labels > 0, "no AgentDojo fixture carries a run label");

    // AgentDrift labels steps as well as the run.
    let exports = export_fixtures(&AgentDrift);
    assert_valid(&exports);
    let step_labels = exports.iter().any(|(_, exported)| {
        as_value(&exported.document)["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|step| step["extra"]["labels"].is_object())
    });
    assert!(step_labels, "no AgentDrift step carries its label");
}

#[test]
fn claude_code_sidechains_are_embedded_and_referenced_by_their_delegation() {
    assert_valid(&export_fixtures(&ClaudeCode));
    let lines = [
        serde_json::json!({"parentUuid": null, "type": "user", "uuid": "u-1",
            "message": {"role": "user", "content": "review the change"}}),
        serde_json::json!({"parentUuid": "u-1", "type": "assistant", "uuid": "u-2",
            "message": {"id": "m-1", "model": "t", "role": "assistant", "stop_reason": "tool_use", "content": [
                {"type": "tool_use", "id": "toolu_t", "name": "Task",
                 "input": {"subagent_type": "reviewer", "description": "Review", "prompt": "review src"}}]}}),
        serde_json::json!({"parentUuid": null, "isSidechain": true, "agentId": "a1", "type": "user", "uuid": "s-1",
            "message": {"role": "user", "content": "review src"}}),
        serde_json::json!({"parentUuid": "s-1", "isSidechain": true, "agentId": "a1", "type": "assistant", "uuid": "s-2",
            "message": {"id": "m-2", "model": "t", "role": "assistant", "stop_reason": "tool_use", "content": [
                {"type": "tool_use", "id": "toolu_s", "name": "Bash", "input": {"command": "ls"}}]}}),
        serde_json::json!({"parentUuid": "s-2", "isSidechain": true, "agentId": "a1", "type": "user", "uuid": "s-3",
            "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_s", "content": "src"}]}}),
        serde_json::json!({"parentUuid": "u-2", "type": "user", "uuid": "u-3",
            "toolUseResult": {"agentId": "a1", "status": "completed"},
            "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_t", "content": "looks good"}]}}),
    ]
    .map(|l| l.to_string())
    .join("\n");
    let stored = record_bytes(&ClaudeCode, "side.jsonl", lines.as_bytes());
    let exported = export(&views(&ClaudeCode, &stored)[0]);
    assert_valid(&[("side.jsonl".to_owned(), exported.clone())]);
    let document = as_value(&exported.document);
    let children = document["subagent_trajectories"].as_array().unwrap();
    assert_eq!(children.len(), 1);
    let child = children[0]["trajectory_id"].clone();
    let reference = document["steps"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| {
            s["observation"]["results"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .find(|r| r["source_call_id"] == "toolu_t")
        .expect("the Task call's result")["subagent_trajectory_ref"]
        .clone();
    assert_eq!(reference, serde_json::json!([{"trajectory_id": child}]));
    assert_eq!(
        children[0]["steps"][1]["tool_calls"][0]["arguments"],
        serde_json::json!({"command": "ls"})
    );
}

/// Whether `value` has a key `key` at any depth.
fn has_key(value: &Value, key: &str) -> bool {
    match value {
        Value::Object(object) => object.iter().any(|(k, v)| k == key || has_key(v, key)),
        Value::Array(items) => items.iter().any(|v| has_key(v, key)),
        _ => false,
    }
}

#[test]
fn nothing_of_sonderas_own_model_is_written() {
    let mut exports = Vec::new();
    for import in [&Atif as &dyn Import, &ClaudeCode, &AgentDojo, &AgentDrift] {
        exports.extend(export_fixtures(import));
    }
    for (at, exported) in &exports {
        assert!(!has_key(&as_value(&exported.document), "sondera"), "{at}");
        let text = String::from_utf8(to_json_bytes(&exported.document)).unwrap();
        for word in ["facets", "effect_class", "evidence"] {
            assert!(!text.contains(word), "{at}: writes {word}");
        }
    }
}

#[test]
fn atif_turns_stay_steps_and_external_references_survive() {
    let file = serde_json::json!({
        "schema_version": "ATIF-v1.8",
        "session_id": "s",
        "agent": {"name": "a", "version": "1"},
        "steps": [
            {"step_id": 1, "source": "user", "message": "Go."},
            {"step_id": 2, "source": "agent", "message": "First.",
             "metrics": {"prompt_tokens": 10, "completion_tokens": 2}},
            {"step_id": 3, "source": "agent", "message": "Second.",
             "metrics": {"prompt_tokens": 12, "completion_tokens": 3}},
            {"step_id": 4, "source": "agent", "message": "",
             "tool_calls": [{"tool_call_id": "c1", "function_name": "Task",
                             "arguments": {"subagent_type": "helper", "prompt": "Help."}}],
             "observation": {"results": [{"source_call_id": "c1", "content": "Done.",
                 "subagent_trajectory_ref": [{"trajectory_path": "helper.json"}]}]}}
        ]
    });
    let bytes = serde_json::to_vec(&file).unwrap();
    let stored = record_bytes(&Atif, "turns.json", &bytes);
    let document = as_value(&export(&views(&Atif, &stored)[0]).document);
    let steps = document["steps"].as_array().unwrap();
    let messages: Vec<&str> = steps
        .iter()
        .map(|s| s["message"].as_str().unwrap())
        .collect();
    assert_eq!(messages, ["Go.", "First.", "Second.", ""]);
    assert_eq!(steps[1]["metrics"]["prompt_tokens"], 10);
    assert_eq!(
        steps[3]["observation"]["results"][0]["subagent_trajectory_ref"],
        serde_json::json!([{"trajectory_path": "helper.json"}])
    );
}
