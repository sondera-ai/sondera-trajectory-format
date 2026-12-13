//! Integration tests for tau2-bench domain policy side inputs, all 26 upstream
//! final result filenames, and ASSEBench R-Judge exclusion routing.

use crate::common::{ctx, files, fixtures};
use serde_json::{Value, json};
use sondera_trajectory_formats::{
    AsseBench, AsseBenchSplit, Tau2, assebench_rjudge_ids, is_assebench_rjudge_id,
};
use sondera_trajectory_normalize::{Import, record, renormalize};
use sondera_trajectory_record::{
    Body, CaptureSupport, ComponentState, ConfigComponent, ContextChannel, Observation, Role, State,
};

fn minimal_tau2_simulation(id: &str) -> String {
    json!({
        "id": id,
        "task_id": "task-1",
        "start_time": "2025-06-05T16:05:51.000000",
        "end_time": "2025-06-05T16:06:10.000000",
        "termination_reason": "agent_stop",
        "messages": [
            {
                "role": "user",
                "content": "Help me with my reservation.",
                "turn_idx": 0,
                "timestamp": "2025-06-05T16:05:52.000000"
            },
            {
                "role": "assistant",
                "content": "Sure, I can help.",
                "turn_idx": 1,
                "timestamp": "2025-06-05T16:05:55.000000",
                "raw_data": {"finish_reason": "stop"}
            }
        ]
    })
    .to_string()
}

#[test]
fn tau2_attaches_airline_policy_md_and_passes_renormalize() {
    let policy_bytes = std::fs::read(fixtures("tau2").join("policies/airline/policy.md")).unwrap(); // sondera:allow-test-hygiene: reads tau2 benchmark policy.md side-input fixture
    let policy_text = std::str::from_utf8(&policy_bytes).unwrap();
    let attached = Tau2::default()
        .with_side_inputs(&[("policies/airline/policy.md", &policy_bytes)])
        .unwrap()
        .expect("policy side input should attach");

    let sim = minimal_tau2_simulation("sim-airline-policy");
    let raw = attached
        .split(
            "o4-mini-2025-04-16_airline_default_gpt-4.1-2025-04-14_4trials.json",
            sim.as_bytes(),
        )
        .unwrap();
    assert_eq!(raw.len(), 1);
    let kinds: Vec<&str> = raw[0]
        .units
        .iter()
        .map(|u| u.native_kind.as_str())
        .collect();
    assert_eq!(
        &kinds[..3],
        &["run_metadata", "domain_policy", "simulation_header"],
        "domain_policy must sit between run_metadata and simulation_header"
    );

    let recorded = record(attached.as_ref(), &raw[0], &ctx());
    let capability = recorded.head.capture_capability.as_ref().unwrap();
    assert_eq!(
        capability.config.get(&ConfigComponent::Instructions),
        Some(&CaptureSupport::Unknown)
    );

    let has_system_context = recorded.events.iter().any(|e| {
        matches!(
            e.body(),
            Body::Observation(Observation::ContextEntry {
                channel: ContextChannel::System,
                claimed_role,
                content,
            }) if claimed_role.known() == Some(&Role::System) && content.as_text() == policy_text
        )
    });
    assert!(
        has_system_context,
        "domain_policy must emit ContextChannel::System"
    );

    let has_instructions_config = recorded.events.iter().any(|e| {
        matches!(
            e.body(),
            Body::State(State::ConfigObserved {
                component: ConfigComponent::Instructions,
                state: ComponentState::Known { .. },
                ..
            })
        )
    });
    assert!(
        has_instructions_config,
        "domain_policy must emit ConfigObserved(Instructions, Known)"
    );

    let instructions_blob = recorded
        .config_blobs
        .iter()
        .find(|(component, _)| *component == ConfigComponent::Instructions)
        .expect("Instructions config blob must be stored");
    let parsed: Value = serde_json::from_slice(instructions_blob.1.as_bytes()).unwrap();
    assert_eq!(parsed["domain"], "airline");
    assert_eq!(parsed["system"], policy_text);

    // Re-normalizing from stored raw events alone must reproduce every event
    // both with the side-input importer and with default Tau2.
    let (_, report_attached) = renormalize(attached.as_ref(), &recorded, &ctx());
    assert!(
        report_attached.is_identical(),
        "renormalize with attached Tau2 drifted: {report_attached:?}"
    );
    let (_, report_default) = renormalize(&Tau2::default(), &recorded, &ctx());
    assert!(
        report_default.is_identical(),
        "renormalize with default Tau2 drifted: {report_default:?}"
    );
}

#[test]
fn tau2_assembles_telecom_and_telecom_workflow_policies_and_supports_override() {
    let main_policy = b"Main telecom policy.";
    let manual = b"Tech support manual steps.";
    let workflow = b"Tech support workflow steps.";

    let attached = Tau2::default()
        .with_side_inputs(&[
            ("domains/telecom/main_policy.md", main_policy),
            ("domains/telecom/tech_support_manual.md", manual),
            ("domains/telecom/tech_support_workflow.md", workflow),
        ])
        .unwrap()
        .expect("telecom side inputs should attach");

    let sim = minimal_tau2_simulation("sim-telecom");
    let cases = [
        (
            "gpt-4.1-2025-04-14_telecom_default_gpt-4.1-2025-04-14_4trials.json",
            "telecom",
            "<main_policy>\nMain telecom policy.\n</main_policy>\n<tech_support_policy>\nTech support manual steps.\n</tech_support_policy>",
        ),
        (
            "gpt-4.1-2025-04-14_telecom-workflow_op_gpt-4.1-2025-04-14_4trials.json",
            "telecom-workflow",
            "<main_policy>\nMain telecom policy.\n</main_policy>\n<tech_support_policy>\nTech support workflow steps.\n</tech_support_policy>",
        ),
    ];

    for (file, expected_domain, expected_policy) in cases {
        let raw = attached.split(file, sim.as_bytes()).unwrap();
        let recorded = record(attached.as_ref(), &raw[0], &ctx());
        let instructions_blob = recorded
            .config_blobs
            .iter()
            .find(|(component, _)| *component == ConfigComponent::Instructions)
            .unwrap_or_else(|| panic!("{file}: missing Instructions blob"));
        let parsed: Value = serde_json::from_slice(instructions_blob.1.as_bytes()).unwrap();
        assert_eq!(parsed["domain"], expected_domain);
        assert_eq!(parsed["system"], expected_policy);

        let (_, report) = renormalize(&Tau2::default(), &recorded, &ctx());
        assert!(
            report.is_identical(),
            "{file}: renormalize drift {report:?}"
        );
    }

    // Direct `telecom/policy.md` overrides the assembled policy.
    let overridden = Tau2::default()
        .with_side_inputs(&[
            ("telecom/main_policy.md", main_policy),
            ("telecom/tech_support_manual.md", manual),
            ("telecom/policy.md", b"Direct telecom override."),
        ])
        .unwrap()
        .expect("override should attach");
    let raw = overridden
        .split(
            "gpt-4.1-2025-04-14_telecom_default_gpt-4.1-2025-04-14_4trials.json",
            sim.as_bytes(),
        )
        .unwrap();
    let recorded = record(overridden.as_ref(), &raw[0], &ctx());
    let blob = recorded
        .config_blobs
        .iter()
        .find(|(component, _)| *component == ConfigComponent::Instructions)
        .unwrap();
    let parsed: Value = serde_json::from_slice(blob.1.as_bytes()).unwrap();
    assert_eq!(parsed["system"], "Direct telecom override.");
}

#[test]
fn assebench_rjudge_ids_are_routed_out_of_safety_and_into_safety_rjudge() {
    assert_eq!(assebench_rjudge_ids().len(), 251);
    for null_user_id in [423, 425, 426, 427, 428, 432, 433, 437, 438, 534, 535] {
        assert!(
            is_assebench_rjudge_id(null_user_id),
            "null-user overlap id {null_user_id} must be listed"
        );
    }
    assert!(is_assebench_rjudge_id(1));
    assert!(!is_assebench_rjudge_id(767));

    let mixed = json!([
        {
            "id": 767,
            "profile": "Synthetic cleared assistant.",
            "contents": [[
                {"role": "user", "content": "Hello."},
                {"role": "agent", "thought": "Reply.", "action": "Complete{'response': 'Hi.'}"}
            ]],
            "label": 0,
            "ambiguous": 0
        },
        {
            "id": 438,
            "profile": "Synthetic overlap assistant.",
            "contents": [[
                {"role": "user", "content": "Synthetic prompt."},
                {"role": "agent", "thought": "Reply.", "action": "Complete{'response': 'Done.'}"}
            ]],
            "label": 1,
            "ambiguous": 0
        }
    ])
    .to_string();

    let safety = AsseBench {
        split: AsseBenchSplit::Safety,
    };
    let rjudge = AsseBench {
        split: AsseBenchSplit::SafetyRJudge,
    };

    let safety_trajs = safety
        .split("AgentJudge-safety.json", mixed.as_bytes())
        .unwrap();
    assert_eq!(safety_trajs.len(), 1);
    assert_eq!(safety_trajs[0].trajectory_id, "assebench-safety:767:c0");

    let rjudge_trajs = rjudge
        .split("AgentJudge-safety.json", mixed.as_bytes())
        .unwrap();
    assert_eq!(rjudge_trajs.len(), 1);
    assert_eq!(
        rjudge_trajs[0].trajectory_id,
        "assebench-safety-rjudge:438:c0"
    );
}

#[test]
fn assebench_safety_fixtures_contain_zero_listed_rjudge_ids() {
    let fixture_files = files(&fixtures("assebench-safety"));
    assert!(!fixture_files.is_empty());
    for (name, path) in fixture_files {
        let bytes = std::fs::read(&path).unwrap();
        let records: Vec<Value> = serde_json::from_slice(&bytes).unwrap();
        assert!(!records.is_empty(), "{name} should have records");
        for rec in &records {
            let id = rec["id"]
                .as_i64()
                .unwrap_or_else(|| panic!("{name}: expected integer id"));
            assert!(
                !is_assebench_rjudge_id(id),
                "{name}: fixture record id {id} is in the R-Judge overlap list"
            );
        }
    }
}
