//! Integration acceptance tests for the Antigravity (`agy`) transcript importer.

use super::common::{ctx, fixtures};
use super::{
    assert_no_credentials, capability, events, invokes, model_calls, record_all, record_bytes,
    unread_kinds,
};
use serde_json::{Value, json};
use sondera_trajectory_formats::atif_model::to_json_bytes;
use sondera_trajectory_formats::labels::{LabelDerivation, Location, ProducerClass};
use sondera_trajectory_formats::{
    Agy, Atif, Export, ExportOptions, RawArguments, TrajectoryView, raw_arguments, source_labels,
};
use sondera_trajectory_normalize::pairing::POSITION_RULE;
use sondera_trajectory_normalize::{Recorded, coverage, renormalize};
use sondera_trajectory_record::{
    Action, Body, CaptureSupport, ConfigComponent, ContextChannel, DerivedSeq, FailureKind,
    Lifecycle, Link, LinkRel, Observation, Observed, Origin, Outcome, OutcomeUnknownReason, Role,
    State, Structured, Targets, ToolRef, UnavailableReason,
};
use std::collections::BTreeMap;

#[test]
fn agy_fixture_reconstructs_events_usage_channels_and_renormalizes() {
    let recorded = record_all(&Agy, &fixtures("agy"));
    assert_eq!(recorded.len(), 1);
    let t = &recorded[0];

    assert_no_credentials(t);
    let (_, report) = renormalize(&Agy, t, &ctx());
    assert!(
        report.is_identical(),
        "re-normalization drifted: {report:?}"
    );

    let cap = capability(t).expect("capability declared on head");
    assert_eq!(cap.tool_results, CaptureSupport::Supported);
    assert_eq!(cap.source_timestamps, CaptureSupport::Supported);
    assert_eq!(cap.model_calls, CaptureSupport::Supported);
    assert_eq!(cap.lifecycle_end, CaptureSupport::Unsupported);
    assert_eq!(cap.subagent_transcripts, CaptureSupport::Unknown);
    for component in ConfigComponent::ALL {
        assert_eq!(cap.config.get(&component), Some(&CaptureSupport::Unknown));
    }

    // All tool invocations stay under `builtin/antigravity` and carry a
    // `Matched` `ProducedBy` link (`same-step`), never `Resolved`.
    let calls = invokes(&recorded);
    assert_eq!(calls.len(), 4);
    assert!(
        calls
            .iter()
            .all(|i| i.tool.namespace() == "builtin/antigravity"),
        "unexpected tool namespaces: {:?}",
        calls.iter().map(|i| i.tool.namespace()).collect::<Vec<_>>()
    );
    for event in events(&recorded).filter(|e| matches!(e.body(), Body::Action(Action::Invoke(_)))) {
        let produced: Vec<_> = event
            .links()
            .iter()
            .filter(|l| *l.rel() == LinkRel::ProducedBy)
            .collect();
        assert_eq!(produced.len(), 1);
        assert!(
            matches!(produced[0].origin(), Origin::Matched { rule } if rule.as_str() == "same-step")
                && matches!(produced[0].targets(), Targets::One(_)),
            "expected Matched(same-step) / One, got {:?}",
            produced[0]
        );
    }

    // Token usage adds uncached `input_tokens` and `cache_read_tokens`.
    let mcalls = model_calls(&recorded);
    assert_eq!(mcalls.len(), 5);
    let first_usage = mcalls[0].usage.known().expect("first call reports usage");
    assert_eq!(first_usage.input, 1200);
    assert_eq!(first_usage.output, 150);
    assert_eq!(first_usage.cache_read_input, Some(200));
    assert!(mcalls[4].response.is_some());

    // Context channels distinguish explicit user input, ephemeral reminders,
    // queued system notifications, and compaction summaries.
    let channels: Vec<(ContextChannel, Observed<Role>)> = events(&recorded)
        .filter_map(|e| match e.body() {
            Body::Observation(Observation::ContextEntry {
                channel,
                claimed_role,
                ..
            }) => Some((*channel, *claimed_role)),
            _ => None,
        })
        .collect();
    assert_eq!(
        channels,
        vec![
            (ContextChannel::UserPrompt, Observed::Known(Role::User)),
            (ContextChannel::System, Observed::Known(Role::System)),
            (ContextChannel::QueuedInput, Observed::Known(Role::System)),
            (
                ContextChannel::CompactionSummary,
                Observed::Known(Role::System)
            ),
        ]
    );

    // Compaction state is emitted for CHECKPOINT.
    let compactions: Vec<_> = events(&recorded)
        .filter_map(|e| match e.body() {
            Body::State(State::Compaction(c)) => Some(c),
            _ => None,
        })
        .collect();
    assert_eq!(compactions.len(), 1);
    assert_eq!(compactions[0].trigger, "checkpoint");
    assert!(compactions[0].summary.is_some());

    // Tool result outcomes: DONE -> Succeeded, RUNNING -> Unknown(NotReported),
    // DONE (subagent) -> Succeeded, ERROR -> Failed(ToolError).
    let outcomes: Vec<&Outcome> = events(&recorded)
        .filter_map(|e| match e.body() {
            Body::Observation(Observation::ToolResult(r)) => Some(&r.outcome),
            _ => None,
        })
        .collect();
    assert_eq!(outcomes.len(), 4);
    assert_eq!(outcomes[0], &Outcome::Succeeded);
    assert_eq!(
        outcomes[1],
        &Outcome::Unknown {
            reason: OutcomeUnknownReason::NotReported,
        }
    );
    assert_eq!(outcomes[2], &Outcome::Succeeded);
    assert!(matches!(
        outcomes[3],
        Outcome::Failed {
            kind: FailureKind::ToolError,
            ..
        }
    ));

    // `invoke_subagent` records `Lifecycle::SubagentStarted` without a child id.
    let starts: Vec<_> = events(&recorded)
        .filter_map(|e| match e.body() {
            Body::State(State::Lifecycle(Lifecycle::SubagentStarted { child, child_agent })) => {
                Some((*child, child_agent.as_str()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        starts,
        vec![(
            Observed::Unavailable(UnavailableReason::NotExposed),
            "Codebase Researcher"
        )]
    );
    assert_eq!(coverage(&recorded).gaps("child_missing"), 1);

    // `CONVERSATION_HISTORY` is counted as benign unread.
    let unread: BTreeMap<String, bool> = unread_kinds(t).into_iter().collect();
    assert_eq!(unread.get("CONVERSATION_HISTORY"), Some(&true));

    // Registry metadata: `raw_arguments` and `source_labels`.
    assert!(raw_arguments("agy").is_some());
    let labels = source_labels("agy").expect("agy registered in source_labels");
    let profile = labels.label_profile();
    assert_eq!(profile.producer_class, ProducerClass::Ours);
    assert_eq!(profile.location, Location::Unlocated);
    assert_eq!(labels.derive_labels(&[]), LabelDerivation::Unlabelled);
}

#[test]
fn agy_compact_transcript_decodes_json_string_args_and_preserves_truncated_fields() {
    let lines = [
        json!({
            "step_index": 0,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:00Z",
            "model": "gemini-4-neon-high",
            "tool_calls": [
                {
                    "name": "run_command",
                    "args": {
                        "CommandLine": "\"echo hi\"",
                        "WaitMsBeforeAsync": "5000",
                        "IsDaemon": "false",
                        "Big": "\"prefix\n<truncated 120 bytes>\nsuffix\""
                    }
                }
            ],
            "truncated_fields": ["tool_calls"]
        }),
        json!({
            "step_index": 1,
            "source": "MODEL",
            "type": "GENERIC",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:01Z",
            "content": "hi"
        }),
    ]
    .into_iter()
    .map(|v| v.to_string())
    .collect::<Vec<_>>()
    .join("\n");

    let recorded = record_bytes(&Agy, "compact/transcript.jsonl", lines.as_bytes());
    let calls = invokes(&recorded);
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].tool,
        ToolRef::builtin("antigravity", "run_command")
    );
    let Structured::Inline(args) = &calls[0].arguments else {
        panic!("expected inline decoded arguments");
    };
    assert_eq!(args["CommandLine"], json!("echo hi"));
    assert_eq!(args["WaitMsBeforeAsync"], json!(5000));
    assert_eq!(args["IsDaemon"], json!(false));
    assert_eq!(
        args["Big"],
        json!("\"prefix\n<truncated 120 bytes>\nsuffix\"")
    );

    // `RawArguments` produces the same decoded map for compact calls and leaves
    // untruncated full-transcript objects untouched.
    let compact_call = json!({
        "name": "read_file",
        "args": {"Path": "\"/repo/lib.rs\"", "StartLine": "10"}
    });
    assert_eq!(
        Agy.tool_arguments(&compact_call).as_deref(),
        Some(&json!({"Path": "/repo/lib.rs", "StartLine": 10}))
    );
    let full_call = json!({
        "name": "read_file",
        "args": {"Path": "/repo/lib.rs", "StartLine": 10}
    });
    assert_eq!(
        Agy.tool_arguments(&full_call).as_deref(),
        Some(&json!({"Path": "/repo/lib.rs", "StartLine": 10}))
    );

    // Full-transcript string arguments that happen to look like JSON primitives
    // (such as `"true"` or `"42"`) must stay strings in both normalization and
    // `RawArguments::tool_arguments`.
    let full_literal_lines = [
        json!({
            "step_index": 0,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:00Z",
            "model": "gemini-4-neon-high",
            "tool_calls": [
                {"name": "run_command", "args": {"CommandLine": "true"}},
                {"name": "search_web", "args": {"query": "42"}}
            ]
        }),
        json!({
            "step_index": 1,
            "source": "MODEL",
            "type": "GENERIC",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:01Z",
            "content": "ok"
        }),
    ]
    .into_iter()
    .map(|v| v.to_string())
    .collect::<Vec<_>>()
    .join("\n");
    let full_recorded = record_bytes(
        &Agy,
        "session/transcript_full.jsonl",
        full_literal_lines.as_bytes(),
    );
    let full_calls = invokes(&full_recorded);
    assert_eq!(full_calls.len(), 2);
    let Structured::Inline(cmd_args) = &full_calls[0].arguments else {
        panic!("expected inline arguments for run_command");
    };
    let Structured::Inline(search_args) = &full_calls[1].arguments else {
        panic!("expected inline arguments for search_web");
    };
    assert_eq!(cmd_args["CommandLine"], json!("true"));
    assert_eq!(search_args["query"], json!("42"));
    let cmd_call = json!({"name": "run_command", "args": {"CommandLine": "true"}});
    assert_eq!(
        Agy.tool_arguments(&cmd_call).as_deref(),
        Some(&json!({"CommandLine": "true"}))
    );
    let search_call = json!({"name": "search_web", "args": {"query": "42"}});
    assert_eq!(
        Agy.tool_arguments(&search_call).as_deref(),
        Some(&json!({"query": "42"}))
    );

    // Compact `transcript.jsonl` re-normalizes identically from stored raw units.
    let (_, report) = renormalize(&Agy, &recorded[0], &ctx());
    assert!(
        report.is_identical(),
        "compact re-normalization drifted: {report:?}"
    );
}

fn export_agy_tool_args(recorded: &Recorded) -> Vec<Value> {
    let derived: Vec<_> = recorded
        .derived
        .iter()
        .enumerate()
        .map(|(i, d)| d.clone().commit(DerivedSeq::new(i as u64)).unwrap())
        .collect();
    let view = TrajectoryView::new(
        recorded.source_trajectory.clone(),
        recorded.trajectory,
        &recorded.raw,
        &recorded.events,
        &derived,
    )
    .with_source_name("agy")
    .with_raw_arguments(&Agy);
    let exported = Atif.export(&view, &ExportOptions::default()).unwrap();
    let doc: Value = serde_json::from_slice(&to_json_bytes(&exported.document)).unwrap();
    doc["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|step| step["tool_calls"].as_array().into_iter().flatten())
        .map(|tc| tc["arguments"].clone())
        .collect()
}

#[test]
fn agy_normalization_and_atif_export_agree_on_ambiguous_compact_and_full_args() {
    // Case 1: compact `transcript.jsonl` call whose args are only stringified
    // numbers/booleans (no quoted string or truncation marker). Both normalized
    // `Invoke` and ATIF export via `RawArguments` must decode to native values.
    let compact_lines = [
        json!({
            "step_index": 0,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:00Z",
            "model": "gemini-4-neon-high",
            "tool_calls": [
                {
                    "name": "schedule",
                    "args": {"DurationSeconds": "30", "IsDaemon": "false"}
                }
            ]
        }),
        json!({
            "step_index": 1,
            "source": "MODEL",
            "type": "GENERIC",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:01Z",
            "content": "scheduled"
        }),
    ]
    .into_iter()
    .map(|v| v.to_string())
    .collect::<Vec<_>>()
    .join("\n");

    let compact_rec = record_bytes(&Agy, "conv/transcript.jsonl", compact_lines.as_bytes());
    let compact_calls = invokes(&compact_rec);
    let Structured::Inline(compact_args) = &compact_calls[0].arguments else {
        panic!("expected inline decoded arguments");
    };
    let expected_compact = json!({"DurationSeconds": 30, "IsDaemon": false});
    assert_eq!(compact_args, &expected_compact);
    assert_eq!(
        export_agy_tool_args(&compact_rec[0]),
        vec![expected_compact]
    );
    let (_, report) = renormalize(&Agy, &compact_rec[0], &ctx());
    assert!(
        report.is_identical(),
        "compact numeric/bool re-normalization drifted: {report:?}"
    );

    // Case 2: full transcript (both `transcript_full.jsonl` and a renamed
    // `<id>.jsonl` containing another normal call) with a quoted-phrase string
    // arg and a `"true"` string arg. Neither normalization nor ATIF export may
    // strip the quotes or coerce `"true"` to a boolean.
    let full_lines = [
        json!({
            "step_index": 0,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:00Z",
            "model": "gemini-4-neon-high",
            "tool_calls": [
                {"name": "search_web", "args": {"query": "\"exact phrase\""}},
                {"name": "run_command", "args": {"CommandLine": "true"}},
                {"name": "read_file", "args": {"Path": "/workspace/a.rs"}}
            ]
        }),
        json!({
            "step_index": 1,
            "source": "MODEL",
            "type": "GENERIC",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:01Z",
            "content": "ok"
        }),
    ]
    .into_iter()
    .map(|v| v.to_string())
    .collect::<Vec<_>>()
    .join("\n");

    for file_name in ["conv/transcript_full.jsonl", "conv-renamed.jsonl"] {
        let full_rec = record_bytes(&Agy, file_name, full_lines.as_bytes());
        let calls = invokes(&full_rec);
        let expected = vec![
            json!({"query": "\"exact phrase\""}),
            json!({"CommandLine": "true"}),
            json!({"Path": "/workspace/a.rs"}),
        ];
        let normalized: Vec<Value> = calls
            .iter()
            .map(|c| match &c.arguments {
                Structured::Inline(v) => v.clone(),
                other => panic!("{file_name}: expected inline arguments, got {other:?}"),
            })
            .collect();
        assert_eq!(normalized, expected, "{file_name}: normalized mismatch");
        assert_eq!(
            export_agy_tool_args(&full_rec[0]),
            expected,
            "{file_name}: ATIF export mismatch"
        );
        let (_, report) = renormalize(&Agy, &full_rec[0], &ctx());
        assert!(
            report.is_identical(),
            "{file_name}: full re-normalization drifted: {report:?}"
        );
    }

    // Case 3: `transcript_full.jsonl` whose sole call looks compact on its own
    // (`{"query": "\"exact phrase\""}`) still stays full because the
    // `transcript_full.jsonl` basename overrides content detection.
    let sole_quoted_full = json!({
        "step_index": 0,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "created_at": "2026-12-03T10:00:00Z",
        "model": "gemini-4-neon-high",
        "tool_calls": [
            {"name": "search_web", "args": {"query": "\"exact phrase\""}}
        ]
    })
    .to_string();
    let sole_rec = record_bytes(
        &Agy,
        "solo/transcript_full.jsonl",
        sole_quoted_full.as_bytes(),
    );
    let sole_calls = invokes(&sole_rec);
    let Structured::Inline(sole_args) = &sole_calls[0].arguments else {
        panic!("expected inline arguments for sole search_web");
    };
    let expected_sole = json!({"query": "\"exact phrase\""});
    assert_eq!(sole_args, &expected_sole);
    let exported_sole = export_agy_tool_args(&sole_rec[0]);
    assert_eq!(exported_sole, vec![expected_sole]);
    let (_, report) = renormalize(&Agy, &sole_rec[0], &ctx());
    assert!(
        report.is_identical(),
        "sole full re-normalization drifted: {report:?}"
    );
}

#[test]
fn agy_parallel_tool_calls_stay_ambiguous_without_fabricating_certainty() {
    let lines = [
        json!({
            "step_index": 0,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:00Z",
            "model": "gemini-4-neon-high",
            "tool_calls": [
                {"name": "read_file", "args": {"Path": "/a.rs"}},
                {"name": "read_file", "args": {"Path": "/b.rs"}}
            ]
        }),
        json!({
            "step_index": 1,
            "source": "MODEL",
            "type": "GENERIC",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:01Z",
            "content": "contents of a"
        }),
        json!({
            "step_index": 2,
            "source": "MODEL",
            "type": "GENERIC",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:02Z",
            "content": "contents of b"
        }),
    ]
    .into_iter()
    .map(|v| v.to_string())
    .collect::<Vec<_>>()
    .join("\n");

    let recorded = record_bytes(&Agy, "parallel.jsonl", lines.as_bytes());
    let result_links: Vec<&Link> = events(&recorded)
        .filter(|e| matches!(e.body(), Body::Observation(Observation::ToolResult(_))))
        .flat_map(|e| e.links())
        .filter(|l| *l.rel() == LinkRel::ResultOf)
        .collect();
    assert_eq!(result_links.len(), 2);
    for link in result_links {
        assert!(
            matches!(link.origin(), Origin::Matched { rule } if *rule == POSITION_RULE)
                && matches!(link.targets(), Targets::Ambiguous(candidates) if candidates.len() == 2),
            "parallel unkeyed results must stay Ambiguous, got {link:?}"
        );
    }
}

#[test]
fn agy_handles_implicit_user_canceled_planner_legacy_steps_and_unclassified_kinds() {
    let lines = [
        json!({
            "step_index": 0,
            "source": "USER_IMPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:00Z",
            "content": "auto-continuation"
        }),
        json!({
            "step_index": 1,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "CANCELED",
            "created_at": "2026-12-03T10:00:01Z",
            "model": "gemini-4-neon-high",
            "thinking": "Interrupted turn."
        }),
        json!({
            "step_index": 2,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:02Z",
            "tool_calls": [{"name": "view_file", "args": {"Path": "/x.rs"}}]
        }),
        json!({
            "step_index": 3,
            "source": "MODEL",
            "type": "VIEW_FILE",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:03Z",
            "content": "fn x() {}"
        }),
        json!({
            "step_index": 4,
            "source": "SYSTEM",
            "type": "ERROR_MESSAGE",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:04Z",
            "error": "upstream timeout"
        }),
        json!({
            "step_index": 5,
            "source": "SYSTEM",
            "type": "FUTURE_UNKNOWN_STEP",
            "status": "DONE",
            "created_at": "2026-12-03T10:00:05Z"
        }),
    ]
    .into_iter()
    .map(|v| v.to_string())
    .collect::<Vec<_>>()
    .join("\n");

    let recorded = record_bytes(&Agy, "edge.jsonl", lines.as_bytes());
    let channels: Vec<ContextChannel> = events(&recorded)
        .filter_map(|e| match e.body() {
            Body::Observation(Observation::ContextEntry { channel, .. }) => Some(*channel),
            _ => None,
        })
        .collect();
    assert_eq!(
        channels,
        vec![ContextChannel::QueuedInput, ContextChannel::System]
    );

    let mcalls = model_calls(&recorded);
    assert_eq!(mcalls.len(), 2);
    assert!(matches!(
        mcalls[0].outcome,
        Outcome::Failed {
            kind: FailureKind::Other,
            ..
        }
    ));

    // Legacy `VIEW_FILE` step pairs cleanly as a `ToolResult`.
    let results: Vec<_> = events(&recorded)
        .filter(|e| matches!(e.body(), Body::Observation(Observation::ToolResult(_))))
        .collect();
    assert_eq!(results.len(), 1);
    assert!(results[0].links().iter().any(|l| {
        *l.rel() == LinkRel::ResultOf
            && matches!(l.origin(), Origin::Matched { rule } if *rule == POSITION_RULE)
            && matches!(l.targets(), Targets::One(_))
    }));

    // Unrecognized step type stays unclassified (not benign).
    let unread: BTreeMap<String, bool> = unread_kinds(&recorded[0]).into_iter().collect();
    assert_eq!(unread.get("FUTURE_UNKNOWN_STEP"), Some(&false));

    // Non-object JSON lines count as malformed units.
    let malformed = record_bytes(&Agy, "bad.jsonl", b"[1, 2, 3]\n");
    assert_eq!(coverage(&malformed).malformed_units(), 1);
}
