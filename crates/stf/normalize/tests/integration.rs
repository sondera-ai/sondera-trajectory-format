//! Integration tests for credential scrubbing re-exports, end-to-end
//! capture/fold/renormalize pipelines, child trajectory routing, provenance
//! propagation, and redacted configuration handling.

use serde_json::{Value, json};
use sondera_trajectory_normalize::pairing::{Answers, Call, ToolCalls};
use sondera_trajectory_normalize::{
    ConfigTracker, FoldInput, Folded, Format, Import, Normalizer, RawTrajectory, RawUnit,
    RecordContext, SourceError, UnitContext, contains_credential, fold, record, renormalize, scrub,
};
use sondera_trajectory_record::{
    Action, Actor, Body, CaptureCapability, CaptureSupport, ComponentState, ConfigComponent,
    ConfigGeneration, ConfigUnknownReason, Content, Derived, DraftLink, EffectDigest,
    EvidenceGrade, ExecutionCheck, Gap, Invoke, Lifecycle, LinkRel, NormalizerVersion, Observation,
    Occurrence, OccurrenceClass, Origin, Outcome, RequestScope, Role, State, Structured, ToolRef,
    Visibility,
};
use sondera_trajectory_transcript::{
    Capture, JsonPointer, RawEvent, RawEventDraft, RawSeq, RedactionDescriptor, StreamId,
    Timestamp, TrajectoryId, Writer, WriterSeq,
};

fn assert_redacted(text: &str, token: &str) {
    let bytes = serde_json::to_vec(&json!({ "out": text })).unwrap();
    let (out, fired) = scrub(&bytes);
    assert!(
        !fired.is_empty(),
        "expected a scrub rule to fire for {text:?}"
    );
    assert!(
        !contains_credential(&out),
        "scrubbed bytes still contain a credential for {text:?}"
    );
    let decoded: Value = serde_json::from_slice(&out).unwrap();
    let decoded_str = decoded["out"].as_str().unwrap();
    assert!(
        !decoded_str.contains(token),
        "decoded leaf still contained token for {text:?}: {decoded_str:?}"
    );
}

#[test]
fn tokens_after_json_escapes_and_unicode_escapes_are_redacted() {
    let gh = format!("ghp_{}", "a".repeat(36));
    let aws = "AKIAABCDEFGHIJKLMNOP";
    let sk = format!("sk-ant-{}", "b".repeat(24));
    let bearer = format!("Bearer {}", "C".repeat(30));
    assert_redacted(&format!("line1\n{gh}"), &gh);
    assert_redacted(&format!("line1\n{aws}"), aws);
    assert_redacted(&format!("key:\t{sk}"), &sk);
    assert_redacted(&format!("hdr\n{bearer}"), &bearer);

    let raw = format!(r#"{{"out":"prefix \u0067hp_{}"}}"#, "a".repeat(36));
    let (out, fired) = scrub(raw.as_bytes());
    assert!(!fired.is_empty());
    assert!(!contains_credential(&out));
    let decoded: Value = serde_json::from_slice(&out).unwrap();
    assert!(!decoded["out"].as_str().unwrap().contains(&gh));
}

/// An import source that splits no files: its name, which is also its label
/// producer, the configuration components it shows, and its normalizer.
struct Source<N> {
    name: &'static str,
    config_shown: &'static [ConfigComponent],
    normalizer: N,
}

fn source<N>(name: &'static str, normalizer: N) -> Source<N>
where
    N: Fn() -> Box<dyn Normalizer> + Send + Sync,
{
    Source {
        name,
        config_shown: &[],
        normalizer,
    }
}

impl<N> Format for Source<N> {
    fn name(&self) -> &'static str {
        self.name
    }
}

impl<N> Import for Source<N>
where
    N: Fn() -> Box<dyn Normalizer> + Send + Sync,
{
    fn normalizer(&self) -> Box<dyn Normalizer> {
        (self.normalizer)()
    }
    fn label_producer(&self) -> &'static str {
        self.name
    }
    fn split(&self, _file_name: &str, _bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        Ok(Vec::new())
    }
    fn config_shown(&self) -> &'static [ConfigComponent] {
        self.config_shown
    }
}

/// Source used to test child trajectory routing, redacted config handling,
/// provenance propagation, and post-validation occurrence scoping.
fn child_and_config_source(name: &'static str) -> impl Import {
    Source {
        config_shown: &[ConfigComponent::Instructions],
        ..source(name, || Box::new(ChildAndConfigNormalizer::default()))
    }
}

#[derive(Default)]
struct ChildAndConfigNormalizer {
    config: ConfigTracker,
    calls: ToolCalls,
}

impl Normalizer for ChildAndConfigNormalizer {
    fn version(&self) -> NormalizerVersion {
        NormalizerVersion::new("child-and-config", 2, 1, 0)
    }

    fn config(&mut self) -> Option<&mut ConfigTracker> {
        Some(&mut self.config)
    }

    fn calls(&mut self) -> Option<&mut ToolCalls> {
        Some(&mut self.calls)
    }

    fn capture_capability(&self) -> Option<CaptureCapability> {
        Some(CaptureCapability::uniform(CaptureSupport::Supported))
    }

    fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
        let child_id = unit.payload["child"]
            .as_str()
            .map(|c| TrajectoryId::for_import(unit.organization, unit.source, c));
        match unit.native_kind {
            "instructions" => {
                let body = self
                    .config
                    .observe(
                        ConfigComponent::Instructions,
                        &unit.payload["instructions"],
                        Visibility::Watched,
                        unit.received_at,
                    )
                    .expect("config generation does not overflow")
                    .expect("new observation emits body");
                Folded::one(unit.draft(
                    JsonPointer::parse("/instructions").unwrap(),
                    Actor::system(unit.source),
                    body,
                ))
            }
            "delegate" => {
                let call = self.calls.call(
                    unit,
                    JsonPointer::parse("/call").unwrap(),
                    Actor::agent(unit.agent_id),
                    Call::new("spawn", &unit.payload["args"])
                        .with_key(unit.payload["key"].as_str()),
                    Value::Null,
                );
                let mut sub = unit.draft(
                    JsonPointer::parse("/subagent").unwrap(),
                    Actor::system(unit.source),
                    Body::State(State::Lifecycle(Lifecycle::SubagentStarted {
                        child: sondera_trajectory_record::Observed::from_option(
                            child_id,
                            sondera_trajectory_record::UnavailableReason::NotExposed,
                        ),
                        child_agent: "worker".to_owned(),
                    })),
                );
                sub.declared_links
                    .push(DraftLink::declared(LinkRel::CausedBy, call.key.clone()));
                let mut drafts = vec![call, sub];
                Folded::of(unit, std::mem::take(&mut drafts), || "empty".to_owned())
            }
            "child-call" => {
                let mut draft = self.calls.call(
                    unit,
                    JsonPointer::parse("/call").unwrap(),
                    Actor::agent("worker"),
                    Call::new("read", &unit.payload["args"])
                        .with_key(unit.payload["key"].as_str())
                        .with_delivery_id(unit.payload["delivery"].as_str()),
                    Value::Null,
                );
                // Intentionally set `route` AFTER `calls.call(...)` to verify
                // `fold()` recomputes occurrences under the routed child trajectory.
                draft.route = child_id;
                Folded::one(draft)
            }
            "child-result" => {
                let mut draft = self.calls.result(
                    unit,
                    JsonPointer::parse("/result").unwrap(),
                    Actor::system("runtime"),
                    Answers::Search {
                        key: unit.payload["key"].as_str(),
                        echo: None,
                    },
                    json!("ok"),
                    Outcome::Succeeded,
                );
                draft.route = child_id;
                Folded::one(draft)
            }
            "root-call" => Folded::one(
                self.calls.call(
                    unit,
                    JsonPointer::parse("/call").unwrap(),
                    Actor::agent("worker"),
                    Call::new("read", &unit.payload["args"])
                        .with_key(unit.payload["key"].as_str())
                        .with_delivery_id(unit.payload["delivery"].as_str()),
                    Value::Null,
                ),
            ),
            "root-result" => Folded::one(self.calls.result(
                unit,
                JsonPointer::parse("/result").unwrap(),
                Actor::system("runtime"),
                Answers::Search {
                    key: unit.payload["key"].as_str(),
                    echo: None,
                },
                json!("ok"),
                Outcome::Succeeded,
            )),
            "child-instructions" => {
                let body = self
                    .config
                    .observe(
                        ConfigComponent::Instructions,
                        &unit.payload["instructions"],
                        Visibility::Watched,
                        unit.received_at,
                    )
                    .expect("config generation does not overflow")
                    .expect("new observation emits body");
                let mut draft = unit.draft(
                    JsonPointer::parse("/instructions").unwrap(),
                    Actor::system(unit.source),
                    body,
                );
                draft.route = child_id;
                Folded::one(draft)
            }
            "mixed-root-and-child-unbindable" => {
                let root_say = unit.draft(
                    JsonPointer::parse("/root_say").unwrap(),
                    Actor::agent(unit.agent_id),
                    Body::Action(Action::Say {
                        to: Role::User,
                        content: Content::text("root ok"),
                    }),
                );
                let mut child_call = self.calls.call(
                    unit,
                    JsonPointer::parse("/child_call").unwrap(),
                    Actor::agent("worker"),
                    Call::new("transfer", &unit.payload["args"])
                        .with_key(unit.payload["key"].as_str()),
                    Value::Null,
                );
                child_call.route = child_id;
                Folded::of(unit, vec![root_say, child_call], || "empty".to_owned())
            }
            _ => Folded::unmapped(unit, unit.native_kind),
        }
    }
}

#[test]
fn trajectory_ids_are_scoped_by_source_name() {
    let raw = RawTrajectory {
        trajectory_id: "case-42".to_owned(),
        agent_id: "agent".to_owned(),
        units: vec![RawUnit {
            native_kind: "unknown".to_owned(),
            runtime_version: None,
            received_at: None,
            redaction: RedactionDescriptor::default(),
            payload: b"{}".to_vec(),
        }],
        labels: Vec::new(),
    };
    let ctx = RecordContext {
        organization: "org-1".to_owned(),
        clock: Timestamp::UNIX_EPOCH,
    };
    let a = record(&child_and_config_source("source-a"), &raw, &ctx);
    let b = record(&child_and_config_source("source-b"), &raw, &ctx);
    assert_ne!(a.trajectory, b.trajectory);
    assert_eq!(
        a.trajectory,
        TrajectoryId::for_import("org-1", "source-a", "case-42")
    );
}

#[test]
fn redacted_config_becomes_unknown_redacted_with_no_blob() {
    let secret = format!("ghp_{}", "x".repeat(36));
    let raw = RawTrajectory {
        trajectory_id: "t-redacted".to_owned(),
        agent_id: "agent".to_owned(),
        units: vec![RawUnit {
            native_kind: "instructions".to_owned(),
            runtime_version: None,
            received_at: None,
            redaction: RedactionDescriptor::default(),
            payload: serde_json::to_vec(&json!({
                "instructions": { "prompt": format!("use {secret}") }
            }))
            .unwrap(),
        }],
        labels: Vec::new(),
    };
    let ctx = RecordContext {
        organization: "org".to_owned(),
        clock: Timestamp::UNIX_EPOCH,
    };
    let recorded = record(&child_and_config_source("cfg-src"), &raw, &ctx);
    assert!(
        recorded.config_blobs.is_empty(),
        "redacted instructions must not be hashed into config_blobs"
    );
    let observed_redacted = recorded.events.iter().any(|e| {
        matches!(
            e.body(),
            Body::State(State::ConfigObserved {
                component: ConfigComponent::Instructions,
                state: ComponentState::Unknown {
                    reason: ConfigUnknownReason::Redacted,
                },
                ..
            })
        )
    });
    assert!(observed_redacted);
}

#[test]
fn child_trajectory_gets_capability_config_and_independent_occurrences() {
    let t = "2026-05-01T12:00:00Z".parse::<Timestamp>().unwrap();
    let unit = |kind: &str, payload: Value| RawUnit {
        native_kind: kind.to_owned(),
        runtime_version: None,
        received_at: Some(t),
        redaction: RedactionDescriptor::default(),
        payload: serde_json::to_vec(&payload).unwrap(),
    };
    let raw = RawTrajectory {
        trajectory_id: "parent-1".to_owned(),
        agent_id: "root-agent".to_owned(),
        units: vec![
            unit(
                "delegate",
                json!({ "key": "del-1", "args": {}, "child": "child-1" }),
            ),
            // Same actor/args/timestamp on root and on child must count occurrences
            // independently under their respective trajectories.
            unit(
                "root-call",
                json!({ "key": "rc-1", "args": { "path": "a.txt" } }),
            ),
            unit(
                "child-call",
                json!({ "key": "cc-1", "args": { "path": "a.txt" }, "child": "child-1" }),
            ),
            unit("child-result", json!({ "key": "cc-1", "child": "child-1" })),
        ],
        labels: Vec::new(),
    };
    let ctx = RecordContext {
        organization: "org".to_owned(),
        clock: t,
    };
    let source = child_and_config_source("nested-src");
    let recorded = record(&source, &raw, &ctx);
    let child_id = TrajectoryId::for_import("org", "nested-src", "child-1");

    // Child capability and unobserved config live on head metadata rather than
    // synthetic L2 events.
    assert!(recorded.head.capture_capability.is_some());
    assert_eq!(
        recorded.child_unobservable_config.get(&child_id),
        Some(&ConfigComponent::ALL.into_iter().collect())
    );
    let child_config_count = recorded
        .events
        .iter()
        .filter(|e| {
            e.trajectory() == child_id
                && matches!(e.body(), Body::State(State::ConfigObserved { .. }))
        })
        .count();
    assert_eq!(child_config_count, 0);

    // Child call occurrence hashes against child_id and starts at attempt 0 / First
    // despite identical root call at the same timestamp.
    let child_invoke = recorded
        .events
        .iter()
        .find_map(|e| match e.body() {
            Body::Action(Action::Invoke(inv)) if e.trajectory() == child_id => Some(inv),
            _ => None,
        })
        .expect("child invoke exists");
    assert_eq!(child_invoke.occurrence.attempt, 0);
    assert_eq!(child_invoke.occurrence.class, OccurrenceClass::First);

    let root_read_invoke = recorded
        .events
        .iter()
        .find_map(|e| match e.body() {
            Body::Action(Action::Invoke(inv))
                if e.trajectory() == recorded.trajectory
                    && inv.call_id.as_deref() == Some("rc-1") =>
            {
                Some(inv)
            }
            _ => None,
        })
        .expect("root read invoke exists");
    assert_ne!(
        child_invoke.occurrence.id, root_read_invoke.occurrence.id,
        "child and root occurrences must derive distinct occurrence ids"
    );

    // Child result defaults execution to NotWitnessed and pairs cleanly.
    let child_result = recorded
        .events
        .iter()
        .find(|e| {
            e.trajectory() == child_id
                && matches!(e.body(), Body::Observation(Observation::ToolResult(_)))
        })
        .expect("child result exists");
    if let Body::Observation(Observation::ToolResult(res)) = child_result.body() {
        assert_eq!(res.execution, ExecutionCheck::NotWitnessed);
    }
    assert!(child_result.links().iter().any(|l| {
        *l.rel() == LinkRel::ResultOf && *l.origin() == Origin::Declared && l.is_certain()
    }));

    // Fork and renormalization roundtrip are identical.
    assert_eq!(recorded.forks.len(), 1);
    assert_eq!(recorded.forks[0].0, child_id);
    let (_again, report) = renormalize(&source, &recorded, &ctx);
    assert!(report.is_identical());
}

#[test]
fn fold_propagates_raw_writer_sdk_hint_and_evidence_grade() {
    let t = "2026-05-01T12:00:00Z".parse::<Timestamp>().unwrap();
    let traj = TrajectoryId::for_import("org", "daemon-src", "s-1");
    let stream = StreamId::for_import(traj, "daemon", "s-1");
    let raw_event = RawEvent::commit(RawEventDraft {
        trajectory: traj,
        seq: RawSeq::new(0),
        stream,
        writer_seq: WriterSeq::new(0),
        writer: Writer::Daemon,
        received_at: Some(t),
        ingested_at: t,
        runtime: "daemon-src".to_owned(),
        runtime_version: Some("1.0".to_owned()),
        native_kind: "child-result".to_owned(),
        capture: Capture::default(),
        peer: None,
        payload: br#"{"key":"orphan"}"#.to_vec(),
        sdk_hint: Some(json!({"hint": true})),
        chain: None,
    })
    .unwrap();

    let ctx = RecordContext {
        organization: "org".to_owned(),
        clock: t,
    };
    let folded = fold(
        &child_and_config_source("daemon-src"),
        &FoldInput {
            trajectory: traj,
            source_trajectory: "s-1",
            agent_id: "agent-1",
        },
        &[raw_event],
        &[],
        &ctx,
    );
    assert_eq!(folded.head.writer, Writer::Daemon);
    let tool_result = folded
        .events
        .iter()
        .find_map(|e| match e.body() {
            Body::Observation(Observation::ToolResult(r)) => Some(r),
            _ => None,
        })
        .expect("tool result emitted");
    assert_eq!(tool_result.evidence, EvidenceGrade::Reported);
    assert_eq!(tool_result.execution, ExecutionCheck::NotWitnessed);
    assert!(
        folded
            .derived
            .iter()
            .all(|d| d.grade == EvidenceGrade::Reported),
        "derived results inherit Writer::Daemon Reported grade"
    );
}

#[test]
fn child_uncanonicalizable_invoke_attributes_unparsed_gap_to_child_trajectory() {
    let t = "2026-05-01T12:00:00Z".parse::<Timestamp>().unwrap();
    let raw = RawTrajectory {
        trajectory_id: "parent-gap".to_owned(),
        agent_id: "root-agent".to_owned(),
        units: vec![RawUnit {
            native_kind: "child-call".to_owned(),
            runtime_version: None,
            received_at: Some(t),
            redaction: RedactionDescriptor::default(),
            payload: serde_json::to_vec(&json!({
                "key": "bad-int",
                "child": "child-gap",
                "args": { "big": 9_007_199_254_740_993_u64 }
            }))
            .unwrap(),
        }],
        labels: Vec::new(),
    };
    let ctx = RecordContext {
        organization: "org".to_owned(),
        clock: t,
    };
    let source = child_and_config_source("gap-src");
    let recorded = record(&source, &raw, &ctx);
    let child_id = TrajectoryId::for_import("org", "gap-src", "child-gap");
    let unparsed_trajectories: Vec<TrajectoryId> = recorded
        .derived
        .iter()
        .filter(|d| matches!(d.body, Derived::Gap(Gap::Unparsed { .. })))
        .map(|d| d.trajectory)
        .collect();
    assert_eq!(unparsed_trajectories, [child_id]);
}

#[test]
fn benign_config_with_literal_redaction_marker_stays_known_and_keeps_blob() {
    let raw = RawTrajectory {
        trajectory_id: "t-benign-marker".to_owned(),
        agent_id: "agent".to_owned(),
        units: vec![RawUnit {
            native_kind: "instructions".to_owned(),
            runtime_version: None,
            received_at: None,
            redaction: RedactionDescriptor::default(),
            payload: serde_json::to_vec(&json!({
                "instructions": {
                    "prompt": "Documented marker format: [REDACTED:api-secret-key]"
                }
            }))
            .unwrap(),
        }],
        labels: Vec::new(),
    };
    let ctx = RecordContext {
        organization: "org".to_owned(),
        clock: Timestamp::UNIX_EPOCH,
    };
    let recorded = record(&child_and_config_source("cfg-benign"), &raw, &ctx);
    assert_eq!(recorded.config_blobs.len(), 1);
    assert_eq!(recorded.config_blobs[0].0, ConfigComponent::Instructions);
    assert!(recorded.events.iter().any(|e| matches!(
        e.body(),
        Body::State(State::ConfigObserved {
            component: ConfigComponent::Instructions,
            state: ComponentState::Known {
                visibility: Visibility::Watched,
                ..
            },
            ..
        })
    )));
}

#[test]
fn edge_redacted_config_without_spans_fails_closed_and_keeps_tracker_in_sync() {
    let edge_redaction = RedactionDescriptor {
        redactor_version: Some(1),
        rules: vec!["edge-mask".to_owned()],
        replacements: 1,
        spans: Vec::new(),
    };
    let raw = RawTrajectory {
        trajectory_id: "t-edge-masked".to_owned(),
        agent_id: "agent".to_owned(),
        units: vec![
            RawUnit {
                native_kind: "instructions".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: edge_redaction.clone(),
                payload: serde_json::to_vec(&json!({
                    "instructions": { "prompt": "secret is [MASKED]" }
                }))
                .unwrap(),
            },
            // Same masked content repeated: tracker must be in Unknown{Redacted},
            // not Known, so this second redacted window advances generation.
            RawUnit {
                native_kind: "instructions".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: edge_redaction,
                payload: serde_json::to_vec(&json!({
                    "instructions": { "prompt": "secret is [MASKED]" }
                }))
                .unwrap(),
            },
            // Later unredacted observation with clean content becomes Known.
            RawUnit {
                native_kind: "instructions".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: RedactionDescriptor::default(),
                payload: serde_json::to_vec(&json!({
                    "instructions": { "prompt": "clean prompt" }
                }))
                .unwrap(),
            },
        ],
        labels: Vec::new(),
    };
    let ctx = RecordContext {
        organization: "org".to_owned(),
        clock: Timestamp::UNIX_EPOCH,
    };
    let recorded = record(&child_and_config_source("cfg-edge"), &raw, &ctx);
    let instr_events: Vec<(ComponentState, ConfigGeneration)> = recorded
        .events
        .iter()
        .filter_map(|e| match e.body() {
            Body::State(State::ConfigObserved {
                component: ConfigComponent::Instructions,
                state,
                generation,
                ..
            }) => Some((*state, *generation)),
            _ => None,
        })
        .collect();
    assert_eq!(instr_events.len(), 3);
    assert_eq!(
        instr_events[0].0,
        ComponentState::Unknown {
            reason: ConfigUnknownReason::Redacted,
        }
    );
    assert_eq!(
        instr_events[1].0,
        ComponentState::Unknown {
            reason: ConfigUnknownReason::Redacted,
        }
    );
    assert!(matches!(instr_events[2].0, ComponentState::Known { .. }));
    assert!(instr_events[0].1 < instr_events[1].1);
    assert!(instr_events[1].1 < instr_events[2].1);

    // Only the clean unredacted blob is exported; masked bytes never enter config_blobs.
    assert_eq!(recorded.config_blobs.len(), 1);
    let blob_text = std::str::from_utf8(recorded.config_blobs[0].1.as_bytes()).unwrap();
    assert!(blob_text.contains("clean prompt"));
    assert!(!blob_text.contains("[MASKED]"));
}

#[test]
fn redaction_in_unrelated_sibling_field_does_not_redact_clean_config_fragment() {
    let secret = format!("ghp_{}", "z".repeat(36));
    let raw = RawTrajectory {
        trajectory_id: "t-sibling-scrub".to_owned(),
        agent_id: "agent".to_owned(),
        units: vec![RawUnit {
            native_kind: "instructions".to_owned(),
            runtime_version: None,
            received_at: None,
            redaction: RedactionDescriptor::default(),
            payload: serde_json::to_vec(&json!({
                "instructions": { "prompt": "safe instructions" },
                "unrelated_secret": secret,
            }))
            .unwrap(),
        }],
        labels: Vec::new(),
    };
    let ctx = RecordContext {
        organization: "org".to_owned(),
        clock: Timestamp::UNIX_EPOCH,
    };
    let recorded = record(&child_and_config_source("cfg-sibling"), &raw, &ctx);
    assert!(!recorded.raw[0].capture().redaction.is_empty());
    assert_eq!(recorded.config_blobs.len(), 1);
    assert!(recorded.events.iter().any(|e| matches!(
        e.body(),
        Body::State(State::ConfigObserved {
            component: ConfigComponent::Instructions,
            state: ComponentState::Known { .. },
            ..
        })
    )));
}

#[test]
fn child_routed_config_sequences_monotonically_without_polluting_root_and_collects_blobs() {
    let raw = RawTrajectory {
        trajectory_id: "parent-cfg".to_owned(),
        agent_id: "root-agent".to_owned(),
        units: vec![
            RawUnit {
                native_kind: "child-instructions".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: RedactionDescriptor::default(),
                payload: serde_json::to_vec(&json!({
                    "child": "child-cfg",
                    "instructions": { "prompt": "child v1" }
                }))
                .unwrap(),
            },
            RawUnit {
                native_kind: "child-instructions".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: RedactionDescriptor::default(),
                payload: serde_json::to_vec(&json!({
                    "child": "child-cfg",
                    "instructions": { "prompt": "child v2" }
                }))
                .unwrap(),
            },
        ],
        labels: Vec::new(),
    };
    let ctx = RecordContext {
        organization: "org".to_owned(),
        clock: Timestamp::UNIX_EPOCH,
    };
    let source = child_and_config_source("child-cfg-src");
    let recorded = record(&source, &raw, &ctx);
    let child_id = TrajectoryId::for_import("org", "child-cfg-src", "child-cfg");

    // Child's observed ConfigObserved generations are strictly increasing;
    // unobserved components live in `child_unobservable_config`.
    let child_gens: Vec<ConfigGeneration> = recorded
        .events
        .iter()
        .filter(|e| e.trajectory() == child_id)
        .filter_map(|e| match e.body() {
            Body::State(State::ConfigObserved { generation, .. }) => Some(*generation),
            _ => None,
        })
        .collect();
    assert_eq!(child_gens.len(), 2);
    for pair in child_gens.windows(2) {
        assert!(
            pair[0] < pair[1],
            "child config generations must strictly increase: {child_gens:?}"
        );
    }
    let child_unobs = recorded
        .child_unobservable_config
        .get(&child_id)
        .expect("child unobservable config recorded");
    assert!(!child_unobs.contains(&ConfigComponent::Instructions));
    assert_eq!(child_unobs.len(), ConfigComponent::ALL.len() - 1);

    // Root never observed Instructions, so it is recorded on head.unobservable_config
    // rather than as a synthetic L2 ConfigObserved event.
    assert!(
        recorded
            .head
            .unobservable_config
            .contains(&ConfigComponent::Instructions)
    );
    assert!(!recorded.events.iter().any(|e| {
        e.trajectory() == recorded.trajectory
            && matches!(e.body(), Body::State(State::ConfigObserved { .. }))
    }));

    // Both Known child instruction blobs are collected into Recorded::config_blobs.
    assert_eq!(recorded.config_blobs.len(), 2);
    let (_again, report) = renormalize(&source, &recorded, &ctx);
    assert!(report.is_identical());
}

#[test]
fn mixed_trajectory_unit_emits_unparsed_gap_only_on_child_not_root() {
    let t = "2026-05-01T12:00:00Z".parse::<Timestamp>().unwrap();
    let raw = RawTrajectory {
        trajectory_id: "parent-mixed".to_owned(),
        agent_id: "root-agent".to_owned(),
        units: vec![RawUnit {
            native_kind: "mixed-root-and-child-unbindable".to_owned(),
            runtime_version: None,
            received_at: Some(t),
            redaction: RedactionDescriptor::default(),
            payload: serde_json::to_vec(&json!({
                "key": "bad-child-int",
                "child": "child-mixed",
                "args": { "big": 9_007_199_254_740_993_u64 }
            }))
            .unwrap(),
        }],
        labels: Vec::new(),
    };
    let ctx = RecordContext {
        organization: "org".to_owned(),
        clock: t,
    };
    let source = child_and_config_source("mixed-gap-src");
    let recorded = record(&source, &raw, &ctx);
    let child_id = TrajectoryId::for_import("org", "mixed-gap-src", "child-mixed");

    let unparsed_trajectories: Vec<TrajectoryId> = recorded
        .derived
        .iter()
        .filter(|d| matches!(d.body, Derived::Gap(Gap::Unparsed { .. })))
        .map(|d| d.trajectory)
        .collect();
    assert_eq!(unparsed_trajectories, [child_id]);
}

#[test]
fn fold_occurrences_handle_attempt_settlement_out_of_order_result_and_unbindable_calls() {
    let t1 = "2026-05-02T12:00:01Z".parse::<Timestamp>().unwrap();
    let t2 = "2026-05-02T12:00:02Z".parse::<Timestamp>().unwrap();
    let unit = |kind: &str, ts: Timestamp, payload: Value| RawUnit {
        native_kind: kind.to_owned(),
        runtime_version: None,
        received_at: Some(ts),
        redaction: RedactionDescriptor::default(),
        payload: serde_json::to_vec(&payload).unwrap(),
    };
    let ctx = RecordContext {
        organization: "org".to_owned(),
        clock: t1,
    };
    let source = child_and_config_source("occ-src");

    // 1. Attempt-targeted settlement: attempt 1 (t2) settles while attempt 0 (t1) stays open.
    let raw_targeted = RawTrajectory {
        trajectory_id: "occ-targeted".to_owned(),
        agent_id: "agent".to_owned(),
        units: vec![
            unit("root-call", t1, json!({"key": "c0", "args": {"x": 1}})),
            unit("root-call", t2, json!({"key": "c1", "args": {"x": 1}})),
            unit("root-result", t2, json!({"key": "c1"})),
            unit("root-call", t2, json!({"key": "c2", "args": {"x": 1}})),
            unit("root-call", t1, json!({"key": "c3", "args": {"x": 1}})),
        ],
        labels: Vec::new(),
    };
    let rec_targeted = record(&source, &raw_targeted, &ctx);
    let classes: Vec<(Option<&str>, u32, OccurrenceClass)> = rec_targeted
        .events
        .iter()
        .filter_map(|e| match e.body() {
            Body::Action(Action::Invoke(inv)) => Some((
                inv.call_id.as_deref(),
                inv.occurrence.attempt,
                inv.occurrence.class,
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        classes,
        [
            (Some("c0"), 0, OccurrenceClass::First),
            (Some("c1"), 1, OccurrenceClass::First),
            (Some("c2"), 2, OccurrenceClass::First),
            (Some("c3"), 3, OccurrenceClass::ConcurrentDuplicate),
        ]
    );

    // 2. Out-of-order (Result, Call) settles the call so a subsequent call at t1 is First.
    let raw_ooo = RawTrajectory {
        trajectory_id: "occ-ooo".to_owned(),
        agent_id: "agent".to_owned(),
        units: vec![
            unit("root-result", t1, json!({"key": "k-ooo"})),
            unit("root-call", t1, json!({"key": "k-ooo", "args": {"x": 1}})),
            unit("root-call", t1, json!({"key": "k-next", "args": {"x": 1}})),
        ],
        labels: Vec::new(),
    };
    let rec_ooo = record(&source, &raw_ooo, &ctx);
    let ooo_classes: Vec<(Option<&str>, u32, OccurrenceClass)> = rec_ooo
        .events
        .iter()
        .filter_map(|e| match e.body() {
            Body::Action(Action::Invoke(inv)) => Some((
                inv.call_id.as_deref(),
                inv.occurrence.attempt,
                inv.occurrence.class,
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        ooo_classes,
        [
            (Some("k-ooo"), 0, OccurrenceClass::First),
            (Some("k-next"), 1, OccurrenceClass::First),
        ]
    );

    // 3. Two unrelated unbindable calls at the same timestamp stay First with distinct IDs.
    let raw_unbindable = RawTrajectory {
        trajectory_id: "occ-unbindable".to_owned(),
        agent_id: "agent".to_owned(),
        units: vec![
            unit(
                "root-call",
                t1,
                json!({"key": "u0", "args": {"big": 9_007_199_254_740_993_u64}}),
            ),
            unit(
                "root-call",
                t1,
                json!({"key": "u1", "args": {"big": 9_007_199_254_740_995_u64}}),
            ),
        ],
        labels: Vec::new(),
    };
    let rec_unbindable = record(&source, &raw_unbindable, &ctx);
    let unbindable_occs: Vec<Occurrence> = rec_unbindable
        .events
        .iter()
        .filter_map(|e| match e.body() {
            Body::Action(Action::Invoke(inv)) => Some(inv.occurrence),
            _ => None,
        })
        .collect();
    assert_eq!(unbindable_occs.len(), 2);
    assert_eq!(unbindable_occs[0].class, OccurrenceClass::First);
    assert_eq!(unbindable_occs[1].class, OccurrenceClass::First);
    assert_ne!(unbindable_occs[0].id, unbindable_occs[1].id);
}

#[test]
fn fold_preserves_resend_when_normalizer_has_no_calls_table() {
    struct NoCallsNormalizer;
    impl Normalizer for NoCallsNormalizer {
        fn version(&self) -> NormalizerVersion {
            NormalizerVersion::new("no-calls", 2, 0, 0)
        }
        fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
            let tool = ToolRef::from("ping");
            let args = Structured::inline(json!({"host": "example"}));
            let digest = EffectDigest::for_request(&tool, &args, &RequestScope::default()).unwrap();
            let actor = Actor::agent(unit.agent_id);
            let class = if unit.native_kind == "resend" {
                OccurrenceClass::Resend
            } else {
                OccurrenceClass::First
            };
            let occurrence =
                Occurrence::new(unit.trajectory, &actor, "action/invoke", 0, &digest, class);
            Folded::one(unit.draft(
                JsonPointer::root(),
                actor,
                Body::Action(Action::Invoke(Invoke {
                    tool,
                    arguments: args,
                    request_digest: Some(digest),
                    occurrence,
                    call_id: None,
                    resolved_refs: Vec::new(),
                })),
            ))
        }
    }

    let t = "2026-05-02T12:00:00Z".parse::<Timestamp>().unwrap();
    let unit = |kind: &str| RawUnit {
        native_kind: kind.to_owned(),
        runtime_version: None,
        received_at: Some(t),
        redaction: RedactionDescriptor::default(),
        payload: b"{}".to_vec(),
    };
    let raw = RawTrajectory {
        trajectory_id: "t-resend".to_owned(),
        agent_id: "agent".to_owned(),
        units: vec![unit("first"), unit("resend"), unit("second")],
        labels: Vec::new(),
    };
    let ctx = RecordContext {
        organization: "org".to_owned(),
        clock: t,
    };
    let recorded = record(
        &source("no-calls", || Box::new(NoCallsNormalizer)),
        &raw,
        &ctx,
    );
    let occs: Vec<(u32, OccurrenceClass)> = recorded
        .events
        .iter()
        .filter_map(|e| match e.body() {
            Body::Action(Action::Invoke(inv)) => {
                Some((inv.occurrence.attempt, inv.occurrence.class))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        occs,
        [
            (0, OccurrenceClass::First),
            (0, OccurrenceClass::Resend),
            (1, OccurrenceClass::ConcurrentDuplicate),
        ]
    );
}
