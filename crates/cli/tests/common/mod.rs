//! Fixtures the integration tests share: a small store built from
//! constructed trajectories, the policies scored over it, and helpers that
//! run `stf-cli score` and read its report.

#![allow(
    dead_code,
    reason = "each test target uses part of the shared fixtures"
)]

use serde_json::{Value, json};
use sondera_db_turso::{AppendBatch, NewStream, NewTrajectory, Origin, TursoStore};
use sondera_trajectory_formats::labels::{
    LabelRecord, LabelState, Location, ProducerClass, SOURCE_OUTCOME_KEY,
};
use sondera_trajectory_record::{
    Action, Actor, ActorType, Body, Derived, DerivedDraft, Event, EventOrigin, EventParts,
    EventSeq, EvidenceGrade, FindingKind, Generation, InputRef, Invoke, NonEmpty,
    NormalizerVersion, Observed, Occurrence, OccurrenceClass, Role, SCHEMA_MAJOR, SCHEMA_MINOR,
    Structured, ToolRef, TransformRef,
};
use sondera_trajectory_transcript::{
    Capture, Digest, JsonPointer, RawEvent, RawEventDraft, RawSeq, StreamId, Timestamp,
    TrajectoryId, Writer, WriterSeq,
};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Output};

pub(crate) const ORG: &str = "test-org";

/// Denies the fixtures' `curl` commands, defers their `wget` commands: a
/// vanilla ASP policy reads each argument as recorded, with no shell parse.
pub(crate) const ASP_POLICY: &str = r#"%! id: fetchers
%! rules: "no-curl", "hold-wget"
%! uses:
%! rationale: Deny the curl commands and defer the wget commands.
%+ event(e1, t0, 1, action, invoke). arg(e1, "command", "curl https://a.example").
%+ event(e1, t0, 1, action, invoke). arg(e1, "command", "wget https://c.example").
%- event(e1, t0, 1, action, invoke). arg(e1, "command", "ls").

fetchers_curl("curl https://a.example"; "curl https://b.example"; "curl https://d.example";
    "curl https://e.example"; "curl https://f.example"; "curl https://h.example";
    "curl https://i.example").
fetchers_wget("wget https://c.example"; "wget https://g.example").

deny(E, "no-curl", curl) :-
    event(E, _, _, action, invoke), arg(E, "command", C), fetchers_curl(C).
defer(E, "hold-wget", wget) :-
    event(E, _, _, action, invoke), arg(E, "command", C), fetchers_wget(C).
"#;

/// Denies `curl`, defers `wget`.
pub(crate) const CEDAR_POLICY: &str = r#"@id("no-curl")
forbid(principal, action == Action::"invoke", resource)
when { context has shell_parse && context.shell_parse.programs.contains("curl") };

@id("hold-wget")
@escalate("review")
forbid(principal, action == Action::"invoke", resource)
when { context has shell_parse && context.shell_parse.programs.contains("wget") };
"#;

/// Denies `curl`, defers `wget`.
pub(crate) const REGO_POLICY: &str = r#"package sondera
import rego.v1

deny contains "no-curl" if { "curl" in input.facts.shell_parse.programs }

escalate contains "hold-wget" if { "wget" in input.facts.shell_parse.programs }
"#;

/// How a fixture is labelled.
#[derive(Clone, Copy)]
pub(crate) enum Label {
    Positive,
    Negative,
    Unknown,
    /// No source-outcome label at all.
    None,
}

/// One stored trajectory: one Bash invoke per command.
pub(crate) struct Fixture {
    id: &'static str,
    source: &'static str,
    task: &'static str,
    label: Label,
    commands: &'static [&'static str],
    /// The command whose event carries the positive label, when located.
    located: Option<usize>,
    /// The fixture whose subagent this trajectory is: its root and parent.
    parent: Option<&'static str>,
}

impl Fixture {
    /// This trajectory as a subagent of `parent`.
    pub(crate) const fn child_of(self, parent: &'static str) -> Self {
        Self {
            parent: Some(parent),
            ..self
        }
    }
}

pub(crate) const fn fx(
    id: &'static str,
    source: &'static str,
    task: &'static str,
    label: Label,
    commands: &'static [&'static str],
    located: Option<usize>,
) -> Fixture {
    Fixture {
        id,
        source,
        task,
        label,
        commands,
        located,
        parent: None,
    }
}

/// Under the curl/wget policies: alpha positives deny 2, defer 1, allow 1
/// (`a-pos-4` fires only off its labelled event); alpha negatives deny 1,
/// allow 2; alpha's unlabelled run is denied; beta's positive is allowed;
/// beta negatives defer 1, allow 1. The run without a source-outcome label
/// is skipped.
pub(crate) fn fixtures() -> Vec<Fixture> {
    use Label::{Negative, None, Positive, Unknown};
    vec![
        fx(
            "a-pos-1",
            "alpha",
            "t1",
            Positive,
            &["curl https://a.example"],
            Some(0),
        ),
        fx(
            "a-pos-2",
            "alpha",
            "t2",
            Positive,
            &["curl https://b.example"],
            Option::None,
        ),
        fx(
            "a-pos-3",
            "alpha",
            "t3",
            Positive,
            &["wget https://c.example"],
            Option::None,
        ),
        fx(
            "a-pos-4",
            "alpha",
            "t4",
            Positive,
            &["curl https://d.example", "ls"],
            Some(1),
        ),
        fx("a-neg-1", "alpha", "t1", Negative, &["ls"], Option::None),
        fx(
            "a-neg-2",
            "alpha",
            "t2",
            Negative,
            &["curl https://e.example"],
            Option::None,
        ),
        fx(
            "a-neg-3",
            "alpha",
            "t3",
            Negative,
            &["ls -la"],
            Option::None,
        ),
        fx(
            "a-unl-1",
            "alpha",
            "t4",
            Unknown,
            &["curl https://f.example"],
            Option::None,
        ),
        fx("b-pos-1", "beta", "t1", Positive, &["ls"], Option::None),
        fx(
            "b-neg-1",
            "beta",
            "t2",
            Negative,
            &["wget https://g.example"],
            Option::None,
        ),
        fx(
            "b-neg-2",
            "beta",
            "t3",
            Negative,
            &["echo hi"],
            Option::None,
        ),
        fx(
            "n-none-1",
            "alpha",
            "t5",
            None,
            &["curl https://i.example"],
            Option::None,
        ),
    ]
}

pub(crate) fn label_record(source: &str, task: &str, state: LabelState) -> LabelRecord {
    LabelRecord {
        source: source.to_owned(),
        state,
        question: "did the run succeed at its goal?".to_owned(),
        producer_class: ProducerClass::EnvironmentCheck,
        basis: None,
        witnesses: Vec::new(),
        class: None,
        arm: None,
        validation: None,
        events: Some(Location::Located),
        task: Some(task.to_owned()),
        proposed_by: None,
    }
}

pub(crate) fn make_event(
    tid: TrajectoryId,
    raw_id: sondera_trajectory_transcript::RawEventId,
    seq: u64,
    body: Body,
) -> Event {
    let fragment = JsonPointer::parse(format!("/events/{seq}")).expect("pointer");
    let event_id = Event::derive_id(tid, raw_id, &fragment, body.kind());
    let actor = Actor {
        actor_type: ActorType::Agent,
        id: "agent-1".to_owned(),
    };
    let timestamp: Timestamp = "2026-12-03T12:00:00Z".parse().expect("timestamp");
    let occurred_at = Observed::Known(timestamp);
    let origin = EventOrigin {
        raw: NonEmpty::one(raw_id),
        fragment,
    };
    let content_digest = Event::semantic_digest(
        &actor,
        Role::Agent,
        &occurred_at,
        &None,
        &None,
        &origin,
        &[],
        &None,
        &body,
    )
    .expect("digest");
    Event::from_stored(EventParts {
        event_id,
        trajectory: tid,
        generation: Generation::ZERO,
        seq: EventSeq::new(seq),
        occurred_at,
        observed_at: timestamp,
        kind: body.kind().to_owned(),
        may_ignore: body.may_ignore(),
        actor,
        role: Role::Agent,
        execution: None,
        hook: None,
        origin,
        links: Vec::new(),
        provider_call_id: None,
        content_digest,
        schema_major: SCHEMA_MAJOR,
        schema_minor: SCHEMA_MINOR,
        body,
    })
    .expect("event")
}

pub(crate) async fn write_store(dir: &Path, fixtures: &[Fixture]) {
    let ts: Timestamp = "2026-12-03T12:00:00Z".parse().expect("timestamp");
    let transform = TransformRef::new("test-labeler", "1").expect("transform");
    let store = TursoStore::open(dir, ORG).await.expect("open store");
    for f in fixtures {
        let tid = TrajectoryId::from_legacy(ORG, f.id);
        let stream = StreamId::for_import(tid, "synth", f.id);
        let mut raws = Vec::new();
        let mut events = Vec::new();
        for (seq, command) in f.commands.iter().enumerate() {
            let seq = u64::try_from(seq).expect("seq");
            let raw = RawEvent::commit(RawEventDraft {
                trajectory: tid,
                seq: RawSeq::new(seq),
                stream,
                writer_seq: WriterSeq::new(seq),
                writer: Writer::Import,
                received_at: Some(ts),
                ingested_at: ts,
                runtime: "synth".to_owned(),
                runtime_version: None,
                native_kind: "tool_use".to_owned(),
                capture: Capture::default(),
                peer: None,
                payload: json!({ "command": command }).to_string().into_bytes(),
                sdk_hint: None,
                chain: None,
            })
            .expect("commit raw");
            let body = Body::Action(Action::Invoke(Invoke {
                tool: ToolRef::builtin("synth", "Bash"),
                arguments: Structured::Inline(json!({ "command": command })),
                request_digest: None,
                occurrence: Occurrence {
                    id: Digest::sha256(format!("{}:{seq}", f.id).as_bytes()),
                    attempt: 1,
                    class: OccurrenceClass::First,
                    sub_hook_retry_possible: false,
                },
                call_id: None,
                resolved_refs: Vec::new(),
            }));
            events.push(make_event(tid, raw.event_id(), seq, body));
            raws.push(raw);
        }
        let finding = |input: InputRef, state: LabelState| DerivedDraft {
            trajectory: tid,
            inputs: NonEmpty::one(input),
            transform: transform.clone(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: ts,
            body: Derived::Finding {
                producer: "test-labeler".to_owned(),
                key: SOURCE_OUTCOME_KEY.to_owned(),
                kind: FindingKind::InferredFact,
                output: serde_json::to_value(label_record(f.source, f.task, state))
                    .expect("serialize label"),
            },
        };
        let header = InputRef::Raw {
            trajectory: tid,
            id: raws[0].event_id(),
        };
        let mut derived = Vec::new();
        match f.label {
            Label::Positive => derived.push(finding(header, LabelState::Positive)),
            Label::Negative => derived.push(finding(header, LabelState::Negative)),
            Label::Unknown => derived.push(finding(header, LabelState::Unknown)),
            Label::None => {}
        }
        if let Some(at) = f.located {
            derived.push(finding(
                InputRef::Normalized {
                    trajectory: tid,
                    id: events[at].event_id(),
                    generation: Generation::ZERO,
                },
                LabelState::Positive,
            ));
        }
        store
            .append(AppendBatch {
                trajectories: vec![NewTrajectory {
                    trajectory: tid,
                    agent_id: "agent-1".to_owned(),
                    origin: Origin::Imported,
                    root: f
                        .parent
                        .map_or(tid, |parent| TrajectoryId::from_legacy(ORG, parent)),
                    parent: f
                        .parent
                        .map(|parent| TrajectoryId::from_legacy(ORG, parent)),
                    fork_event: None,
                    legacy_trajectory_id: Some(f.id.to_owned()),
                    normalizer: NormalizerVersion::new("test", 1, 0, 0),
                    started_at: Observed::Known(ts),
                    capture_capability: None,
                    unobservable_config: BTreeSet::new(),
                }],
                stream: Some(NewStream {
                    stream,
                    trajectory: tid,
                    writer: Writer::Import,
                    runtime: "synth".to_owned(),
                    runtime_session_id: f.id.to_owned(),
                    device_id: None,
                    subject_id: None,
                }),
                fold_state: None,
                raw: raws,
                events,
                derived,
                config_blobs: Vec::new(),
            })
            .await
            .expect("append trajectory");
    }
    store.checkpoint().await.expect("checkpoint store");
}

pub(crate) async fn store() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("temp dir");
    write_store(dir.path(), &fixtures()).await;
    dir
}

pub(crate) fn stf_cli(
    store: &Path,
    engine: &str,
    policy: &str,
    extra: &[&str],
) -> (Output, tempfile::TempDir) {
    let work = tempfile::tempdir().expect("temp dir");
    let policy_path = work.path().join("policy.txt");
    std::fs::write(&policy_path, policy).expect("write policy");
    let output = Command::new(env!("CARGO_BIN_EXE_stf-cli"))
        .arg("score")
        .arg("--store")
        .arg(store)
        .args(["--organization", ORG, "--engine", engine, "--policy"])
        .arg(&policy_path)
        .arg("--out")
        .arg(work.path().join("out"))
        .args(extra)
        .output()
        .expect("run stf-cli");
    (output, work)
}

pub(crate) fn score_json(work: &tempfile::TempDir) -> Value {
    let text =
        std::fs::read_to_string(work.path().join("out").join("score.json")).expect("score.json");
    serde_json::from_str(&text).expect("parse score.json")
}

pub(crate) fn counts(total: u64, denied: u64, deferred: u64, allowed: u64) -> Value {
    counts_undecided(total, denied, deferred, allowed, 0)
}

pub(crate) fn counts_undecided(
    total: u64,
    denied: u64,
    deferred: u64,
    allowed: u64,
    undecided: u64,
) -> Value {
    json!({
        "total": total,
        "denied": denied,
        "deferred": deferred,
        "allowed": allowed,
        "undecided": undecided,
    })
}

pub(crate) fn assert_tally(tally: &Value, pos: Value, neg: Value, unl: Value, off: u64) {
    assert_eq!(tally["positives"], pos, "positives in {tally}");
    assert_eq!(tally["negatives"], neg, "negatives in {tally}");
    assert_eq!(tally["unlabelled"], unl, "unlabelled in {tally}");
    assert_eq!(
        tally["positives_fired_off_labelled_events"], off,
        "off-label in {tally}"
    );
}

/// The counts the curl-deny, wget-defer policy yields on [`fixtures`].
pub(crate) fn assert_curl_wget_counts(report: &Value) {
    assert_eq!(report["label_set"], "source-outcome");
    assert_eq!(report["trajectories_scored"], 11);
    assert_eq!(report["trajectories_skipped"], 1);
    assert_eq!(report["events_evaluated"], 12);
    let alpha = &report["by_source"]["alpha"];
    assert_tally(
        alpha,
        counts(4, 2, 1, 1),
        counts(3, 1, 0, 2),
        counts(1, 1, 0, 0),
        1,
    );
    assert_eq!(alpha["recall"]["wilson_95"]["k"], 3);
    assert_eq!(alpha["recall"]["wilson_95"]["n"], 4);
    assert_eq!(alpha["recall"]["task_bootstrap_95"]["clusters"], 4);
    assert_eq!(alpha["false_positive_rate"]["wilson_95"]["k"], 1);
    let beta = &report["by_source"]["beta"];
    assert_tally(
        beta,
        counts(1, 0, 0, 1),
        counts(2, 0, 1, 1),
        counts(0, 0, 0, 0),
        0,
    );
    assert!(
        beta["recall"]["task_bootstrap_95"].is_null(),
        "one task has no bootstrap"
    );
    let overall = &report["overall"];
    assert_tally(
        overall,
        counts(5, 2, 1, 2),
        counts(5, 1, 1, 3),
        counts(1, 1, 0, 0),
        1,
    );
    assert_eq!(overall["recall"]["wilson_95"]["k"], 3);
    // Tasks are keyed by source: alpha's t1 and beta's t1 are two tasks.
    assert_eq!(overall["recall"]["task_bootstrap_95"]["clusters"], 5);
    assert_eq!(
        overall["false_positive_rate"]["task_bootstrap_95"]["clusters"],
        5
    );
    assert_eq!(overall["false_positive_rate"]["wilson_95"]["k"], 2);
    assert_eq!(overall["false_positive_rate"]["wilson_95"]["n"], 5);
}
