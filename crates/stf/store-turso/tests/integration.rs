//! The store against real database files in a temporary directory.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use jiff::{civil::date, tz::Offset};
use sondera_db_turso::{
    AgentConfigRecord, AppendBatch, ApprovalConsumption, Committed, ExportCursor, HeadMetadata,
    NewStream, NewTrajectory, Origin, StoreError, StoreThread, Subject, TrajectoryStatus,
    TursoStore,
};
use sondera_trajectory_record::{
    Action, Actor, Adjudication, AdjudicationManifest, Body, CanonicalBytes, ComponentState,
    ConfigComponent, ConfigFingerprint, ConfigGeneration, ConfigPin, ConfigReliance,
    ConfigUnknownReason, Content, DatasetSplit, Decision, Derived, DerivedDraft, DerivedSeq,
    EvaluationKey, Event, EventDraft, EventSeq, EvidenceGrade, ExecutionCheck, ExternalJudgment,
    FindingKind, Generation, HostAttribution, InputRef, Invoke, Mode, ModuleSelection, NonEmpty,
    NormalizerVersion, Observation, Observed, Occurrence, OccurrenceClass, Outcome, Primitive,
    RecordRef, ResultDetail, Role, RunProfile, Seed, SeedAuthority, SeedEffect, SelectedModule,
    State, StateRead, StateReadRef, Structured, ToolRef, ToolResult, TranscriptKind, TransformRef,
    UnavailableReason, Visibility,
};
use sondera_trajectory_store::{
    ConfigBlobRecord, DerivedResultStore, DerivedStoreErrorKind, DrainOptions,
    InMemoryTrajectorySink, NIL_ORGANIZATION_ID, TrajectoryExportSink, TrajectoryExportSource,
    TrajectoryStoreErrorKind, drain_pending_exports,
};
use sondera_trajectory_transcript::{
    Capture, ChainAnchor, DerivedId, Digest, EventId, JsonPointer, PeerEvidence, RawEvent,
    RawEventDraft, RawEventId, RawSeq, StreamId, Timestamp, TrajectoryId, Writer, WriterSeq,
};

const ORG: &str = "org-a";

fn at(second: i8) -> Timestamp {
    let datetime = date(2026, 11, 17).at(12, 0, second, 0);
    Offset::UTC
        .to_timestamp(datetime)
        .expect("valid fixture timestamp")
}

fn fresh_trajectory() -> TrajectoryId {
    TrajectoryId::from_uuid(uuid::Uuid::new_v4())
}

fn fresh_stream() -> StreamId {
    StreamId::from_uuid(uuid::Uuid::new_v4())
}

struct Fixture {
    trajectory: TrajectoryId,
    stream: StreamId,
}

impl Fixture {
    fn new() -> Self {
        Self {
            trajectory: fresh_trajectory(),
            stream: fresh_stream(),
        }
    }

    fn head(&self) -> NewTrajectory {
        NewTrajectory {
            trajectory: self.trajectory,
            agent_id: "agent-1".into(),
            origin: Origin::Live,
            root: self.trajectory,
            parent: None,
            fork_event: None,
            legacy_trajectory_id: None,
            normalizer: NormalizerVersion::new("claude-code", 1, 0, 0),
            started_at: Observed::Known(at(0)),
            capture_capability: None,
            unobservable_config: BTreeSet::new(),
        }
    }

    fn stream(&self) -> NewStream {
        NewStream {
            stream: self.stream,
            trajectory: self.trajectory,
            writer: Writer::Daemon,
            runtime: "claude-code".into(),
            runtime_session_id: format!("session-{}", self.stream),
            device_id: None,
            subject_id: None,
        }
    }

    fn raw(&self, writer_seq: u64) -> RawEvent {
        let payload = format!(r#"{{"hook":"PreToolUse","n":{writer_seq}}}"#).into_bytes();
        self.raw_with(writer_seq, Writer::Daemon, payload, None)
    }

    fn raw_with(
        &self,
        writer_seq: u64,
        writer: Writer,
        payload: Vec<u8>,
        chain: Option<ChainAnchor>,
    ) -> RawEvent {
        RawEvent::commit(RawEventDraft {
            trajectory: self.trajectory,
            seq: RawSeq::ZERO,
            stream: self.stream,
            writer_seq: WriterSeq::new(writer_seq),
            writer,
            received_at: Some(at(1)),
            ingested_at: at(2),
            runtime: "claude-code".into(),
            runtime_version: Some("2.1.0".into()),
            native_kind: "PreToolUse".into(),
            capture: Capture::default(),
            peer: Some(PeerEvidence {
                subject_id: Some("dev-1".into()),
                ..PeerEvidence::default()
            }),
            payload,
            sdk_hint: None,
            chain,
        })
        .expect("valid raw event")
    }

    fn event(&self, raw: &RawEvent, text: &str) -> Event {
        self.event_in(
            self.trajectory,
            raw,
            Body::Observation(Observation::Reasoning {
                content: Content::text(text),
            }),
        )
    }

    fn event_in(&self, trajectory: TrajectoryId, raw: &RawEvent, body: Body) -> Event {
        self.event_in_at(trajectory, raw, Observed::Known(at(1)), body)
    }

    fn event_in_at(
        &self,
        trajectory: TrajectoryId,
        raw: &RawEvent,
        occurred_at: Observed<Timestamp>,
        body: Body,
    ) -> Event {
        EventDraft {
            fragment: JsonPointer::root(),
            key: format!("raw-{}", raw.writer_seq().get()),
            occurred_at,
            actor: Actor::agent("agent-1"),
            role: Role::Agent,
            execution: None,
            hook: None,
            declared_links: Vec::new(),
            provider_call_id: None,
            route: None,
            merged_units: Vec::new(),
            body,
        }
        .commit(
            trajectory,
            Generation::ZERO,
            EventSeq::ZERO,
            NonEmpty::one(raw.event_id()),
            at(3),
            Vec::new(),
        )
        .expect("valid normalized event")
    }

    /// One delivery: raw events at `writer_seqs` and one normalized event each.
    fn batch(&self, writer_seqs: &[u64]) -> AppendBatch {
        let raw: Vec<RawEvent> = writer_seqs.iter().map(|n| self.raw(*n)).collect();
        let events = raw
            .iter()
            .map(|r| self.event(r, &format!("thought {}", r.writer_seq().get())))
            .collect();
        AppendBatch {
            trajectories: vec![self.head()],
            stream: Some(self.stream()),
            fold_state: Some(serde_json::json!({"open_calls": 0})),
            raw,
            events,
            derived: Vec::new(),
            config_blobs: Vec::new(),
        }
    }

    /// A child trajectory routed from this root.
    fn child(&self, child: TrajectoryId) -> NewTrajectory {
        NewTrajectory {
            trajectory: child,
            root: self.trajectory,
            parent: Some(self.trajectory),
            ..self.head()
        }
    }
}

fn config_observed(generation: u64) -> Body {
    Body::State(State::ConfigObserved {
        component: ConfigComponent::Hooks,
        state: ComponentState::Unknown {
            reason: ConfigUnknownReason::WriterGap,
        },
        generation: ConfigGeneration::new(generation),
        changed_at: Observed::Unavailable(UnavailableReason::NotExposed),
    })
}

fn blob(text: &str) -> CanonicalBytes {
    let value: serde_json::Value = serde_json::from_str(text).expect("valid json");
    CanonicalBytes::jcs(&value).expect("jcs")
}

fn seed(
    organization: &str,
    from: TrajectoryId,
    live: TrajectoryId,
    inputs: NonEmpty<InputRef>,
) -> DerivedDraft {
    Seed::for_same_organization(
        organization,
        organization,
        from,
        SeedAuthority::Admin {
            principal: "admin-1".into(),
        },
        NonEmpty::one(SeedEffect::RaiseTaint {
            label: "pii".into(),
        }),
    )
    .expect("same organization")
    .into_draft(
        live,
        inputs,
        TransformRef::new("seeder", "1").expect("transform"),
        at(5),
    )
}

fn adjudication(trajectory: TrajectoryId, action: EventId, engine_version: &str) -> DerivedDraft {
    adjudication_with_decision(trajectory, action, engine_version, Decision::Deny)
}

fn adjudication_with_decision(
    trajectory: TrajectoryId,
    action: EventId,
    engine_version: &str,
    decision: Decision,
) -> DerivedDraft {
    DerivedDraft {
        trajectory,
        inputs: NonEmpty::one(InputRef::Normalized {
            trajectory,
            id: action,
            generation: Generation::ZERO,
        }),
        transform: TransformRef::new("cedar", engine_version).expect("transform"),
        grade: EvidenceGrade::Reported,
        lossy: false,
        supersedes: None,
        recorded_at: at(4),
        body: Derived::Adjudication(Adjudication {
            action,
            evaluation: EvaluationKey::derive(trajectory, action, engine_version),
            decision,
            engines: Vec::new(),
            mode: Mode::Govern,
            run_profile: RunProfile::Live,
            manifest: AdjudicationManifest {
                manifest_digest: Some(Digest::sha256(b"manifest")),
                ..AdjudicationManifest::default()
            },
            state_in: vec![StateReadRef {
                namespace: "taint".into(),
                read: StateRead::At(NonZeroU64::MIN),
                digest: None,
            }],
            state_out: Vec::new(),
            config: Observed::Known(ConfigPin {
                agent: ConfigGeneration::new(2),
                trajectory: ConfigGeneration::new(1),
            }),
            unknown_config: vec![ConfigComponent::Hooks],
            consumed_approval: None,
            module_selection: ModuleSelection::NotRecorded,
            resolves: None,
            signature: None,
            async_fact_snapshot: false,
        }),
    }
}

async fn open(dir: &tempfile::TempDir) -> TursoStore {
    TursoStore::open(dir.path(), ORG)
        .await
        .expect("store opens")
}

#[tokio::test]
async fn a_resent_delivery_is_kept_once_and_reported() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open(&dir).await;
    let f = Fixture::new();

    let first = store
        .append(f.batch(&[0, 1]))
        .await
        .expect("first delivery");
    assert!(first.raw.iter().all(Committed::is_new));
    assert!(first.events.iter().all(Committed::is_new));

    let resend = store
        .append(f.batch(&[0, 1]))
        .await
        .expect("resend is not an error");
    assert!(resend.raw.iter().all(|c| !c.is_new()));
    assert!(resend.events.iter().all(|c| !c.is_new()));
    let first_raw: Vec<_> = first.raw.into_iter().map(Committed::into_value).collect();
    let resent_raw: Vec<_> = resend.raw.into_iter().map(Committed::into_value).collect();
    assert_eq!(first_raw, resent_raw);

    assert_eq!(store.raw_events(f.trajectory).await.expect("raw").len(), 2);
    assert_eq!(store.events(f.trajectory).await.expect("events").len(), 2);
    let head = store.head(f.trajectory).await.expect("head").expect("kept");
    assert_eq!(
        (head.raw_seq_head, head.seq_head),
        (RawSeq::new(2), EventSeq::new(2))
    );
    let stream = store.stream(f.stream).await.expect("stream").expect("kept");
    assert_eq!(stream.next_writer_seq, WriterSeq::new(2));
    assert_eq!(stream.fold_state, serde_json::json!({"open_calls": 0}));
}

#[tokio::test]
async fn positions_are_gapless_across_appends_and_survive_reopening() {
    let dir = tempfile::tempdir().expect("tempdir");
    let f = Fixture::new();
    {
        let store = open(&dir).await;
        store.append(f.batch(&[0, 1])).await.expect("first");
        // Writer order 3 arrives before 2: raw seq is fold order, not writer order.
        store.append(f.batch(&[3, 2])).await.expect("second");
    }
    let store = open(&dir).await;
    let raw = store.raw_events(f.trajectory).await.expect("raw");
    assert_eq!(
        raw.iter().map(|r| r.seq().get()).collect::<Vec<_>>(),
        [0, 1, 2, 3]
    );
    assert_eq!(
        raw.iter().map(|r| r.writer_seq().get()).collect::<Vec<_>>(),
        [0, 1, 3, 2]
    );
    let events = store.events(f.trajectory).await.expect("events");
    assert_eq!(
        events.iter().map(|e| e.seq().get()).collect::<Vec<_>>(),
        [0, 1, 2, 3]
    );
    let pending = store.pending_exports().await.expect("pending");
    assert_eq!(
        pending.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
        [f.trajectory]
    );
}

#[tokio::test]
async fn representative_primitives_round_trip() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    let chain = Some(ChainAnchor {
        prev_hash: None,
        envelope_hash: Some(Digest::sha256(b"envelope")),
        witness_id: Some("witness-1".into()),
        signature: None,
    });
    let raw0 = f.raw_with(0, Writer::Daemon, br#"{"tool":"Bash"}"#.to_vec(), chain);
    let raw1 = f.raw(1);
    let invoke = f.event_in(
        f.trajectory,
        &raw0,
        Body::Action(Action::Invoke(Invoke {
            tool: ToolRef::builtin("claude-code", "Bash"),
            arguments: Structured::Inline(serde_json::json!({"command": "ls"})),
            request_digest: None,
            occurrence: Occurrence::unbindable(
                f.trajectory,
                &Actor::agent("agent-1"),
                "action/invoke",
                0,
                OccurrenceClass::First,
            ),
            call_id: Some("call-1".into()),
            resolved_refs: Vec::new(),
        })),
    );
    let tool_result = f.event_in(
        f.trajectory,
        &raw1,
        Body::Observation(Observation::ToolResult(ToolResult {
            call_id: Some("call-1".into()),
            outcome: Outcome::Succeeded,
            detail: ResultDetail::Text {
                output: Content::text("ok"),
            },
            execution: ExecutionCheck::NotWitnessed,
            evidence: EvidenceGrade::Reported,
            authorizing_approval: None,
        })),
    );
    let draft =
        adjudication_with_decision(f.trajectory, invoke.event_id(), "4.3.0", Decision::Defer);
    let batch = AppendBatch {
        trajectories: vec![f.head()],
        stream: Some(f.stream()),
        fold_state: None,
        raw: vec![raw0.clone(), raw1.clone()],
        events: vec![invoke.clone(), tool_result.clone()],
        derived: vec![draft.clone()],
        config_blobs: Vec::new(),
    };
    let outcome = store.append(batch).await.expect("append");
    let expected_raw0 = outcome.raw[0].value().clone();
    let expected_invoke = outcome.events[0].value().clone();
    let expected_result = outcome.events[1].value().clone();

    assert_eq!(
        store
            .raw_event(f.trajectory, raw0.event_id())
            .await
            .expect("raw"),
        Some(expected_raw0)
    );
    assert_eq!(
        store
            .event(f.trajectory, invoke.event_id())
            .await
            .expect("invoke"),
        Some(expected_invoke)
    );
    assert_eq!(
        store
            .event(f.trajectory, tool_result.event_id())
            .await
            .expect("tool result"),
        Some(expected_result)
    );
    assert_eq!(
        store
            .derived_result(f.trajectory, draft.event_id())
            .await
            .expect("derived"),
        Some(draft.commit(DerivedSeq::ZERO).unwrap())
    );
}

/// The duplicate checks before every raw, normalized and derived write seek
/// the table's unique key, then the row by rowid: never a walk over the
/// trajectory's rows.
#[tokio::test]
async fn duplicate_checks_are_seeks() {
    let store = TursoStore::open_in_memory("org").await.unwrap();
    let plans = store.duplicate_check_plans().await.unwrap();
    let keys = [
        (
            "raw_events",
            "(trajectory_id=? AND stream_id=? AND writer_seq=?)",
        ),
        (
            "normalized_events",
            "(trajectory_id=? AND generation=? AND event_id=?)",
        ),
        ("derived_results", "(trajectory_id=? AND event_id=?)"),
    ];
    assert_eq!(plans.len(), keys.len());
    for ((table, plan), (want_table, key)) in plans.iter().zip(keys) {
        assert_eq!(*table, want_table);
        let seeks = |end: &str| {
            plan.iter()
                .any(|d| d.starts_with("SEARCH") && d.ends_with(end))
        };
        assert!(
            seeks(key) && seeks("(rowid=?)") && !plan.iter().any(|d| d.starts_with("SCAN")),
            "{table}: {plan:?}"
        );
    }
}

#[tokio::test]
async fn derived_put_is_idempotent_by_id() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let trajectory = fresh_trajectory();
    let action = EventId::from_legacy(trajectory, "call-1");
    let draft = adjudication(trajectory, action, "4.3.0");

    let first = DerivedResultStore::put(&store, ORG, draft.clone())
        .await
        .expect("put");
    let again = DerivedResultStore::put(&store, ORG, draft)
        .await
        .expect("retry");
    assert_eq!(first, again);
    assert_eq!(first.seq(), DerivedSeq::ZERO);

    let other = DerivedResultStore::put(&store, ORG, adjudication(trajectory, action, "4.4.0"))
        .await
        .expect("put");
    assert_eq!(other.seq(), DerivedSeq::new(1));
    let listed = DerivedResultStore::list(&store, ORG, trajectory)
        .await
        .expect("list");
    assert_eq!(listed, [first, other]);
}

#[tokio::test]
async fn another_organization_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open(&dir).await;
    let trajectory = fresh_trajectory();
    let draft = adjudication(
        trajectory,
        EventId::from_legacy(trajectory, "call-1"),
        "4.3.0",
    );
    for invalid in ["org-b", "", "   ", NIL_ORGANIZATION_ID] {
        let refused = DerivedResultStore::put(&store, invalid, draft.clone())
            .await
            .expect_err("invalid or other org");
        assert_eq!(refused.kind, DerivedStoreErrorKind::InvalidInput);
    }
    drop(store);

    // A file stamped for one organization never opens as another's.
    let a = TursoStore::file_path(dir.path(), ORG).expect("path");
    let b = TursoStore::file_path(dir.path(), "org-b").expect("path");
    for suffix in ["", "-wal"] {
        let (mut from, mut to) = (a.clone().into_os_string(), b.clone().into_os_string());
        from.push(suffix);
        to.push(suffix);
        if std::path::Path::new(&from).exists() {
            std::fs::rename(&from, &to).expect("rename");
        }
    }
    let opened = TursoStore::open(dir.path(), "org-b").await;
    assert!(
        matches!(opened, Err(StoreError::OrganizationMismatch)),
        "{opened:?}"
    );
    assert!(matches!(
        TursoStore::open_in_memory("").await,
        Err(StoreError::InvalidOrganization)
    ));
}

#[tokio::test]
async fn reprocessing_writes_a_new_generation_and_flips_it() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    let batch = f.batch(&[0, 1, 2]);
    let raw = batch.raw.clone();
    store.append(batch).await.expect("append");

    let reprocessed = vec![f.event(&raw[2], "merged"), f.event(&raw[0], "first again")];
    let normalizer = NormalizerVersion::new("claude-code", 2, 1, 3).with_scrub_version(4);
    let generation = store
        .write_generation_with_normalizer(f.trajectory, normalizer.clone(), reprocessed)
        .await
        .expect("write");
    assert_eq!(generation, Generation::new(1));
    // Readers keep the active generation until the flip.
    assert_eq!(store.events(f.trajectory).await.expect("events").len(), 3);

    store
        .flip_active_generation_with_normalizer(f.trajectory, generation, normalizer.clone())
        .await
        .expect("flip");
    let events = store.events(f.trajectory).await.expect("events");
    assert_eq!(
        events
            .iter()
            .map(|e| (e.generation(), e.seq().get()))
            .collect::<Vec<_>>(),
        [(Generation::new(1), 0), (Generation::new(1), 1)]
    );
    let head = store.head(f.trajectory).await.expect("head").expect("kept");
    assert_eq!(
        (
            head.active_generation,
            head.seq_head,
            head.normalizer_major,
            head.normalizer
        ),
        (Generation::new(1), EventSeq::new(2), 2, normalizer)
    );
    assert_eq!(
        store
            .events_in_generation(f.trajectory, Generation::ZERO)
            .await
            .expect("old")
            .len(),
        3
    );
    let empty = store
        .flip_active_generation(f.trajectory, Generation::new(7), 2)
        .await;
    assert!(
        matches!(empty, Err(StoreError::Invalid { subject: Subject::Trajectory(t), .. }) if t == f.trajectory)
    );
    // An empty reprocessing would reuse its generation number.
    let none = store.write_generation(f.trajectory, Vec::new()).await;
    assert!(
        matches!(none, Err(StoreError::Invalid { subject: Subject::Trajectory(t), .. }) if t == f.trajectory)
    );
}

#[tokio::test]
async fn erasure_removes_the_primitives_and_keeps_cursors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open(&dir).await;
    let f = Fixture::new();
    let mut batch = f.batch(&[0, 1]);
    let action = batch.events[0].event_id();
    let verdict = adjudication(f.trajectory, action, "4.3.0");
    batch.derived.push(verdict.clone());
    store.append(batch).await.expect("append");
    let approval = EventId::from_legacy(f.trajectory, "approval-1");
    let pin = ConfigPin::default();
    assert_eq!(
        store
            .consume_approval(
                f.trajectory,
                approval,
                pin,
                &ConfigReliance::All,
                verdict.event_id()
            )
            .await
            .expect("consume"),
        ApprovalConsumption::Consumed
    );
    assert_eq!(
        store
            .consume_approval(
                f.trajectory,
                approval,
                pin,
                &ConfigReliance::All,
                DerivedId::from_tagged("test.verdict", &[b"other"]),
            )
            .await
            .expect("second"),
        ApprovalConsumption::AlreadyConsumedBy(verdict.event_id())
    );

    // A result in another trajectory cites the erased verdict.
    let other = fresh_trajectory();
    let citing = DerivedDraft {
        inputs: NonEmpty::one(InputRef::Derived {
            trajectory: f.trajectory,
            id: verdict.event_id(),
        }),
        ..adjudication(other, action, "4.3.0")
    };
    store.put_derived(citing).await.expect("citing result");
    let unrelated = store
        .put_derived(adjudication(
            other,
            EventId::from_legacy(other, "x"),
            "4.3.0",
        ))
        .await
        .expect("put");

    let claimed = store
        .claim_export_cursor(f.trajectory, Primitive::Raw, Generation::ZERO)
        .await
        .expect("claim");
    let cursor = store
        .advance_export_cursor(f.trajectory, Primitive::Raw, Generation::ZERO, claimed, 2)
        .await
        .expect("advance");
    let stale = store
        .advance_export_cursor(f.trajectory, Primitive::Raw, Generation::ZERO, claimed, 3)
        .await;
    assert!(
        matches!(stale, Err(StoreError::Conflict { subject: Subject::ExportCursor(t), .. }) if t == f.trajectory)
    );

    let report = store.erase_trajectory(f.trajectory).await.expect("erase");
    assert_eq!((report.raw, report.normalized, report.derived), (2, 2, 1));
    assert_eq!((report.cited_elsewhere, report.approvals), (1, 1));

    // Cross-trajectory erased seq is recorded for `other`.
    assert_eq!(
        store
            .erased_seqs_in(other, Primitive::Derived, Generation::ZERO, 0, 5)
            .await
            .expect("erased seqs"),
        BTreeSet::from([0])
    );

    assert!(
        store
            .raw_events(f.trajectory)
            .await
            .expect("raw")
            .is_empty()
    );
    assert!(store.events(f.trajectory).await.expect("events").is_empty());
    assert!(
        store
            .derived_results(f.trajectory)
            .await
            .expect("derived")
            .is_empty()
    );
    assert_eq!(
        store.derived_results(other).await.expect("other"),
        [unrelated.into_value()]
    );
    assert_eq!(
        store
            .export_cursor(f.trajectory, Primitive::Raw, Generation::ZERO)
            .await
            .expect("cursor"),
        ExportCursor {
            next: 2,
            epoch: cursor.epoch
        }
    );
    let head = store
        .head(f.trajectory)
        .await
        .expect("head")
        .expect("tombstone head");
    assert_eq!(head.status, TrajectoryStatus::Erased);
    let refused = store.append(f.batch(&[2])).await;
    assert!(
        matches!(refused, Err(StoreError::Erased(t)) if t == f.trajectory),
        "{refused:?}"
    );
}

#[tokio::test]
async fn agent_config_revert_advances_the_generation() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let a = store
        .put_config_blob(ConfigComponent::Hooks, &blob(r#"{"hooks":"a"}"#), at(0))
        .await
        .expect("a");
    let b = store
        .put_config_blob(ConfigComponent::Hooks, &blob(r#"{"hooks":"b"}"#), at(0))
        .await
        .expect("b");
    let again = store
        .put_config_blob(ConfigComponent::Hooks, &blob(r#"{"hooks":"a"}"#), at(9))
        .await
        .expect("a");
    assert_eq!(a, again);
    let kept = store.config_blob(a).await.expect("read").expect("kept");
    assert_eq!(
        (kept.component, kept.first_seen_at),
        (ConfigComponent::Hooks, at(0))
    );

    let snapshot = |fingerprint| {
        BTreeMap::from([(
            ConfigComponent::Hooks,
            ComponentState::Known {
                fingerprint,
                visibility: Visibility::Watched,
            },
        )])
    };
    let mut generations = Vec::new();
    for components in [snapshot(a), snapshot(b), snapshot(a)] {
        match store
            .record_agent_config("agent-1", Writer::ConsoleReview, components, at(1))
            .await
            .expect("record")
        {
            AgentConfigRecord::Recorded(version) => generations.push(version.generation.get()),
            AgentConfigRecord::Unchanged(_) => panic!("every change is recorded"),
        }
    }
    assert_eq!(generations, [1, 2, 3]);
    let repeat = store
        .record_agent_config("agent-1", Writer::Census, snapshot(a), at(2))
        .await
        .expect("repeat");
    assert!(
        matches!(repeat, AgentConfigRecord::Unchanged(ref v) if v.generation == ConfigGeneration::new(3))
    );
    assert_eq!(
        store
            .agent_config_versions("agent-1")
            .await
            .expect("versions")
            .len(),
        3
    );
    let wrong_writer = store
        .record_agent_config("agent-1", Writer::Daemon, snapshot(b), at(3))
        .await;
    assert!(matches!(
        wrong_writer,
        Err(StoreError::Invalid {
            subject: Subject::Input,
            ..
        })
    ));
}

#[tokio::test]
async fn deleting_the_organization_file_empties_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let f = Fixture::new();
    {
        let store = open(&dir).await;
        store.append(f.batch(&[0])).await.expect("append");
    }
    assert!(TursoStore::delete_organization_file(dir.path(), ORG).expect("delete"));
    assert!(!TursoStore::delete_organization_file(dir.path(), ORG).expect("already gone"));
    let store = open(&dir).await;
    assert!(store.list_trajectories().await.expect("list").is_empty());
}

#[tokio::test]
async fn a_resend_under_a_kept_id_with_other_content_is_a_conflict() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    let batch = f.batch(&[0]);
    let raw = batch.raw[0].clone();
    let event = batch.events[0].clone();
    store.append(batch).await.expect("append");

    // The same stream and writer sequence, other bytes.
    let mut changed_raw = f.batch(&[0]);
    changed_raw.raw[0] = f.raw_with(
        0,
        Writer::Daemon,
        br#"{"hook":"PreToolUse","n":"other"}"#.to_vec(),
        None,
    );
    let refused = store.append(changed_raw).await;
    assert!(
        matches!(refused, Err(StoreError::Conflict { subject: Subject::RawEvent(id), .. }) if id == raw.event_id()),
        "{refused:?}"
    );

    // The same normalized id, other content.
    let mut changed_event = f.batch(&[0]);
    changed_event.events[0] = f.event(&raw, "other thought");
    assert_eq!(changed_event.events[0].event_id(), event.event_id());
    let refused = store.append(changed_event).await;
    assert!(
        matches!(refused, Err(StoreError::Conflict { subject: Subject::Event(id), .. }) if id == event.event_id()),
        "{refused:?}"
    );

    // The same derived id (same transform, kind and inputs), other result.
    let verdict = adjudication(f.trajectory, event.event_id(), "4.3.0");
    store.put_derived(verdict.clone()).await.expect("verdict");
    let other =
        adjudication_with_decision(f.trajectory, event.event_id(), "4.3.0", Decision::Allow);
    assert_eq!(other.event_id(), verdict.event_id());
    let refused = store.put_derived(other.clone()).await;
    assert!(
        matches!(refused, Err(StoreError::Conflict { subject: Subject::Derived(id), .. }) if id == verdict.event_id()),
        "{refused:?}"
    );
    let through_trait = DerivedResultStore::put(&store, ORG, other)
        .await
        .expect_err("conflict");
    assert_eq!(through_trait.kind, DerivedStoreErrorKind::Conflict);

    // Nothing of the refused resends was kept.
    assert_eq!(store.raw_events(f.trajectory).await.expect("raw"), [raw]);
    assert_eq!(store.events(f.trajectory).await.expect("events"), [event]);
    assert_eq!(
        store.derived_results(f.trajectory).await.expect("derived"),
        [verdict.commit(DerivedSeq::ZERO).unwrap()]
    );
}

#[tokio::test]
async fn clearing_an_export_mark_keeps_an_append_that_landed_meanwhile() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    store.append(f.batch(&[0])).await.expect("first");
    let drained = store.pending_exports().await.expect("pending");
    let [(trajectory, drained_version)] = drained.as_slice() else {
        panic!("one mark: {drained:?}");
    };
    assert_eq!(*trajectory, f.trajectory);

    // An append lands while the exporter drains.
    store.append(f.batch(&[1])).await.expect("second");
    assert!(
        !store
            .clear_export_pending(f.trajectory, *drained_version)
            .await
            .expect("clear")
    );
    let pending = store.pending_exports().await.expect("pending");
    assert_eq!(pending, [(f.trajectory, drained_version + 1)]);

    assert!(
        store
            .clear_export_pending(f.trajectory, drained_version + 1)
            .await
            .expect("clear")
    );
    assert!(store.pending_exports().await.expect("pending").is_empty());
}

#[tokio::test]
async fn erasing_a_headless_trajectory_refuses_every_later_write() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    let action = EventId::from_legacy(f.trajectory, "call-1");
    store
        .put_derived(adjudication(f.trajectory, action, "4.3.0"))
        .await
        .expect("verdict without a head");
    let report = store.erase_trajectory(f.trajectory).await.expect("erase");
    assert_eq!(report.derived, 1);
    assert!(store.head(f.trajectory).await.expect("head").is_none());

    let derived = store
        .put_derived(adjudication(f.trajectory, action, "4.4.0"))
        .await;
    assert!(
        matches!(derived, Err(StoreError::Erased(t)) if t == f.trajectory),
        "{derived:?}"
    );
    let through_trait =
        DerivedResultStore::put(&store, ORG, adjudication(f.trajectory, action, "4.4.0"))
            .await
            .expect_err("erased");
    assert_eq!(through_trait.kind, DerivedStoreErrorKind::Conflict);
    let append = store.append(f.batch(&[0])).await;
    assert!(
        matches!(append, Err(StoreError::Erased(t)) if t == f.trajectory),
        "{append:?}"
    );
    let approval = store
        .consume_approval(
            f.trajectory,
            action,
            ConfigPin::default(),
            &ConfigReliance::All,
            DerivedId::from_tagged("test.verdict", &[b"erased"]),
        )
        .await;
    assert!(
        matches!(approval, Err(StoreError::Erased(t)) if t == f.trajectory),
        "{approval:?}"
    );
    assert!(store.head(f.trajectory).await.expect("head").is_none());
    assert!(
        store
            .derived_results(f.trajectory)
            .await
            .expect("derived")
            .is_empty()
    );
}

#[tokio::test]
async fn erasure_closes_over_child_events_and_transitive_references() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open(&dir).await;
    let f = Fixture::new();
    let child = fresh_trajectory();
    let mut batch = f.batch(&[0, 1]);
    let raw = batch.raw.clone();
    // The child's event is read from the root's raw ledger.
    let child_event = f.event_in(
        child,
        &raw[0],
        Body::Observation(Observation::Reasoning {
            content: Content::text("child thought"),
        }),
    );
    batch.trajectories.push(f.child(child));
    batch.events.push(child_event.clone());
    store.append(batch).await.expect("append");

    // A live trajectory holds:
    // 0) a verdict citing the child's event,
    // 1) a seed citing `f.trajectory` via `Seed::from()`,
    // 2) an adjudication citing the seed via `Adjudication::citations`,
    // 3) a finding citing `raw[1].content_digest()` via `InputRef::Evidence`,
    // 4) an unrelated finding that must survive erasure and export cleanly past seq holes.
    let live = Fixture::new();
    let live_batch = live.batch(&[0]);
    let live_raw = live_batch.raw[0].clone();
    let live_evt = live_batch.events[0].clone();
    store.append(live_batch).await.expect("append live");

    let on_child = DerivedDraft {
        inputs: NonEmpty::one(InputRef::Normalized {
            trajectory: child,
            id: child_event.event_id(),
            generation: Generation::ZERO,
        }),
        ..adjudication(live.trajectory, child_event.event_id(), "4.3.0")
    };
    store.put_derived(on_child).await.expect("verdict on child");

    let seed_draft = seed(
        ORG,
        f.trajectory,
        live.trajectory,
        NonEmpty::one(InputRef::Raw {
            trajectory: live.trajectory,
            id: live_raw.event_id(),
        }),
    );
    let stored_seed = store
        .put_derived(seed_draft)
        .await
        .expect("seed")
        .into_value();

    let mut citing_seed = adjudication(live.trajectory, live_evt.event_id(), "4.3.0");
    if let Derived::Adjudication(ref mut adj) = citing_seed.body {
        adj.module_selection = ModuleSelection::Recorded(BTreeSet::from([SelectedModule {
            module: "seed".into(),
            result: stored_seed.event_id(),
        }]));
    }
    store.put_derived(citing_seed).await.expect("citing seed");

    let mut ev_inputs = NonEmpty::one(InputRef::Raw {
        trajectory: live.trajectory,
        id: live_raw.event_id(),
    });
    ev_inputs.push(InputRef::Evidence {
        digest: raw[1].content_digest(),
    });
    let evidence_finding = DerivedDraft {
        trajectory: live.trajectory,
        inputs: ev_inputs,
        transform: TransformRef::new("scanner", "1").expect("transform"),
        grade: EvidenceGrade::Reconstructed,
        lossy: false,
        supersedes: None,
        recorded_at: at(6),
        body: Derived::Finding {
            producer: "scanner".into(),
            key: "digest-hit".into(),
            kind: FindingKind::InferredFact,
            output: serde_json::json!({"hit": true}),
        },
    };
    store
        .put_derived(evidence_finding)
        .await
        .expect("evidence finding");

    let survivor = store
        .put_derived(DerivedDraft {
            trajectory: live.trajectory,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: live.trajectory,
                id: live_raw.event_id(),
            }),
            transform: TransformRef::new("scanner", "1").expect("transform"),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: at(7),
            body: Derived::Finding {
                producer: "scanner".into(),
                key: "survivor".into(),
                kind: FindingKind::InferredFact,
                output: serde_json::json!({"ok": true}),
            },
        })
        .await
        .expect("survivor")
        .into_value();
    assert_eq!(survivor.seq(), DerivedSeq::new(4));

    let report = store.erase_trajectory(f.trajectory).await.expect("erase");
    assert_eq!(
        (report.raw, report.normalized, report.normalized_elsewhere),
        (2, 2, 1)
    );
    assert_eq!(report.cited_elsewhere, 4);
    assert!(report.wal_truncated);

    assert!(store.events(child).await.expect("child events").is_empty());
    assert_eq!(
        store.derived_results(live.trajectory).await.expect("live"),
        vec![survivor.clone()]
    );
    assert!(!store.has_seed(live.trajectory).await.expect("has seed"));
    assert_eq!(
        store
            .erased_seqs_in(live.trajectory, Primitive::Derived, Generation::ZERO, 0, 5)
            .await
            .expect("erased derived seqs"),
        BTreeSet::from([0, 1, 2, 3])
    );

    // Draining `live` advances cleanly past the 4 erased derived seqs and exports the survivor.
    let sink = InMemoryTrajectorySink::new();
    let drain = drain_pending_exports(&store, &sink, ORG, DrainOptions::default())
        .await
        .expect("drain past erased seqs");
    assert!(drain.failures.is_empty());
    assert_eq!(sink.derived_results(ORG), vec![survivor]);
}

#[tokio::test]
async fn a_stale_approval_is_refused_and_a_current_one_consumed() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    store.append(f.batch(&[0])).await.expect("append");
    let approval = |name: &str| EventId::from_legacy(f.trajectory, name);
    let by = DerivedId::from_tagged(
        "test.verdict",
        &[f.trajectory.as_uuid().as_bytes(), b"verdict"],
    );
    let pin = |agent: u64, trajectory: u64| ConfigPin {
        agent: ConfigGeneration::new(agent),
        trajectory: ConfigGeneration::new(trajectory),
    };

    assert_eq!(
        store
            .consume_approval(
                f.trajectory,
                approval("a"),
                pin(0, 0),
                &ConfigReliance::All,
                by
            )
            .await
            .expect("consume"),
        ApprovalConsumption::Consumed
    );

    // The agent's configuration changes twice: generation one, then two.
    let fingerprint = |text: &str| {
        ConfigFingerprint::of(
            ConfigComponent::Hooks,
            &blob(&serde_json::json!(text).to_string()),
        )
    };
    for text in ["a", "b"] {
        let components = BTreeMap::from([(
            ConfigComponent::Hooks,
            ComponentState::Known {
                fingerprint: fingerprint(text),
                visibility: Visibility::Watched,
            },
        )]);
        store
            .record_agent_config("agent-1", Writer::ConsoleReview, components, at(1))
            .await
            .expect("record");
    }
    assert_eq!(
        store
            .consume_approval(
                f.trajectory,
                approval("b"),
                pin(0, 0),
                &ConfigReliance::All,
                by
            )
            .await
            .expect("stale"),
        ApprovalConsumption::Stale {
            approved: pin(0, 0),
            current: pin(2, 0),
        }
    );

    // The runtime reports a configuration change: trajectory generation one.
    let mut observed = f.batch(&[1]);
    let body = config_observed(0);
    observed.events = vec![f.event_in(f.trajectory, &observed.raw[0], body)];
    store.append(observed).await.expect("observed");
    assert_eq!(
        store
            .consume_approval(
                f.trajectory,
                approval("c"),
                pin(2, 0),
                &ConfigReliance::All,
                by
            )
            .await
            .expect("stale"),
        ApprovalConsumption::Stale {
            approved: pin(2, 0),
            current: pin(2, 1),
        }
    );
    assert_eq!(
        store
            .consume_approval(
                f.trajectory,
                approval("c"),
                pin(2, 1),
                &ConfigReliance::All,
                by
            )
            .await
            .expect("current"),
        ApprovalConsumption::Consumed
    );
    // A stale refusal consumed nothing; a retry of the first still holds.
    assert_eq!(
        store
            .consume_approval(
                f.trajectory,
                approval("a"),
                pin(0, 0),
                &ConfigReliance::All,
                by
            )
            .await
            .expect("retry"),
        ApprovalConsumption::Consumed
    );
}

#[tokio::test]
async fn config_blobs_commit_with_their_append_or_not_at_all() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    let hooks = blob(r#"{"hooks":"a"}"#);
    let mut batch = f.batch(&[0]);
    batch.config_blobs = vec![(ConfigComponent::Hooks, hooks.clone())];
    store.append(batch).await.expect("append");
    let fingerprint = ConfigFingerprint::of(ConfigComponent::Hooks, &hooks);
    let kept = store
        .config_blob(fingerprint)
        .await
        .expect("read")
        .expect("kept with the append");
    assert_eq!(
        (kept.component, kept.canonical.as_slice()),
        (ConfigComponent::Hooks, hooks.as_bytes())
    );

    // A refused append keeps none of its blobs.
    let rules = blob(r#"{"rules":"b"}"#);
    let mut refused = f.batch(&[0]);
    refused.raw[0] = f.raw_with(0, Writer::Daemon, b"{}".to_vec(), None);
    refused.config_blobs = vec![(ConfigComponent::PermissionRules, rules.clone())];
    assert!(matches!(
        store.append(refused).await,
        Err(StoreError::Conflict { .. })
    ));
    assert!(
        store
            .config_blob(ConfigFingerprint::of(
                ConfigComponent::PermissionRules,
                &rules
            ))
            .await
            .expect("read")
            .is_none()
    );
}

#[tokio::test]
async fn each_new_config_observation_advances_the_head_by_one() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    let observing = |writer_seq: u64, claimed: u64| {
        let mut batch = f.batch(&[writer_seq]);
        let body = config_observed(claimed);
        batch.events = vec![f.event_in(f.trajectory, &batch.raw[0], body)];
        batch
    };
    // The normalizer's own numbers (seven, then three) do not move the head.
    store.append(observing(0, 7)).await.expect("first");
    let head = store.head(f.trajectory).await.expect("head").expect("kept");
    assert_eq!(head.config_generation, ConfigGeneration::new(1));
    store.append(observing(1, 3)).await.expect("second");
    let head = store.head(f.trajectory).await.expect("head").expect("kept");
    assert_eq!(head.config_generation, ConfigGeneration::new(2));
    // A resend is kept, not observed again.
    store.append(observing(1, 3)).await.expect("resend");
    let head = store.head(f.trajectory).await.expect("head").expect("kept");
    assert_eq!(head.config_generation, ConfigGeneration::new(2));
}

#[tokio::test]
async fn a_seed_naming_another_organization_is_refused() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let live = fresh_trajectory();
    let from = fresh_trajectory();
    let foreign = seed(
        "org-b",
        from,
        live,
        NonEmpty::one(InputRef::Raw {
            trajectory: from,
            id: RawEventId::from_tagged(
                "sondera.test.raw.v1",
                &[from.as_uuid().as_bytes(), b"raw-1"],
            ),
        }),
    );
    let refused = store.put_derived(foreign.clone()).await;
    assert!(
        matches!(refused, Err(StoreError::OrganizationMismatch)),
        "{refused:?}"
    );
    let through_trait = DerivedResultStore::put(&store, ORG, foreign)
        .await
        .expect_err("foreign seed");
    assert_eq!(through_trait.kind, DerivedStoreErrorKind::InvalidInput);
    assert!(!store.has_seed(live).await.expect("has seed"));
}

#[tokio::test]
async fn a_head_that_contradicts_the_kept_one_is_a_conflict() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    store.append(f.batch(&[0])).await.expect("append");
    let mut other_agent = f.batch(&[1]);
    other_agent.trajectories[0].agent_id = "agent-2".into();
    let refused = store.append(other_agent).await;
    assert!(
        matches!(refused, Err(StoreError::Conflict { subject: Subject::Trajectory(t), .. }) if t == f.trajectory),
        "{refused:?}"
    );
}

#[tokio::test]
async fn derived_only_writes_set_the_export_mark() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    // A trajectory this file holds no head for.
    let headless = fresh_trajectory();
    let action = EventId::from_legacy(headless, "call-1");
    store
        .put_derived(adjudication(headless, action, "4.3.0"))
        .await
        .expect("verdict");
    assert_eq!(
        store.pending_exports().await.expect("pending"),
        [(headless, 0)]
    );
    // A resend is kept, not new, and leaves the mark alone.
    store
        .put_derived(adjudication(headless, action, "4.3.0"))
        .await
        .expect("resend");
    assert_eq!(
        store.pending_exports().await.expect("pending"),
        [(headless, 0)]
    );

    // A drained captured trajectory gains only a derived result in an append.
    let f = Fixture::new();
    let batch = f.batch(&[0]);
    let event = batch.events[0].event_id();
    store.append(batch).await.expect("append");
    let version = store
        .pending_exports()
        .await
        .expect("pending")
        .into_iter()
        .find_map(|(t, v)| (t == f.trajectory).then_some(v))
        .expect("marked");
    assert!(
        store
            .clear_export_pending(f.trajectory, version)
            .await
            .expect("clear")
    );
    let derived_only = AppendBatch {
        derived: vec![adjudication(f.trajectory, event, "4.4.0")],
        ..AppendBatch::default()
    };
    let outcome = store.append(derived_only).await.expect("derived only");
    assert!(outcome.derived.iter().all(Committed::is_new));
    let pending = store.pending_exports().await.expect("pending");
    assert!(
        pending.iter().any(|(t, _)| *t == f.trajectory),
        "{pending:?}"
    );
}

#[tokio::test]
async fn a_reprocessed_generation_refuses_one_id_with_two_contents() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    let batch = f.batch(&[0, 1]);
    let raw = batch.raw.clone();
    store.append(batch).await.expect("append");

    let first = f.event(&raw[0], "first");
    let contradicting = f.event(&raw[0], "another account");
    assert_eq!(first.event_id(), contradicting.event_id());
    let refused = store
        .write_generation(f.trajectory, vec![first.clone(), contradicting])
        .await;
    assert!(
        matches!(refused, Err(StoreError::Conflict { subject: Subject::Event(id), .. }) if id == first.event_id()),
        "{refused:?}"
    );
    // The refusal wrote nothing, so the next generation is still one.
    let generation = store
        .write_generation(
            f.trajectory,
            vec![first.clone(), first.clone(), f.event(&raw[1], "second")],
        )
        .await
        .expect("identical duplicate is one event");
    assert_eq!(generation, Generation::new(1));
    let written = store
        .events_in_generation(f.trajectory, generation)
        .await
        .expect("generation");
    assert_eq!(
        written
            .iter()
            .map(|e| (e.event_id(), e.seq().get()))
            .collect::<Vec<_>>(),
        [
            (first.event_id(), 0),
            (f.event(&raw[1], "second").event_id(), 1)
        ]
    );
}

/// A raw connection to the store's file, for what the API does not expose:
/// the by-subject columns and an older schema stamp.
async fn raw_connection(path: &std::path::Path) -> (turso::Database, turso::Connection) {
    let database = turso::Builder::new_local(path.to_str().expect("utf-8 path"))
        .build()
        .await
        .expect("database");
    let connection = database.connect().expect("connect");
    (database, connection)
}

#[tokio::test]
async fn a_file_written_under_an_older_schema_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = {
        let store = open(&dir).await;
        store.path().expect("on disk").to_owned()
    };
    {
        let (_database, connection) = raw_connection(&path).await;
        connection
            .execute(
                "UPDATE store_meta SET value = '2' WHERE key = 'schema_version'",
                (),
            )
            .await
            .expect("restamp");
    }
    let refused = TursoStore::open(dir.path(), ORG).await;
    assert!(
        matches!(&refused, Err(StoreError::SchemaVersion { found, .. }) if found == "2"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn every_result_about_one_record_names_its_primitive_and_id() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open(&dir).await;
    let f = Fixture::new();
    let batch = f.batch(&[0]);
    let raw = batch.raw[0].event_id();
    let event = batch.events[0].event_id();
    store.append(batch).await.expect("append");
    let draft = |inputs: NonEmpty<InputRef>, body: Derived| DerivedDraft {
        trajectory: f.trajectory,
        inputs,
        transform: TransformRef::new("importer", "1").expect("transform"),
        grade: EvidenceGrade::Reconstructed,
        lossy: false,
        supersedes: None,
        recorded_at: at(5),
        body,
    };
    let label = draft(
        NonEmpty::one(InputRef::Normalized {
            trajectory: f.trajectory,
            id: event,
            generation: Generation::ZERO,
        }),
        Derived::ExternalJudgment(
            ExternalJudgment::new(
                "dataset",
                "harmful",
                serde_json::json!(true),
                Some("default".into()),
                "harmful",
            )
            .unwrap(),
        ),
    );
    let truncated = draft(
        NonEmpty::one(InputRef::Raw {
            trajectory: f.trajectory,
            id: raw,
        }),
        Derived::Gap(sondera_trajectory_record::Gap::Truncated { raw }),
    );
    let abandoned = draft(
        NonEmpty::one(InputRef::Raw {
            trajectory: f.trajectory,
            id: raw,
        }),
        Derived::Abandonment {
            cause: sondera_trajectory_record::LapseCause::SessionEnded,
            last_event_at: Observed::Known(at(3)),
        },
    );
    for d in [label, truncated, abandoned] {
        store.put_derived(d).await.expect("put");
    }

    let (_database, connection) = raw_connection(store.path().expect("on disk")).await;
    let mut rows = connection
        .query(
            "SELECT kind, subject_primitive, subject_event_id FROM derived_results ORDER BY seq",
            (),
        )
        .await
        .expect("query");
    let mut subjects = Vec::new();
    while let Some(row) = rows.next().await.expect("row") {
        let text = |idx| match row.get_value(idx).expect("column") {
            turso::Value::Text(text) => Some(text),
            turso::Value::Null => None,
            other => panic!("column {idx} is {other:?}"),
        };
        subjects.push((text(0), text(1), text(2)));
    }
    let named = |kind: &str, subject: RecordRef| {
        (
            Some(kind.to_owned()),
            Some(subject.primitive().as_str().to_owned()),
            Some(subject.uuid_string()),
        )
    };
    assert_eq!(
        subjects,
        vec![
            named("external_judgment", RecordRef::Normalized(event)),
            named("gap", RecordRef::Raw(raw)),
            (
                Some("abandonment".to_owned()),
                Some("trajectory".to_owned()),
                Some(f.trajectory.as_uuid().to_string()),
            ),
        ]
    );
}

#[tokio::test]
async fn a_head_keeps_source_time_apart_from_the_import_clock() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    let raw0 = f.raw_with(0, Writer::Import, br#"{"n":0}"#.to_vec(), None);
    let raw1 = f.raw_with(1, Writer::Import, br#"{"n":1}"#.to_vec(), None);
    let evt0 = f.event_in_at(
        f.trajectory,
        &raw0,
        Observed::Unavailable(UnavailableReason::NotExposed),
        Body::Observation(Observation::Reasoning {
            content: Content::text("imp 0"),
        }),
    );
    let evt1 = f.event_in_at(
        f.trajectory,
        &raw1,
        Observed::Unavailable(UnavailableReason::NotExposed),
        Body::Observation(Observation::Reasoning {
            content: Content::text("imp 1"),
        }),
    );
    let ingested_at = raw0.ingested_at();
    let mut stream = f.stream();
    stream.writer = Writer::Import;
    let batch = AppendBatch {
        trajectories: vec![f.head()],
        stream: Some(stream),
        fold_state: None,
        raw: vec![raw0, raw1],
        events: vec![evt0, evt1],
        derived: Vec::new(),
        config_blobs: Vec::new(),
    };
    store.append(batch).await.expect("append");
    let head = store.head(f.trajectory).await.expect("head").expect("kept");
    assert_eq!(head.last_event_at, None, "no event carried a source time");
    assert_eq!(head.imported_at, Some(ingested_at));

    let live = Fixture::new();
    store.append(live.batch(&[0])).await.expect("append");
    let head = store
        .head(live.trajectory)
        .await
        .expect("head")
        .expect("kept");
    assert_eq!(head.last_event_at, Some(at(1)), "the event's source time");
    assert_eq!(head.imported_at, None, "no importer wrote it");
}

#[tokio::test]
async fn the_generation_clock_is_the_stores_not_a_claimed_start() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    let mut batch = f.batch(&[0, 1]);
    let skewed = "2099-01-01T00:00:00Z".parse::<Timestamp>().unwrap();
    batch.trajectories[0].started_at = Observed::Known(skewed);
    let raw = batch.raw.clone();
    let before = Timestamp::now();
    store.append(batch).await.expect("append");
    let after = Timestamp::now();
    let head = store.head(f.trajectory).await.expect("head").expect("kept");
    assert_eq!(
        head.started_at,
        Observed::Known(skewed),
        "the claimed start is kept as given"
    );
    assert!(
        head.generation_set_at >= before && head.generation_set_at <= after,
        "the generation clock is set by the store at insert"
    );

    let generation = store
        .write_generation(f.trajectory, vec![f.event(&raw[0], "reprocessed")])
        .await
        .expect("write");
    store
        .flip_active_generation(f.trajectory, generation, 2)
        .await
        .expect("flip");
    let flipped = store.head(f.trajectory).await.expect("head").expect("kept");
    assert!(flipped.generation_set_at > head.generation_set_at);
    assert!(
        flipped.generation_set_at < skewed,
        "a claimed start never pushes a flip forward"
    );
}

#[tokio::test]
async fn a_dataset_split_is_set_once() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    store.append(f.batch(&[0])).await.expect("append");
    let head = store.head(f.trajectory).await.expect("head").expect("kept");
    assert_eq!(head.dataset_split, None);

    assert!(DatasetSplit::assigned("dev", "").is_err());
    assert!(DatasetSplit::declared("").is_err());

    let holdout = DatasetSplit::assigned("holdout", "task-cell-hash").expect("a rule");
    store
        .set_dataset_split(f.trajectory, &holdout)
        .await
        .expect("set");
    store
        .set_dataset_split(f.trajectory, &holdout)
        .await
        .expect("the same split again changes nothing");
    let moved = store
        .set_dataset_split(f.trajectory, &DatasetSplit::declared("dev").expect("dev"))
        .await;
    assert!(
        matches!(moved, Err(StoreError::Conflict { .. })),
        "{moved:?}"
    );
    let head = store.head(f.trajectory).await.expect("head").expect("kept");
    assert_eq!(head.dataset_split, Some(holdout));

    let unknown = store
        .set_dataset_split(
            fresh_trajectory(),
            &DatasetSplit::declared("dev").expect("dev"),
        )
        .await;
    assert!(
        matches!(unknown, Err(StoreError::UnknownTrajectory(_))),
        "{unknown:?}"
    );
}

fn imported_metadata() -> HeadMetadata {
    HeadMetadata {
        card_id: Observed::from_option(Some("card-1".to_owned()), UnavailableReason::NotExposed),
        host: None,
        writer: Writer::Import,
    }
}

#[tokio::test]
async fn an_annotated_append_commits_with_its_head_metadata_and_split_or_not_at_all() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    let holdout = DatasetSplit::assigned("holdout", "task-cell-hash").expect("a rule");
    let metadata = imported_metadata();
    store
        .append_annotated(f.batch(&[0]), &metadata, Some((f.trajectory, &holdout)))
        .await
        .expect("append");
    let head = store.head(f.trajectory).await.expect("head").expect("kept");
    assert_eq!(
        (head.card_id, head.host, head.writer, head.dataset_split),
        (
            metadata.card_id.clone(),
            None,
            Writer::Import,
            Some(holdout)
        )
    );

    let moved = store
        .append_annotated(
            f.batch(&[1]),
            &metadata,
            Some((f.trajectory, &DatasetSplit::declared("dev").expect("dev"))),
        )
        .await;
    assert!(
        matches!(moved, Err(StoreError::Conflict { .. })),
        "{moved:?}"
    );
    assert_eq!(store.raw_events(f.trajectory).await.expect("raw").len(), 1);
}

#[tokio::test]
async fn the_logical_digest_follows_the_rows_not_the_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let on_disk = open(&dir).await.with_clock(at(9));
    let in_memory = TursoStore::open_in_memory(ORG)
        .await
        .expect("in memory")
        .with_clock(at(9));
    let f = Fixture::new();
    for store in [&on_disk, &in_memory] {
        store.append(f.batch(&[0, 1])).await.expect("append");
    }
    let digest = on_disk.logical_digest().await.expect("digest");
    assert_eq!(in_memory.logical_digest().await.expect("digest"), digest);

    in_memory.append(f.batch(&[2])).await.expect("append");
    assert_ne!(in_memory.logical_digest().await.expect("digest"), digest);
}

#[tokio::test]
async fn a_store_thread_runs_calls_in_order_and_closes_the_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_path_buf();
    let thread =
        StoreThread::spawn(move || Box::pin(async move { TursoStore::open(&path, ORG).await }))
            .await
            .expect("store opens");
    let f = Fixture::new();
    for writer_seq in 0..3 {
        let batch = f.batch(&[writer_seq]);
        thread
            .run(move |store| Box::pin(async move { store.append(batch).await }))
            .await
            .expect("thread runs")
            .expect("append");
    }
    let trajectory = f.trajectory;
    let raw = thread
        .run(move |store| Box::pin(async move { store.raw_events(trajectory).await }))
        .await
        .expect("thread runs")
        .expect("raw");
    assert_eq!(
        raw.iter().map(|r| r.writer_seq().get()).collect::<Vec<_>>(),
        [0, 1, 2]
    );
    thread.close().await.expect("closed");
    let reopened = open(&dir).await;
    assert_eq!(
        reopened.raw_events(f.trajectory).await.expect("raw").len(),
        3
    );
}

#[tokio::test]
async fn a_store_thread_that_stopped_refuses_later_calls() {
    let thread = StoreThread::spawn(|| Box::pin(async { TursoStore::open_in_memory(ORG).await }))
        .await
        .expect("store opens");
    let panicked = thread
        .run(|_| Box::pin(async { panic!("a call that panics") }))
        .await;
    assert!(matches!(panicked, Err(StoreError::ThreadStopped)));
    let later = thread
        .run(|store| Box::pin(async move { store.row_counts().await }))
        .await;
    assert!(matches!(later, Err(StoreError::ThreadStopped)));
}

#[tokio::test]
async fn an_abandonment_marks_a_running_trajectory_abandoned() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    let batch = f.batch(&[0]);
    let raw = batch.raw[0].event_id();
    store.append(batch).await.expect("append");
    let head = store.head(f.trajectory).await.expect("head").expect("kept");
    assert_eq!(head.status, TrajectoryStatus::Running);
    store
        .put_derived(DerivedDraft {
            trajectory: f.trajectory,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: f.trajectory,
                id: raw,
            }),
            transform: TransformRef::new("importer", "1").expect("transform"),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: at(5),
            body: Derived::Abandonment {
                cause: sondera_trajectory_record::LapseCause::SessionEnded,
                last_event_at: Observed::Known(at(3)),
            },
        })
        .await
        .expect("abandonment");
    let head = store.head(f.trajectory).await.expect("head").expect("kept");
    assert_eq!(head.status, TrajectoryStatus::Abandoned);
}

#[tokio::test]
async fn an_approval_stales_only_on_a_change_to_a_component_it_relied_on() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    store.append(f.batch(&[0])).await.expect("append");
    let known = |component: ConfigComponent, text: &str| ComponentState::Known {
        fingerprint: ConfigFingerprint::of(component, &blob(&serde_json::json!(text).to_string())),
        visibility: Visibility::Watched,
    };
    let record = |hooks: &str, mcp: &str| {
        let components = BTreeMap::from([
            (ConfigComponent::Hooks, known(ConfigComponent::Hooks, hooks)),
            (
                ConfigComponent::McpServers,
                known(ConfigComponent::McpServers, mcp),
            ),
        ]);
        store.record_agent_config("agent-1", Writer::ConsoleReview, components, at(1))
    };
    let observe = |writer_seq: u64, component: ConfigComponent| {
        let mut batch = f.batch(&[writer_seq]);
        let body = Body::State(State::ConfigObserved {
            component,
            state: known(component, &format!("observed {writer_seq}")),
            generation: ConfigGeneration::ZERO,
            changed_at: Observed::Unavailable(UnavailableReason::NotExposed),
        });
        batch.events = vec![f.event_in(f.trajectory, &batch.raw[0], body)];
        batch
    };
    let approval = |name: &str| EventId::from_legacy(f.trajectory, name);
    let by = DerivedId::from_tagged(
        "test.verdict",
        &[f.trajectory.as_uuid().as_bytes(), b"verdict"],
    );
    record("a", "x").await.expect("generation one");

    // Bound now, relying on the hooks only.
    let approved_under = ConfigPin {
        agent: ConfigGeneration::FIRST,
        trajectory: ConfigGeneration::ZERO,
    };
    let changes = store
        .component_changes(f.trajectory)
        .await
        .expect("changes");
    let hooks_only = ConfigReliance::on([ConfigComponent::Hooks], &changes);

    // Unrelated changes in both scopes keep it valid.
    record("a", "y").await.expect("mcp changes");
    store
        .append(observe(1, ConfigComponent::McpServers))
        .await
        .expect("mcp observed");
    assert_eq!(
        store
            .consume_approval(
                f.trajectory,
                approval("unrelated"),
                approved_under,
                &hooks_only,
                by
            )
            .await
            .expect("consume"),
        ApprovalConsumption::Consumed
    );
    let stale = |outcome: ApprovalConsumption| matches!(outcome, ApprovalConsumption::Stale { .. });
    assert!(
        stale(
            store
                .consume_approval(
                    f.trajectory,
                    approval("all"),
                    approved_under,
                    &ConfigReliance::All,
                    by
                )
                .await
                .expect("all")
        ),
        "relying on all, an unrelated change stales it"
    );

    // A related change stales it, and so does reverting it.
    record("b", "y").await.expect("hooks change");
    assert!(stale(
        store
            .consume_approval(
                f.trajectory,
                approval("related"),
                approved_under,
                &hooks_only,
                by
            )
            .await
            .expect("related")
    ));
    record("a", "y").await.expect("hooks revert");
    assert!(stale(
        store
            .consume_approval(
                f.trajectory,
                approval("revert"),
                approved_under,
                &hooks_only,
                by
            )
            .await
            .expect("revert")
    ));

    // In the trajectory's scope too: bound after the agent changes, then
    // the runtime reports a hooks change.
    let changes = store
        .component_changes(f.trajectory)
        .await
        .expect("changes");
    let head = store.head(f.trajectory).await.expect("head").expect("kept");
    let approved_under = ConfigPin {
        agent: ConfigGeneration::new(4),
        trajectory: head.config_generation,
    };
    let hooks_only = ConfigReliance::on([ConfigComponent::Hooks], &changes);
    store
        .append(observe(2, ConfigComponent::McpServers))
        .await
        .expect("mcp observed again");
    assert_eq!(
        store
            .consume_approval(
                f.trajectory,
                approval("t-unrelated"),
                approved_under,
                &hooks_only,
                by
            )
            .await
            .expect("consume"),
        ApprovalConsumption::Consumed
    );
    store
        .append(observe(3, ConfigComponent::Hooks))
        .await
        .expect("hooks observed");
    assert!(stale(
        store
            .consume_approval(
                f.trajectory,
                approval("t-related"),
                approved_under,
                &hooks_only,
                by
            )
            .await
            .expect("related")
    ));
}

#[tokio::test]
async fn first_agent_config_snapshot_stales_approval_bound_at_generation_zero() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    store.append(f.batch(&[0])).await.expect("append");

    let before_any = ConfigPin::default();
    let initial_changes = store
        .component_changes(f.trajectory)
        .await
        .expect("changes");
    let hooks_only = ConfigReliance::on([ConfigComponent::Hooks], &initial_changes);

    let fingerprint = ConfigFingerprint::of(ConfigComponent::Hooks, &blob(r#"{"hooks":"v1"}"#));
    let recorded = store
        .record_agent_config(
            "agent-1",
            Writer::ConsoleReview,
            BTreeMap::from([(
                ConfigComponent::Hooks,
                ComponentState::Known {
                    fingerprint,
                    visibility: Visibility::Watched,
                },
            )]),
            at(1),
        )
        .await
        .expect("record first snapshot");
    assert_eq!(recorded.version().generation, ConfigGeneration::FIRST);

    let expected_stale = ApprovalConsumption::Stale {
        approved: before_any,
        current: ConfigPin {
            agent: ConfigGeneration::FIRST,
            trajectory: ConfigGeneration::ZERO,
        },
    };
    let by = DerivedId::from_tagged(
        "test.verdict",
        &[f.trajectory.as_uuid().as_bytes(), b"verdict"],
    );
    assert_eq!(
        store
            .consume_approval(
                f.trajectory,
                EventId::from_legacy(f.trajectory, "approval-all"),
                before_any,
                &ConfigReliance::All,
                by,
            )
            .await
            .expect("consume all"),
        expected_stale
    );
    assert_eq!(
        store
            .consume_approval(
                f.trajectory,
                EventId::from_legacy(f.trajectory, "approval-hooks"),
                before_any,
                &hooks_only,
                by,
            )
            .await
            .expect("consume hooks"),
        expected_stale
    );
}

#[tokio::test]
async fn seed_with_non_reconstructed_grade_is_rejected() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let from = fresh_trajectory();
    let live = fresh_trajectory();
    let mut forged = seed(
        ORG,
        from,
        live,
        NonEmpty::one(InputRef::Raw {
            trajectory: from,
            id: RawEventId::from_tagged(
                "sondera.test.raw.v1",
                &[from.as_uuid().as_bytes(), b"raw-1"],
            ),
        }),
    );
    forged.grade = EvidenceGrade::Reported;

    let direct = store.put_derived(forged.clone()).await;
    assert!(
        matches!(direct, Err(StoreError::Invalid { subject: Subject::Derived(id), .. }) if id == forged.event_id()),
        "{direct:?}"
    );
    let through_trait = DerivedResultStore::put(&store, ORG, forged.clone())
        .await
        .expect_err("forged grade");
    assert_eq!(through_trait.kind, DerivedStoreErrorKind::InvalidInput);
    let in_batch = store
        .append(AppendBatch {
            derived: vec![forged.clone()],
            ..AppendBatch::default()
        })
        .await;
    assert!(
        matches!(in_batch, Err(StoreError::Invalid { subject: Subject::Derived(id), .. }) if id == forged.event_id()),
        "{in_batch:?}"
    );
    assert!(!store.has_seed(live).await.expect("has seed"));
}

#[tokio::test]
async fn erasure_holes_at_the_end_of_a_generation_keep_their_positions() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let root_a = Fixture::new();
    let root_b = Fixture::new();
    let child = fresh_trajectory();
    let reasoning = |text: &str| {
        Body::Observation(Observation::Reasoning {
            content: Content::text(text),
        })
    };

    // Child gen 0: seq 0 from root_b, then seq 1 from root_a.
    let mut batch_b = root_b.batch(&[0, 1]);
    let raw_b0 = batch_b.raw[0].clone();
    let raw_b1 = batch_b.raw[1].clone();
    batch_b.trajectories.push(root_b.child(child));
    batch_b
        .events
        .push(root_b.event_in(child, &raw_b0, reasoning("from root b")));
    store.append(batch_b).await.expect("append b");
    let mut batch_a = root_a.batch(&[0]);
    let raw_a0 = batch_a.raw[0].clone();
    batch_a
        .events
        .push(root_a.event_in(child, &raw_a0, reasoning("from root a")));
    store.append(batch_a).await.expect("append a");

    // Gen 1 comes from root_b and is flipped to; gen 2, the highest,
    // comes wholly from root_a.
    let gen1 = store
        .write_generation(
            child,
            vec![root_b.event_in(child, &raw_b0, reasoning("gen 1"))],
        )
        .await
        .expect("write gen 1");
    store
        .flip_active_generation(child, gen1, 2)
        .await
        .expect("flip to gen 1");
    let gen2 = store
        .write_generation(
            child,
            vec![root_a.event_in(child, &raw_a0, reasoning("gen 2"))],
        )
        .await
        .expect("write gen 2");

    // Erasing root_a empties gen 2 and removes gen 0's last position.
    let report = store
        .erase_trajectory(root_a.trajectory)
        .await
        .expect("erase root_a");
    assert_eq!(report.normalized_elsewhere, 2);

    // The next generation number passes the emptied gen 2.
    let gen3 = store
        .write_generation(
            child,
            vec![root_b.event_in(child, &raw_b1, reasoning("gen 3"))],
        )
        .await
        .expect("write gen 3");
    assert!(gen3 > gen2, "{gen3:?} reuses a generation number");

    // Flipping back to gen 0 resumes after the erased seq 1, not on it.
    store
        .flip_active_generation(child, Generation::ZERO, 1)
        .await
        .expect("flip back to gen 0");
    let head = store.head(child).await.expect("head").expect("kept");
    assert_eq!(head.seq_head, EventSeq::new(2));
    let outcome = store
        .append(AppendBatch {
            events: vec![root_b.event_in(child, &raw_b1, reasoning("after flip"))],
            ..AppendBatch::default()
        })
        .await
        .expect("append after flip");
    assert_eq!(outcome.events[0].value().seq(), EventSeq::new(2));
}

#[tokio::test]
async fn flip_active_generation_handles_erasure_seq_gaps_without_pk_collision() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let root_a = Fixture::new();
    let root_b = Fixture::new();
    let child = fresh_trajectory();

    // Commit root_a and child's first event (seq 0 in gen 0) sourced from root_a's raw event.
    let mut batch_a = root_a.batch(&[0]);
    let child_ev0 = root_a.event_in(
        child,
        &batch_a.raw[0],
        Body::Observation(Observation::Reasoning {
            content: Content::text("from root a"),
        }),
    );
    batch_a.trajectories.push(root_a.child(child));
    batch_a.events.push(child_ev0);
    store.append(batch_a).await.expect("append a");

    // Commit root_b and child's second event (seq 1 in gen 0) sourced from root_b's raw event.
    let mut batch_b = root_b.batch(&[0, 1]);
    let raw_b0 = batch_b.raw[0].clone();
    let raw_b1 = batch_b.raw[1].clone();
    let child_ev1 = root_b.event_in(
        child,
        &raw_b0,
        Body::Observation(Observation::Reasoning {
            content: Content::text("from root b"),
        }),
    );
    batch_b.events.push(child_ev1.clone());
    store.append(batch_b).await.expect("append b");

    // Write generation 1 for child and flip to it.
    let gen1 = store
        .write_generation(
            child,
            vec![root_b.event_in(
                child,
                &raw_b0,
                Body::Observation(Observation::Reasoning {
                    content: Content::text("reprocessed"),
                }),
            )],
        )
        .await
        .expect("write gen 1");
    store
        .flip_active_generation(child, gen1, 2)
        .await
        .expect("flip to gen 1");

    // Erase root_a: cross-trajectory erasure removes child's seq 0 in gen 0, leaving only seq 1.
    let report = store
        .erase_trajectory(root_a.trajectory)
        .await
        .expect("erase root_a");
    assert_eq!(report.normalized_elsewhere, 1);

    // Flip child back to generation 0: COUNT(*) is 1, but MAX(seq) is 1 so seq_head must be 2.
    store
        .flip_active_generation(child, Generation::ZERO, 1)
        .await
        .expect("flip back to gen 0");
    let head = store.head(child).await.expect("head").expect("kept");
    assert_eq!(head.seq_head, EventSeq::new(2));

    // Appending a new event to child in gen 0 takes seq 2 without a primary-key collision.
    let child_ev2 = root_b.event_in(
        child,
        &raw_b1,
        Body::Observation(Observation::Reasoning {
            content: Content::text("after flip"),
        }),
    );
    let outcome = store
        .append(AppendBatch {
            events: vec![child_ev2],
            ..AppendBatch::default()
        })
        .await
        .expect("append after flip");
    assert_eq!(outcome.events[0].value().seq(), EventSeq::new(2));
    let events = store.events(child).await.expect("events");
    assert_eq!(
        events.iter().map(|e| e.seq().get()).collect::<Vec<_>>(),
        [1, 2]
    );
}

#[tokio::test]
async fn delayed_resend_does_not_rewind_fold_state_or_bump_export_pending() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();

    let mut batch1 = f.batch(&[0]);
    batch1.fold_state = Some(serde_json::json!({"step": 1}));
    store.append(batch1.clone()).await.expect("batch 1");

    let mut batch2 = f.batch(&[1]);
    batch2.fold_state = Some(serde_json::json!({"step": 2}));
    store.append(batch2).await.expect("batch 2");

    let before_resend = store.pending_exports().await.expect("pending");
    assert_eq!(before_resend.len(), 1);
    let version = before_resend[0].1;

    // Delayed retry of batch 1 must not rewind fold_state or bump export_pending.
    let retry = store.append(batch1.clone()).await.expect("delayed retry");
    assert!(retry.raw.iter().all(|c| !c.is_new()));
    assert!(retry.events.iter().all(|c| !c.is_new()));
    let stream = store.stream(f.stream).await.expect("stream").expect("kept");
    assert_eq!(stream.fold_state, serde_json::json!({"step": 2}));
    assert_eq!(
        store.pending_exports().await.expect("pending"),
        [(f.trajectory, version)]
    );

    // After draining, another resend must not re-mark export_pending.
    assert!(
        store
            .clear_export_pending(f.trajectory, version)
            .await
            .expect("clear")
    );
    store.append(batch1).await.expect("resend after drain");
    assert!(store.pending_exports().await.expect("pending").is_empty());
}

#[tokio::test]
async fn foreign_database_without_store_meta_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = TursoStore::file_path(dir.path(), ORG).expect("path");
    {
        let (_database, connection) = raw_connection(&path).await;
        connection
            .execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)", ())
            .await
            .expect("create foreign table");
    }
    let refused = TursoStore::open(dir.path(), ORG).await;
    assert!(
        matches!(refused, Err(StoreError::Corrupt(_))),
        "{refused:?}"
    );

    // A database with store_meta missing required keys is also refused rather than stamped.
    let dir2 = tempfile::tempdir().expect("tempdir");
    let path2 = TursoStore::file_path(dir2.path(), ORG).expect("path");
    {
        let (_database, connection) = raw_connection(&path2).await;
        connection
            .execute(
                "CREATE TABLE store_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
                (),
            )
            .await
            .expect("create empty store_meta");
    }
    let refused_missing = TursoStore::open(dir2.path(), ORG).await;
    assert!(
        matches!(refused_missing, Err(StoreError::Corrupt(_))),
        "{refused_missing:?}"
    );
}

#[tokio::test]
async fn reprocessing_write_and_flip_mark_export_pending() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    let batch = f.batch(&[0, 1]);
    let raw = batch.raw.clone();
    store.append(batch).await.expect("append");

    let [(_, version)] = store.pending_exports().await.expect("pending")[..] else {
        panic!("expected one pending mark");
    };
    assert!(
        store
            .clear_export_pending(f.trajectory, version)
            .await
            .expect("clear")
    );
    assert!(store.pending_exports().await.expect("pending").is_empty());

    let gen1 = store
        .write_generation(f.trajectory, vec![f.event(&raw[0], "reprocessed")])
        .await
        .expect("write generation");
    let [(marked, after_write)] = store.pending_exports().await.expect("pending")[..] else {
        panic!("expected one pending mark");
    };
    assert_eq!(marked, f.trajectory);
    assert_ne!(after_write, version);
    // A drainer still holding the first mark's version clears nothing.
    assert!(
        !store
            .clear_export_pending(f.trajectory, version)
            .await
            .expect("stale clear")
    );
    assert!(
        store
            .clear_export_pending(f.trajectory, after_write)
            .await
            .expect("clear")
    );

    store
        .flip_active_generation(f.trajectory, gen1, 2)
        .await
        .expect("flip");
    let pending_after_flip = store.pending_exports().await.expect("pending");
    assert!(
        matches!(pending_after_flip[..], [(t, v)] if t == f.trajectory && v != version && v != after_write),
        "{pending_after_flip:?}"
    );
}

#[tokio::test]
async fn emptied_headless_trajectory_can_still_be_tombstoned() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let root = Fixture::new();
    let batch = root.batch(&[0]);
    let root_event = batch.events[0].event_id();
    store.append(batch).await.expect("append");

    let headless = fresh_trajectory();
    let citing = DerivedDraft {
        inputs: NonEmpty::one(InputRef::Normalized {
            trajectory: root.trajectory,
            id: root_event,
            generation: Generation::ZERO,
        }),
        ..adjudication(headless, root_event, "4.3.0")
    };
    store.put_derived(citing).await.expect("put citing");

    // Erasing root removes the headless trajectory's only derived row.
    let root_report = store
        .erase_trajectory(root.trajectory)
        .await
        .expect("erase root");
    assert_eq!(root_report.cited_elsewhere, 1);
    assert!(
        store
            .derived_results(headless)
            .await
            .expect("derived")
            .is_empty()
    );

    // The emptied headless trajectory can still be erased and tombstoned cleanly.
    let headless_report = store
        .erase_trajectory(headless)
        .await
        .expect("erase emptied headless");
    assert_eq!(headless_report.derived, 0);
    assert!(
        !store
            .pending_exports()
            .await
            .expect("pending")
            .iter()
            .any(|(t, _)| *t == headless)
    );
    let later = store
        .put_derived(adjudication(
            headless,
            EventId::from_legacy(headless, "after-erase"),
            "4.4.0",
        ))
        .await;
    assert!(
        matches!(later, Err(StoreError::Erased(t)) if t == headless),
        "{later:?}"
    );
}

#[tokio::test]
async fn writer_seq_at_or_above_i64_max_is_rejected() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    for bad_seq in [i64::MAX.unsigned_abs(), u64::MAX] {
        let raw = f.raw(bad_seq);
        let raw_id = raw.event_id();
        let batch = AppendBatch {
            trajectories: vec![f.head()],
            stream: Some(f.stream()),
            fold_state: None,
            raw: vec![raw],
            events: Vec::new(),
            derived: Vec::new(),
            config_blobs: Vec::new(),
        };
        let refused = store.append(batch).await;
        assert!(
            matches!(refused, Err(StoreError::Invalid { subject: Subject::RawEvent(id), .. }) if id == raw_id),
            "{refused:?}"
        );
    }
}

#[tokio::test]
async fn organization_file_stems_distinguish_case() {
    let dir = tempfile::tempdir().expect("tempdir");
    let upper = TursoStore::file_path(dir.path(), "org-A").expect("upper");
    let lower = TursoStore::file_path(dir.path(), "org-a").expect("lower");
    assert_ne!(
        upper.to_str().expect("utf-8").to_ascii_lowercase(),
        lower.to_str().expect("utf-8").to_ascii_lowercase()
    );

    let f_upper = Fixture::new();
    let f_lower = Fixture::new();
    {
        let store_upper = TursoStore::open(dir.path(), "org-A").await.expect("open A");
        store_upper
            .append(f_upper.batch(&[0]))
            .await
            .expect("append A");
        let store_lower = TursoStore::open(dir.path(), "org-a").await.expect("open a");
        store_lower
            .append(f_lower.batch(&[0]))
            .await
            .expect("append a");
    }

    assert!(TursoStore::delete_organization_file(dir.path(), "org-A").expect("delete A"));
    let store_lower = TursoStore::open(dir.path(), "org-a")
        .await
        .expect("reopen a");
    assert!(
        store_lower
            .head(f_lower.trajectory)
            .await
            .expect("head a")
            .is_some()
    );
}

#[tokio::test]
async fn delete_config_blob_on_disk_deletes_and_checkpoints_wal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open(&dir).await;
    let fp = store
        .put_config_blob(ConfigComponent::Hooks, &blob(r#"{"secret":"1"}"#), at(0))
        .await
        .expect("put blob");
    assert!(store.delete_config_blob(fp).await.expect("delete blob"));
    assert!(!store.delete_config_blob(fp).await.expect("already deleted"));
    assert!(store.config_blob(fp).await.expect("read").is_none());
}

#[tokio::test]
async fn sliced_reads_erased_trajectories_and_export_source_drain() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let f = Fixture::new();
    let mut batch = f.batch(&[0, 1, 2]);
    let raw0 = batch.raw[0].clone();
    let raw1 = batch.raw[1].clone();
    batch.derived = vec![
        DerivedDraft {
            trajectory: f.trajectory,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: f.trajectory,
                id: raw0.event_id(),
            }),
            transform: TransformRef::new("eval", "1").expect("transform"),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: at(1),
            body: Derived::Finding {
                producer: "p1".into(),
                key: "k0".into(),
                kind: FindingKind::InferredFact,
                output: serde_json::json!({"n": 0}),
            },
        },
        DerivedDraft {
            trajectory: f.trajectory,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: f.trajectory,
                id: raw1.event_id(),
            }),
            transform: TransformRef::new("eval", "1").expect("transform"),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: at(2),
            body: Derived::Finding {
                producer: "p2".into(),
                key: "k1".into(),
                kind: FindingKind::InferredFact,
                output: serde_json::json!({"n": 1}),
            },
        },
    ];
    store.append(batch).await.expect("append");
    store
        .set_trajectory_head_metadata(
            f.trajectory,
            Observed::Known("card-sha".into()),
            Some(HostAttribution {
                ai_agent: Some("claude-code".into()),
                transcript: TranscriptKind::Absent,
                ..HostAttribution::default()
            }),
            Writer::Daemon,
        )
        .await
        .expect("set head metadata");
    let norm_v0 = NormalizerVersion::new("claude-code", 1, 2, 3).with_scrub_version(4);
    store
        .set_generation_normalizer(f.trajectory, Generation::ZERO, norm_v0.clone())
        .await
        .expect("set normalizer");

    // Sliced range reads obey `from_seq` and `limit`.
    let raw_page = store
        .raw_events_from(f.trajectory, RawSeq::new(1), 1)
        .await
        .expect("raw slice");
    assert_eq!(raw_page.len(), 1);
    assert_eq!(raw_page[0].seq(), RawSeq::new(1));

    let evt_page = store
        .events_in_generation_from(f.trajectory, Generation::ZERO, EventSeq::new(1), 2)
        .await
        .expect("event slice");
    assert_eq!(
        evt_page.iter().map(|e| e.seq().get()).collect::<Vec<_>>(),
        vec![1, 2]
    );

    let drv_page = store
        .derived_results_from(f.trajectory, DerivedSeq::new(1), 5)
        .await
        .expect("derived slice");
    assert_eq!(drv_page.len(), 1);
    assert_eq!(drv_page[0].seq(), DerivedSeq::new(1));

    // Organization mismatch fails with InvalidInput.
    let err = TrajectoryExportSource::pending_exports(&store, "other-org")
        .await
        .expect_err("org mismatch");
    assert_eq!(err.kind, TrajectoryStoreErrorKind::InvalidInput);

    // Full drain via generic `drain_pending_exports` with small page size.
    let sink = InMemoryTrajectorySink::new();
    let report = drain_pending_exports(
        &store,
        &sink,
        ORG,
        DrainOptions {
            page_size: 2,
            ..DrainOptions::default()
        },
    )
    .await
    .expect("drain");
    assert_eq!(report.trajectories_drained, 1);
    assert_eq!(report.pending_cleared, 1);
    assert_eq!(report.raw_exported, 3);
    assert_eq!(report.normalized_exported, 3);
    assert_eq!(report.derived_exported, 2);
    assert_eq!(report.generations_recorded, 1);
    assert_eq!(report.heads_recorded, 1);
    assert_eq!(sink.raw_events(ORG).len(), 3);
    assert_eq!(sink.normalized_events(ORG).len(), 3);
    assert_eq!(sink.derived_results(ORG).len(), 2);
    assert_eq!(sink.generations(ORG)[0].normalizer, norm_v0);
    assert_eq!(
        sink.trajectory_heads(ORG)[0].agent.card_id,
        Observed::Known("card-sha".into())
    );
    assert_eq!(store.active_lease_count().await.expect("leases"), 0);

    // Appending a new derived result without changing active_generation must NOT
    // duplicate the already-exported generation pointer row.
    store
        .put_derived(DerivedDraft {
            trajectory: f.trajectory,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: f.trajectory,
                id: raw0.event_id(),
            }),
            transform: TransformRef::new("eval", "2").expect("transform"),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: at(3),
            body: Derived::Finding {
                producer: "p3".into(),
                key: "k2".into(),
                kind: FindingKind::InferredFact,
                output: serde_json::json!({"n": 2}),
            },
        })
        .await
        .expect("extra derived");
    let second_drain = drain_pending_exports(&store, &sink, ORG, DrainOptions::default())
        .await
        .expect("second drain");
    assert_eq!(second_drain.derived_exported, 1);
    assert_eq!(second_drain.generations_recorded, 0);
    assert_eq!(second_drain.heads_recorded, 0);
    assert_eq!(sink.generations(ORG).len(), 1);
    assert_eq!(sink.trajectory_heads(ORG).len(), 1);

    // Erase in Turso -> `erased_trajectories()` lists it and next drain erases from sink.
    store
        .erase_trajectory(f.trajectory)
        .await
        .expect("erase in turso");
    assert_eq!(
        store.erased_trajectories().await.expect("erased list"),
        vec![f.trajectory]
    );
    let erase_report = drain_pending_exports(&store, &sink, ORG, DrainOptions::default())
        .await
        .expect("drain erasure");
    assert_eq!(erase_report.trajectories_erased, 1);
    assert_eq!(erase_report.raw_deleted, 3);
    assert_eq!(erase_report.normalized_deleted, 3);
    assert_eq!(erase_report.derived_deleted, 3);
    assert!(sink.raw_events(ORG).is_empty());
    assert!(sink.normalized_events(ORG).is_empty());
    assert!(sink.derived_results(ORG).is_empty());
    assert!(sink.trajectory_heads(ORG).is_empty());

    // Subsequent drain must NOT re-scan or re-issue erase_trajectory for an
    // already-propagated tombstone, while Turso retains its local tombstone.
    let second_erase = drain_pending_exports(&store, &sink, ORG, DrainOptions::default())
        .await
        .expect("second drain skips propagated erasure");
    assert_eq!(second_erase.trajectories_erased, 0);
    assert_eq!(
        store
            .erased_trajectories()
            .await
            .expect("local tombstone retained"),
        vec![f.trajectory]
    );
    assert!(
        store
            .pending_erasure_exports()
            .await
            .expect("no unpropagated erasures remain")
            .is_empty()
    );

    // Batched cursor claim, CAS advance (with atomic rollback on mid-batch
    // conflict), and batched pending clear execute cleanly in one transaction.
    let tid_a = TrajectoryId::from_legacy(ORG, "batch-cursor-a");
    let tid_b = TrajectoryId::from_legacy(ORG, "batch-cursor-b");
    let claimed = store
        .claim_export_cursors(
            Primitive::Raw,
            &[(tid_a, Generation::ZERO), (tid_b, Generation::ZERO)],
        )
        .await
        .expect("batch claim");
    assert_eq!(claimed.len(), 2);
    assert_eq!(claimed[0].epoch, 1);
    assert_eq!(claimed[1].epoch, 1);

    // Mid-batch CAS mismatch on tid_b must roll back tid_a's update too.
    let stale_b = ExportCursor {
        next: 0,
        epoch: claimed[1].epoch + 99,
    };
    let conflict = store
        .advance_export_cursors(
            Primitive::Raw,
            &[
                (tid_a, Generation::ZERO, claimed[0], 5),
                (tid_b, Generation::ZERO, stale_b, 3),
            ],
        )
        .await
        .expect_err("mid-batch conflict rolls back atomically");
    assert!(matches!(conflict, StoreError::Conflict { .. }));

    // Re-running with both valid cursors succeeds (proving tid_a was rolled back).
    let advanced = store
        .advance_export_cursors(
            Primitive::Raw,
            &[
                (tid_a, Generation::ZERO, claimed[0], 5),
                (tid_b, Generation::ZERO, claimed[1], 3),
            ],
        )
        .await
        .expect("atomic batch advance");
    assert_eq!(advanced[0].next, 5);
    assert_eq!(advanced[1].next, 3);

    // Flipping active_generation must strictly advance active_generation().updated_at
    // so downstream silver views always rank newer flips ahead of earlier generations
    // even when flipping within the same microsecond or rolling back.
    let f_flip = Fixture::new();
    let flip_batch = f_flip.batch(&[0, 1]);
    let flip_raw = flip_batch.raw.clone();
    store.append(flip_batch).await.expect("append gen 0");
    let source_time = store
        .head(f_flip.trajectory)
        .await
        .expect("head before flip")
        .expect("head exists")
        .last_event_at;
    let before = TrajectoryExportSource::active_generation(&store, ORG, f_flip.trajectory)
        .await
        .expect("active gen before flip")
        .expect("head exists");
    let gen1 = store
        .write_generation(
            f_flip.trajectory,
            vec![f_flip.event(&flip_raw[0], "reprocessed")],
        )
        .await
        .expect("write gen 1");
    assert_eq!(gen1, Generation::new(1));
    store
        .flip_active_generation(f_flip.trajectory, gen1, 2)
        .await
        .expect("flip to gen 1");
    let after_flip = TrajectoryExportSource::active_generation(&store, ORG, f_flip.trajectory)
        .await
        .expect("active gen after flip")
        .expect("head exists");
    assert_eq!(after_flip.active_generation, gen1);
    assert!(
        after_flip.updated_at > before.updated_at,
        "flip_active_generation must strictly advance updated_at"
    );

    // Rolling back to gen 0 must also strictly advance updated_at.
    store
        .flip_active_generation(f_flip.trajectory, Generation::ZERO, 1)
        .await
        .expect("rollback to gen 0");
    let after_rollback = TrajectoryExportSource::active_generation(&store, ORG, f_flip.trajectory)
        .await
        .expect("active gen after rollback")
        .expect("head exists");
    assert_eq!(after_rollback.active_generation, Generation::ZERO);
    assert!(
        after_rollback.updated_at > after_flip.updated_at,
        "rollback flip must strictly advance updated_at"
    );
    // A flip is the store's clock, never a source time.
    let flipped = store
        .head(f_flip.trajectory)
        .await
        .expect("head after flips")
        .expect("head exists");
    assert_eq!(flipped.last_event_at, source_time);
    assert_eq!(flipped.generation_set_at, after_rollback.updated_at);
}

#[tokio::test]
async fn config_blobs_and_agent_config_versions_drain_and_erase_end_to_end() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let sink = InMemoryTrajectorySink::new();

    let card_fp = Some(Digest::sha256(b"agent-card-v1"));
    let blob_record = ConfigBlobRecord::commit(
        ConfigComponent::Hooks,
        card_fp,
        serde_json::json!({"hooks": ["pre-tool"]}),
        at(1),
    )
    .expect("commit blob");
    let fp = store
        .put_config_blob_record(&blob_record)
        .await
        .expect("store blob");
    assert_eq!(fp, blob_record.fingerprint);

    let components = BTreeMap::from([(
        ConfigComponent::Hooks,
        ComponentState::Known {
            fingerprint: fp,
            visibility: Visibility::Watched,
        },
    )]);
    let AgentConfigRecord::Recorded(ver) = store
        .record_agent_config("agent-1", Writer::ConsoleReview, components, at(2))
        .await
        .expect("record config")
    else {
        panic!("expected recorded version");
    };

    let report = drain_pending_exports(&store, &sink, ORG, DrainOptions::default())
        .await
        .expect("drain configs");
    assert_eq!(report.config_blobs_exported, 1);
    assert_eq!(report.agent_config_versions_exported, 1);
    assert_eq!(sink.config_blobs(ORG), vec![blob_record]);
    assert_eq!(sink.agent_config_versions(ORG).len(), 1);
    assert_eq!(sink.agent_config_versions(ORG)[0].event_id, ver.event_id);

    // Second drain exports nothing more.
    let repeat = drain_pending_exports(&store, &sink, ORG, DrainOptions::default())
        .await
        .expect("repeat drain");
    assert_eq!(repeat.config_blobs_exported, 0);
    assert_eq!(repeat.agent_config_versions_exported, 0);

    // Mark blob erased -> drain deletes it from sink and marks propagation complete.
    store
        .mark_config_blob_erased(fp)
        .await
        .expect("mark blob erased");
    assert_eq!(
        TrajectoryExportSource::erased_config_blobs_in(&store, ORG, &[fp])
            .await
            .expect("erased blobs in"),
        BTreeSet::from([fp])
    );
    let erase_report = drain_pending_exports(&store, &sink, ORG, DrainOptions::default())
        .await
        .expect("drain blob erasure");
    assert_eq!(erase_report.config_blobs_deleted, 1);
    assert!(sink.config_blobs(ORG).is_empty());

    // Clearing propagated mark re-arms blob erasure on the next drain.
    TrajectoryExportSource::clear_config_blob_erasure_propagated(&store, ORG, &[fp])
        .await
        .expect("clear blob erasure propagated");
    assert_eq!(
        TrajectoryExportSource::erased_config_blobs(&store, ORG)
            .await
            .expect("erased blobs"),
        vec![fp]
    );
}

#[tokio::test]
async fn expired_export_lease_rearms_erasure_and_quarantine_skips_permanent_failures() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let sink = InMemoryTrajectorySink::new();
    let f = Fixture::new();
    store.append(f.batch(&[0])).await.expect("append");

    // Open a lease that expires in the past (simulating a crashed drainer).
    let expired_at = Timestamp::now() - jiff::SignedDuration::from_secs(10);
    TrajectoryExportSource::begin_export_lease(
        &store,
        ORG,
        "crashed-lease",
        &[f.trajectory],
        expired_at,
    )
    .await
    .expect("begin lease");
    assert_eq!(store.active_lease_count().await.expect("count"), 1);

    // Erase trajectory and mark erasure already propagated (as if Drainer B finished
    // before crashed Drainer A's append landed).
    store.erase_trajectory(f.trajectory).await.expect("erase");
    store
        .mark_erasure_propagated(f.trajectory)
        .await
        .expect("mark propagated");
    assert!(
        store
            .pending_erasure_exports()
            .await
            .expect("pending")
            .is_empty()
    );

    // Next drain resweeps the expired lease, re-arms erasure, and cleans up the lease.
    let report = drain_pending_exports(&store, &sink, ORG, DrainOptions::default())
        .await
        .expect("drain resweep");
    assert_eq!(report.trajectories_erased, 1);
    assert_eq!(store.active_lease_count().await.expect("count"), 0);

    // Quarantining a permanently failing erasure stops subsequent drains from rescanning it.
    let f2 = Fixture::new();
    store.append(f2.batch(&[0])).await.expect("append f2");
    store
        .erase_trajectory(f2.trajectory)
        .await
        .expect("erase f2");
    TrajectoryExportSource::quarantine_erasure(&store, ORG, f2.trajectory, "closure limit")
        .await
        .expect("quarantine");
    assert!(
        TrajectoryExportSource::erased_trajectories(&store, ORG)
            .await
            .expect("erased trajectories")
            .is_empty()
    );
    assert_eq!(
        store.quarantined_erasures().await.expect("quarantined"),
        BTreeMap::from([(f2.trajectory, "closure limit".to_owned())])
    );
}

#[tokio::test]
async fn inflight_drainer_cannot_leave_erased_rows_in_sink_after_propagation() {
    let store = TursoStore::open_in_memory(ORG).await.expect("in memory");
    let sink = InMemoryTrajectorySink::new();
    let f = Fixture::new();
    store.append(f.batch(&[0, 1])).await.expect("append");
    let targets = [(f.trajectory, Generation::ZERO)];

    // Drainer A: claim the raw cursor and read the first page (pre-erasure).
    let claimed =
        TrajectoryExportSource::claim_export_cursors(&store, ORG, Primitive::Raw, &targets)
            .await
            .expect("claim");
    let page =
        TrajectoryExportSource::read_raw_from(&store, ORG, f.trajectory, RawSeq::ZERO, 1_000)
            .await
            .expect("read");
    assert_eq!(page.len(), 2);
    let new_next = page.last().unwrap().seq().get() + 1;

    // Erasure commits, and Drainer B propagates it and marks it done.
    store.erase_trajectory(f.trajectory).await.expect("erase");
    let b = drain_pending_exports(&store, &sink, ORG, DrainOptions::default())
        .await
        .expect("drainer B");
    assert_eq!(b.trajectories_erased, 1);
    assert!(store.pending_erasure_exports().await.unwrap().is_empty());

    // Drainer A resumes after an already-in-flight sink append and tries to
    // advance its cursor: Turso must refuse the CAS advance for an erased
    // trajectory AND clear its propagated mark so a later pass cleans up.
    sink.append_raw(ORG, &page).await.expect("A append");
    let cas_result = TrajectoryExportSource::advance_export_cursors(
        &store,
        ORG,
        Primitive::Raw,
        &[(f.trajectory, Generation::ZERO, claimed[0], new_next)],
    )
    .await;
    assert!(
        cas_result.is_err(),
        "cursor advance for an erased trajectory must be refused"
    );

    // The next drain pass re-erases the trajectory and leaves zero erased rows in the sink.
    let later = drain_pending_exports(&store, &sink, ORG, DrainOptions::default())
        .await
        .expect("later drain");
    assert_eq!(later.trajectories_erased, 1);
    assert!(
        sink.raw_events(ORG).is_empty(),
        "zero erased rows must remain in the sink after follow-up drain"
    );
}

#[tokio::test]
async fn lifecycle_resumed_reopens_ended_trajectory_and_dataset_split_marks_export_pending() {
    let store = TursoStore::open_in_memory(ORG)
        .await
        .expect("open")
        .with_clock(at(42));
    let f = Fixture::new();
    let raw0 = f.raw(0);
    let ended = f.event_in(
        f.trajectory,
        &raw0,
        Body::State(State::Lifecycle(
            sondera_trajectory_record::Lifecycle::Ended {
                reason: sondera_trajectory_record::EndReason::Completed { summary: None },
            },
        )),
    );
    store
        .append(AppendBatch {
            trajectories: vec![f.head()],
            stream: Some(f.stream()),
            raw: vec![raw0],
            events: vec![ended],
            ..AppendBatch::default()
        })
        .await
        .expect("append ended");
    let head = store.head(f.trajectory).await.unwrap().unwrap();
    assert_eq!(head.status, TrajectoryStatus::Ended);
    assert!(head.ended_at.is_some());
    assert_eq!(head.generation_set_at, at(42));

    let raw1 = f.raw(1);
    let resumed = f.event_in(
        f.trajectory,
        &raw1,
        Body::State(State::Lifecycle(
            sondera_trajectory_record::Lifecycle::Resumed { by: None },
        )),
    );
    store
        .append(AppendBatch {
            stream: Some(f.stream()),
            raw: vec![raw1],
            events: vec![resumed],
            ..AppendBatch::default()
        })
        .await
        .expect("append resumed");
    let head = store.head(f.trajectory).await.unwrap().unwrap();
    assert_eq!(head.status, TrajectoryStatus::Running);
    assert!(head.ended_at.is_none());

    // Clear pending exports, then verify `set_dataset_split` marks the trajectory pending again.
    let sink = InMemoryTrajectorySink::new();
    drain_pending_exports(&store, &sink, ORG, DrainOptions::default())
        .await
        .expect("first drain");
    assert!(store.pending_exports().await.unwrap().is_empty());

    let split = DatasetSplit::declared("train").expect("split");
    store
        .set_dataset_split(f.trajectory, &split)
        .await
        .expect("set split");
    let pending = store.pending_exports().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].0, f.trajectory);
}

#[tokio::test]
async fn raw_event_trajectories_survives_erasure_and_normalized_generations_lists_all() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open(&dir).await;
    let f = Fixture::new();

    let first = store
        .append(f.batch(&[0, 1]))
        .await
        .expect("append initial batch");
    let raw_ids: Vec<RawEventId> = first.raw.iter().map(|r| r.value().event_id()).collect();
    let unknown_id = RawEventId::from_uuid(uuid::Uuid::new_v4());

    // Live raw events resolve to their owner trajectory; unknown ids are omitted.
    let probe = [raw_ids[0], raw_ids[1], unknown_id];
    let live_owners = TrajectoryExportSource::raw_event_trajectories(&store, ORG, &probe)
        .await
        .expect("live raw owners");
    assert_eq!(live_owners.len(), 2);
    assert_eq!(live_owners.get(&raw_ids[0]), Some(&f.trajectory));
    assert_eq!(live_owners.get(&raw_ids[1]), Some(&f.trajectory));
    assert!(!live_owners.contains_key(&unknown_id));

    // Reprocess into generation 1: both generation 0 and generation 1 are reported.
    let reprocessed = first
        .raw
        .iter()
        .map(|r| f.event(r.value(), "reprocessed"))
        .collect::<Vec<_>>();
    let next_gen = store
        .write_generation(f.trajectory, reprocessed)
        .await
        .expect("write generation 1");
    store
        .flip_active_generation(f.trajectory, next_gen, 2)
        .await
        .expect("activate generation 1");
    let gens = TrajectoryExportSource::normalized_generations(&store, ORG, f.trajectory)
        .await
        .expect("normalized generations");
    assert_eq!(gens, BTreeSet::from([Generation::ZERO, next_gen]));

    // Erasing the trajectory deletes raw_events, but raw_event_trajectories still
    // resolves the erased raw ids to their owner for drainer erasure fencing.
    store
        .erase_trajectory(f.trajectory)
        .await
        .expect("erase trajectory");
    let erased_owners = TrajectoryExportSource::raw_event_trajectories(&store, ORG, &probe)
        .await
        .expect("erased raw owners");
    assert_eq!(erased_owners.len(), 2);
    assert_eq!(erased_owners.get(&raw_ids[0]), Some(&f.trajectory));
    assert_eq!(erased_owners.get(&raw_ids[1]), Some(&f.trajectory));
}

#[test]
fn a_store_file_name_names_its_organization() {
    let dir = std::path::Path::new("/stores");
    for organization in ["org-a", "dataset/agentdojo", "Mixed Case_1"] {
        let path = TursoStore::file_path(dir, organization).expect("valid organization");
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("utf-8 name");
        assert_eq!(
            sondera_db_turso::organization_of_file_name(name).as_deref(),
            Some(organization)
        );
    }
    for not_a_store in ["org-a.json", "broken_2.db", "Upper.db", "_zz.db"] {
        assert_eq!(
            sondera_db_turso::organization_of_file_name(not_a_store),
            None
        );
    }
}
