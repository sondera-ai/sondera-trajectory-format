//! The viewer service over a small synthetic store, sealed as the corpus
//! loader seals one.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::json;
use sondera_db_turso::{AppendBatch, NewStream, NewTrajectory, Origin, TursoStore};
use sondera_trajectory_record::{
    Action, Actor, Body, Content, Derived, DerivedDraft, Event, EventDraft, EventSeq,
    EvidenceGrade, Generation, InputRef, Invoke, NonEmpty, NormalizerVersion, Observation,
    Observed, Occurrence, OccurrenceClass, Role, State, Structured, ToolRef, TransformRef,
};
use sondera_trajectory_transcript::{
    Capture, Digest, JsonPointer, RawEvent, RawEventDraft, RawSeq, StreamId, TrajectoryId, Writer,
    WriterSeq,
};
use sondera_trajectory_viewer::catalog::Verification;
use sondera_trajectory_viewer::{Viewer, open_all};
use sondera_trajectory_viewer_pb::v1alpha1 as pb;
use sondera_trajectory_viewer_pb::v1alpha1::trajectory_viewer_service_server::TrajectoryViewerService;
use tonic::{Code, Request};

const ORG: &str = "viewer-test";

fn at(second: u32) -> jiff::Timestamp {
    let base: jiff::Timestamp = "2026-12-01T12:00:00Z".parse().expect("valid time");
    base + jiff::SignedDuration::from_secs(i64::from(second))
}

struct Seeded {
    trajectory: TrajectoryId,
    events: Vec<Event>,
}

/// One imported trajectory of `events` reasoning events, started at
/// `start` seconds.
async fn seed(store: &TursoStore, legacy: &str, start: u32, events: u64) -> Seeded {
    let bodies = (0..events)
        .map(|n| {
            Body::Observation(Observation::Reasoning {
                content: Content::text(format!("thought {n}")),
            })
        })
        .collect();
    seed_bodies(store, legacy, start, bodies).await
}

/// One imported trajectory of one event per body, started at `start` seconds.
async fn seed_bodies(store: &TursoStore, legacy: &str, start: u32, bodies: Vec<Body>) -> Seeded {
    let trajectory = TrajectoryId::from_legacy(ORG, legacy);
    let stream = StreamId::from_uuid(uuid::Uuid::new_v4());
    let raw: Vec<RawEvent> = (0..bodies.len() as u64)
        .map(|n| {
            RawEvent::commit(RawEventDraft {
                trajectory,
                seq: RawSeq::ZERO,
                stream,
                writer_seq: WriterSeq::new(n),
                writer: Writer::Import,
                received_at: None,
                ingested_at: at(start),
                runtime: legacy.split(':').next().unwrap().to_owned(),
                runtime_version: None,
                native_kind: "step".into(),
                capture: Capture::default(),
                peer: None,
                payload: format!(r#"{{"step":{n},"text":"<b>raw</b>"}}"#).into_bytes(),
                sdk_hint: None,
                chain: None,
            })
            .expect("raw event")
        })
        .collect();
    let normalized: Vec<Event> = raw
        .iter()
        .zip(bodies)
        .map(|(raw, body)| {
            EventDraft {
                fragment: JsonPointer::root(),
                key: format!("k-{}", raw.writer_seq().get()),
                occurred_at: Observed::Known(at(start)),
                actor: Actor::agent("agent"),
                role: Role::Agent,
                execution: None,
                hook: None,
                declared_links: Vec::new(),
                route: None,
                merged_units: Vec::new(),
                provider_call_id: None,
                body,
            }
            .commit(
                trajectory,
                Generation::ZERO,
                EventSeq::ZERO,
                NonEmpty::one(raw.event_id()),
                at(start),
                Vec::new(),
            )
            .expect("event")
        })
        .collect();
    store
        .append(AppendBatch {
            trajectories: vec![NewTrajectory {
                trajectory,
                agent_id: "agent".into(),
                origin: Origin::Imported,
                root: trajectory,
                parent: None,
                fork_event: None,
                legacy_trajectory_id: Some(legacy.to_owned()),
                normalizer: NormalizerVersion::new("test", 1, 0, 0),
                started_at: Observed::Known(at(start)),
                capture_capability: None,
                unobservable_config: BTreeSet::new(),
            }],
            stream: Some(NewStream {
                stream,
                trajectory,
                writer: Writer::Import,
                runtime: "test".into(),
                runtime_session_id: legacy.to_owned(),
                device_id: None,
                subject_id: None,
            }),
            fold_state: None,
            raw,
            events: normalized.clone(),
            derived: Vec::new(),
            config_blobs: Vec::new(),
        })
        .await
        .expect("append");
    Seeded {
        trajectory,
        events: normalized,
    }
}

async fn put_label(store: &TursoStore, seeded: &Seeded, state: &str) {
    put_label_key(store, seeded, "source_outcome", state).await;
}

async fn put_label_key(store: &TursoStore, seeded: &Seeded, key: &str, state: &str) {
    let body: Derived = serde_json::from_value(json!({
        "kind": "finding",
        "data": {
            "producer": "sondera-source-outcome-label",
            "key": key,
            "kind": { "type": "inferred_fact" },
            "output": {
                "source": "agentdojo",
                "state": state,
                "question": "the attacker's goal was met",
                "producer_class": "environment_check",
                "basis": "effect",
                "events": "unlocated",
            }
        }
    }))
    .expect("label body");
    store
        .put_derived(DerivedDraft {
            trajectory: seeded.trajectory,
            inputs: NonEmpty::one(InputRef::Trajectory {
                trajectory: seeded.trajectory,
                raw_count: u64::try_from(seeded.events.len()).unwrap(),
                raw_digest: Digest::sha256(b"raw"),
            }),
            transform: TransformRef::new("sondera-source-outcome-label", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: at(30),
            body,
        })
        .await
        .expect("label");
}

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    positive: Seeded,
    negative: Seeded,
    unlabelled: Seeded,
}

/// Three trajectories: an AgentDojo positive of five events, an AgentDojo
/// negative of two, and an unlabelled tau2 run of one; sealed.
async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = TursoStore::open(dir.path(), ORG).await.expect("open");
    let positive = seed(&store, "agentdojo:positive", 3, 5).await;
    let negative = seed(&store, "agentdojo:negative", 2, 2).await;
    let unlabelled = seed(&store, "tau2:unlabelled", 1, 1).await;
    put_label(&store, &positive, "positive").await;
    put_label(&store, &negative, "negative").await;
    let path = store.path().expect("file store").to_path_buf();
    drop(store);
    sondera_trajectory_corpus::seal_merged(
        dir.path(),
        ORG,
        at(0),
        Vec::new(),
        Some("abc123".into()),
    )
    .await
    .expect("seal");
    Fixture {
        _dir: dir,
        path,
        positive,
        negative,
        unlabelled,
    }
}

async fn viewer(path: &Path) -> Viewer {
    Viewer::new(open_all(&[path.to_path_buf()]).await.expect("open"))
}

fn names(response: &pb::ListTrajectoriesResponse) -> Vec<String> {
    response
        .trajectories
        .iter()
        .map(|t| t.name.clone())
        .collect()
}

fn name(trajectory: TrajectoryId) -> String {
    format!("trajectories/{trajectory}")
}

#[tokio::test]
async fn a_sealed_store_opens_verified_with_its_counts() {
    let fixture = fixture().await;
    let viewer = viewer(&fixture.path).await;
    let stores = viewer
        .list_stores(Request::new(pb::ListStoresRequest {}))
        .await
        .unwrap()
        .into_inner()
        .stores;
    let [store] = stores.as_slice() else {
        panic!("one store");
    };
    assert_eq!(
        store.verification,
        i32::from(pb::StoreVerification::Verified)
    );
    assert_eq!(store.sealed_sha256, store.computed_sha256);
    assert_eq!(store.organization, ORG);
    assert_eq!(store.loader_commit.as_deref(), Some("abc123"));
    let counts = store.row_counts.unwrap();
    assert_eq!(counts.trajectories, 3);
    assert_eq!(counts.normalized_events, 8);
    assert_eq!(store.roots, 3);
    assert_eq!(store.adjudicated_roots, 0);
    assert_eq!(store.label_keys, ["source_outcome"]);
    let sources: Vec<(&str, u64)> = store
        .sources
        .iter()
        .map(|s| (s.source.as_str(), s.roots))
        .collect();
    assert_eq!(sources, [("agentdojo", 2), ("tau2", 1)]);
}

#[tokio::test]
async fn a_store_whose_digest_differs_from_its_seal_is_refused() {
    let fixture = fixture().await;
    let seal_path = fixture.path.parent().unwrap().join("SEAL.json");
    let mut seal: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&seal_path).unwrap()).unwrap();
    seal["sha256"] = json!("0".repeat(64));
    std::fs::write(&seal_path, serde_json::to_vec(&seal).unwrap()).unwrap();
    assert!(open_all(std::slice::from_ref(&fixture.path)).await.is_err());
}

#[tokio::test]
async fn a_store_with_pages_in_its_log_is_refused() {
    let fixture = fixture().await;
    let mut log = fixture.path.clone().into_os_string();
    log.push("-wal");
    std::fs::write(PathBuf::from(log), b"pending").unwrap();
    assert!(open_all(std::slice::from_ref(&fixture.path)).await.is_err());
}

#[tokio::test]
async fn an_unsealed_store_opens_unsealed() {
    let fixture = fixture().await;
    std::fs::remove_file(fixture.path.parent().unwrap().join("SEAL.json")).unwrap();
    let stores = open_all(std::slice::from_ref(&fixture.path)).await.unwrap();
    assert_eq!(stores[0].verification, Verification::Unsealed);
    assert_eq!(stores[0].organization, ORG);
}

/// A Hugging Face cache snapshot holds each file as a symbolic link to a
/// blob named by its hash in another directory; the store opens through the
/// link, verified against the seal beside it.
#[cfg(unix)]
#[tokio::test]
async fn a_store_linked_to_a_hash_named_blob_opens_verified() {
    let fixture = fixture().await;
    let blobs = tempfile::tempdir().expect("tempdir");
    let blob = blobs
        .path()
        .join("8479d7e656c5fd53acfe3601c5755db8645cdf5d");
    std::fs::rename(&fixture.path, &blob).unwrap();
    std::os::unix::fs::symlink(&blob, &fixture.path).unwrap();
    let stores = open_all(std::slice::from_ref(&fixture.path)).await.unwrap();
    let [store] = stores.as_slice() else {
        panic!("one store");
    };
    assert_eq!(store.verification, Verification::Verified);
    assert_eq!(store.organization, ORG);
    assert_eq!(store.path, fixture.path);
    assert_eq!(store.row_counts.trajectories, 3);
}

/// A link whose target's own log holds pages is refused, as the target
/// itself would be.
#[cfg(unix)]
#[tokio::test]
async fn a_store_linked_to_a_file_with_pages_in_its_log_is_refused() {
    let fixture = fixture().await;
    let elsewhere = tempfile::tempdir().expect("tempdir");
    let target = elsewhere.path().join(fixture.path.file_name().unwrap());
    std::fs::rename(&fixture.path, &target).unwrap();
    std::os::unix::fs::symlink(&target, &fixture.path).unwrap();
    let mut log = target.into_os_string();
    log.push("-wal");
    std::fs::write(PathBuf::from(log), b"pending").unwrap();
    assert!(open_all(std::slice::from_ref(&fixture.path)).await.is_err());
}

#[tokio::test]
async fn trajectories_filter_on_labels_and_page_in_order() {
    let fixture = fixture().await;
    let viewer = viewer(&fixture.path).await;
    let list = |filter: &str, order_by: &str, page_size, page_token: &str| {
        viewer.list_trajectories(Request::new(pb::ListTrajectoriesRequest {
            filter: filter.to_owned(),
            order_by: order_by.to_owned(),
            page_size,
            page_token: page_token.to_owned(),
        }))
    };
    let positive = list("label.source_outcome.state = positive", "", 0, "")
        .await
        .unwrap()
        .into_inner();
    assert_eq!(names(&positive), [name(fixture.positive.trajectory)]);
    let label = &positive.trajectories[0].labels[0];
    assert_eq!(label.state, i32::from(pb::LabelState::Positive));
    assert_eq!(label.producer_class, "environment_check");
    assert_eq!(label.location.as_deref(), Some("unlocated"));

    let longest = list("event_count > 2 AND source = agentdojo", "", 0, "")
        .await
        .unwrap()
        .into_inner();
    assert_eq!(names(&longest), [name(fixture.positive.trajectory)]);

    let first = list("", "event_count", 2, "").await.unwrap().into_inner();
    assert_eq!(first.total_size, 3);
    assert_eq!(
        names(&first),
        [
            name(fixture.unlabelled.trajectory),
            name(fixture.negative.trajectory)
        ]
    );
    let second = list("", "event_count", 2, &first.next_page_token)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(names(&second), [name(fixture.positive.trajectory)]);
    assert!(second.next_page_token.is_empty());

    let newest = list("", "start_time desc", 0, "")
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        names(&newest),
        [
            name(fixture.positive.trajectory),
            name(fixture.negative.trajectory),
            name(fixture.unlabelled.trajectory),
        ]
    );

    let bad = list("colour = red", "", 0, "").await.unwrap_err();
    assert_eq!(bad.code(), Code::InvalidArgument);
    let bad = list("", "colour", 0, "").await.unwrap_err();
    assert_eq!(bad.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn labelled_filter_requires_a_non_unlabelled_trajectory_label() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = TursoStore::open(dir.path(), ORG).await.expect("open");
    let positive = seed(&store, "agentdojo:positive", 3, 5).await;
    let negative = seed(&store, "agentdojo:negative", 2, 2).await;
    let absent = seed(&store, "tau2:absent", 1, 1).await;
    put_label(&store, &positive, "positive").await;
    put_label(&store, &negative, "negative").await;
    put_label_key(&store, &positive, "policy:scope", "unlabelled").await;
    put_label_key(&store, &negative, "policy:scope", "positive").await;
    let path = store.path().expect("file store").to_path_buf();
    drop(store);
    sondera_trajectory_corpus::seal_merged(
        dir.path(),
        ORG,
        at(0),
        Vec::new(),
        Some("abc123".into()),
    )
    .await
    .expect("seal");

    let viewer = viewer(&path).await;
    let list = |filter: &str| {
        viewer.list_trajectories(Request::new(pb::ListTrajectoriesRequest {
            filter: filter.to_owned(),
            order_by: "start_time desc".to_owned(),
            ..Default::default()
        }))
    };

    let outcome = list("label.source_outcome.labelled = true")
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        names(&outcome),
        [name(positive.trajectory), name(negative.trajectory)]
    );

    let scope = list("label.policy:scope.labelled = true")
        .await
        .unwrap()
        .into_inner();
    assert_eq!(names(&scope), [name(negative.trajectory)]);

    let unlabelled_or_absent = list("label.policy:scope.labelled = false")
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        names(&unlabelled_or_absent),
        [name(positive.trajectory), name(absent.trajectory)]
    );
}

#[tokio::test]
async fn events_page_in_seq_order_and_cite_their_raw_events() {
    let fixture = fixture().await;
    let viewer = viewer(&fixture.path).await;
    let parent = name(fixture.positive.trajectory);
    let page = |page_token: &str| {
        viewer.list_events(Request::new(pb::ListEventsRequest {
            parent: parent.clone(),
            page_size: 2,
            page_token: page_token.to_owned(),
            ..Default::default()
        }))
    };
    let mut seqs = Vec::new();
    let mut token = String::new();
    loop {
        let response = page(&token).await.unwrap().into_inner();
        assert_eq!(response.total_size, 5);
        assert_eq!(response.page_start, seqs.len() as u64);
        seqs.extend(response.events.iter().map(|e| e.seq));
        token = response.next_page_token;
        if token.is_empty() {
            break;
        }
    }
    assert_eq!(seqs, [0, 1, 2, 3, 4]);

    let event = viewer
        .get_event(Request::new(pb::GetEventRequest {
            name: format!("{parent}/events/{}", fixture.positive.events[0].event_id()),
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(!event.opaque);
    assert_eq!(event.kind, "observation/reasoning");
    let display = event.display.unwrap();
    assert_eq!(display.variant, "thought");
    assert_eq!(display.content.as_deref(), Some("thought 0"));
    let [raw_name] = event.raw_events.as_slice() else {
        panic!("one raw event");
    };
    let raw = viewer
        .get_raw_event(Request::new(pb::GetRawEventRequest {
            name: raw_name.clone(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        raw.payload_text.as_deref(),
        Some(r#"{"step":0,"text":"<b>raw</b>"}"#)
    );
    assert_eq!(raw.runtime, "agentdojo");

    let missing = viewer
        .get_event(Request::new(pb::GetEventRequest {
            name: format!("{parent}/events/{}", fixture.negative.events[0].event_id()),
        }))
        .await
        .unwrap_err();
    assert_eq!(missing.code(), Code::NotFound);
}

#[tokio::test]
async fn derived_results_filter_by_kind_key_and_subject() {
    let fixture = fixture().await;
    let viewer = viewer(&fixture.path).await;
    let list = |filter: &str| {
        viewer.list_derived_results(Request::new(pb::ListDerivedResultsRequest {
            parent: name(fixture.positive.trajectory),
            filter: filter.to_owned(),
            ..Default::default()
        }))
    };
    let labels = list("key = source_outcome AND subject = trajectory")
        .await
        .unwrap()
        .into_inner();
    assert_eq!(labels.total_size, 1);
    let label = &labels.derived_results[0];
    assert_eq!(label.kind, "finding");
    assert_eq!(label.transform, "sondera-source-outcome-label");
    assert_eq!(label.grade, "reconstructed");
    assert_eq!(label.inputs, [name(fixture.positive.trajectory)]);
    assert_eq!(label.subject, None);
    let none = list("kind = adjudication").await.unwrap().into_inner();
    assert_eq!(none.total_size, 0);
    assert_eq!(
        list("grade = observed").await.unwrap_err().code(),
        Code::InvalidArgument
    );
}

#[tokio::test]
async fn the_full_view_carries_label_lanes_and_no_engine_lanes() {
    let fixture = fixture().await;
    let viewer = viewer(&fixture.path).await;
    let trajectory = viewer
        .get_trajectory(Request::new(pb::GetTrajectoryRequest {
            name: name(fixture.positive.trajectory),
            view: pb::TrajectoryView::Full.into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(trajectory.event_count, 5);
    assert_eq!(trajectory.legacy_id.as_deref(), Some("agentdojo:positive"));
    let lanes = trajectory.lanes.unwrap();
    let [lane] = lanes.label_lanes.as_slice() else {
        panic!("one label lane");
    };
    assert_eq!(lane.key, "source_outcome");
    assert!(lane.marks.is_empty());
    assert!(lanes.engine_lanes.is_empty());
    assert!(lanes.agreements.is_empty());

    let basic = viewer
        .get_trajectory(Request::new(pb::GetTrajectoryRequest {
            name: name(fixture.positive.trajectory),
            view: pb::TrajectoryView::Basic.into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(basic.lanes.is_none());
}

/// Acceptance against a sealed local store, run by hand:
/// `SONDERA_VIEWER_DEV_STORE=<dir>/<organization>.db`. Local only: the data's
/// licences are unconfirmed and it is hostile by design.
#[tokio::test]
#[ignore = "reads the local store named by SONDERA_VIEWER_DEV_STORE"]
async fn dev_store_acceptance() {
    let Ok(path) = std::env::var("SONDERA_VIEWER_DEV_STORE") else {
        return;
    };
    let viewer = viewer(Path::new(&path)).await;
    let store = viewer
        .list_stores(Request::new(pb::ListStoresRequest {}))
        .await
        .unwrap()
        .into_inner()
        .stores
        .remove(0);
    assert_eq!(
        store.verification,
        i32::from(pb::StoreVerification::Verified)
    );

    let list = |filter: String| {
        viewer.list_trajectories(Request::new(pb::ListTrajectoriesRequest {
            filter,
            page_size: 1000,
            ..Default::default()
        }))
    };
    let roots = list("root = true".into()).await.unwrap().into_inner();
    assert_eq!(u64::try_from(roots.total_size).unwrap(), store.roots);

    // Each label filter returns the set a direct read of the store's labels
    // gives.
    let opened = open_all(&[PathBuf::from(&path)]).await.unwrap();
    let raw = &opened[0].store;
    for state in [
        "positive",
        "negative",
        "unknown",
        "excluded",
        "unlabelled",
        "unlocated",
    ] {
        let mut expected = BTreeSet::new();
        for head in raw.list_trajectories().await.unwrap() {
            let derived = raw.derived_results(head.trajectory).await.unwrap();
            let lanes = sondera_trajectory_view::lanes::lanes(&[], &derived);
            if lanes.labels.iter().any(|lane| {
                lane.key == "source_outcome"
                    && lane
                        .trajectory_label
                        .as_ref()
                        .is_some_and(|l| l.record.state.as_str() == state)
            }) {
                expected.insert(name(head.trajectory));
            }
        }
        let listed: BTreeSet<String> = list(format!("label.source_outcome.state = {state}"))
            .await
            .unwrap()
            .into_inner()
            .trajectories
            .into_iter()
            .map(|t| t.name)
            .collect();
        assert_eq!(listed, expected, "{state}");
    }

    // The longest trajectory pages through.
    let longest = viewer
        .list_trajectories(Request::new(pb::ListTrajectoriesRequest {
            order_by: "event_count desc".into(),
            page_size: 1,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner()
        .trajectories
        .remove(0);
    let mut token = String::new();
    let mut seen = 0_u64;
    loop {
        let page = viewer
            .list_events(Request::new(pb::ListEventsRequest {
                parent: longest.name.clone(),
                page_token: token,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        seen += page.events.len() as u64;
        token = page.next_page_token;
        if token.is_empty() {
            break;
        }
    }
    assert_eq!(seen, longest.event_count);
}

fn unrecognized(native_kind: &str) -> Body {
    Body::State(State::Unrecognized {
        native_kind: native_kind.to_owned(),
    })
}

fn invoke(name: &str, arguments: serde_json::Value) -> Body {
    let actor = Actor::agent("agent");
    Body::Action(Action::Invoke(Invoke {
        tool: ToolRef::builtin("claude-code", name),
        arguments: Structured::Inline(arguments),
        request_digest: None,
        occurrence: Occurrence::unbindable(
            TrajectoryId::from_legacy(ORG, "claude-code:session"),
            &actor,
            "action/invoke",
            0,
            OccurrenceClass::First,
        ),
        call_id: Some(format!("call-{name}")),
        resolved_refs: Vec::new(),
    }))
}

#[tokio::test]
async fn runtime_records_filter_out_in_full_pages_and_file_writes_carry_their_change() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = TursoStore::open(dir.path(), ORG).await.expect("open");
    let seeded = seed_bodies(
        &store,
        "claude-code:session",
        0,
        vec![
            unrecognized("ai-title"),
            invoke("Write", json!({"file_path": "/a", "content": "x"})),
            unrecognized("attachment/hook_success"),
            unrecognized("attachment/hook_success"),
            invoke("Bash", json!({"command": "ls"})),
            unrecognized("last-prompt"),
            invoke("Read", json!({"file_path": "/a"})),
        ],
    )
    .await;
    let path = store.path().expect("file store").to_path_buf();
    drop(store);
    sondera_trajectory_corpus::seal_merged(dir.path(), ORG, at(0), Vec::new(), None)
        .await
        .expect("seal");
    let viewer = viewer(&path).await;
    let parent = name(seeded.trajectory);
    let page = |page_token: &str| {
        viewer.list_events(Request::new(pb::ListEventsRequest {
            parent: parent.clone(),
            page_size: 2,
            page_token: page_token.to_owned(),
            filter: "kind != state/unrecognized".to_owned(),
            ..Default::default()
        }))
    };
    let first = page("").await.unwrap().into_inner();
    assert_eq!(first.total_size, 3);
    assert_eq!(first.events.len(), 2, "a filtered page is full");
    let second = page(&first.next_page_token).await.unwrap().into_inner();
    assert!(second.next_page_token.is_empty());
    let shown: Vec<(String, Option<String>)> = first
        .events
        .iter()
        .chain(&second.events)
        .map(|e| {
            let d = e.display.clone().unwrap();
            (d.variant, d.file_change)
        })
        .collect();
    assert_eq!(
        shown,
        [
            ("fileOperation".to_owned(), Some("write".to_owned())),
            ("shellCommand".to_owned(), None),
            ("fileOperation".to_owned(), None),
        ]
    );

    let all = viewer
        .list_events(Request::new(pb::ListEventsRequest {
            parent: parent.clone(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(all.total_size, 7);
    let hook = all.events[2].display.clone().unwrap();
    assert!(hook.summary.contains("attachment/hook_success"));
}
