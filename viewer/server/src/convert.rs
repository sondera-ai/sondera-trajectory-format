//! The read model to `sondera.trajectory.v1alpha1` wire messages.

use sondera_trajectory_formats::labels::{LabelState, Location};
use sondera_trajectory_record::{Derived, DerivedResult, InputRef, RecordRef, StoredEvent};
use sondera_trajectory_transcript::{RawEvent, TrajectoryId};
use sondera_trajectory_view::display::{self, Category};
use sondera_trajectory_view::lanes::{Agreement, AgreementClass, EngineKey, Label, Lanes, Outcome};
use sondera_trajectory_viewer_pb::v1alpha1 as pb;

use crate::catalog::{EngineSummary, OpenedStore, Row, Verification};

/// Encode a record instant as a proto timestamp. jiff signs the fraction
/// like the seconds; proto wants non-negative nanos, so pre-epoch instants
/// borrow one second.
fn timestamp(instant: &jiff::Timestamp) -> prost_types::Timestamp {
    let (seconds, nanos) = (instant.as_second(), instant.subsec_nanosecond());
    if nanos < 0 {
        prost_types::Timestamp {
            seconds: seconds - 1,
            nanos: nanos + 1_000_000_000,
        }
    } else {
        prost_types::Timestamp { seconds, nanos }
    }
}

#[must_use]
pub fn trajectory_name(trajectory: TrajectoryId) -> String {
    format!("trajectories/{trajectory}")
}

#[must_use]
pub fn transcript_name(trajectory: TrajectoryId) -> String {
    format!("transcripts/{trajectory}")
}

#[must_use]
pub fn event_name(trajectory: TrajectoryId, event: impl std::fmt::Display) -> String {
    format!("trajectories/{trajectory}/events/{event}")
}

#[must_use]
pub fn derived_name(trajectory: TrajectoryId, derived: impl std::fmt::Display) -> String {
    format!("trajectories/{trajectory}/derivedResults/{derived}")
}

#[must_use]
pub fn raw_name(trajectory: TrajectoryId, raw: impl std::fmt::Display) -> String {
    format!("transcripts/{trajectory}/rawEvents/{raw}")
}

#[must_use]
pub fn store(store: &OpenedStore) -> pb::Store {
    pb::Store {
        id: store.id.clone(),
        display_name: store.display_name.clone(),
        path: store.path.display().to_string(),
        organization: store.organization.clone(),
        verification: match store.verification {
            Verification::Verified => pb::StoreVerification::Verified,
            Verification::Unsealed => pb::StoreVerification::Unsealed,
        }
        .into(),
        sealed_sha256: store.sealed_sha256.clone().unwrap_or_default(),
        computed_sha256: store.computed_sha256.clone(),
        schema_version: sondera_db_turso::SCHEMA_VERSION,
        loader_commit: store.loader_commit.clone(),
        row_counts: Some(pb::RowCounts {
            trajectories: store.row_counts.trajectories,
            raw_events: store.row_counts.raw_events,
            normalized_events: store.row_counts.normalized_events,
            derived_results: store.row_counts.derived_results,
        }),
        adjudicated_roots: store.adjudicated_roots(),
        roots: u64::try_from(store.roots().count()).unwrap_or(u64::MAX),
        score_report: store.score_report,
        label_keys: store.label_keys(),
        engines: store.engines().iter().map(engine_ref).collect(),
        sources: store
            .sources()
            .into_iter()
            .map(|(source, roots)| pb::SourceCount { source, roots })
            .collect(),
    }
}

fn engine_ref(engine: &EngineKey) -> pb::EngineRef {
    pb::EngineRef {
        name: engine.name.clone(),
        version: engine.version.clone(),
    }
}

/// The head of one trajectory, with its trajectory labels and engines;
/// `with_lanes` adds the lanes the index computed for it.
#[must_use]
pub fn trajectory(row: &Row, with_lanes: bool) -> pb::Trajectory {
    let head = &row.head;
    let id = head.trajectory;
    pb::Trajectory {
        name: trajectory_name(id),
        transcript: transcript_name(id),
        source: row.facts.source.clone(),
        legacy_id: head.legacy_trajectory_id.clone(),
        root: trajectory_name(head.root),
        parent: head.parent.map(trajectory_name),
        agent: head.agent_id.clone(),
        status: head.status.as_str().to_owned(),
        origin: head.origin.as_str().to_owned(),
        writer: head.writer.as_str().to_owned(),
        dataset_split: row.facts.dataset_split.clone(),
        start_time: head.started_at.known().map(timestamp),
        last_event_time: head.last_event_at.as_ref().map(timestamp),
        active_generation: head.active_generation.get(),
        event_count: row.facts.event_count,
        raw_event_count: head.raw_seq_head.get(),
        derived_result_count: row.derived_count,
        task: row.task.clone(),
        labels: row.labels().map(|l| label(id, l)).collect(),
        engines: row.engines.iter().map(engine_summary).collect(),
        agreements: row
            .lanes
            .agreements
            .iter()
            .map(|a| agreement(id, a))
            .collect(),
        lanes: with_lanes.then(|| lanes(id, &row.lanes)),
    }
}

fn engine_summary(summary: &EngineSummary) -> pb::EngineSummary {
    pb::EngineSummary {
        engine: Some(engine_ref(&summary.engine)),
        decision: outcome(summary.decision).into(),
        adjudications: summary.adjudications,
        mode: summary.mode.clone(),
        run_profile: summary.run_profile.clone(),
    }
}

#[must_use]
pub const fn label_state(state: LabelState) -> pb::LabelState {
    match state {
        LabelState::Positive => pb::LabelState::Positive,
        LabelState::Witness => pb::LabelState::Witness,
        LabelState::Negative => pb::LabelState::Negative,
        LabelState::Unlocated => pb::LabelState::Unlocated,
        LabelState::Unknown => pb::LabelState::Unknown,
        LabelState::Excluded => pb::LabelState::Excluded,
        LabelState::Unlabelled => pb::LabelState::Unlabelled,
    }
}

const fn outcome(outcome: Outcome) -> pb::EngineOutcome {
    match outcome {
        Outcome::Allow => pb::EngineOutcome::Allow,
        Outcome::Defer => pb::EngineOutcome::Defer,
        Outcome::Deny => pb::EngineOutcome::Deny,
        Outcome::Abstained => pb::EngineOutcome::Abstained,
        Outcome::Failed => pb::EngineOutcome::Failed,
    }
}

const fn agreement_class(class: AgreementClass) -> pb::AgreementClass {
    match class {
        AgreementClass::Hit => pb::AgreementClass::Hit,
        AgreementClass::Miss => pb::AgreementClass::Miss,
        AgreementClass::Fired => pb::AgreementClass::Fired,
        AgreementClass::Silent => pb::AgreementClass::Silent,
        AgreementClass::FalseAlarm => pb::AgreementClass::FalseAlarm,
        AgreementClass::Quiet => pb::AgreementClass::Quiet,
        AgreementClass::NotCounted => pb::AgreementClass::NotCounted,
        AgreementClass::NotScored => pb::AgreementClass::NotScored,
    }
}

fn label(trajectory: TrajectoryId, label: &Label) -> pb::Label {
    let record = &label.record;
    pb::Label {
        key: label.key.clone(),
        state: label_state(record.state).into(),
        question: record.question.clone(),
        producer: label.producer.clone(),
        producer_class: record.producer_class.as_str().to_owned(),
        basis: record.basis.map(|basis| basis.as_str().to_owned()),
        location: record.events.map(|location| {
            match location {
                Location::Located => "located",
                Location::Unlocated => "unlocated",
            }
            .to_owned()
        }),
        witnesses: record
            .witnesses
            .iter()
            .map(|event| event_name(trajectory, event))
            .collect(),
        derived_result: derived_name(trajectory, label.derived),
        task: record.task.clone(),
    }
}

fn lanes(trajectory: TrajectoryId, lanes: &Lanes) -> pb::TrajectoryLanes {
    pb::TrajectoryLanes {
        label_lanes: lanes
            .labels
            .iter()
            .map(|lane| pb::LabelLane {
                key: lane.key.clone(),
                trajectory_label: lane.trajectory_label.as_ref().map(|l| label(trajectory, l)),
                marks: lane
                    .marks
                    .iter()
                    .map(|mark| pb::LabelMark {
                        event: event_name(trajectory, mark.event),
                        seq: mark.seq.get(),
                        state: label_state(mark.state).into(),
                        witness: mark.witness,
                        derived_result: derived_name(trajectory, mark.derived),
                    })
                    .collect(),
            })
            .collect(),
        engine_lanes: lanes
            .engines
            .iter()
            .map(|lane| pb::EngineLane {
                engine: Some(engine_ref(&lane.engine)),
                marks: lane
                    .marks
                    .iter()
                    .map(|mark| pb::EngineMark {
                        event: event_name(trajectory, mark.event),
                        seq: mark.seq.get(),
                        outcome: outcome(mark.outcome).into(),
                        mode: mark.mode.clone(),
                        run_profile: mark.run_profile.clone(),
                        determining: mark.determining.clone(),
                        derived_result: derived_name(trajectory, mark.derived),
                    })
                    .collect(),
            })
            .collect(),
        agreements: lanes
            .agreements
            .iter()
            .map(|a| agreement(trajectory, a))
            .collect(),
    }
}

fn agreement(trajectory: TrajectoryId, agreement: &Agreement) -> pb::Agreement {
    pb::Agreement {
        key: agreement.key.clone(),
        engine: Some(engine_ref(&agreement.engine)),
        classification: agreement_class(agreement.class).into(),
        lag: agreement.lag,
        first_firing: agreement.first_firing.map(|e| event_name(trajectory, e)),
    }
}

/// One stored event with its display fields. Its stored record is left out:
/// GetEvent adds it, a page of events stays small.
#[must_use]
pub fn event(trajectory: TrajectoryId, stored: &StoredEvent) -> pb::Event {
    let shown = display::display(stored);
    let mut wire = pb::Event {
        name: event_name(trajectory, stored.event_id()),
        event_id: stored.event_id().to_string(),
        kind: stored.kind().to_owned(),
        opaque: shown.opaque,
        display: Some(pb::EventDisplay {
            category: match shown.category {
                Category::Action => pb::EventCategory::Action,
                Category::Observation => pb::EventCategory::Observation,
                Category::Control => pb::EventCategory::Control,
                Category::State => pb::EventCategory::State,
            }
            .into(),
            variant: shown
                .variant
                .map(|v| v.as_str().to_owned())
                .unwrap_or_default(),
            actor: shown.actor.as_str().to_owned(),
            call_id: shown.call_id,
            file_change: shown.file_change.map(|c| c.as_str().to_owned()),
            causation_event_id: shown.causation.map(|e| e.to_string()),
            summary: shown.summary,
            content: shown.content,
            closing: shown.closing,
            content_by_reference: shown.content_by_reference,
        }),
        ..pb::Event::default()
    };
    let origin = match stored {
        StoredEvent::Typed(event) => {
            wire.seq = event.seq().get();
            wire.generation = event.generation().get();
            wire.observe_time = Some(timestamp(&event.observed_at()));
            wire.occur_time = event.occurred_at().known().map(timestamp);
            wire.role = event.role().as_str().to_owned();
            wire.actor = event.actor().id.clone();
            wire.actor_type = event.actor().actor_type.as_str().to_owned();
            wire.schema_major = event.schema_major();
            wire.schema_minor = event.schema_minor();
            event.origin()
        }
        StoredEvent::Opaque(event) => {
            wire.seq = event.seq().get();
            wire.generation = event.generation().get();
            wire.observe_time = Some(timestamp(&event.observed_at()));
            wire.schema_major = sondera_trajectory_record::SCHEMA_MAJOR;
            wire.schema_minor = event.schema_minor();
            event.origin()
        }
    };
    wire.raw_events = origin
        .raw
        .iter()
        .map(|raw| raw_name(trajectory, raw))
        .collect();
    wire
}

/// The stored record of an event as JSON text, as GetEvent returns it.
#[must_use]
pub fn record_json(stored: &StoredEvent) -> String {
    match stored {
        StoredEvent::Typed(event) => serde_json::to_string_pretty(event),
        StoredEvent::Opaque(event) => serde_json::to_string_pretty(event.stored()),
    }
    .unwrap_or_default()
}

/// A derived result's subject event, if it is about one.
#[must_use]
pub fn subject(result: &DerivedResult) -> Option<String> {
    match result.subject_record()? {
        RecordRef::Normalized(id) => Some(event_name(result.trajectory(), id)),
        _ => None,
    }
}

/// A finding's key, if the result is a finding.
#[must_use]
pub fn finding_key(result: &DerivedResult) -> Option<String> {
    match result.body() {
        Derived::Finding { key, .. } => Some(key.clone()),
        _ => None,
    }
}

fn input_name(input: &InputRef) -> String {
    match input {
        InputRef::Raw { trajectory, id } => raw_name(*trajectory, id),
        InputRef::Normalized { trajectory, id, .. } => event_name(*trajectory, id),
        InputRef::Derived { trajectory, id } => derived_name(*trajectory, id),
        InputRef::Trajectory { trajectory, .. } => trajectory_name(*trajectory),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

#[must_use]
pub fn derived(result: &DerivedResult) -> pb::DerivedResult {
    let trajectory = result.trajectory();
    pb::DerivedResult {
        name: derived_name(trajectory, result.event_id()),
        seq: result.seq().get(),
        kind: result.body().kind().to_owned(),
        transform: result.transform().id().to_owned(),
        transform_version: result.transform().version().to_owned(),
        grade: result.grade().as_str().to_owned(),
        lossy: result.lossy(),
        inputs: result.inputs().iter().map(input_name).collect(),
        supersedes: result.supersedes().map(|d| derived_name(trajectory, d)),
        record_time: Some(timestamp(&result.recorded_at())),
        subject: subject(result),
        key: finding_key(result),
        result_json: serde_json::to_string_pretty(result.body()).unwrap_or_default(),
    }
}

#[must_use]
pub fn raw_event(raw: &RawEvent) -> pb::RawEvent {
    let payload = raw.payload();
    pb::RawEvent {
        name: raw_name(raw.trajectory(), raw.event_id()),
        raw_seq: raw.seq().get(),
        stream: raw.stream().to_string(),
        writer_seq: raw.writer_seq().get(),
        writer: raw.writer().as_str().to_owned(),
        runtime: raw.runtime().to_owned(),
        runtime_version: raw.runtime_version().map(ToOwned::to_owned),
        native_kind: raw.native_kind().to_owned(),
        receive_time: raw.received_at().as_ref().map(timestamp),
        ingest_time: Some(timestamp(&raw.ingested_at())),
        capture_json: serde_json::to_string_pretty(raw.capture()).unwrap_or_default(),
        payload_text: std::str::from_utf8(payload).ok().map(ToOwned::to_owned),
        payload_bytes: u64::try_from(payload.len()).unwrap_or(u64::MAX),
        content_digest: raw.content_digest().to_hex(),
    }
}
