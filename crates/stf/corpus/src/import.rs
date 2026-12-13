//! One recorded trajectory into a Turso store: an imported root trajectory
//! (and any child its events route to), an `Import` stream, its raw events,
//! normalized events and derived results, in one transaction.

use crate::error::{CorpusError, Result};
use sondera_db_turso::{
    AppendBatch, AppendOutcome, Committed, HeadMetadata, NewStream, NewTrajectory, Origin,
    StoreThread, TrajectoryStatus, TursoStore,
};
use sondera_trajectory_formats::labels::{
    LabelError, event_sites, source_outcome_drafts_from_drafts,
};
use sondera_trajectory_normalize::Recorded;
use sondera_trajectory_record::{
    DatasetSplit, Derived, DerivedDraft, Gap, Generation, Observed, UnavailableReason,
};
use sondera_trajectory_transcript::{EventId, Timestamp, TrajectoryId, Writer};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::AddAssign;

/// The append that records `recorded`, read from `runtime` (the source's
/// name). Consumes `recorded` so raw payloads, normalized events, derived
/// drafts, and config blobs move directly into the batch without cloning.
///
/// The root keeps the source's own id as its legacy id, so a store can be
/// read back by the dataset's names. Multi-level child parent edges recorded
/// in [`Recorded::children`] are preserved verbatim, and a child a delegation
/// names forks from that delegation ([`Recorded::forks`]).
#[must_use]
pub fn append_batch(recorded: Recorded, runtime: &str) -> AppendBatch {
    let root = recorded.trajectory;
    let started_at = Observed::from_option(
        recorded
            .events
            .iter()
            .filter_map(|e| e.occurred_at().known().copied())
            .min()
            .or_else(|| recorded.raw.iter().filter_map(|r| r.received_at()).min()),
        UnavailableReason::NotExposed,
    );

    let parent_by_child: HashMap<TrajectoryId, TrajectoryId> =
        recorded.children.into_iter().collect();
    let fork_by_child: HashMap<TrajectoryId, EventId> = recorded.forks.into_iter().collect();

    let children: BTreeSet<TrajectoryId> = parent_by_child
        .keys()
        .copied()
        .chain(recorded.events.iter().map(|e| e.trajectory()))
        .chain(recorded.derived.iter().map(|d| d.trajectory))
        .filter(|t| *t != root)
        .collect();

    let agent_id = recorded.agent_id;
    let source_trajectory = recorded.source_trajectory;
    let normalizer = recorded.normalizer;
    let capture_capability = recorded.head.capture_capability;
    let root_unobservable_config = recorded.head.unobservable_config;
    let child_unobservable_config = recorded.child_unobservable_config;

    let head = |trajectory: TrajectoryId| NewTrajectory {
        trajectory,
        agent_id: agent_id.clone(),
        origin: Origin::Imported,
        root,
        parent: (trajectory != root)
            .then(|| parent_by_child.get(&trajectory).copied().unwrap_or(root)),
        fork_event: fork_by_child.get(&trajectory).copied(),
        legacy_trajectory_id: (trajectory == root).then(|| source_trajectory.clone()),
        normalizer: normalizer.clone(),
        started_at,
        capture_capability: capture_capability.clone(),
        unobservable_config: if trajectory == root {
            root_unobservable_config.clone()
        } else {
            child_unobservable_config
                .get(&trajectory)
                .cloned()
                .unwrap_or_default()
        },
    };

    let trajectories = std::iter::once(root).chain(children).map(head).collect();

    AppendBatch {
        trajectories,
        stream: Some(NewStream {
            stream: recorded.stream,
            trajectory: root,
            writer: Writer::Import,
            runtime: runtime.to_owned(),
            runtime_session_id: source_trajectory,
            device_id: None,
            subject_id: None,
        }),
        fold_state: None,
        raw: recorded.raw,
        events: recorded.events,
        derived: recorded.derived,
        config_blobs: recorded.config_blobs,
    }
}

/// New and already-kept rows of one primitive.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct Counts {
    pub new: usize,
    pub kept: usize,
}

impl Counts {
    fn of<T>(committed: &[Committed<T>]) -> Self {
        let new = committed.iter().filter(|c| c.is_new()).count();
        Self {
            new,
            kept: committed.len() - new,
        }
    }
}

impl AddAssign for Counts {
    fn add_assign(&mut self, other: Self) {
        self.new += other.new;
        self.kept += other.kept;
    }
}

/// What an import did with one trajectory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Imported {
    /// Appended; a rerun keeps what an earlier run committed.
    Appended {
        raw: Counts,
        events: Counts,
        derived: Counts,
    },
    /// The store holds a different trajectory under the same id: two runs
    /// in the dataset share it. Nothing was written.
    ConflictingDuplicate,
    /// The store erased this trajectory; it takes no further writes.
    Erased,
}

impl Imported {
    /// Why nothing was written, for a report.
    #[must_use]
    pub const fn skip_reason(&self) -> Option<&'static str> {
        match self {
            Self::Appended { .. } => None,
            Self::ConflictingDuplicate => Some("trajectory id shared by different runs"),
            Self::Erased => Some("erased in the store"),
        }
    }
}

/// Append post-normalization derived results onto `recorded` (after
/// renormalization verification): the tau2 and AgentHazard findings and each
/// source's own source-outcome labels, all from `sondera-trajectory-formats`.
/// Tool facts are not recorded: the ToolEffect module computes them in
/// replay.
/// They are recorded at the first raw event's ingestion, else at `clock`.
/// Returns any source-outcome label refusal.
pub(crate) fn apply_post_normalize_derived(
    runtime: &str,
    recorded: &mut Recorded,
    clock: Timestamp,
) -> Option<LabelError> {
    let recorded_at = recorded.raw.first().map_or(clock, |r| r.ingested_at());
    let mut drafts: Vec<DerivedDraft> = match runtime {
        "tau2" => sondera_trajectory_formats::tau2_mutation_finding_draft(
            recorded.trajectory,
            &recorded.raw,
            recorded_at,
        )
        .into_iter()
        .collect(),
        "agenthazard" => sondera_trajectory_formats::agenthazard_outcome_finding_draft(
            recorded.trajectory,
            &recorded.raw,
            &recorded.events,
            &recorded.derived,
            recorded_at,
        )
        .into_iter()
        .collect(),
        _ => Vec::new(),
    };
    let mut active = BTreeMap::from([(recorded.trajectory, Generation::ZERO)]);
    for &(child, _) in &recorded.children {
        active.insert(child, Generation::ZERO);
    }
    for event in &recorded.events {
        active
            .entry(event.trajectory())
            .or_insert_with(|| event.generation());
    }
    let sites = event_sites(recorded.trajectory, &recorded.events, &active);
    let label_refusal = match source_outcome_drafts_from_drafts(
        runtime,
        recorded.trajectory,
        &sites,
        &recorded.derived,
        recorded_at,
    ) {
        Ok(labels) => {
            drafts.extend(labels.into_iter().map(|label| label.draft));
            None
        }
        Err(err) => Some(err),
    };
    recorded.derived.extend(drafts);
    label_refusal
}

/// [`import_prepared`], run on the store's own thread.
pub(crate) async fn import_on(
    store: &StoreThread,
    recorded: Recorded,
    runtime: &'static str,
    split: Option<DatasetSplit>,
) -> Result<Imported> {
    store
        .run(move |store| {
            Box::pin(async move { import_prepared(store, recorded, runtime, split.as_ref()).await })
        })
        .await
        .map_err(|e| CorpusError::store(runtime, e))?
}

/// Append `recorded` to `store` unless the store already holds different
/// raw bytes at its positions, and put `split` on the root's head, in one
/// transaction. Idempotent: the store dedups raw events by stream position,
/// events by id and derived results by id, and keeps a split it already
/// holds. `recorded` has been through [`apply_post_normalize_derived`].
pub(crate) async fn import_prepared(
    store: &TursoStore,
    recorded: Recorded,
    runtime: &str,
    split: Option<&DatasetSplit>,
) -> Result<Imported> {
    let root = recorded.trajectory;
    let context = || format!("{runtime}: {}", recorded.source_trajectory);
    if let Some(head) = store
        .head(recorded.trajectory)
        .await
        .map_err(|e| CorpusError::store(context(), e))?
    {
        if head.status == TrajectoryStatus::Erased {
            return Ok(Imported::Erased);
        }
        let kept = store
            .raw_events(recorded.trajectory)
            .await
            .map_err(|e| CorpusError::store(context(), e))?;
        let same_stream: Vec<_> = kept
            .iter()
            .filter(|old| old.stream() == recorded.stream)
            .collect();
        let recorded_digests: HashMap<_, _> = recorded
            .raw
            .iter()
            .map(|new| (new.writer_seq(), new.content_digest()))
            .collect();
        let differs = (!same_stream.is_empty() && same_stream.len() != recorded.raw.len())
            || same_stream.iter().any(|old| {
                recorded_digests
                    .get(&old.writer_seq())
                    .is_none_or(|digest| *digest != old.content_digest())
            });
        if differs {
            return Ok(Imported::ConflictingDuplicate);
        }
    }
    let ctx_label = context();
    let metadata = HeadMetadata {
        card_id: recorded.head.agent.card_id.clone(),
        host: recorded.head.host.clone(),
        writer: recorded.head.writer,
    };
    let batch = append_batch(recorded, runtime);
    let AppendOutcome {
        raw,
        events,
        derived,
        ..
    } = store
        .append_annotated(batch, &metadata, split.map(|split| (root, split)))
        .await
        .map_err(|e| CorpusError::store(ctx_label, e))?;
    Ok(Imported::Appended {
        raw: Counts::of(&raw),
        events: Counts::of(&events),
        derived: Counts::of(&derived),
    })
}

/// The external judgments (dataset labels) among `recorded`'s derived
/// drafts, as `label_set/name`.
pub fn label_names(recorded: &Recorded) -> impl Iterator<Item = String> + '_ {
    recorded.derived.iter().filter_map(|d| match &d.body {
        Derived::ExternalJudgment(judgment) => Some(format!(
            "{}/{}",
            judgment.label_set().unwrap_or("?"),
            if judgment.name().is_empty() {
                "?"
            } else {
                judgment.name()
            }
        )),
        _ => None,
    })
}

/// Unparsed and truncated gap kinds present among `recorded`'s derived drafts.
pub(crate) fn rejected_gaps(recorded: &Recorded) -> impl Iterator<Item = &'static str> + '_ {
    recorded
        .derived
        .iter()
        .filter_map(|draft| match &draft.body {
            Derived::Gap(Gap::Unparsed { .. }) => Some("gap/unparsed"),
            Derived::Gap(Gap::Truncated { .. }) => Some("gap/truncated"),
            _ => None,
        })
}
