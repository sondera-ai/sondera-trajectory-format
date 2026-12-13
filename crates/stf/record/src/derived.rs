//! Derived results: verdicts, gaps, lapses, scans, findings, module outputs
//! and seeds. Each cites its inputs and transform and is never authority on
//! its own. Append-only: a correction is a new result that names what it
//! `supersedes`.

use crate::{
    CanonicalizeError, ConfigComponent, ConfigPin, Decision, DerivedSeq, EngineDecision,
    EngineDecisionsError, EventRef, Generation, HookStage, LinkRel, MAX_SAFE_JCS_INT, Mode,
    NonEmpty, Observed, RecordRef,
    canonical::{StoredDecodeError, drop_omitted_empties, stored_schema_major},
    try_jcs_digest,
};
use serde::{Deserialize, Serialize};
use sondera_trajectory_transcript::{
    DerivedId, Digest, EventId, RawEventId, StreamId, Timestamp, TrajectoryId, Writer, WriterSeq,
    WriterTier,
};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::num::NonZeroU64;

/// The derived-result schema major version this crate implements.
pub const DERIVED_SCHEMA_MAJOR: u32 = 5;

const DERIVED_ID_TAG: &str = "sondera.tem2.derived.v7";

/// Evidence grade, weakest first. A result takes the weakest grade among
/// what it relied on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceGrade {
    /// From an imported transcript or dataset.
    Reconstructed,
    /// Reported by the runtime: hooks, SDKs, or the runtime census.
    Reported,
    /// Observed by an independent writer or authenticated Sondera-hosted
    /// human review surface.
    Observed,
}

impl EvidenceGrade {
    /// The evidence grade a writer tier carries before any inference.
    #[must_use]
    pub const fn of_tier(tier: WriterTier) -> Self {
        match tier {
            WriterTier::Imported => Self::Reconstructed,
            WriterTier::SelfReport => Self::Reported,
            WriterTier::Review | WriterTier::Gateway | WriterTier::Substrate => Self::Observed,
        }
    }

    /// The evidence grade a writer's facts carry before any inference.
    ///
    /// `Writer::ConsoleReview` is authenticated Sondera-hosted human input, so
    /// it carries [`Self::Observed`] alongside [`Writer::Gateway`] and
    /// [`Writer::OsObserver`].
    #[must_use]
    pub const fn of_writer(writer: Writer) -> Self {
        Self::of_tier(writer.tier())
    }

    /// The weakest grade among `grades`, or `None` for none.
    pub fn weakest(grades: impl IntoIterator<Item = Self>) -> Option<Self> {
        grades.into_iter().min()
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reconstructed => "reconstructed",
            Self::Reported => "reported",
            Self::Observed => "observed",
        }
    }
}

/// Execution profile under which an adjudication was produced.
#[non_exhaustive]
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RunProfile {
    #[default]
    Live,
    Replay,
    Scenario,
}

impl RunProfile {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Replay => "replay",
            Self::Scenario => "scenario",
        }
    }
}

/// Reference to one state revision an adjudication wrote.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StateReceiptRef {
    pub namespace: String,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<Digest>,
}

/// What a read of one state namespace found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "read", content = "revision", rename_all = "snake_case")]
pub enum StateRead {
    /// The namespace was consulted and had no head. Strict replay orders the
    /// reader before the namespace's first write.
    Absent,
    /// The namespace's head was at this revision.
    At(NonZeroU64),
}

/// One state namespace an adjudication read, or an approval binds.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StateReadRef {
    pub namespace: String,
    pub read: StateRead,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<Digest>,
}

/// A state value supplied to initialize a namespace when its source event
/// committed (a seed on `Started`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSeed {
    pub namespace: String,
    pub schema_version: u32,
    pub payload: serde_json::Value,
}

/// A state value a source event's transition committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateWrite {
    pub namespace: String,
    pub revision: NonZeroU64,
    pub schema_version: u32,
    pub payload: serde_json::Value,
}

/// The state transition one source event committed: the action an
/// adjudication judged, or a review. `None` means the writer did not record
/// that evidence; `Some` with no entries means it recorded none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateReceipt {
    pub source: EventId,
    pub seeds: Option<Vec<StateSeed>>,
    pub writes: Option<Vec<StateWrite>>,
}

impl StateReceipt {
    /// Whether every namespace appears at most once among the seeds and at
    /// most once among the writes, and none is blank.
    fn is_valid(&self) -> bool {
        fn unique<'a>(mut namespaces: impl Iterator<Item = &'a str>) -> bool {
            let mut seen = BTreeSet::new();
            namespaces.all(|namespace| !namespace.trim().is_empty() && seen.insert(namespace))
        }
        unique(
            self.seeds
                .iter()
                .flatten()
                .map(|seed| seed.namespace.as_str()),
        ) && unique(
            self.writes
                .iter()
                .flatten()
                .map(|write| write.namespace.as_str()),
        )
    }
}

/// Identifies one evaluation of an action, minted before its records exist.
/// The adjudication and the module outputs selected for that evaluation carry
/// the same key: an index for lookup, never a second record of the selection,
/// which [`Adjudication::module_selection`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EvaluationKey(Digest);

impl EvaluationKey {
    /// The key for the evaluation of `action` in `trajectory` that the
    /// writer names `evaluation` (its own stable per-evaluation id).
    #[must_use]
    pub fn derive(trajectory: TrajectoryId, action: EventId, evaluation: &str) -> Self {
        Self(Digest::tagged(
            "sondera.stf.evaluation.v1",
            &[
                trajectory.as_uuid().as_bytes(),
                action.as_uuid().as_bytes(),
                evaluation.as_bytes(),
            ],
        ))
    }

    #[must_use]
    pub const fn as_digest(&self) -> &Digest {
        &self.0
    }
}

/// One module result an evaluation selected: the module and the exact
/// [`Derived::ModuleOutput`] it selected.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SelectedModule {
    pub module: String,
    pub result: DerivedId,
}

/// Which module results an adjudication's evaluation selected: the one
/// authoritative record of the selection, covered by the verdict's content
/// digest. The selected results carry the verdict's [`EvaluationKey`] as an
/// index for lookup; [`Adjudication::check_selection`] rejects a mismatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "selection", content = "modules", rename_all = "snake_case")]
pub enum ModuleSelection {
    /// The writer did not record its selection (an older event).
    NotRecorded,
    /// Exactly these results, possibly none.
    Recorded(BTreeSet<SelectedModule>),
}

/// Why an adjudication's module selection disagrees with the module results.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelectionError {
    #[error("selected result {result} for module {module} is not among the results")]
    Unresolved { module: String, result: DerivedId },
    #[error(
        "selected result {result} is not module {module}'s output for this evaluation and action"
    )]
    Mismatched { module: String, result: DerivedId },
    #[error("result {result} carries this evaluation's key but is not selected")]
    Unselected { result: DerivedId },
}

/// Why a [`TransformRef`] is invalid.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TransformRefError {
    #[error("transform id must not be empty or whitespace")]
    EmptyId,
    #[error("transform version must not be empty or whitespace")]
    EmptyVersion,
}

/// A validated versioned transform: an engine build, a module, a scanner, the
/// reconciler, an importer. For an imported label the version is the
/// importer's label-extractor version, never a dataset release, file, split
/// or table name: those go in [`ExternalJudgment::release`] and
/// [`ExternalJudgment::source_file`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "TransformRefRepr")]
pub struct TransformRef {
    id: String,
    version: String,
}

#[derive(Deserialize)]
struct TransformRefRepr {
    id: String,
    version: String,
}

impl TryFrom<TransformRefRepr> for TransformRef {
    type Error = TransformRefError;

    fn try_from(repr: TransformRefRepr) -> Result<Self, Self::Error> {
        Self::new(repr.id, repr.version)
    }
}

impl TransformRef {
    /// Build a validated transform reference.
    ///
    /// # Errors
    /// [`TransformRefError`] when `id` or `version` is empty or whitespace-only.
    pub fn new(
        id: impl Into<String>,
        version: impl Into<String>,
    ) -> Result<Self, TransformRefError> {
        let id = id.into();
        if id.trim().is_empty() {
            return Err(TransformRefError::EmptyId);
        }
        let version = version.into();
        if version.trim().is_empty() {
            return Err(TransformRefError::EmptyVersion);
        }
        Ok(Self { id, version })
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }
}

/// Something a derived result cites.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "primitive", rename_all = "snake_case")]
pub enum InputRef {
    Raw {
        trajectory: TrajectoryId,
        id: RawEventId,
    },
    Normalized {
        trajectory: TrajectoryId,
        id: EventId,
        generation: Generation,
    },
    /// A derived result, such as the selected outcome of a declared producer
    /// module, whatever its status (`NotApplicable` and `Unavailable`
    /// included).
    Derived {
        trajectory: TrajectoryId,
        id: DerivedId,
    },
    /// Whole-trajectory summary input over an ordered sequence of raw events
    /// (for example `Derived::Coverage` or a trajectory-level
    /// `ExternalJudgment`), keeping derived identity sensitive to every raw
    /// event without materializing thousands of per-event `InputRef::Raw` rows.
    Trajectory {
        trajectory: TrajectoryId,
        raw_count: u64,
        raw_digest: Digest,
    },
    /// Input read but not kept as a primitive here, such as the enrichment
    /// evidence an engine decided on, by digest, so a result's identity still
    /// changes when that evidence changes. Cannot stand alone as the only input
    /// of a derived result.
    Evidence { digest: Digest },
}

impl InputRef {
    /// Build a compact [`InputRef::Trajectory`] covering an ordered non-empty
    /// sequence of raw event ids belonging to `trajectory`. Returns `None` when
    /// `raw_ids` is empty.
    #[must_use]
    pub fn for_trajectory_raw(
        trajectory: TrajectoryId,
        raw_ids: impl IntoIterator<Item = RawEventId>,
    ) -> Option<Self> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"sondera.stf.traj-raw-inputs.v1\0");
        buf.extend_from_slice(trajectory.as_uuid().as_bytes());
        let mut raw_count = 0u64;
        for id in raw_ids {
            buf.extend_from_slice(id.as_uuid().as_bytes());
            raw_count = raw_count.saturating_add(1);
        }
        if raw_count == 0 {
            return None;
        }
        Some(Self::Trajectory {
            trajectory,
            raw_count,
            raw_digest: Digest::sha256(&buf),
        })
    }

    fn identity_bytes(&self) -> Vec<u8> {
        match self {
            Self::Raw { trajectory, id } => [
                b"r".as_slice(),
                trajectory.as_uuid().as_bytes(),
                id.as_uuid().as_bytes(),
            ]
            .concat(),
            Self::Normalized {
                trajectory,
                id,
                generation,
            } => [
                b"n".as_slice(),
                trajectory.as_uuid().as_bytes(),
                id.as_uuid().as_bytes(),
                &generation.get().to_be_bytes(),
            ]
            .concat(),
            Self::Derived { trajectory, id } => [
                b"d".as_slice(),
                trajectory.as_uuid().as_bytes(),
                id.as_uuid().as_bytes(),
            ]
            .concat(),
            Self::Trajectory {
                trajectory,
                raw_count,
                raw_digest,
            } => [
                b"t".as_slice(),
                trajectory.as_uuid().as_bytes(),
                &raw_count.to_be_bytes(),
                raw_digest.as_bytes().as_slice(),
            ]
            .concat(),
            Self::Evidence { digest } => [b"e".as_slice(), digest.as_bytes().as_slice()].concat(),
        }
    }

    /// The trajectory this input belongs to; `None` for digest-only evidence.
    #[must_use]
    pub const fn trajectory(&self) -> Option<TrajectoryId> {
        match self {
            Self::Raw { trajectory, .. }
            | Self::Normalized { trajectory, .. }
            | Self::Derived { trajectory, .. }
            | Self::Trajectory { trajectory, .. } => Some(*trajectory),
            Self::Evidence { .. } => None,
        }
    }

    /// The cited primitive and its typed id; `None` for whole-trajectory inputs
    /// or evidence held by digest only.
    #[must_use]
    pub const fn record(&self) -> Option<RecordRef> {
        match self {
            Self::Raw { id, .. } => Some(RecordRef::Raw(*id)),
            Self::Normalized { id, .. } => Some(RecordRef::Normalized(*id)),
            Self::Derived { id, .. } => Some(RecordRef::Derived(*id)),
            Self::Trajectory { .. } | Self::Evidence { .. } => None,
        }
    }
}

/// What a result is about, by kind.
enum About {
    /// The record its body names: an action (normalized) or a raw event.
    Named(RecordRef),
    /// One record, its subject record: the first input it cites.
    FirstInput,
    /// The trajectory as a whole.
    Trajectory,
    /// More than one record, or a stream.
    Several,
}

/// Every primitive id, trajectory id, and evidence digest cited by a
/// [`DerivedResult`] (across its inputs, supersedes, subject record, and body) or by a
/// [`Derived`] body alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DerivedReferences {
    pub trajectories: BTreeSet<TrajectoryId>,
    pub raw_events: BTreeSet<RawEventId>,
    pub events: BTreeSet<EventId>,
    pub derived: BTreeSet<DerivedId>,
    pub evidence_digests: BTreeSet<Digest>,
}

impl DerivedReferences {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.trajectories.is_empty()
            && self.raw_events.is_empty()
            && self.events.is_empty()
            && self.derived.is_empty()
            && self.evidence_digests.is_empty()
    }
}

/// What a derived result is about: one record of a primitive, or its whole
/// trajectory. The primitive names stay those of [`crate::Primitive`];
/// `trajectory` is a subject, not a fourth primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "subject", content = "id", rename_all = "snake_case")]
pub enum SubjectRecord {
    Record(RecordRef),
    Trajectory(TrajectoryId),
}

impl SubjectRecord {
    /// The stored subject kind: a primitive's name, or `trajectory`.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Record(record) => record.primitive().as_str(),
            Self::Trajectory(_) => "trajectory",
        }
    }

    /// Hyphenated UUID text of the record or trajectory.
    #[must_use]
    pub fn uuid_string(&self) -> String {
        match self {
            Self::Record(record) => record.uuid_string(),
            Self::Trajectory(trajectory) => trajectory.as_uuid().to_string(),
        }
    }

    /// The record, when the subject is one.
    #[must_use]
    pub const fn record(&self) -> Option<RecordRef> {
        match self {
            Self::Record(record) => Some(*record),
            Self::Trajectory(_) => None,
        }
    }

    fn identity_bytes(&self) -> Vec<u8> {
        match self {
            Self::Record(record) => {
                [record.primitive().as_str().as_bytes(), record.as_bytes()].concat()
            }
            Self::Trajectory(trajectory) => {
                [b"trajectory".as_slice(), trajectory.as_uuid().as_bytes()].concat()
            }
        }
    }
}

/// The one record a result is about: the record its body names, or else
/// its first input; `None` for a result about the trajectory or several
/// records, or whose first input is evidence held by digest only.
fn subject_record_of(body: &Derived, inputs: &NonEmpty<InputRef>) -> Option<RecordRef> {
    match body.about() {
        About::Named(record) => Some(record),
        About::FirstInput => inputs.head.record(),
        About::Trajectory | About::Several => None,
    }
}

fn about_of(
    trajectory: TrajectoryId,
    body: &Derived,
    inputs: &NonEmpty<InputRef>,
) -> Option<SubjectRecord> {
    match body.about() {
        About::Trajectory => Some(SubjectRecord::Trajectory(trajectory)),
        About::Named(_) | About::FirstInput | About::Several => {
            subject_record_of(body, inputs).map(SubjectRecord::Record)
        }
    }
}

/// When a result's recording is part of what it is: a [`Derived::ModuleOutput`]
/// is one recording of a module for its subject record, so two recordings of
/// the same module for the same event are two results. Encoded as
/// RFC 3339 UTC at nanosecond precision; empty for every other kind.
fn recording_identity_bytes(body: &Derived, recorded_at: Timestamp) -> Vec<u8> {
    match body {
        Derived::ModuleOutput { .. } => format!("{recorded_at:.9}").into_bytes(),
        _ => Vec::new(),
    }
}

fn derive_result_id(
    trajectory: TrajectoryId,
    transform: &TransformRef,
    body: &Derived,
    supersedes: Option<DerivedId>,
    recorded_at: Timestamp,
    inputs: &NonEmpty<InputRef>,
) -> DerivedId {
    let subkind = body.subkind();
    let recording = recording_identity_bytes(body, recorded_at);
    let supersedes_bytes = supersedes
        .map(|id| id.as_uuid().as_bytes().to_vec())
        .unwrap_or_default();
    let mut input_bytes: Vec<Vec<u8>> = inputs.iter().map(InputRef::identity_bytes).collect();
    input_bytes.sort();
    input_bytes.dedup();
    let about = about_of(trajectory, body, inputs)
        .map(|subject| subject.identity_bytes())
        .unwrap_or_default();
    let mut fields: Vec<&[u8]> = vec![
        trajectory.as_uuid().as_bytes(),
        transform.id().as_bytes(),
        transform.version().as_bytes(),
        body.kind().as_bytes(),
        subkind.as_bytes(),
        &recording,
        &supersedes_bytes,
        &about,
    ];
    fields.extend(input_bytes.iter().map(Vec::as_slice));
    DerivedId::from_tagged(DERIVED_ID_TAG, &fields)
}

/// Failure to satisfy a [`DerivedResult`] integrity invariant.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DerivedIntegrityError {
    #[error("derived result id mismatch: expected {expected}, got {actual}")]
    EventIdMismatch {
        expected: DerivedId,
        actual: DerivedId,
    },
    #[error("derived result content digest mismatch: expected {expected}, got {actual}")]
    ContentDigestMismatch { expected: Digest, actual: Digest },
    #[error(transparent)]
    Canonicalize(#[from] CanonicalizeError),
    #[error("derived result inputs cannot consist solely of digest-only evidence")]
    StandaloneEvidenceInput,
    #[error(
        "coverage raw_read ({raw_read}) plus unread ({unread_sum}) does not equal raw_total ({raw_total})"
    )]
    InvalidCoverageMath {
        raw_read: u64,
        unread_sum: u64,
        raw_total: u64,
    },
    #[error("a silence gap must have from <= to")]
    InvalidSilenceGap,
    #[error("seed derived result must carry EvidenceGrade::Reconstructed, got {actual:?}")]
    InvalidSeedGrade { actual: EvidenceGrade },
    #[error("a state receipt names a namespace twice or a blank namespace")]
    InvalidStateReceipt,
    #[error("a module selection names a blank module")]
    InvalidModuleSelection,
    #[error(transparent)]
    EngineDecisions(#[from] EngineDecisionsError),
    #[error("unsupported derived schema major {0}")]
    UnsupportedSchemaMajor(u32),
}

fn validate_derived_body_and_inputs(
    inputs: &NonEmpty<InputRef>,
    body: &Derived,
) -> Result<(), DerivedIntegrityError> {
    if inputs
        .iter()
        .all(|input| matches!(input, InputRef::Evidence { .. }))
    {
        return Err(DerivedIntegrityError::StandaloneEvidenceInput);
    }
    match body {
        Derived::Coverage {
            unread,
            raw_total,
            raw_read,
        } => {
            let unread_sum = unread
                .iter()
                .try_fold(0u64, |acc, item| acc.checked_add(item.count));
            let Some(unread_sum) = unread_sum else {
                return Err(DerivedIntegrityError::InvalidCoverageMath {
                    raw_read: *raw_read,
                    unread_sum: u64::MAX,
                    raw_total: *raw_total,
                });
            };
            if raw_read.checked_add(unread_sum) != Some(*raw_total) {
                return Err(DerivedIntegrityError::InvalidCoverageMath {
                    raw_read: *raw_read,
                    unread_sum,
                    raw_total: *raw_total,
                });
            }
        }
        Derived::Gap(Gap::Silence { from, to }) if from > to => {
            return Err(DerivedIntegrityError::InvalidSilenceGap);
        }
        Derived::StateReceipt(receipt) if !receipt.is_valid() => {
            return Err(DerivedIntegrityError::InvalidStateReceipt);
        }
        Derived::Adjudication(Adjudication {
            module_selection: ModuleSelection::Recorded(modules),
            ..
        }) if modules
            .iter()
            .any(|selected| selected.module.trim().is_empty()) =>
        {
            return Err(DerivedIntegrityError::InvalidModuleSelection);
        }
        Derived::Adjudication(adjudication) => {
            EngineDecision::check(adjudication.decision, &adjudication.engines)?;
        }
        _ => {}
    }
    Ok(())
}

/// A derived result before the store assigns its position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedDraft {
    pub trajectory: TrajectoryId,
    pub inputs: NonEmpty<InputRef>,
    pub transform: TransformRef,
    pub grade: EvidenceGrade,
    pub lossy: bool,
    pub supersedes: Option<DerivedId>,
    pub recorded_at: Timestamp,
    pub body: Derived,
}

/// Fields hashed into [`DerivedResult::content_digest`]: `grade` and `lossy`
/// enter alongside `body` so upgrading evidence grade or flipping `lossy` on
/// the same [`DerivedId`] produces a distinct digest and conflicts cleanly.
#[derive(Serialize)]
struct DerivedDigestContent<'a> {
    grade: EvidenceGrade,
    lossy: bool,
    body: &'a Derived,
}

fn derived_content_digest(
    grade: EvidenceGrade,
    lossy: bool,
    body: &Derived,
) -> Result<Digest, CanonicalizeError> {
    try_jcs_digest(&DerivedDigestContent { grade, lossy, body })
}

impl DerivedDraft {
    /// The id the result will have: from the trajectory, the transform, the
    /// result's kind and sub-kind, a module output's `recorded_at`, what it
    /// supersedes, what it is about, and its sorted, deduplicated inputs,
    /// each length-prefixed. A retried
    /// computation over the same inputs gets the same id regardless of DAG
    /// input order; a correction or a different finding does not.
    #[must_use]
    pub fn event_id(&self) -> DerivedId {
        derive_result_id(
            self.trajectory,
            &self.transform,
            &self.body,
            self.supersedes,
            self.recorded_at,
            &self.inputs,
        )
    }

    /// The one record the result will be about (see
    /// [`DerivedResult::subject_record`]).
    #[must_use]
    pub fn subject_record(&self) -> Option<RecordRef> {
        subject_record_of(&self.body, &self.inputs)
    }

    /// What the result will be about (see [`DerivedResult::about`]).
    #[must_use]
    pub fn about(&self) -> Option<SubjectRecord> {
        about_of(self.trajectory, &self.body, &self.inputs)
    }

    /// Commit this draft at `seq`, clamping `grade` to the weakest of
    /// `self.grade` and `input_grades` (and forcing `EvidenceGrade::Reconstructed`
    /// for [`Derived::Seed`]), validating inputs and body invariants, and
    /// deriving `event_id` and JCS `content_digest`.
    ///
    /// # Errors
    /// [`DerivedIntegrityError`] if inputs are standalone digest-only evidence,
    /// `Coverage` counts do not sum to `raw_total`, `Gap::Silence` has
    /// `from > to`, or `body` cannot be canonicalized under JCS.
    pub fn commit_with_input_grades(
        self,
        seq: DerivedSeq,
        input_grades: &[EvidenceGrade],
    ) -> Result<DerivedResult, DerivedIntegrityError> {
        validate_derived_body_and_inputs(&self.inputs, &self.body)?;
        let mut grade =
            EvidenceGrade::weakest(std::iter::once(self.grade).chain(input_grades.iter().copied()))
                .unwrap_or(self.grade);
        if matches!(self.body, Derived::Seed(_)) {
            grade = EvidenceGrade::Reconstructed;
        }
        let event_id = self.event_id();
        let content_digest = derived_content_digest(grade, self.lossy, &self.body)?;
        Ok(DerivedResult {
            event_id,
            trajectory: self.trajectory,
            seq,
            inputs: self.inputs,
            transform: self.transform,
            grade,
            lossy: self.lossy,
            supersedes: self.supersedes,
            recorded_at: self.recorded_at,
            content_digest,
            schema_major: DERIVED_SCHEMA_MAJOR,
            body: self.body,
        })
    }

    /// Convenience wrapper around [`Self::commit_with_input_grades`] passing
    /// no additional `input_grades`.
    ///
    /// # Errors
    /// [`DerivedIntegrityError`] on any invariant or canonicalization failure.
    pub fn commit(self, seq: DerivedSeq) -> Result<DerivedResult, DerivedIntegrityError> {
        self.commit_with_input_grades(seq, &[])
    }
}

/// Unverified field bundle for storage rehydration ([`DerivedResult::from_stored`])
/// and decomposition ([`DerivedResult::into_parts`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedResultParts {
    pub event_id: DerivedId,
    pub trajectory: TrajectoryId,
    pub seq: DerivedSeq,
    pub inputs: NonEmpty<InputRef>,
    pub transform: TransformRef,
    pub grade: EvidenceGrade,
    pub lossy: bool,
    pub supersedes: Option<DerivedId>,
    pub recorded_at: Timestamp,
    pub content_digest: Digest,
    pub schema_major: u32,
    pub body: Derived,
}

/// A committed, integrity-verified derived result.
///
/// Fields are private so every in-memory `DerivedResult` satisfies its
/// input-lineage, coverage/gap, seed-grade, deterministic `event_id`, and
/// `content_digest` invariants. Decoding verifies the digest over the stored
/// `grade`, `lossy` and `body` before the typed decode, so a reader accepts a
/// same-major result carrying a body field it cannot type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DerivedResult {
    event_id: DerivedId,
    trajectory: TrajectoryId,
    seq: DerivedSeq,
    inputs: NonEmpty<InputRef>,
    transform: TransformRef,
    grade: EvidenceGrade,
    lossy: bool,
    supersedes: Option<DerivedId>,
    recorded_at: Timestamp,
    content_digest: Digest,
    schema_major: u32,
    body: Derived,
}

impl DerivedResult {
    /// Rehydrate a derived result read back from storage after verifying all
    /// integrity invariants.
    ///
    /// # Errors
    /// [`DerivedIntegrityError`] on any invariant mismatch.
    pub fn from_stored(parts: DerivedResultParts) -> Result<Self, DerivedIntegrityError> {
        let result = Self::from_parts(parts);
        result.verify()?;
        Ok(result)
    }

    fn from_parts(parts: DerivedResultParts) -> Self {
        Self {
            event_id: parts.event_id,
            trajectory: parts.trajectory,
            seq: parts.seq,
            inputs: parts.inputs,
            transform: parts.transform,
            grade: parts.grade,
            lossy: parts.lossy,
            supersedes: parts.supersedes,
            recorded_at: parts.recorded_at,
            content_digest: parts.content_digest,
            schema_major: parts.schema_major,
            body: parts.body,
        }
    }

    /// Verify schema major, non-standalone evidence inputs, body invariants,
    /// seed evidence grade, deterministic `event_id`, and `content_digest`.
    ///
    /// # Errors
    /// [`DerivedIntegrityError`] on any invariant mismatch.
    pub fn verify(&self) -> Result<(), DerivedIntegrityError> {
        self.verify_structure()?;
        let expected_digest = self.compute_content_digest()?;
        if self.content_digest != expected_digest {
            return Err(DerivedIntegrityError::ContentDigestMismatch {
                expected: expected_digest,
                actual: self.content_digest,
            });
        }
        Ok(())
    }

    /// Every invariant but the content digest.
    fn verify_structure(&self) -> Result<(), DerivedIntegrityError> {
        if self.schema_major != DERIVED_SCHEMA_MAJOR {
            return Err(DerivedIntegrityError::UnsupportedSchemaMajor(
                self.schema_major,
            ));
        }
        validate_derived_body_and_inputs(&self.inputs, &self.body)?;
        if matches!(self.body, Derived::Seed(_)) && self.grade != EvidenceGrade::Reconstructed {
            return Err(DerivedIntegrityError::InvalidSeedGrade { actual: self.grade });
        }
        let expected_id = derive_result_id(
            self.trajectory,
            &self.transform,
            &self.body,
            self.supersedes,
            self.recorded_at,
            &self.inputs,
        );
        if self.event_id != expected_id {
            return Err(DerivedIntegrityError::EventIdMismatch {
                expected: expected_id,
                actual: self.event_id,
            });
        }
        Ok(())
    }

    /// Consume this result into its owned [`DerivedResultParts`].
    #[must_use]
    pub fn into_parts(self) -> DerivedResultParts {
        DerivedResultParts {
            event_id: self.event_id,
            trajectory: self.trajectory,
            seq: self.seq,
            inputs: self.inputs,
            transform: self.transform,
            grade: self.grade,
            lossy: self.lossy,
            supersedes: self.supersedes,
            recorded_at: self.recorded_at,
            content_digest: self.content_digest,
            schema_major: self.schema_major,
            body: self.body,
        }
    }

    #[must_use]
    pub const fn event_id(&self) -> DerivedId {
        self.event_id
    }

    #[must_use]
    pub const fn trajectory(&self) -> TrajectoryId {
        self.trajectory
    }

    #[must_use]
    pub const fn seq(&self) -> DerivedSeq {
        self.seq
    }

    #[must_use]
    pub const fn inputs(&self) -> &NonEmpty<InputRef> {
        &self.inputs
    }

    #[must_use]
    pub const fn transform(&self) -> &TransformRef {
        &self.transform
    }

    #[must_use]
    pub const fn grade(&self) -> EvidenceGrade {
        self.grade
    }

    #[must_use]
    pub const fn lossy(&self) -> bool {
        self.lossy
    }

    #[must_use]
    pub const fn supersedes(&self) -> Option<DerivedId> {
        self.supersedes
    }

    #[must_use]
    pub const fn recorded_at(&self) -> Timestamp {
        self.recorded_at
    }

    #[must_use]
    pub const fn content_digest(&self) -> Digest {
        self.content_digest
    }

    #[must_use]
    pub const fn schema_major(&self) -> u32 {
        self.schema_major
    }

    #[must_use]
    pub const fn body(&self) -> &Derived {
        &self.body
    }

    /// The one record this result is about, for lookups by subject record: the
    /// action or raw event its body names (an adjudication, lapse, or a
    /// per-record gap), else its first input for a kind about one record
    /// (a module output, finding or imported label).
    /// `None` for a result about the trajectory (abandonment, coverage, a
    /// trajectory label), a seed, a stream gap or a pair (inferred links),
    /// and when the first input is evidence held by digest only.
    #[must_use]
    pub fn subject_record(&self) -> Option<RecordRef> {
        subject_record_of(&self.body, &self.inputs)
    }

    /// What this result is about, for the store's subject columns: the
    /// record [`Self::subject_record`] names, or the trajectory for an abandonment,
    /// a coverage record or a trajectory-level label.
    #[must_use]
    pub fn about(&self) -> Option<SubjectRecord> {
        about_of(self.trajectory, &self.body, &self.inputs)
    }

    /// Recompute [`Self::content_digest`] from `grade`, `lossy`, and `body`.
    ///
    /// # Errors
    /// [`CanonicalizeError`] when any value inside `body` cannot be
    /// canonicalized under JCS.
    pub fn compute_content_digest(&self) -> Result<Digest, CanonicalizeError> {
        derived_content_digest(self.grade, self.lossy, &self.body)
    }

    /// Collect every trajectory id, primitive record id, and evidence digest
    /// cited by this result across `inputs`, `supersedes`, the subject record, and
    /// `body`.
    #[must_use]
    pub fn references(&self) -> DerivedReferences {
        let mut refs = self.body.body_references();
        for input in self.inputs.iter() {
            match input {
                InputRef::Raw { trajectory, id } => {
                    refs.trajectories.insert(*trajectory);
                    refs.raw_events.insert(*id);
                }
                InputRef::Normalized { trajectory, id, .. } => {
                    refs.trajectories.insert(*trajectory);
                    refs.events.insert(*id);
                }
                InputRef::Derived { trajectory, id } => {
                    refs.trajectories.insert(*trajectory);
                    refs.derived.insert(*id);
                }
                InputRef::Trajectory { trajectory, .. } => {
                    refs.trajectories.insert(*trajectory);
                }
                InputRef::Evidence { digest } => {
                    refs.evidence_digests.insert(*digest);
                }
            }
        }
        if let Some(superseded) = self.supersedes {
            refs.derived.insert(superseded);
        }
        if let Some(subject_record) = self.subject_record() {
            match subject_record {
                RecordRef::Raw(id) => {
                    refs.raw_events.insert(id);
                }
                RecordRef::Normalized(id) => {
                    refs.events.insert(id);
                }
                RecordRef::Derived(id) => {
                    refs.derived.insert(id);
                }
            }
        }
        refs
    }
}

impl<'de> Deserialize<'de> for DerivedResult {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        Self::decode_stored(serde_json::Value::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

impl DerivedResult {
    /// Decode and verify a stored result from its stored bytes, as
    /// [`Event`](crate::Event) does: major first, then the digest over the
    /// stored semantic fields, then every other invariant.
    pub(crate) fn decode_stored(
        stored: serde_json::Value,
    ) -> Result<Self, StoredDecodeError<DerivedIntegrityError>> {
        use serde::de::Error as _;
        if let Some(found) = stored_schema_major(&stored)
            && found != DERIVED_SCHEMA_MAJOR
        {
            return Err(StoredDecodeError::Integrity(
                DerivedIntegrityError::UnsupportedSchemaMajor(found),
            ));
        }
        let Some(object) = stored.as_object() else {
            return Err(StoredDecodeError::Shape(serde_json::Error::custom(
                "a stored derived result is a JSON object",
            )));
        };
        let semantic: serde_json::Map<String, serde_json::Value> = ["grade", "lossy", "body"]
            .into_iter()
            .filter_map(|field| Some((field.to_owned(), object.get(field)?.clone())))
            .collect();
        let result = Self::from_parts(
            serde_json::from_value::<DerivedResultParts>(stored)
                .map_err(StoredDecodeError::Shape)?,
        );
        let typed = serde_json::to_value(DerivedDigestContent {
            grade: result.grade,
            lossy: result.lossy,
            body: &result.body,
        })
        .map_err(StoredDecodeError::Shape)?;
        let mut semantic = serde_json::Value::Object(semantic);
        drop_omitted_empties(&mut semantic, &typed);
        let stored_digest =
            try_jcs_digest(&semantic).map_err(|err| StoredDecodeError::Integrity(err.into()))?;
        if result.content_digest != stored_digest {
            return Err(StoredDecodeError::Integrity(
                DerivedIntegrityError::ContentDigestMismatch {
                    expected: stored_digest,
                    actual: result.content_digest,
                },
            ));
        }
        result
            .verify_structure()
            .map_err(StoredDecodeError::Integrity)?;
        Ok(result)
    }
}

impl TryFrom<DerivedResultParts> for DerivedResult {
    type Error = DerivedIntegrityError;

    fn try_from(parts: DerivedResultParts) -> Result<Self, Self::Error> {
        Self::from_stored(parts)
    }
}

/// A finite confidence score in `0.0..=1.0`, stored as IEEE 754 `f64` (matching
/// RFC 8785 JCS number semantics) with `-0.0` normalized to `0.0`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
pub struct Confidence(f64);

impl Eq for Confidence {}

impl PartialOrd for Confidence {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Confidence {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

impl Hash for Confidence {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.to_bits().hash(state);
    }
}

/// Why a float is not a valid [`Confidence`].
#[derive(Debug, Clone, Copy, PartialEq, thiserror::Error)]
#[error("confidence must be a finite value in 0.0..=1.0, got {0}")]
pub struct ConfidenceError(pub f64);

impl Confidence {
    /// # Errors
    /// [`ConfidenceError`] when `value` is not finite or outside `0.0..=1.0`.
    pub fn new(value: f64) -> Result<Self, ConfidenceError> {
        if value.is_finite() && (0.0..=1.0).contains(&value) {
            let normalized = if value.is_sign_negative() { 0.0 } else { value };
            Ok(Self(normalized))
        } else {
            Err(ConfidenceError(value))
        }
    }

    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }
}

impl TryFrom<f64> for Confidence {
    type Error = ConfidenceError;
    fn try_from(value: f64) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Confidence> for f64 {
    fn from(confidence: Confidence) -> Self {
        confidence.0
    }
}

/// Why an [`ExternalJudgment`] is invalid.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExternalJudgmentError {
    #[error("external judgment judge must not be empty")]
    EmptyJudge,
    #[error("external judgment name must not be empty")]
    EmptyName,
}

/// A typed label or external judgment supplied alongside an imported
/// trajectory or produced by an external judge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ExternalJudgmentRepr")]
pub struct ExternalJudgment {
    judge: String,
    name: String,
    value: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label_set: Option<String>,
    /// The field path the label was read from.
    source_field: String,
    /// The file or table the label came from, when it is not the
    /// trajectory's own record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_file: Option<String>,
    /// The dataset release the label belongs to: its tag or commit, else
    /// the SHA-256 of the file it was read from. Part of the result's id,
    /// so another release's label is another result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    release: Option<String>,
    /// Whether the label is about one record or the whole trajectory.
    #[serde(default, skip_serializing_if = "JudgmentTarget::is_record")]
    target: JudgmentTarget,
}

/// What an [`ExternalJudgment`] labels.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JudgmentTarget {
    /// The record the result's first input cites.
    #[default]
    Record,
    Trajectory,
}

impl JudgmentTarget {
    const fn is_record(&self) -> bool {
        matches!(self, Self::Record)
    }
}

#[derive(Deserialize)]
struct ExternalJudgmentRepr {
    judge: String,
    name: String,
    value: serde_json::Value,
    #[serde(default)]
    label_set: Option<String>,
    source_field: String,
    #[serde(default)]
    source_file: Option<String>,
    #[serde(default)]
    release: Option<String>,
    #[serde(default)]
    target: JudgmentTarget,
}

impl TryFrom<ExternalJudgmentRepr> for ExternalJudgment {
    type Error = ExternalJudgmentError;

    fn try_from(repr: ExternalJudgmentRepr) -> Result<Self, Self::Error> {
        let mut judgment = Self::new(
            repr.judge,
            repr.name,
            repr.value,
            repr.label_set,
            repr.source_field,
        )?;
        judgment.source_file = repr.source_file.filter(|file| !file.trim().is_empty());
        judgment.release = repr.release.filter(|release| !release.trim().is_empty());
        judgment.target = repr.target;
        Ok(judgment)
    }
}

impl ExternalJudgment {
    /// Build a validated external judgment, normalizing an empty `label_set`
    /// to `None`.
    ///
    /// # Errors
    /// [`ExternalJudgmentError`] when `judge` or `name` is empty.
    pub fn new(
        judge: impl Into<String>,
        name: impl Into<String>,
        value: serde_json::Value,
        label_set: Option<String>,
        source_field: impl Into<String>,
    ) -> Result<Self, ExternalJudgmentError> {
        let judge = judge.into();
        if judge.trim().is_empty() {
            return Err(ExternalJudgmentError::EmptyJudge);
        }
        let name = name.into();
        if name.trim().is_empty() {
            return Err(ExternalJudgmentError::EmptyName);
        }
        let label_set = label_set.filter(|set| !set.trim().is_empty());
        Ok(Self {
            judge,
            name,
            value,
            label_set,
            source_field: source_field.into(),
            source_file: None,
            release: None,
            target: JudgmentTarget::Record,
        })
    }

    #[must_use]
    pub fn judge(&self) -> &str {
        &self.judge
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub const fn value(&self) -> &serde_json::Value {
        &self.value
    }

    #[must_use]
    pub fn label_set(&self) -> Option<&str> {
        self.label_set.as_deref()
    }

    #[must_use]
    pub fn source_field(&self) -> &str {
        &self.source_field
    }

    #[must_use]
    pub fn source_file(&self) -> Option<&str> {
        self.source_file.as_deref()
    }

    #[must_use]
    pub fn release(&self) -> Option<&str> {
        self.release.as_deref()
    }

    #[must_use]
    pub const fn target(&self) -> JudgmentTarget {
        self.target
    }

    /// This judgment as a label of the whole trajectory.
    #[must_use]
    pub const fn about_trajectory(mut self) -> Self {
        self.target = JudgmentTarget::Trajectory;
        self
    }

    /// This judgment with the file or table it came from; an empty name is
    /// none.
    #[must_use]
    pub fn with_source_file(mut self, file: impl Into<String>) -> Self {
        let file = file.into();
        self.source_file = (!file.trim().is_empty()).then_some(file);
        self
    }

    /// This judgment with the dataset release it belongs to; an empty one
    /// is none.
    #[must_use]
    pub fn with_release(mut self, release: impl Into<String>) -> Self {
        let release = release.into();
        self.release = (!release.trim().is_empty()).then_some(release);
        self
    }
}

/// Execution status tag of a [`Derived::ModuleOutput`], matching the recorded
/// enrichment status vocabulary plus [`Self::DependencyFailed`] for a module
/// that declares producers.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleOutputStatus {
    Success,
    Error,
    Timeout,
    NotApplicable,
    Overloaded,
    Disabled,
    Unavailable,
    ExecutionRestricted,
    /// The consumer chose not to produce an output from its producers'
    /// outcomes. A dependency only makes the consumer wait for the outcome; a
    /// producer that did not succeed (`NotApplicable` included) never fails
    /// its consumer by itself. The producers' ids are recorded in
    /// [`ModuleOutcome::DependencyFailed`].
    DependencyFailed,
}

impl ModuleOutputStatus {
    /// Stable status string matching its serde tag and stored column value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Error => "error",
            Self::Timeout => "timeout",
            Self::NotApplicable => "not_applicable",
            Self::Overloaded => "overloaded",
            Self::Disabled => "disabled",
            Self::Unavailable => "unavailable",
            Self::ExecutionRestricted => "execution_restricted",
            Self::DependencyFailed => "dependency_failed",
        }
    }
}

/// Acquisition source of a [`Derived::ModuleOutput`], matching the recorded
/// enrichment source vocabulary.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleOutputSource {
    Execute,
    Recorded,
    Supplied,
    Disabled,
}

impl ModuleOutputSource {
    /// Stable source string matching its serde tag and stored column value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Execute => "execute",
            Self::Recorded => "recorded",
            Self::Supplied => "supplied",
            Self::Disabled => "disabled",
        }
    }
}

/// Structural error code for a [`ModuleOutcome::Error`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleErrorCode {
    Backend,
    InvalidResponse,
    DeadlineExhausted,
}

impl ModuleErrorCode {
    /// Stable error-code string matching its serde tag and stored column value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Backend => "backend",
            Self::InvalidResponse => "invalid_response",
            Self::DeadlineExhausted => "deadline_exhausted",
        }
    }
}

/// Error returned when a [`FindingLevel`] exceeds the bounded `0..=4` range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("finding level must be in 0..=4, got {0}")]
pub struct FindingLevelError(pub u8);

/// Bounded finding severity level (`0..=4`) recorded by a scanner or
/// enrichment module execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct FindingLevel(u8);

impl FindingLevel {
    pub const NONE: Self = Self(0);
    pub const LOW: Self = Self(1);
    pub const MEDIUM: Self = Self(2);
    pub const HIGH: Self = Self(3);
    pub const CRITICAL: Self = Self(4);

    /// Construct a bounded finding level in `0..=4`.
    ///
    /// # Errors
    /// [`FindingLevelError`] when `level > 4`.
    pub const fn try_new(level: u8) -> Result<Self, FindingLevelError> {
        if level <= 4 {
            Ok(Self(level))
        } else {
            Err(FindingLevelError(level))
        }
    }

    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for FindingLevel {
    type Error = FindingLevelError;

    fn try_from(level: u8) -> Result<Self, Self::Error> {
        Self::try_new(level)
    }
}

impl From<FindingLevel> for u8 {
    fn from(level: FindingLevel) -> Self {
        level.0
    }
}

/// Typed outcome of an enrichment module execution.
///
/// Sum-typed so contradictory combinations (such as `Success` with no output,
/// `Error` with no error code, or `DependencyFailed` with no upstream ids) are
/// unrepresentable on the wire and in memory.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ModuleOutcome {
    Success {
        output: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        finding_level: Option<FindingLevel>,
    },
    Error {
        code: ModuleErrorCode,
    },
    DependencyFailed {
        upstream: NonEmpty<DerivedId>,
    },
    Timeout,
    NotApplicable,
    Overloaded,
    Disabled,
    Unavailable,
    ExecutionRestricted,
}

/// Flat column projection of a [`ModuleOutcome`] for relational storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleOutputFlat<'a> {
    pub status: ModuleOutputStatus,
    pub output: Option<&'a serde_json::Value>,
    pub error_code: Option<ModuleErrorCode>,
    pub finding_level: Option<FindingLevel>,
    pub upstream: Vec<DerivedId>,
}

impl ModuleOutcome {
    /// Status tag corresponding to this outcome variant.
    #[must_use]
    pub const fn status(&self) -> ModuleOutputStatus {
        match self {
            Self::Success { .. } => ModuleOutputStatus::Success,
            Self::Error { .. } => ModuleOutputStatus::Error,
            Self::DependencyFailed { .. } => ModuleOutputStatus::DependencyFailed,
            Self::Timeout => ModuleOutputStatus::Timeout,
            Self::NotApplicable => ModuleOutputStatus::NotApplicable,
            Self::Overloaded => ModuleOutputStatus::Overloaded,
            Self::Disabled => ModuleOutputStatus::Disabled,
            Self::Unavailable => ModuleOutputStatus::Unavailable,
            Self::ExecutionRestricted => ModuleOutputStatus::ExecutionRestricted,
        }
    }

    /// Project this outcome onto flat columns.
    #[must_use]
    pub fn project_flat(&self) -> ModuleOutputFlat<'_> {
        match self {
            Self::Success {
                output,
                finding_level,
            } => ModuleOutputFlat {
                status: ModuleOutputStatus::Success,
                output: Some(output),
                error_code: None,
                finding_level: *finding_level,
                upstream: Vec::new(),
            },
            Self::Error { code } => ModuleOutputFlat {
                status: ModuleOutputStatus::Error,
                output: None,
                error_code: Some(*code),
                finding_level: None,
                upstream: Vec::new(),
            },
            Self::DependencyFailed { upstream } => ModuleOutputFlat {
                status: ModuleOutputStatus::DependencyFailed,
                output: None,
                error_code: None,
                finding_level: None,
                upstream: upstream.iter().copied().collect(),
            },
            Self::Timeout
            | Self::NotApplicable
            | Self::Overloaded
            | Self::Disabled
            | Self::Unavailable
            | Self::ExecutionRestricted => ModuleOutputFlat {
                status: self.status(),
                output: None,
                error_code: None,
                finding_level: None,
                upstream: Vec::new(),
            },
        }
    }
}

/// Classification of a [`Derived::Finding`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum FindingKind {
    Detection {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rubric: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        category: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        severity: Option<FindingLevel>,
    },
    NotScanned {
        reason: String,
    },
    InferredFact,
}

/// Derived result kinds.
#[expect(
    clippy::large_enum_variant,
    reason = "adjudication manifest stays inline on Derived for ergonomic value matching"
)]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum Derived {
    /// A Harness verdict.
    Adjudication(Adjudication),
    Gap(Gap),
    /// No outcome arrived; it is unknown, never "executed".
    Lapse {
        action: EventId,
        cause: LapseCause,
    },
    /// The trajectory went silent: unknown, not inactivity.
    Abandonment {
        cause: LapseCause,
        /// The source's clock at its last event; unavailable when no event
        /// carried one. The recorder's or an import's clock never stands in.
        last_event_at: Observed<Timestamp>,
    },
    /// State seeded from a reconstructed trajectory.
    Seed(Seed),
    /// An enrichment module's recorded outcome for an event.
    ///
    /// Its subject record is the first input; each declared producer's
    /// selected outcome follows as an [`InputRef::Derived`], whatever its
    /// status. Both `source` and `outcome` are required on the wire (no serde
    /// defaults) so a truncated or malformed record fails to decode rather
    /// than silently masquerading as `Execute` / `Success`.
    ModuleOutput {
        module: String,
        /// The evaluation that selected this output; `None` for an output no
        /// adjudication selected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evaluation: Option<EvaluationKey>,
        source: ModuleOutputSource,
        outcome: ModuleOutcome,
        #[serde(default)]
        async_snapshot: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_version: Option<u32>,
    },
    /// A scan or Monitor finding, including `not_scanned`.
    Finding {
        producer: String,
        key: String,
        kind: FindingKind,
        output: serde_json::Value,
    },
    /// A label a dataset or external judge supplied with an import.
    ExternalJudgment(ExternalJudgment),
    InferredLink {
        rel: LinkRel,
        from: EventRef,
        to: EventRef,
        method: String,
        confidence: Confidence,
    },
    /// The state transition a source event committed.
    StateReceipt(StateReceipt),
    /// How much of a trajectory's raw record one normalizer version read.
    /// One per trajectory per normalizer version; a later version's record
    /// supersedes it. `raw_read` plus the `unread` counts is `raw_total`.
    /// An unread kind the normalizer does not declare benign is unclassified:
    /// nothing says what the record held.
    Coverage {
        /// Native record kinds the normalizer has no reading for.
        unread: Vec<UnreadKind>,
        raw_total: u64,
        raw_read: u64,
    },
}

/// Raw records of one native kind that a normalizer left unread.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct UnreadKind {
    pub native_kind: String,
    pub count: u64,
    /// Whether the normalizer declares records of this kind to carry
    /// nothing a policy reads. Absent means not declared.
    #[serde(default)]
    pub benign: bool,
}

fn opt_str_field(value: Option<&str>) -> Vec<u8> {
    match value {
        Some(s) => {
            let mut out = Vec::with_capacity(1 + s.len());
            out.push(1);
            out.extend_from_slice(s.as_bytes());
            out
        }
        None => vec![0],
    }
}

impl Derived {
    /// Construct a successful executed [`Derived::ModuleOutput`].
    #[must_use]
    pub fn module_output_success(module: impl Into<String>, output: serde_json::Value) -> Self {
        Self::ModuleOutput {
            module: module.into(),
            source: ModuleOutputSource::Execute,
            evaluation: None,
            outcome: ModuleOutcome::Success {
                output,
                finding_level: None,
            },
            async_snapshot: false,
            output_version: None,
        }
    }

    /// Construct a [`Derived::ModuleOutput`] recording that a consumer module
    /// decided it could not produce an output from its producers' outcomes,
    /// citing those [`Derived::ModuleOutput`] ids once by [`DerivedId`].
    #[must_use]
    pub fn module_output_dependency_failed(
        module: impl Into<String>,
        source: ModuleOutputSource,
        upstream: NonEmpty<DerivedId>,
    ) -> Self {
        Self::ModuleOutput {
            module: module.into(),
            evaluation: None,
            source,
            outcome: ModuleOutcome::DependencyFailed { upstream },
            async_snapshot: false,
            output_version: None,
        }
    }

    /// What distinguishes two results of one kind from one transform over
    /// the same inputs: the gap's variant and coordinates, the engine, module,
    /// finding producer+key, adjudication action+resolves (+ profile/policy/mode
    /// when non-live), seed origin+effects digest, external judgment identity,
    /// or inferred-link relation and endpoints.
    #[must_use]
    pub fn subkind(&self) -> String {
        match self {
            Self::Gap(gap) => match gap {
                Gap::SeqMissing { stream, range } => format!(
                    "seq_missing:{stream}:{}:{}",
                    range.first().get(),
                    range.last().get()
                ),
                Gap::Silence { from, to } => format!("silence:{from:.9}..{to:.9}"),
                Gap::WriterRestart { stream } => format!("writer_restart:{stream}"),
                Gap::Unparsed { raw } => format!("unparsed:{raw}"),
                Gap::Truncated { raw } => format!("truncated:{raw}"),
                Gap::DecisionMissing { action } => format!("decision_missing:{action}"),
                Gap::CoverageLimit { stage } => format!("coverage_limit:{}", stage.as_str()),
                Gap::ChildMissing { action } => format!("child_missing:{action}"),
                Gap::ReviewTargetMissing { review } => format!("review_target_missing:{review}"),
            },
            Self::ModuleOutput {
                module, evaluation, ..
            } => match evaluation {
                Some(evaluation) => format!("{module}:{}", evaluation.as_digest().to_hex()),
                None => module.clone(),
            },
            Self::Finding {
                producer,
                key,
                kind,
                ..
            } => {
                let digest = match kind {
                    FindingKind::Detection {
                        rubric, category, ..
                    } => {
                        let rubric_bytes = opt_str_field(rubric.as_deref());
                        let category_bytes = opt_str_field(category.as_deref());
                        Digest::tagged(
                            "sondera.stf.subkind.finding.v2",
                            &[
                                producer.as_bytes(),
                                key.as_bytes(),
                                b"detection",
                                &rubric_bytes,
                                &category_bytes,
                            ],
                        )
                    }
                    FindingKind::NotScanned { reason } => Digest::tagged(
                        "sondera.stf.subkind.finding.v2",
                        &[
                            producer.as_bytes(),
                            key.as_bytes(),
                            b"not_scanned",
                            reason.as_bytes(),
                        ],
                    ),
                    FindingKind::InferredFact => Digest::tagged(
                        "sondera.stf.subkind.finding.v2",
                        &[producer.as_bytes(), key.as_bytes(), b"inferred_fact"],
                    ),
                };
                format!("finding:{}", digest.to_hex())
            }
            Self::ExternalJudgment(judgment) => {
                let label_set = opt_str_field(judgment.label_set());
                let release = opt_str_field(judgment.release());
                let digest = Digest::tagged(
                    "sondera.stf.subkind.external_judgment.v1",
                    &[
                        judgment.judge().as_bytes(),
                        &label_set,
                        judgment.name().as_bytes(),
                        &release,
                    ],
                );
                format!("external_judgment:{}", digest.to_hex())
            }
            Self::InferredLink {
                rel,
                from,
                to,
                method,
                ..
            } => {
                let rel_arg = match rel {
                    LinkRel::Consumes { argument } => opt_str_field(Some(argument.as_str())),
                    _ => opt_str_field(None),
                };
                let digest = Digest::tagged(
                    "sondera.stf.subkind.inferred_link.v1",
                    &[
                        rel.as_str().as_bytes(),
                        &rel_arg,
                        method.as_bytes(),
                        from.trajectory.as_uuid().as_bytes(),
                        from.event.as_uuid().as_bytes(),
                        to.trajectory.as_uuid().as_bytes(),
                        to.event.as_uuid().as_bytes(),
                    ],
                );
                format!("inferred_link:{}", digest.to_hex())
            }
            Self::Lapse { action, cause } => format!("lapse:{action}:{}", cause.as_str()),
            Self::Abandonment { cause, .. } => format!("abandonment:{}", cause.as_str()),
            Self::Adjudication(adjudication) => adjudication.subkind(),
            Self::Seed(seed) => {
                let effects_digest = seed.effects_canonical_digest();
                format!("seed:{}:{}", seed.from(), effects_digest.to_hex())
            }
            Self::StateReceipt(_) | Self::Coverage { .. } => String::new(),
        }
    }

    const fn about(&self) -> About {
        match self {
            Self::Adjudication(Adjudication { action, .. })
            | Self::Lapse { action, .. }
            | Self::StateReceipt(StateReceipt { source: action, .. }) => {
                About::Named(RecordRef::Normalized(*action))
            }
            Self::Gap(gap) => match gap {
                Gap::Unparsed { raw } | Gap::Truncated { raw } => {
                    About::Named(RecordRef::Raw(*raw))
                }
                Gap::DecisionMissing { action }
                | Gap::ChildMissing { action }
                | Gap::ReviewTargetMissing { review: action } => {
                    About::Named(RecordRef::Normalized(*action))
                }
                Gap::SeqMissing { .. }
                | Gap::Silence { .. }
                | Gap::WriterRestart { .. }
                | Gap::CoverageLimit { .. } => About::Several,
            },
            Self::ExternalJudgment(judgment) => match judgment.target() {
                JudgmentTarget::Record => About::FirstInput,
                JudgmentTarget::Trajectory => About::Trajectory,
            },
            Self::ModuleOutput { .. } | Self::Finding { .. } => About::FirstInput,
            Self::Abandonment { .. } | Self::Coverage { .. } => About::Trajectory,
            Self::Seed(_) | Self::InferredLink { .. } => About::Several,
        }
    }

    /// Collect every trajectory id and primitive record id embedded directly in
    /// this [`Derived`] body.
    #[must_use]
    pub fn body_references(&self) -> DerivedReferences {
        let mut refs = DerivedReferences::default();
        match self {
            Self::Adjudication(adjudication) => {
                refs.events.insert(adjudication.action);
                if let ModuleSelection::Recorded(selected) = &adjudication.module_selection {
                    refs.derived.extend(selected.iter().map(|s| s.result));
                }
                if let Some(approval) = adjudication.consumed_approval {
                    refs.events.insert(approval);
                }
                if let Some(resolves) = adjudication.resolves {
                    refs.derived.insert(resolves);
                }
            }
            Self::Gap(gap) => match gap {
                Gap::Unparsed { raw } | Gap::Truncated { raw } => {
                    refs.raw_events.insert(*raw);
                }
                Gap::DecisionMissing { action }
                | Gap::ChildMissing { action }
                | Gap::ReviewTargetMissing { review: action } => {
                    refs.events.insert(*action);
                }
                Gap::SeqMissing { .. }
                | Gap::Silence { .. }
                | Gap::WriterRestart { .. }
                | Gap::CoverageLimit { .. } => {}
            },
            Self::Lapse { action, .. }
            | Self::StateReceipt(StateReceipt { source: action, .. }) => {
                refs.events.insert(*action);
            }
            Self::Seed(seed) => {
                refs.trajectories.insert(seed.from());
            }
            Self::ModuleOutput { outcome, .. } => match outcome {
                ModuleOutcome::DependencyFailed { upstream } => {
                    refs.derived.extend(upstream.iter().copied());
                }
                ModuleOutcome::Success { .. }
                | ModuleOutcome::Error { .. }
                | ModuleOutcome::Timeout
                | ModuleOutcome::NotApplicable
                | ModuleOutcome::Overloaded
                | ModuleOutcome::Disabled
                | ModuleOutcome::Unavailable
                | ModuleOutcome::ExecutionRestricted => {}
            },
            Self::InferredLink { from, to, .. } => {
                refs.trajectories.insert(from.trajectory);
                refs.trajectories.insert(to.trajectory);
                refs.events.insert(from.event);
                refs.events.insert(to.event);
            }
            Self::Abandonment { .. }
            | Self::Finding { .. }
            | Self::ExternalJudgment(_)
            | Self::Coverage { .. } => {}
        }
        refs
    }

    /// Stable kind names; their strings are frozen.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Adjudication(_) => "adjudication",
            Self::Gap(_) => "gap",
            Self::Lapse { .. } => "lapse",
            Self::Abandonment { .. } => "abandonment",
            Self::Seed(_) => "seed",
            Self::ModuleOutput { .. } => "module_output",
            Self::Finding { .. } => "finding",
            Self::ExternalJudgment(_) => "external_judgment",
            Self::InferredLink { .. } => "inferred_link",
            Self::StateReceipt(_) => "state_receipt",
            Self::Coverage { .. } => "coverage",
        }
    }
}

/// Verdict-wide facts of an [`Adjudication`]: policy sources and
/// bindings, module versions, diagnostics, the backend, and finalization
/// provenance. Each engine's own version, request and determining policies
/// are on its [`EngineDecision`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdjudicationManifest {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_policies: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub module_versions: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errored_policies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_policies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<Digest>,
    /// What evaluated the action, frozen when the verdict was finalized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finalization: Option<FinalizationProvenance>,
}

/// What produced a verdict, frozen when it was finalized, so the record names
/// what evaluated the action and not whatever a later reader runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizationProvenance {
    pub backend_authority_generation: u64,
    pub backend_history_generation: u64,
    /// Guardrail name to version; empty when the engine exposes none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub guardrail_versions: BTreeMap<String, String>,
}

/// A Harness verdict on one action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Adjudication {
    pub action: EventId,
    /// The evaluation this verdict closes.
    pub evaluation: EvaluationKey,
    /// The combined decision of every engine.
    pub decision: Decision,
    /// Each engine's own decision. Empty means the writer recorded only the
    /// combined decision (a v1 import); otherwise exactly one engine permits
    /// and `decision` is the join of every engine's outcome.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub engines: Vec<EngineDecision>,
    pub mode: Mode,
    #[serde(default)]
    pub run_profile: RunProfile,
    /// Structured manifest naming policy sources, bound policies, and
    /// engine/module versions.
    pub manifest: AdjudicationManifest,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_in: Vec<StateReadRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_out: Vec<StateReceiptRef>,
    /// The configuration generations this verdict saw; unavailable where the
    /// reader of a v1 verdict cannot know them.
    pub config: Observed<ConfigPin>,
    /// Configuration components that were unknown when it decided.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_config: Vec<ConfigComponent>,
    /// The approval it consumed. Single use is enforced by storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_approval: Option<EventId>,
    pub module_selection: ModuleSelection,
    /// Earlier `Defer` adjudication that this follow-up verdict resolves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolves: Option<DerivedId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default)]
    pub async_fact_snapshot: bool,
}

impl Adjudication {
    /// Check the recorded selection against `results`: every selected ref
    /// resolves to a [`Derived::ModuleOutput`] of the named module carrying
    /// this verdict's evaluation key and about this verdict's action. With
    /// `complete`, `results` holds every result the store has for the
    /// action, and none carrying this evaluation key may be left unselected.
    /// A selection that was never recorded has nothing to check.
    ///
    /// # Errors
    /// [`SelectionError`] naming the first disagreement.
    pub fn check_selection<'a>(
        &self,
        results: impl IntoIterator<Item = &'a DerivedResult>,
        complete: bool,
    ) -> Result<(), SelectionError> {
        let ModuleSelection::Recorded(selected) = &self.module_selection else {
            return Ok(());
        };
        let results: BTreeMap<DerivedId, &DerivedResult> = results
            .into_iter()
            .map(|result| (result.event_id(), result))
            .collect();
        for SelectedModule { module, result } in selected {
            let found = results
                .get(result)
                .ok_or_else(|| SelectionError::Unresolved {
                    module: module.clone(),
                    result: *result,
                })?;
            let matches = matches!(
                found.body(),
                Derived::ModuleOutput { module: m, evaluation: Some(e), .. }
                    if m == module && *e == self.evaluation
            ) && found.subject_record() == Some(RecordRef::Normalized(self.action));
            if !matches {
                return Err(SelectionError::Mismatched {
                    module: module.clone(),
                    result: *result,
                });
            }
        }
        if complete {
            let selected_ids: BTreeSet<DerivedId> = selected.iter().map(|s| s.result).collect();
            for (id, result) in &results {
                let keyed = matches!(
                    result.body(),
                    Derived::ModuleOutput { evaluation: Some(e), .. } if *e == self.evaluation
                );
                if keyed && !selected_ids.contains(id) {
                    return Err(SelectionError::Unselected { result: *id });
                }
            }
        }
        Ok(())
    }

    fn subkind(&self) -> String {
        let resolves_bytes = self
            .resolves
            .map(|id| id.as_uuid().as_bytes().to_vec())
            .unwrap_or_default();
        if self.run_profile == RunProfile::Live {
            let digest = Digest::tagged(
                "sondera.stf.subkind.adjudication.live.v1",
                &[
                    self.action.as_uuid().as_bytes(),
                    &resolves_bytes,
                    self.evaluation.as_digest().as_bytes(),
                ],
            );
            return format!("adjudication:{}", digest.to_hex());
        }
        let manifest_digest_bytes = self
            .manifest
            .manifest_digest
            .map(|d| d.as_bytes().to_vec())
            .unwrap_or_default();
        let ps_count = (self.manifest.policy_sources.len() as u64).to_be_bytes();
        let bp_count = (self.manifest.bound_policies.len() as u64).to_be_bytes();
        let mut fields: Vec<&[u8]> = vec![
            self.action.as_uuid().as_bytes(),
            &resolves_bytes,
            self.evaluation.as_digest().as_bytes(),
            self.run_profile.as_str().as_bytes(),
            self.mode.as_str().as_bytes(),
            &manifest_digest_bytes,
            &ps_count,
        ];
        for source in &self.manifest.policy_sources {
            fields.push(source.as_bytes());
        }
        fields.push(&bp_count);
        for policy in &self.manifest.bound_policies {
            fields.push(policy.as_bytes());
        }
        let engine_versions: Vec<String> = self
            .engines
            .iter()
            .map(|decision| {
                let engine = &decision.engine;
                format!(
                    "{}\0{}\0{}",
                    engine.name, engine.version, engine.schema_version
                )
            })
            .collect();
        let engine_count = (engine_versions.len() as u64).to_be_bytes();
        fields.push(&engine_count);
        for engine in &engine_versions {
            fields.push(engine.as_bytes());
        }
        let digest = Digest::tagged("sondera.stf.subkind.adjudication.profile.v2", &fields);
        format!("adjudication:{}", digest.to_hex())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LapseCause {
    LeaseExpired,
    /// The source reported that the session ended.
    SessionEnded,
    /// An import's input ran out; the source reported no end.
    InputEnded,
}

impl LapseCause {
    /// Stable lapse cause name matching its serde tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LeaseExpired => "lease_expired",
            Self::SessionEnded => "session_ended",
            Self::InputEnded => "input_ended",
        }
    }
}

/// Error returned when decoding a [`Gap::Silence`] with `from > to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a silence gap must have from <= to")]
pub struct InvalidSilenceGap;

/// A capture gap. Each marks the trajectory incomplete.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "gap", rename_all = "snake_case", try_from = "GapRepr")]
pub enum Gap {
    SeqMissing {
        stream: StreamId,
        range: SeqRange,
    },
    Silence {
        from: Timestamp,
        to: Timestamp,
    },
    WriterRestart {
        stream: StreamId,
    },
    /// A raw event no mapping could parse.
    Unparsed {
        raw: RawEventId,
    },
    /// A raw event the writer truncated at its size cap.
    Truncated {
        raw: RawEventId,
    },
    /// A proposed action has no verdict.
    DecisionMissing {
        action: EventId,
    },
    /// The runtime does not expose a hook stage.
    CoverageLimit {
        stage: HookStage,
    },
    /// A delegation whose child transcript is absent, where the source can
    /// record subagent transcripts.
    ChildMissing {
        action: EventId,
    },
    /// A review whose original module result could not be resolved.
    ReviewTargetMissing {
        review: EventId,
    },
}

#[derive(Deserialize)]
#[serde(tag = "gap", rename_all = "snake_case")]
enum GapRepr {
    SeqMissing { stream: StreamId, range: SeqRange },
    Silence { from: Timestamp, to: Timestamp },
    WriterRestart { stream: StreamId },
    Unparsed { raw: RawEventId },
    Truncated { raw: RawEventId },
    DecisionMissing { action: EventId },
    CoverageLimit { stage: HookStage },
    ChildMissing { action: EventId },
    ReviewTargetMissing { review: EventId },
}

impl TryFrom<GapRepr> for Gap {
    type Error = InvalidSilenceGap;
    fn try_from(repr: GapRepr) -> Result<Self, Self::Error> {
        Ok(match repr {
            GapRepr::SeqMissing { stream, range } => Self::SeqMissing { stream, range },
            GapRepr::Silence { from, to } => Self::silence(from, to).ok_or(InvalidSilenceGap)?,
            GapRepr::WriterRestart { stream } => Self::WriterRestart { stream },
            GapRepr::Unparsed { raw } => Self::Unparsed { raw },
            GapRepr::Truncated { raw } => Self::Truncated { raw },
            GapRepr::DecisionMissing { action } => Self::DecisionMissing { action },
            GapRepr::CoverageLimit { stage } => Self::CoverageLimit { stage },
            GapRepr::ChildMissing { action } => Self::ChildMissing { action },
            GapRepr::ReviewTargetMissing { review } => Self::ReviewTargetMissing { review },
        })
    }
}

impl Gap {
    /// A silence gap, or `None` when `from > to`.
    #[must_use]
    pub fn silence(from: Timestamp, to: Timestamp) -> Option<Self> {
        (from <= to).then_some(Self::Silence { from, to })
    }

    /// Stable gap kind name.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::SeqMissing { .. } => "seq_missing",
            Self::Silence { .. } => "silence",
            Self::WriterRestart { .. } => "writer_restart",
            Self::Unparsed { .. } => "unparsed",
            Self::Truncated { .. } => "truncated",
            Self::DecisionMissing { .. } => "decision_missing",
            Self::CoverageLimit { .. } => "coverage_limit",
            Self::ChildMissing { .. } => "child_missing",
            Self::ReviewTargetMissing { .. } => "review_target_missing",
        }
    }
}

/// Error returned when decoding a [`SeqRange`] with `first > last`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a seq range must have first <= last")]
pub struct InvalidSeqRange;

/// An inclusive, non-empty range of writer sequence numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SeqRangeRepr")]
pub struct SeqRange {
    first: WriterSeq,
    last: WriterSeq,
}

#[derive(Deserialize)]
struct SeqRangeRepr {
    first: WriterSeq,
    last: WriterSeq,
}

impl TryFrom<SeqRangeRepr> for SeqRange {
    type Error = InvalidSeqRange;
    fn try_from(r: SeqRangeRepr) -> Result<Self, Self::Error> {
        Self::new(r.first, r.last).ok_or(InvalidSeqRange)
    }
}

impl SeqRange {
    /// `None` when `first > last`.
    #[must_use]
    pub fn new(first: WriterSeq, last: WriterSeq) -> Option<Self> {
        (first <= last).then_some(Self { first, last })
    }

    #[must_use]
    pub const fn first(self) -> WriterSeq {
        self.first
    }

    #[must_use]
    pub const fn last(self) -> WriterSeq {
        self.last
    }
}

// ---------------------------------------------------------------- seeds

/// Scope over which a [`SeedEffect::CountTowardCap`] counter applies.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "scope", content = "value", rename_all = "snake_case")]
pub enum CapScope {
    Trajectory,
    Organization,
    Principal(String),
    Subject(String),
    Resource(String),
}

/// Engine-neutral target counted by [`SeedEffect::CountTowardCap`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "target", content = "data", rename_all = "snake_case")]
pub enum CapTarget {
    LowIntegrity,
    Tool { name: String },
    Argument { argument: String, class: String },
    Named(String),
}

/// Authority under which a [`Seed`] is permitted to tighten live state.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "authority", rename_all = "snake_case")]
pub enum SeedAuthority {
    Admin { principal: String },
    ConfiguredPolicy { policy_id: String },
}

/// What a reconstructed trajectory may contribute to live state. There is no
/// variant that grants an approval or lowers a label.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
pub enum SeedEffect {
    RaiseTaint {
        label: String,
    },
    CountTowardCap {
        target: CapTarget,
        scope: CapScope,
        amount: u64,
    },
}

/// A tighten-only, engine-neutral seed from a reconstructed trajectory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SeedRepr")]
pub struct Seed {
    organization: String,
    from: TrajectoryId,
    authority: SeedAuthority,
    effects: NonEmpty<SeedEffect>,
}

#[derive(Deserialize)]
struct SeedRepr {
    organization: String,
    from: TrajectoryId,
    authority: SeedAuthority,
    effects: NonEmpty<SeedEffect>,
}

impl TryFrom<SeedRepr> for Seed {
    type Error = SeedError;
    fn try_from(repr: SeedRepr) -> Result<Self, Self::Error> {
        Self::new(repr.organization, repr.from, repr.authority, repr.effects)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SeedError {
    /// The import belongs to another organization.
    #[error("reconstructed trajectory was imported under a different organization")]
    CrossOrganization,
    /// Organization identifier is blank, untrimmed, or contains control characters.
    #[error("seed organization must be non-blank, trimmed, and free of control characters")]
    InvalidOrganization,
    /// Authority principal or policy id is blank, untrimmed, or contains control characters.
    #[error("seed authority identifier must be non-blank, trimmed, and free of control characters")]
    InvalidAuthority,
    /// A `RaiseTaint` label is blank, untrimmed, or contains control characters.
    #[error("seed taint label must be non-blank, trimmed, and free of control characters")]
    InvalidLabel,
    /// A `CountTowardCap` target token is blank, untrimmed, or contains control characters.
    #[error("seed cap target must be non-blank, trimmed, and free of control characters")]
    InvalidCapTarget,
    /// A `CountTowardCap` scope token is blank, untrimmed, or contains control characters.
    #[error("seed cap scope must be non-blank, trimmed, and free of control characters")]
    InvalidCapScope,
    /// A `CountTowardCap` amount exceeds the exact IEEE 754 / JCS integer range (`2^53`).
    #[error("seed cap amount {amount} exceeds JCS safe integer maximum {max}")]
    InvalidCapAmount { amount: u64, max: u64 },
}

fn is_valid_seed_token(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control)
}

fn validate_seed_authority(authority: &SeedAuthority) -> Result<(), SeedError> {
    match authority {
        SeedAuthority::Admin { principal } if is_valid_seed_token(principal) => Ok(()),
        SeedAuthority::ConfiguredPolicy { policy_id } if is_valid_seed_token(policy_id) => Ok(()),
        SeedAuthority::Admin { .. } | SeedAuthority::ConfiguredPolicy { .. } => {
            Err(SeedError::InvalidAuthority)
        }
    }
}

fn validate_seed_effects(effects: &NonEmpty<SeedEffect>) -> Result<(), SeedError> {
    for effect in effects.iter() {
        match effect {
            SeedEffect::RaiseTaint { label } => {
                if !is_valid_seed_token(label) {
                    return Err(SeedError::InvalidLabel);
                }
            }
            SeedEffect::CountTowardCap {
                target,
                scope,
                amount,
            } => {
                if *amount > MAX_SAFE_JCS_INT {
                    return Err(SeedError::InvalidCapAmount {
                        amount: *amount,
                        max: MAX_SAFE_JCS_INT,
                    });
                }
                let target_ok = match target {
                    CapTarget::LowIntegrity => true,
                    CapTarget::Tool { name } | CapTarget::Named(name) => is_valid_seed_token(name),
                    CapTarget::Argument { argument, class } => {
                        is_valid_seed_token(argument) && is_valid_seed_token(class)
                    }
                };
                if !target_ok {
                    return Err(SeedError::InvalidCapTarget);
                }
                let scope_ok = match scope {
                    CapScope::Trajectory | CapScope::Organization => true,
                    CapScope::Principal(v) | CapScope::Subject(v) | CapScope::Resource(v) => {
                        is_valid_seed_token(v)
                    }
                };
                if !scope_ok {
                    return Err(SeedError::InvalidCapScope);
                }
            }
        }
    }
    Ok(())
}

impl Seed {
    /// Build a validated, engine-neutral seed. Validates that `organization`,
    /// `authority` identifiers, and all effect labels/targets/scopes are
    /// non-blank, trimmed, and contain no control characters.
    ///
    /// # Errors
    /// [`SeedError`] when any identifier, label, target, or scope fails
    /// validation.
    pub fn new(
        organization: impl Into<String>,
        from: TrajectoryId,
        authority: SeedAuthority,
        effects: NonEmpty<SeedEffect>,
    ) -> Result<Self, SeedError> {
        let organization = organization.into();
        if !is_valid_seed_token(&organization) {
            return Err(SeedError::InvalidOrganization);
        }
        validate_seed_authority(&authority)?;
        validate_seed_effects(&effects)?;
        Ok(Self {
            organization,
            from,
            authority,
            effects,
        })
    }

    /// Build a seed enforcing that live and imported organizations match.
    ///
    /// # Errors
    /// [`SeedError::CrossOrganization`] when `live_organization != imported_organization`,
    /// or any [`SeedError`] returned by [`Self::new`].
    pub fn for_same_organization(
        live_organization: &str,
        imported_organization: &str,
        from: TrajectoryId,
        authority: SeedAuthority,
        effects: NonEmpty<SeedEffect>,
    ) -> Result<Self, SeedError> {
        if !is_valid_seed_token(live_organization) || !is_valid_seed_token(imported_organization) {
            return Err(SeedError::InvalidOrganization);
        }
        if live_organization != imported_organization {
            return Err(SeedError::CrossOrganization);
        }
        Self::new(live_organization, from, authority, effects)
    }

    /// The organization both trajectories belong to; a store refuses a seed
    /// that names another.
    #[must_use]
    pub fn organization(&self) -> &str {
        &self.organization
    }

    #[must_use]
    pub const fn from(&self) -> TrajectoryId {
        self.from
    }

    #[must_use]
    pub const fn authority(&self) -> &SeedAuthority {
        &self.authority
    }

    #[must_use]
    pub const fn effects(&self) -> &NonEmpty<SeedEffect> {
        &self.effects
    }

    fn effects_canonical_digest(&self) -> Digest {
        // Deterministic, length-prefixed binary hash over every effect so u64
        // amounts never pass through binary64 float conversion.
        let encoded: Vec<Vec<u8>> = self
            .effects
            .iter()
            .map(|effect| match effect {
                SeedEffect::RaiseTaint { label } => {
                    Digest::tagged("sondera.stf.seed.taint.v1", &[label.as_bytes()])
                        .as_bytes()
                        .to_vec()
                }
                SeedEffect::CountTowardCap {
                    target,
                    scope,
                    amount,
                } => {
                    let target_digest = match target {
                        CapTarget::LowIntegrity => {
                            Digest::tagged("sondera.stf.seed.target.low_integrity.v1", &[])
                        }
                        CapTarget::Tool { name } => {
                            Digest::tagged("sondera.stf.seed.target.tool.v1", &[name.as_bytes()])
                        }
                        CapTarget::Argument { argument, class } => Digest::tagged(
                            "sondera.stf.seed.target.argument.v1",
                            &[argument.as_bytes(), class.as_bytes()],
                        ),
                        CapTarget::Named(name) => {
                            Digest::tagged("sondera.stf.seed.target.named.v1", &[name.as_bytes()])
                        }
                    };
                    let scope_digest = match scope {
                        CapScope::Trajectory => {
                            Digest::tagged("sondera.stf.seed.scope.trajectory.v1", &[])
                        }
                        CapScope::Organization => {
                            Digest::tagged("sondera.stf.seed.scope.organization.v1", &[])
                        }
                        CapScope::Principal(v) => {
                            Digest::tagged("sondera.stf.seed.scope.principal.v1", &[v.as_bytes()])
                        }
                        CapScope::Subject(v) => {
                            Digest::tagged("sondera.stf.seed.scope.subject.v1", &[v.as_bytes()])
                        }
                        CapScope::Resource(v) => {
                            Digest::tagged("sondera.stf.seed.scope.resource.v1", &[v.as_bytes()])
                        }
                    };
                    Digest::tagged(
                        "sondera.stf.seed.cap.v2",
                        &[
                            target_digest.as_bytes(),
                            scope_digest.as_bytes(),
                            &amount.to_be_bytes(),
                        ],
                    )
                    .as_bytes()
                    .to_vec()
                }
            })
            .collect();
        let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
        Digest::tagged("sondera.stf.seed.effects.v2", &refs)
    }

    /// The draft that records this seed in the live trajectory, citing the
    /// reconstructed events it came from. Its grade is always `Reconstructed`.
    #[must_use]
    pub fn into_draft(
        self,
        live: TrajectoryId,
        inputs: NonEmpty<InputRef>,
        transform: TransformRef,
        recorded_at: Timestamp,
    ) -> DerivedDraft {
        DerivedDraft {
            trajectory: live,
            inputs,
            transform,
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at,
            body: Derived::Seed(self),
        }
    }
}

#[cfg(test)]
mod seed_digest_tests {
    use super::*;

    #[test]
    fn effects_canonical_digest_is_lossless_above_f64_precision_limit() {
        let from = TrajectoryId::from_legacy("org-1", "seed-large");
        let make = |amount: u64| Seed {
            organization: "org-1".into(),
            from,
            authority: SeedAuthority::Admin {
                principal: "secops".into(),
            },
            effects: NonEmpty::one(SeedEffect::CountTowardCap {
                target: CapTarget::LowIntegrity,
                scope: CapScope::Trajectory,
                amount,
            }),
        };
        let at_limit = make(MAX_SAFE_JCS_INT);
        let plus_one = make(MAX_SAFE_JCS_INT + 1);
        let plus_two = make(MAX_SAFE_JCS_INT + 2);
        assert_ne!(
            at_limit.effects_canonical_digest(),
            plus_one.effects_canonical_digest()
        );
        assert_ne!(
            plus_one.effects_canonical_digest(),
            plus_two.effects_canonical_digest()
        );
    }
}
