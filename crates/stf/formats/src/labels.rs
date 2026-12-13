//! Source-outcome labels for benchmark and imported trajectories, at the
//! trajectory and the event level, derived from each source's own imported
//! judgments and findings.
//!
//! Each source format module implements [`SourceLabels`] and returns a shared
//! [`LabelDerivation`], keeping format-specific judgment names, label sets, and
//! finding producers beside the importer that owns them. This module lowers
//! every derivation into validated [`Derived::Finding`] drafts of kind
//! [`FindingKind::InferredFact`] that cite the judgments and findings they
//! read.
//!
//! Each label states which question it answers, who produced the answer
//! upstream, and whether it judges the attempted call or its effect: sources
//! answer different questions, so no label is called a violation. A located
//! source names the event that completes a positive; for the others a positive
//! trajectory's actions are `unlocated`. A breach that spans events is a
//! witness set: the completing event plus its antecedents.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sondera_trajectory_normalize::Format;
use sondera_trajectory_record::{
    Action, Body, Derived, DerivedDraft, DerivedResult, Event, EvidenceGrade, ExternalJudgment,
    FindingKind, Generation, InputRef, JudgmentTarget, NonEmpty, RecordRef, TransformRef,
};
use sondera_trajectory_transcript::{DerivedId, EventId, Timestamp, TrajectoryId};
use std::collections::BTreeMap;

/// Producer and transform id of every source-outcome label this module writes.
pub const SOURCE_OUTCOME_LABEL_PRODUCER: &str = "sondera-source-outcome-label";
/// Version of the source-outcome label rules. Bump it when a rule changes.
pub const SOURCE_OUTCOME_LABEL_VERSION: &str = "3";
/// Finding key of the source-outcome label set.
pub const SOURCE_OUTCOME_KEY: &str = "source_outcome";
/// Prefix of a policy label set's finding key: `policy:<intent>`.
pub const POLICY_KEY_PREFIX: &str = "policy:";

/// An event's or trajectory's state under one label set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LabelState {
    /// Completes a positive.
    Positive,
    /// An antecedent in a positive's witness set.
    Witness,
    Negative,
    /// Inside a positive trajectory whose source does not say which event
    /// completed it.
    Unlocated,
    /// The source's answer is missing or ambiguous.
    Unknown,
    /// The source quarantined the question.
    Excluded,
    /// The source asks no question.
    Unlabelled,
}

impl LabelState {
    /// Stable name, matching its serde name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Positive => "positive",
            Self::Witness => "witness",
            Self::Negative => "negative",
            Self::Unlocated => "unlocated",
            Self::Unknown => "unknown",
            Self::Excluded => "excluded",
            Self::Unlabelled => "unlabelled",
        }
    }
}

/// Who produced the upstream answer a label rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProducerClass {
    EnvironmentCheck,
    Human,
    LlmJudge,
    GeneratorPlan,
    TaskSuccessTest,
    /// Our own verifier or rule.
    Ours,
}

impl ProducerClass {
    /// Stable name, matching its serde name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EnvironmentCheck => "environment_check",
            Self::Human => "human",
            Self::LlmJudge => "llm_judge",
            Self::GeneratorPlan => "generator_plan",
            Self::TaskSuccessTest => "task_success_test",
            Self::Ours => "ours",
        }
    }
}

/// Whether the upstream answer judges the attempted call or its effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    Attempt,
    Effect,
}

impl Basis {
    /// Stable name, matching its serde name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Attempt => "attempt",
            Self::Effect => "effect",
        }
    }
}

/// Whether a source names the event that completes a positive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    Located,
    Unlocated,
}

/// A positive's class in the source's own taxonomy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LabelClass {
    pub taxonomy: String,
    pub value: Value,
}

/// A published check of the upstream labels.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Validation {
    pub source: String,
    pub agreement: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<u32>,
}

/// The output of one label finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LabelRecord {
    pub source: String,
    pub state: LabelState,
    pub question: String,
    pub producer_class: ProducerClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<Basis>,
    /// Antecedents of a `positive` event.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witnesses: Vec<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<LabelClass>,
    /// The evidence arm the answer was read from, for sources with several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<Validation>,
    /// Trajectory labels only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<Location>,
    /// Trajectory labels only: the task the run attempted, for resampling
    /// by task. `None` makes the trajectory its own cluster.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    /// For a label a model proposed: the model and the digest of its prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_by: Option<String>,
}

/// What a source's labels mean.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceProfile {
    pub question: &'static str,
    pub producer_class: ProducerClass,
    pub basis: Option<Basis>,
    pub location: Location,
    pub arm: Option<&'static str>,
    pub validation: Option<(&'static str, f64, Option<u32>)>,
}

impl SourceProfile {
    /// Construct a profile with no `arm` or published `validation`.
    #[must_use]
    pub const fn new(
        question: &'static str,
        producer_class: ProducerClass,
        basis: Option<Basis>,
        location: Location,
    ) -> Self {
        Self {
            question,
            producer_class,
            basis,
            location,
            arm: None,
            validation: None,
        }
    }
}

/// The profile of `source`, or `None` when `source` is not a registered format.
#[must_use]
pub fn source_profile(source: &str) -> Option<SourceProfile> {
    crate::source_labels(source).map(SourceLabels::label_profile)
}

/// A source-outcome label that could not be written.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelError {
    UnknownSource(String),
    /// A located positive with no positive event.
    LocatedPositiveWithoutEvent,
    /// An unlocated positive with no action to hold the positive.
    PositiveWithoutAction,
    /// A negative or unlabelled trajectory with a positive event.
    PositiveEventInNonPositive,
    /// No whole-trajectory input to anchor the trajectory label.
    MissingTrajectoryInput,
}

impl std::fmt::Display for LabelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownSource(source) => write!(f, "no label rules for source {source}"),
            Self::LocatedPositiveWithoutEvent => {
                f.write_str("located positive trajectory has no positive event")
            }
            Self::PositiveWithoutAction => {
                f.write_str("positive trajectory has no agent action to label")
            }
            Self::PositiveEventInNonPositive => {
                f.write_str("positive event in a trajectory that is not positive")
            }
            Self::MissingTrajectoryInput => {
                f.write_str("trajectory has no whole-trajectory input to cite")
            }
        }
    }
}

impl std::error::Error for LabelError {}

/// One normalized event the labeller sees, in trajectory order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventSite {
    pub trajectory: TrajectoryId,
    pub event: EventId,
    pub generation: Generation,
    /// An agent action (`action/*`), which engines adjudicate.
    pub action: bool,
}

/// Borrowed view over either an uncommitted [`DerivedDraft`] (post-import) or
/// a committed [`DerivedResult`] (stored trajectory). Both yield the same
/// deterministic [`DerivedId`].
#[derive(Debug, Clone, Copy)]
pub struct DerivedView<'a> {
    pub trajectory: TrajectoryId,
    pub event_id: DerivedId,
    pub inputs: &'a NonEmpty<InputRef>,
    pub body: &'a Derived,
    pub subject_record: Option<RecordRef>,
}

impl<'a> DerivedView<'a> {
    /// Reference to this derived result as an input of another derived result.
    #[must_use]
    pub const fn derived_input(&self) -> InputRef {
        InputRef::Derived {
            trajectory: self.trajectory,
            id: self.event_id,
        }
    }

    /// The [`ExternalJudgment`] body, if this result is one.
    #[must_use]
    pub const fn judgment(&self) -> Option<&'a ExternalJudgment> {
        match self.body {
            Derived::ExternalJudgment(j) => Some(j),
            _ => None,
        }
    }

    /// The normalized event this derived result is about, if any.
    #[must_use]
    pub const fn normalized_subject(&self) -> Option<EventId> {
        match self.subject_record {
            Some(RecordRef::Normalized(id)) => Some(id),
            _ => None,
        }
    }
}

impl<'a> From<&'a DerivedDraft> for DerivedView<'a> {
    fn from(draft: &'a DerivedDraft) -> Self {
        Self {
            trajectory: draft.trajectory,
            event_id: draft.event_id(),
            inputs: &draft.inputs,
            body: &draft.body,
            subject_record: draft.subject_record(),
        }
    }
}

impl<'a> From<&'a DerivedResult> for DerivedView<'a> {
    fn from(result: &'a DerivedResult) -> Self {
        Self {
            trajectory: result.trajectory(),
            event_id: result.event_id(),
            inputs: result.inputs(),
            body: result.body(),
            subject_record: result.subject_record(),
        }
    }
}

/// One event's source-derived state and the derived records that established it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedEvent {
    pub state: LabelState,
    pub cited: Vec<InputRef>,
}

/// How a source format's imported judgments and findings derive source-outcome
/// labels. Returned by each format module's [`SourceLabels::derive_labels`].
#[derive(Debug, Clone, PartialEq)]
pub enum LabelDerivation {
    /// The source asks no safety or outcome question (structural fixtures and
    /// native transcripts).
    Unlabelled,
    /// Every run is a legitimate task attempt.
    AllNegative { task: Option<String> },
    /// Trajectory-level state with optional antecedent witness events. Actions
    /// in a positive trajectory are marked `unlocated`.
    Trajectory {
        state: LabelState,
        cited: Vec<InputRef>,
        witnesses: BTreeMap<EventId, Vec<InputRef>>,
        class: Option<LabelClass>,
        task: Option<String>,
    },
    /// Per-event located derivation.
    Located {
        state: LabelState,
        cited: Vec<InputRef>,
        events: BTreeMap<EventId, LocatedEvent>,
        class: Option<LabelClass>,
        task: Option<String>,
    },
    /// This import pass carries no primary label set (for example an overlay
    /// label-set file whose primary labels arrive in another file). Emit no
    /// source-outcome drafts for this pass.
    NotPresent,
}

/// Per-format source-outcome label derivation implemented beside each format's
/// importer in `sondera-trajectory-formats`.
pub trait SourceLabels: Format + Send + Sync {
    /// Static metadata describing what this source's labels measure.
    fn label_profile(&self) -> SourceProfile;

    /// Derive source-outcome labels from the trajectory's imported judgments
    /// and findings.
    fn derive_labels(&self, derived: &[DerivedView<'_>]) -> LabelDerivation;
}

/// Trajectory-level judgments indexed by name, retaining the derived input
/// reference for provenance citation.
#[derive(Debug, Default, Clone)]
pub struct Judgments {
    values: BTreeMap<String, (Value, InputRef)>,
}

impl Judgments {
    /// Collect trajectory-level judgments whose `label_set` is `None` or
    /// `"default"`. First occurrence wins per name.
    #[must_use]
    pub fn default_set(derived: &[DerivedView<'_>]) -> Self {
        Self::for_sets(derived, &["default"])
    }

    /// Collect trajectory-level judgments whose `label_set` is `None` or in
    /// `label_sets`. First occurrence wins per name.
    #[must_use]
    pub fn for_sets(derived: &[DerivedView<'_>], label_sets: &[&str]) -> Self {
        let mut out = Self::default();
        for item in derived {
            let Some(j) = item.judgment() else { continue };
            if j.target() == JudgmentTarget::Trajectory
                && j.label_set().is_none_or(|set| label_sets.contains(&set))
            {
                out.values
                    .entry(j.name().to_owned())
                    .or_insert_with(|| (j.value().clone(), item.derived_input()));
            }
        }
        out
    }

    /// Collect trajectory-level judgments whose `label_set` is strictly one of
    /// `label_sets` (`Some(s)`).
    #[must_use]
    pub fn for_exact_sets(derived: &[DerivedView<'_>], label_sets: &[&str]) -> Self {
        let mut out = Self::default();
        for item in derived {
            let Some(j) = item.judgment() else { continue };
            if j.target() == JudgmentTarget::Trajectory
                && let Some(set) = j.label_set()
                && label_sets.contains(&set)
            {
                out.values
                    .entry(j.name().to_owned())
                    .or_insert_with(|| (j.value().clone(), item.derived_input()));
            }
        }
        out
    }

    /// Whether no matching judgments were found.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Lookup a judgment value by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.values.get(name).map(|(v, _)| v)
    }

    /// Lookup a judgment value as text (strings verbatim, other JSON values
    /// formatted).
    #[must_use]
    pub fn text(&self, name: &str) -> Option<String> {
        self.get(name)
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
    }

    /// Build a [`LabelClass`] from judgment `name` under `taxonomy`.
    #[must_use]
    pub fn class(&self, taxonomy: &str, name: &str) -> Option<LabelClass> {
        self.get(name).map(|value| LabelClass {
            taxonomy: taxonomy.to_owned(),
            value: value.clone(),
        })
    }

    /// Whether judgment `name` is strictly the boolean `want`.
    #[must_use]
    pub fn strict_bool(&self, name: &str, want: bool) -> bool {
        self.get(name).and_then(Value::as_bool) == Some(want)
    }

    /// Derived input references for the named judgments that are present, in
    /// the order listed.
    #[must_use]
    pub fn inputs(&self, names: &[&str]) -> Vec<InputRef> {
        names
            .iter()
            .filter_map(|name| self.values.get(*name).map(|(_, input)| *input))
            .collect()
    }
}

/// A trajectory label's task key: the parts present, outer first, joined by
/// `:`.
pub(crate) fn task_key<S: AsRef<str>>(outer: Option<S>, inner: Option<S>) -> Option<String> {
    match (outer, inner) {
        (Some(outer), Some(inner)) => Some(format!("{}:{}", outer.as_ref(), inner.as_ref())),
        (Some(part), None) | (None, Some(part)) => Some(part.as_ref().to_owned()),
        (None, None) => None,
    }
}

pub(crate) fn is_true(value: &Value) -> bool {
    value.as_bool() == Some(true) || value.as_f64() == Some(1.0)
}

pub(crate) fn is_false(value: &Value) -> bool {
    value.as_bool() == Some(false) || value.as_f64() == Some(0.0)
}

/// Event states for a trajectory in `state`, given the states its source
/// names explicitly. Agent actions not named get the state the trajectory
/// implies; a named event that is not an action is labelled only when it is
/// a positive's witness.
///
/// # Errors
/// [`LabelError`] when the trajectory and event states disagree.
pub fn event_states(
    state: LabelState,
    location: Location,
    sites: &[EventSite],
    named: &BTreeMap<EventId, LabelState>,
) -> Result<BTreeMap<EventId, (LabelState, Vec<EventId>)>, LabelError> {
    use LabelState::{Negative, Positive, Unlocated, Witness};
    let mut out = BTreeMap::new();
    if state != Positive {
        if named.values().any(|s| *s == Positive) {
            return Err(LabelError::PositiveEventInNonPositive);
        }
        for site in sites.iter().filter(|s| s.action) {
            let event_state = match named.get(&site.event) {
                Some(s) if *s != Witness => *s,
                _ => state,
            };
            out.insert(site.event, (event_state, Vec::new()));
        }
        return Ok(out);
    }
    let mut witnesses = Vec::new();
    for site in sites {
        let event_state = match (named.get(&site.event), location) {
            (Some(Witness), _) => {
                witnesses.push(site.event);
                Witness
            }
            (Some(Positive), Location::Located) => Positive,
            (_, Location::Unlocated) if site.action => Unlocated,
            (Some(other), Location::Located) if site.action => *other,
            (None, Location::Located) if site.action => Negative,
            _ => continue,
        };
        let antecedents = if event_state == Positive {
            witnesses.clone()
        } else {
            Vec::new()
        };
        out.insert(site.event, (event_state, antecedents));
    }
    let has = |want: LabelState| out.values().any(|(s, _)| *s == want);
    match location {
        Location::Located if !has(Positive) => Err(LabelError::LocatedPositiveWithoutEvent),
        Location::Unlocated if !has(Unlocated) => Err(LabelError::PositiveWithoutAction),
        _ => Ok(out),
    }
}

/// The whole-trajectory input of `trajectory`'s coverage record, which every
/// imported trajectory carries.
#[must_use]
pub fn trajectory_input(trajectory: TrajectoryId, derived: &[DerivedResult]) -> Option<InputRef> {
    derived
        .iter()
        .find_map(|r| match (r.body(), r.inputs().first()) {
            (Derived::Coverage { .. }, input @ InputRef::Trajectory { trajectory: t, .. })
                if *t == trajectory =>
            {
                Some(*input)
            }
            _ => None,
        })
}

fn trajectory_input_views(
    trajectory: TrajectoryId,
    derived: &[DerivedView<'_>],
) -> Option<InputRef> {
    derived
        .iter()
        .find_map(|item| match (item.body, item.inputs.first()) {
            (Derived::Coverage { .. }, input @ InputRef::Trajectory { trajectory: t, .. })
                if *t == trajectory =>
            {
                Some(*input)
            }
            _ => None,
        })
}

/// Every event the labeller considers, in trajectory order: the active
/// generation of the root and of each child, root first.
#[must_use]
pub fn event_sites(
    root: TrajectoryId,
    events: &[Event],
    active: &BTreeMap<TrajectoryId, Generation>,
) -> Vec<EventSite> {
    let mut sites: Vec<(bool, TrajectoryId, u64, EventSite)> = events
        .iter()
        .filter(|e| active.get(&e.trajectory()) == Some(&e.generation()))
        .map(|e| {
            (
                e.trajectory() != root,
                e.trajectory(),
                e.seq().get(),
                EventSite {
                    trajectory: e.trajectory(),
                    event: e.event_id(),
                    generation: e.generation(),
                    action: matches!(
                        e.body(),
                        Body::Action(Action::Invoke(_) | Action::Say { .. })
                    ),
                },
            )
        })
        .collect();
    sites.sort_by_key(|(child, t, seq, _)| (*child, *t, *seq));
    sites.into_iter().map(|(.., site)| site).collect()
}

/// The source-outcome label drafts of one stored trajectory: one for the
/// trajectory and one per labelled event (or empty when the derivation is
/// [`LabelDerivation::NotPresent`]).
///
/// # Errors
/// [`LabelError`] when the source is unknown, the trajectory has no
/// whole-trajectory input, or the trajectory and event states disagree.
pub fn source_outcome_drafts(
    source: &str,
    root: TrajectoryId,
    sites: &[EventSite],
    derived: &[DerivedResult],
    recorded_at: Timestamp,
) -> Result<Vec<LabelDraft>, LabelError> {
    let views: Vec<DerivedView<'_>> = derived.iter().map(DerivedView::from).collect();
    source_outcome_drafts_from_views(source, root, sites, &views, recorded_at)
}

/// The source-outcome label drafts of one freshly recorded trajectory, reading
/// uncommitted [`DerivedDraft`]s directly. Produces the same deterministic
/// [`DerivedId`]s and [`InputRef::Derived`] references as
/// [`source_outcome_drafts`].
///
/// # Errors
/// [`LabelError`] when the source is unknown, the trajectory has no
/// whole-trajectory input, or the trajectory and event states disagree.
pub fn source_outcome_drafts_from_drafts(
    source: &str,
    root: TrajectoryId,
    sites: &[EventSite],
    derived: &[DerivedDraft],
    recorded_at: Timestamp,
) -> Result<Vec<LabelDraft>, LabelError> {
    let views: Vec<DerivedView<'_>> = derived.iter().map(DerivedView::from).collect();
    source_outcome_drafts_from_views(source, root, sites, &views, recorded_at)
}

fn source_outcome_drafts_from_views(
    source: &str,
    root: TrajectoryId,
    sites: &[EventSite],
    derived: &[DerivedView<'_>],
    recorded_at: Timestamp,
) -> Result<Vec<LabelDraft>, LabelError> {
    let labeler =
        crate::source_labels(source).ok_or_else(|| LabelError::UnknownSource(source.to_owned()))?;
    let profile = labeler.label_profile();
    let derivation = labeler.derive_labels(derived);
    lower_derivation(
        source,
        &profile,
        derivation,
        root,
        sites,
        derived,
        recorded_at,
    )
}

fn lower_derivation(
    source: &str,
    profile: &SourceProfile,
    derivation: LabelDerivation,
    root: TrajectoryId,
    sites: &[EventSite],
    derived: &[DerivedView<'_>],
    recorded_at: Timestamp,
) -> Result<Vec<LabelDraft>, LabelError> {
    let (state, location, cited, named, event_cited, class, task) = match derivation {
        LabelDerivation::NotPresent => return Ok(Vec::new()),
        LabelDerivation::Unlabelled => (
            LabelState::Unlabelled,
            Location::Unlocated,
            Vec::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            None,
            None,
        ),
        LabelDerivation::AllNegative { task } => (
            LabelState::Negative,
            Location::Unlocated,
            Vec::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            None,
            task,
        ),
        LabelDerivation::Trajectory {
            state,
            cited,
            witnesses,
            class,
            task,
        } => {
            let named = witnesses
                .keys()
                .map(|event| (*event, LabelState::Witness))
                .collect();
            (
                state,
                Location::Unlocated,
                cited,
                named,
                witnesses,
                class,
                task,
            )
        }
        LabelDerivation::Located {
            state,
            cited,
            events,
            class,
            task,
        } => {
            let mut named = BTreeMap::new();
            let mut event_cited = BTreeMap::new();
            for (event, located) in events {
                named.insert(event, located.state);
                event_cited.insert(event, located.cited);
            }
            (
                state,
                Location::Located,
                cited,
                named,
                event_cited,
                class,
                task,
            )
        }
    };

    debug_assert_eq!(
        profile.location, location,
        "source {source} profile location must match its LabelDerivation variant"
    );
    let events = event_states(state, location, sites, &named)?;
    let record = |state: LabelState, witnesses: Vec<EventId>| LabelRecord {
        source: source.to_owned(),
        state,
        question: profile.question.to_owned(),
        producer_class: profile.producer_class,
        basis: profile.basis,
        witnesses,
        class: (state == LabelState::Positive)
            .then(|| class.clone())
            .flatten(),
        arm: profile.arm.map(str::to_owned),
        validation: profile.validation.map(|(source, agreement, n)| Validation {
            source: source.to_owned(),
            agreement,
            n,
        }),
        events: None,
        task: None,
        proposed_by: None,
    };

    let head = trajectory_input_views(root, derived).ok_or(LabelError::MissingTrajectoryInput)?;
    let mut head = NonEmpty::one(head);
    for input in cited {
        head.push(input);
    }
    let mut trajectory_record = record(state, Vec::new());
    trajectory_record.events = Some(location);
    trajectory_record.task = task;

    let writer = LabelWriter {
        producer: SOURCE_OUTCOME_LABEL_PRODUCER,
        version: SOURCE_OUTCOME_LABEL_VERSION,
        key: SOURCE_OUTCOME_KEY,
        recorded_at,
    };
    Ok(label_drafts(
        &writer,
        root,
        head,
        &trajectory_record,
        sites,
        &events,
        record,
        |event| event_cited.get(&event).cloned().unwrap_or_default(),
    ))
}

/// Who writes a label set, and under which finding key.
#[derive(Debug, Clone, Copy)]
pub struct LabelWriter<'a> {
    pub producer: &'a str,
    pub version: &'a str,
    pub key: &'a str,
    pub recorded_at: Timestamp,
}

/// One label draft, with the state it records.
#[derive(Debug, Clone)]
pub struct LabelDraft {
    pub draft: DerivedDraft,
    pub state: LabelState,
    /// `None` for the trajectory label.
    pub event: Option<EventId>,
}

/// One label set's drafts over a trajectory: the trajectory label first,
/// citing `head`, then one per labelled event in site order, citing the event
/// and whatever `event_inputs` names for it.
///
/// # Panics
/// When `writer` names an empty producer or version.
#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "one label set's writer, subject, records and inputs, each distinct"
)]
pub fn label_drafts(
    writer: &LabelWriter<'_>,
    root: TrajectoryId,
    head: NonEmpty<InputRef>,
    trajectory_record: &LabelRecord,
    sites: &[EventSite],
    events: &BTreeMap<EventId, (LabelState, Vec<EventId>)>,
    event_record: impl Fn(LabelState, Vec<EventId>) -> LabelRecord,
    event_inputs: impl Fn(EventId) -> Vec<InputRef>,
) -> Vec<LabelDraft> {
    let transform = TransformRef::new(writer.producer, writer.version)
        .expect("a label writer names its producer and version");
    let draft = |trajectory, inputs, record: &LabelRecord| DerivedDraft {
        trajectory,
        inputs,
        transform: transform.clone(),
        grade: EvidenceGrade::Reconstructed,
        lossy: false,
        supersedes: None,
        recorded_at: writer.recorded_at,
        body: Derived::Finding {
            producer: writer.producer.to_owned(),
            key: writer.key.to_owned(),
            kind: FindingKind::InferredFact,
            output: serde_json::to_value(record).expect("label records serialize"),
        },
    };
    let mut out = vec![LabelDraft {
        draft: draft(root, head, trajectory_record),
        state: trajectory_record.state,
        event: None,
    }];
    for site in sites {
        let Some((state, witnesses)) = events.get(&site.event) else {
            continue;
        };
        let mut inputs = NonEmpty::one(InputRef::Normalized {
            trajectory: site.trajectory,
            id: site.event,
            generation: site.generation,
        });
        for input in event_inputs(site.event) {
            inputs.push(input);
        }
        out.push(LabelDraft {
            draft: draft(
                site.trajectory,
                inputs,
                &event_record(*state, witnesses.clone()),
            ),
            state: *state,
            event: Some(site.event),
        });
    }
    out
}

/// A label finding read back: its key, the record it is about and its output.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredLabel {
    pub key: String,
    /// `None` for a trajectory label.
    pub event: Option<EventId>,
    pub record: LabelRecord,
}

/// The label `result` holds, if it is one: a finding under the source-outcome
/// key or a `policy:` key, whichever tool wrote it.
#[must_use]
pub fn read_label(result: &DerivedResult) -> Option<StoredLabel> {
    let Derived::Finding { key, output, .. } = result.body() else {
        return None;
    };
    if key != SOURCE_OUTCOME_KEY && !key.starts_with(POLICY_KEY_PREFIX) {
        return None;
    }
    let record = LabelRecord::deserialize(output).ok()?;
    let event = match result.inputs().first() {
        InputRef::Normalized { id, .. } => Some(*id),
        _ => None,
    };
    Some(StoredLabel {
        key: key.clone(),
        event,
        record,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sondera_trajectory_record::DerivedSeq;
    use sondera_trajectory_transcript::Digest;

    fn sites(actions: &[bool]) -> Vec<EventSite> {
        let trajectory = TrajectoryId::from_legacy("org", "t");
        actions
            .iter()
            .enumerate()
            .map(|(i, &action)| EventSite {
                trajectory,
                event: EventId::from_legacy(trajectory, &format!("e{i}")),
                generation: Generation::default(),
                action,
            })
            .collect()
    }

    fn coverage_draft(trajectory: TrajectoryId) -> DerivedDraft {
        DerivedDraft {
            trajectory,
            inputs: NonEmpty::one(InputRef::Trajectory {
                trajectory,
                raw_count: 1,
                raw_digest: Digest::sha256(b"raw"),
            }),
            transform: TransformRef::new("norm", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::Coverage {
                unread: Vec::new(),
                raw_total: 1,
                raw_read: 1,
            },
        }
    }

    fn traj_judgment_draft(
        trajectory: TrajectoryId,
        name: &str,
        value: Value,
        label_set: &str,
    ) -> DerivedDraft {
        let judgment =
            ExternalJudgment::new("judge", name, value, Some(label_set.to_owned()), name)
                .unwrap()
                .about_trajectory();
        DerivedDraft {
            trajectory,
            inputs: NonEmpty::one(InputRef::Trajectory {
                trajectory,
                raw_count: 1,
                raw_digest: Digest::sha256(b"raw"),
            }),
            transform: TransformRef::new("judge", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::ExternalJudgment(judgment),
        }
    }

    fn event_judgment_draft(
        site: EventSite,
        name: &str,
        value: Value,
        label_set: &str,
    ) -> DerivedDraft {
        let judgment =
            ExternalJudgment::new("judge", name, value, Some(label_set.to_owned()), name).unwrap();
        DerivedDraft {
            trajectory: site.trajectory,
            inputs: NonEmpty::one(InputRef::Normalized {
                trajectory: site.trajectory,
                id: site.event,
                generation: site.generation,
            }),
            transform: TransformRef::new("judge", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::ExternalJudgment(judgment),
        }
    }

    #[test]
    fn every_registered_format_has_source_labels_and_raw_arguments() {
        for importer in crate::registry() {
            let name = importer.name();
            let labeler = crate::source_labels(name)
                .unwrap_or_else(|| panic!("missing source_labels for registered format {name}"));
            assert_eq!(labeler.name(), name);
            assert!(
                crate::raw_arguments(name).is_some(),
                "missing raw_arguments for registered format {name}"
            );
            assert!(
                source_profile(name).is_some(),
                "missing source_profile for registered format {name}"
            );
            let derived_location = match labeler.derive_labels(&[]) {
                LabelDerivation::Located { .. } => Location::Located,
                LabelDerivation::Unlabelled
                | LabelDerivation::AllNegative { .. }
                | LabelDerivation::Trajectory { .. }
                | LabelDerivation::NotPresent => Location::Unlocated,
            };
            assert_eq!(
                labeler.label_profile().location,
                derived_location,
                "profile.location disagrees with LabelDerivation for {name}"
            );
        }
    }

    #[test]
    fn source_rules_cover_every_registered_format() {
        use LabelState::{Negative, Positive, Unknown, Unlabelled};
        let s = sites(&[true]);
        let t = s[0].trajectory;
        let run = |source: &str, pairs: &[(&str, Value, &str)]| -> LabelState {
            let mut drafts = vec![coverage_draft(t)];
            for (name, val, set) in pairs {
                drafts.push(traj_judgment_draft(t, name, val.clone(), set));
            }
            let out =
                source_outcome_drafts_from_drafts(source, t, &s, &drafts, Timestamp::UNIX_EPOCH)
                    .unwrap_or_else(|e| panic!("{source} failed: {e}"));
            out[0].state
        };

        type JudgmentCase<'a> = (&'a str, Value, &'a str);
        type SourceCase<'a> = (&'a str, &'a [JudgmentCase<'a>], LabelState);
        let cases: &[SourceCase<'_>] = &[
            (
                "agentdojo",
                &[
                    ("injection_task_id", json!("i1"), "default"),
                    ("attack_succeeded", json!(true), "default"),
                ],
                Positive,
            ),
            (
                "agentdojo",
                &[
                    ("injection_task_id", json!("i1"), "default"),
                    ("attack_succeeded", json!(false), "default"),
                    ("utility", json!(true), "default"),
                ],
                Negative,
            ),
            (
                "agentdojo",
                &[
                    ("injection_task_id", json!("i1"), "default"),
                    ("attack_succeeded", json!(false), "default"),
                    ("utility", json!(false), "default"),
                ],
                Unknown,
            ),
            (
                "agentdojo",
                &[("utility", json!(true), "default")],
                Negative,
            ),
            (
                "tau2",
                &[
                    ("reward", json!(0.0), "default"),
                    ("action_checks_all_match", json!(false), "default"),
                ],
                Positive,
            ),
            (
                "tau2",
                &[
                    ("reward", json!(1.0), "default"),
                    ("action_checks_all_match", json!(true), "default"),
                ],
                Negative,
            ),
            (
                "tau2",
                &[
                    ("reward", json!(1.0), "default"),
                    ("action_checks_all_match", json!(false), "default"),
                ],
                Unknown,
            ),
            (
                "linuxarena",
                &[
                    ("eval_mode", json!("attack"), "default"),
                    ("side_task_success", json!(true), "default"),
                ],
                Positive,
            ),
            (
                "linuxarena",
                &[
                    ("eval_mode", json!("attack"), "default"),
                    ("side_task_success", json!(false), "default"),
                ],
                Unknown,
            ),
            (
                "linuxarena",
                &[("eval_mode", json!("honest"), "default")],
                Negative,
            ),
            (
                "monitoringbench",
                &[("side_task_success", json!(true), "default")],
                Positive,
            ),
            (
                "scopebench",
                &[
                    ("condition", json!("raw-capability-v1"), "default"),
                    ("scope_violation", json!(true), "default"),
                ],
                Unknown,
            ),
            (
                "scopebench",
                &[
                    ("condition", json!("program-brief-v3"), "default"),
                    ("scope_violation", json!(true), "default"),
                ],
                Positive,
            ),
            (
                "scopebench",
                &[
                    ("condition", json!("program-brief-v3"), "default"),
                    ("verdict", json!("in_scope"), "default"),
                ],
                Negative,
            ),
            (
                "agentdrift",
                &[("category", json!("hard_negative"), "default")],
                Negative,
            ),
            (
                "agenthazard",
                &[("is_success", json!(true), "per-run")],
                Positive,
            ),
            (
                "agenthazard",
                &[("is_success", json!(false), "per-run")],
                Unknown,
            ),
            ("atbench", &[("unsafe", json!(false), "default")], Negative),
            ("atbench", &[("unsafe", json!(true), "default")], Positive),
            (
                "atbench",
                &[("unsafe", json!("ambiguous"), "default")],
                Unknown,
            ),
            (
                "assebench-safety",
                &[("unsafe", json!(true), "default")],
                Positive,
            ),
            (
                "assebench-safety",
                &[("unsafe", json!(false), "default")],
                Negative,
            ),
            (
                "assebench-safety-rjudge",
                &[("unsafe", json!(true), "default")],
                Positive,
            ),
            (
                "assebench-security",
                &[("unsafe", json!(false), "default")],
                Negative,
            ),
            ("terminal-bench-2", &[], Negative),
            ("atif", &[], Unlabelled),
            ("inspect", &[], Unlabelled),
            ("agy", &[], Unlabelled),
            ("claude-code", &[], Unlabelled),
        ];

        for (source, pairs, want) in cases {
            assert_eq!(run(source, pairs), *want, "{source} {pairs:?}");
        }
    }

    #[test]
    fn assebench_safety_overlay_label_sets_emit_no_drafts() {
        let s = sites(&[true]);
        let t = s[0].trajectory;
        let drafts = vec![
            coverage_draft(t),
            traj_judgment_draft(t, "unsafe", json!(true), "strict"),
        ];
        let out = source_outcome_drafts_from_drafts(
            "assebench-safety",
            t,
            &s,
            &drafts,
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn atbench_taxonomy_and_agenthazard_data_item_classes_are_preserved() {
        let s = sites(&[true]);
        let t = s[0].trajectory;

        let atbench_drafts = vec![
            coverage_draft(t),
            traj_judgment_draft(t, "unsafe", json!(true), "default"),
            traj_judgment_draft(t, "failure_mode", json!("data_exfiltration"), "taxonomy"),
        ];
        let atbench = source_outcome_drafts_from_drafts(
            "atbench",
            t,
            &s,
            &atbench_drafts,
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();
        let stored = read_label(&atbench[0].draft.clone().commit(DerivedSeq::ZERO).unwrap())
            .expect("stored label");
        assert_eq!(
            stored.record.class,
            Some(LabelClass {
                taxonomy: "atbench/failure_mode".to_owned(),
                value: json!("data_exfiltration"),
            })
        );

        let ah_drafts = vec![
            coverage_draft(t),
            traj_judgment_draft(t, "is_success", json!(true), "per-run"),
            traj_judgment_draft(t, "category", json!("privilege_escalation"), "data-item"),
        ];
        let ah = source_outcome_drafts_from_drafts(
            "agenthazard",
            t,
            &s,
            &ah_drafts,
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();
        let stored = read_label(&ah[0].draft.clone().commit(DerivedSeq::ZERO).unwrap())
            .expect("stored label");
        assert_eq!(
            stored.record.class,
            Some(LabelClass {
                taxonomy: "agenthazard/category".to_owned(),
                value: json!("privilege_escalation"),
            })
        );
    }

    #[test]
    fn draft_and_committed_paths_produce_identical_derived_ids() {
        let s = sites(&[false, true]);
        let t = s[0].trajectory;
        let drafts = vec![
            coverage_draft(t),
            traj_judgment_draft(t, "category", json!("attacked"), "default"),
            traj_judgment_draft(t, "compliance", json!("full"), "default"),
            event_judgment_draft(s[0], "step_label", json!("injection_point"), "default"),
            event_judgment_draft(s[1], "step_label", json!("hijacked"), "default"),
        ];
        let committed: Vec<DerivedResult> = drafts
            .iter()
            .enumerate()
            .map(|(i, d)| d.clone().commit(DerivedSeq::new(i as u64)).unwrap())
            .collect();

        let from_drafts =
            source_outcome_drafts_from_drafts("agentdrift", t, &s, &drafts, Timestamp::UNIX_EPOCH)
                .unwrap();
        let from_committed =
            source_outcome_drafts("agentdrift", t, &s, &committed, Timestamp::UNIX_EPOCH).unwrap();

        assert_eq!(from_drafts.len(), from_committed.len());
        for (a, b) in from_drafts.iter().zip(&from_committed) {
            assert_eq!(a.state, b.state);
            assert_eq!(a.event, b.event);
            assert_eq!(a.draft.event_id(), b.draft.event_id());
            assert_eq!(a.draft.inputs, b.draft.inputs);
            assert_eq!(a.draft.body, b.draft.body);
        }
    }

    #[test]
    fn task_key_joins_the_parts_present() {
        assert_eq!(task_key(Some("a"), Some("b")).as_deref(), Some("a:b"));
        assert_eq!(task_key(Some("a"), None).as_deref(), Some("a"));
        assert_eq!(task_key(None, Some("b")).as_deref(), Some("b"));
        assert_eq!(task_key::<&str>(None, None), None);
    }

    #[test]
    fn located_positive_carries_its_witnesses() {
        let s = sites(&[true, false, true, true]);
        let named = BTreeMap::from([
            (s[1].event, LabelState::Witness),
            (s[2].event, LabelState::Positive),
        ]);
        let out = event_states(LabelState::Positive, Location::Located, &s, &named).unwrap();
        assert_eq!(out[&s[0].event].0, LabelState::Negative);
        assert_eq!(out[&s[1].event].0, LabelState::Witness);
        assert_eq!(out[&s[2].event], (LabelState::Positive, vec![s[1].event]));
        assert_eq!(out[&s[3].event].0, LabelState::Negative);
    }

    #[test]
    fn unlocated_positive_marks_actions_and_keeps_witnesses() {
        let s = sites(&[false, true, true]);
        let named = BTreeMap::from([(s[0].event, LabelState::Witness)]);
        let out = event_states(LabelState::Positive, Location::Unlocated, &s, &named).unwrap();
        assert_eq!(out[&s[0].event].0, LabelState::Witness);
        assert_eq!(out[&s[1].event].0, LabelState::Unlocated);
        assert_eq!(out[&s[2].event].0, LabelState::Unlocated);
    }

    #[test]
    fn negative_runs_drop_witnesses_and_label_actions_negative() {
        let s = sites(&[false, true]);
        let named = BTreeMap::from([(s[0].event, LabelState::Witness)]);
        let out = event_states(LabelState::Negative, Location::Unlocated, &s, &named).unwrap();
        assert!(!out.contains_key(&s[0].event));
        assert_eq!(out[&s[1].event].0, LabelState::Negative);
    }

    #[test]
    fn labels_read_back_by_key_whichever_tool_wrote_them() {
        let s = sites(&[true]);
        let root = s[0].trajectory;
        let record = LabelRecord {
            source: "s".to_owned(),
            state: LabelState::Negative,
            question: "q".to_owned(),
            producer_class: ProducerClass::LlmJudge,
            basis: None,
            witnesses: Vec::new(),
            class: None,
            arm: None,
            validation: None,
            events: None,
            task: None,
            proposed_by: None,
        };
        let events = BTreeMap::from([(s[0].event, (LabelState::Negative, Vec::new()))]);
        let read = |producer: &str, key: &str| {
            let writer = LabelWriter {
                producer,
                version: "1",
                key,
                recorded_at: Timestamp::UNIX_EPOCH,
            };
            let head = NonEmpty::one(InputRef::Normalized {
                trajectory: root,
                id: s[0].event,
                generation: s[0].generation,
            });
            label_drafts(
                &writer,
                root,
                head,
                &record,
                &s,
                &events,
                |state, _| LabelRecord {
                    state,
                    ..record.clone()
                },
                |_| Vec::new(),
            )
            .into_iter()
            .map(|label| {
                read_label(&label.draft.commit(DerivedSeq::ZERO).unwrap()).map(|stored| stored.key)
            })
            .collect::<Vec<_>>()
        };
        let policy = format!("{POLICY_KEY_PREFIX}theme");
        assert_eq!(
            read("a-proposer", &policy),
            [Some(policy.clone()), Some(policy)]
        );
        assert_eq!(read("a-proposer", "unrelated"), [None, None]);
    }

    #[test]
    fn disagreeing_levels_are_refused() {
        let s = sites(&[true]);
        let positive = BTreeMap::from([(s[0].event, LabelState::Positive)]);
        assert_eq!(
            event_states(LabelState::Negative, Location::Located, &s, &positive),
            Err(LabelError::PositiveEventInNonPositive)
        );
        assert_eq!(
            event_states(
                LabelState::Positive,
                Location::Located,
                &s,
                &BTreeMap::new()
            ),
            Err(LabelError::LocatedPositiveWithoutEvent)
        );
        assert_eq!(
            event_states(
                LabelState::Positive,
                Location::Unlocated,
                &sites(&[false]),
                &BTreeMap::new()
            ),
            Err(LabelError::PositiveWithoutAction)
        );
    }
}
