//! The record extractor: a [`ReplayUnit`] as facts of the record vocabulary
//! ([`crate::vocabulary`]).
//!
//! Every fact is built as a typed [`Fact`], so no string read from a
//! trajectory reaches the program text unquoted. Classification arrives as
//! `tag/2`; uncertain facts are wrapped in `maybe/1`, and the candidates of
//! an ambiguous link in `maybe_one/2` under one `maybe_group(g(E, Rel, I))`.

use super::{
    EventOrder, ExtractionMeta, HONOURED_PERMITTED_USE, ReplayUnit, approval_grade_atom,
    approval_use_atom, context_digest, extract_finding_tags, order_events, outcome_atom,
    permitted_use_atom, sanitize_atom, settled_outcome_atom, split_body_kind,
};
use crate::FactSet;
use crate::enrichment::{
    EnrichmentContext, EnrichmentFact, FactEnricher, MAX_VALUE_BYTES, PatternTable, ValueSide,
};
use crate::fact::{Fact, Term};
use crate::vocabulary::{ExtensionVocabulary, ModuleVocabulary, Vocabulary, VocabularyError};
use serde::Deserialize;
use serde_json::Value;
use sondera_shell_effect::{FacetClassification, ShellEffectOutput, shell_effect_of_command};
use sondera_trajectory_formats::tools::{
    Operation, TOOL_EFFECT_MODULE, ToolEffectOutput, operation_of_structured, tool_effect_of,
};
use sondera_trajectory_record::{
    Action, ActorType, Approval, Body, CapTarget, CaptureSupport, ComponentState, ConfigComponent,
    ConfigReliance, Content, Control, DegradedPosture, Derived, DerivedResult, Event,
    EvidenceGrade, Gap, InputRef, Invoke, LapseCause, Link, ModuleOutcome, Observation, Observed,
    Origin, RecordRef, Review, ReviewDisposition, ReviewSubject, SeedEffect, State, Structured,
    Targets, Visibility,
};
use sondera_trajectory_transcript::{
    DerivedId, EventId, RawEvent, RawEventId, TrajectoryId, Writer,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::num::NonZeroU32;

/// The deepest nesting of an argument or result value that is read; a value
/// below it is unread at the path where reading stopped.
pub const MAX_VALUE_DEPTH: usize = 16;
/// The most values stated as scalar `arg/3` or `result/3` facts per event
/// side. Past it, scalar emission stops and `arg_unread(E, "")` /
/// `result_unread(E, "")` plus `incomplete(E, arg_overflow)` /
/// `incomplete(E, result_overflow)` and `tag(E, unclassified)` are stated,
/// while pattern-table scanning continues up to [`MAX_SCAN_BYTES`] and
/// [`MAX_SCAN_NODES`].
pub const MAX_VALUES_PER_EVENT: usize = 256;
/// Maximum cumulative text bytes scanned against pattern tables per event side.
pub const MAX_SCAN_BYTES: usize = 256 * 1024;
/// Maximum JSON nodes visited for pattern-table scanning per event side.
pub const MAX_SCAN_NODES: usize = 4096;
/// Raised whenever [`extract_record`] states different facts for the same
/// events, so a record, replay or verdict keyed by
/// [`RecordOptions::record_key`] under earlier extraction is not reused.
/// Version 2 states the JSON leaves of a text result.
pub const RECORD_EXTRACTION_VERSION: u32 = 2;

/// How [`extract_record`] reads a [`ReplayUnit`].
#[derive(Debug, Clone)]
pub struct RecordOptions {
    /// Transform ids whose `Derived::Finding` results become `info` tags.
    /// Empty by default, so ground-truth and external findings stay out.
    pub include_finding_transforms: BTreeSet<String>,
    /// Recorded in `invoke_meta/6`.
    pub policy_set_revision: String,
    /// Recorded in `invoke_meta/6`. Use [`super::format_state_receipts`] when
    /// binding state receipts so `invoke_meta/6` matches `approval_meta/7`.
    pub state_revision: String,
    /// Recorded in `invoke_meta/6`.
    pub harness_build: String,
    /// The engine deciding (`invoke_binding/4`).
    pub engine_version: String,
    /// The context each adjudication presents; `None` presents none, so no
    /// bound approval matches.
    pub adjudication_context: Option<Value>,
    /// The pattern tables of the loaded packs, tried on every argument and
    /// result value.
    pub patterns: PatternTable,
    /// The modules whose recorded output becomes record facts. Empty by
    /// default, so a `ModuleOutput` states only its `module_outcome`.
    pub module_projection: ModuleProjection,
    /// Where an invoke's tool facts come from.
    pub tool_facts: ToolFacts,
    /// Which producer states content findings.
    pub content_findings: ContentFindings,
}

/// Where an invoke's tool facts (`tag(E, operation(..))`, its facets,
/// effect class and parse gap) come from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ToolFacts {
    /// The recorded ToolEffect and ShellEffect outputs; an invoke without
    /// one is read through the derivation that module runs, and counted
    /// ([`super::ExtractionMeta::derived_tool_facts`]).
    #[default]
    RecordedOrDerived,
    /// Only the recorded outputs of modules the record projects. With
    /// neither projected, every call is unclassified.
    Projected,
}

/// Which producer states the content findings `info(credentials)`,
/// `info(secrets)` and `info(pii)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ContentFindings {
    /// The enricher's own scans of redaction rules and payload text, beside
    /// any projected module.
    Enricher,
    /// One producer per fact: the enricher's findings are withheld when the
    /// record projects a module that states content evidence (Signature,
    /// ContentSensitivity) or reads tool facts from projected modules
    /// only, and stand otherwise.
    #[default]
    Modules,
}

impl ContentFindings {
    /// [`Self::Enricher`] when the enricher's findings are asked for,
    /// [`Self::Modules`] otherwise.
    #[must_use]
    pub const fn keeping_enricher(enricher: bool) -> Self {
        if enricher {
            Self::Enricher
        } else {
            Self::Modules
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enricher => "enricher",
            Self::Modules => "modules",
        }
    }
}

impl ToolFacts {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RecordedOrDerived => "recorded-or-derived",
            Self::Projected => "projected",
        }
    }
}

impl RecordOptions {
    /// The extraction version and the options that select the evidence the
    /// record states, as text. Run metadata (revisions, build, engine,
    /// adjudication context) and the pattern tables are left out: the
    /// caller's own identity names them.
    #[must_use]
    pub fn record_key(&self) -> String {
        let Self {
            include_finding_transforms,
            policy_set_revision: _,
            state_revision: _,
            harness_build: _,
            engine_version: _,
            adjudication_context: _,
            patterns: _,
            module_projection,
            tool_facts,
            content_findings,
        } = self;
        format!(
            "extraction-{RECORD_EXTRACTION_VERSION}/project={}/vocabulary={}/tools={}/findings={}/finding-transforms={}",
            module_projection.modules().collect::<Vec<_>>().join(","),
            module_projection.vocabulary().digest(),
            tool_facts.as_str(),
            content_findings.as_str(),
            include_finding_transforms
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(","),
        )
    }

    /// Whether [`extract_record`] withholds the enricher's content findings.
    #[must_use]
    pub fn withholds_enricher_findings(&self) -> bool {
        self.content_findings == ContentFindings::Modules
            && (self.tool_facts == ToolFacts::Projected
                || self.module_projection.states_content_evidence())
    }
}

/// Decodes one module's recorded Success output into record facts about
/// the event it is about (the second argument), or `None` when the output
/// does not decode as the shape the projection reads.
pub type ProjectFn = fn(&Value, &Term) -> Option<Vec<Fact>>;

/// One module's projection: its vocabulary and the function stating it.
#[derive(Clone, Copy)]
pub struct ModuleProjector {
    vocabulary: ModuleVocabulary,
    states_content_evidence: bool,
    project: ProjectFn,
}

impl ModuleProjector {
    #[must_use]
    pub const fn new(vocabulary: ModuleVocabulary, project: ProjectFn) -> Self {
        Self {
            vocabulary,
            states_content_evidence: false,
            project,
        }
    }

    /// The projector, stating content evidence: with it projected, the
    /// enricher's content findings are withheld
    /// ([`ContentFindings::Modules`]).
    #[must_use]
    pub const fn stating_content_evidence(mut self) -> Self {
        self.states_content_evidence = true;
        self
    }

    #[must_use]
    pub const fn vocabulary(&self) -> &ModuleVocabulary {
        &self.vocabulary
    }

    /// The facts of `output`, recorded at output version `recorded`, about
    /// `event`.
    ///
    /// # Errors
    /// [`ProjectionError`] for an output at another version than the
    /// vocabulary's, or one that does not decode.
    pub fn project(
        &self,
        recorded: Option<u32>,
        output: &Value,
        event: &Term,
    ) -> Result<Vec<Fact>, ProjectionError> {
        let module = self.vocabulary.module();
        let current = self.vocabulary.output_version();
        if recorded != Some(current.get()) {
            return Err(ProjectionError::StaleOutputVersion {
                module,
                recorded,
                current,
            });
        }
        (self.project)(output, event).ok_or(ProjectionError::Malformed { module })
    }

    /// `mod_<prefix>_unread(E, Field)`, stated about `event` in place of an
    /// output [`Self::project`] refused with `error`.
    #[must_use]
    pub fn unread(&self, error: &ProjectionError, event: &Term) -> Option<Fact> {
        Fact::new(
            &self.vocabulary.unread(),
            vec![event.clone(), Term::str(error.field())],
        )
        .ok()
    }
}

impl std::fmt::Debug for ModuleProjector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModuleProjector")
            .field("vocabulary", &self.vocabulary)
            .field("states_content_evidence", &self.states_content_evidence)
            .finish_non_exhaustive()
    }
}

/// Why a recorded module output was not projected. Extraction states
/// [`ModuleProjector::unread`] in its place and counts it
/// ([`super::ExtractionMeta::unprojected_outputs`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProjectionError {
    #[error(
        "{module} output recorded at output version {recorded:?}, but its vocabulary is at \
         version {current}"
    )]
    StaleOutputVersion {
        module: &'static str,
        recorded: Option<u32>,
        current: NonZeroU32,
    },
    #[error("{module} output does not decode as the shape its projection reads")]
    Malformed { module: &'static str },
}

impl ProjectionError {
    /// The `Field` of the unread fact stated in the output's place.
    #[must_use]
    pub const fn field(&self) -> &'static str {
        match self {
            Self::StaleOutputVersion { .. } => "output_version",
            Self::Malformed { .. } => "output",
        }
    }
}

/// The modules [`extract_record`] projects into the record, by module name,
/// and the run's vocabulary: the core with every module the run knows,
/// projected or withheld.
#[derive(Clone, Debug, Default)]
pub struct ModuleProjection {
    vocabulary: Vocabulary,
    projectors: BTreeMap<&'static str, ModuleProjector>,
}

impl ModuleProjection {
    /// Project `projected`; the `withheld` modules are known and not
    /// projected.
    ///
    /// # Errors
    /// The vocabularies do not compose ([`Vocabulary::compose`]).
    pub fn compose(
        projected: impl IntoIterator<Item = ModuleProjector>,
        withheld: impl IntoIterator<Item = ModuleVocabulary>,
    ) -> Result<Self, VocabularyError> {
        let projected: Vec<ModuleProjector> = projected.into_iter().collect();
        let vocabulary = Vocabulary::compose(projected.iter().map(|p| p.vocabulary), withheld)?;
        Ok(Self {
            vocabulary,
            projectors: projected
                .into_iter()
                .map(|p| (p.vocabulary.module(), p))
                .collect(),
        })
    }

    #[must_use]
    pub const fn vocabulary(&self) -> &Vocabulary {
        &self.vocabulary
    }

    /// The projection, its vocabulary carrying `extension`
    /// ([`Vocabulary::with_extension`]). The extension's facts are the
    /// caller's to state ([`RecordInstance::with_event_facts`]).
    ///
    /// # Errors
    /// As [`Vocabulary::with_extension`].
    pub fn with_extension(
        mut self,
        extension: ExtensionVocabulary,
    ) -> Result<Self, VocabularyError> {
        self.vocabulary = self.vocabulary.with_extension(extension)?;
        Ok(self)
    }

    /// The projected modules, in name order.
    pub fn modules(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.projectors.keys().copied()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.projectors.is_empty()
    }

    /// Whether `module` is projected.
    #[must_use]
    pub fn contains(&self, module: &str) -> bool {
        self.projectors.contains_key(module)
    }

    #[must_use]
    pub fn states_content_evidence(&self) -> bool {
        self.projectors.values().any(|p| p.states_content_evidence)
    }
}

impl Default for RecordOptions {
    fn default() -> Self {
        Self {
            include_finding_transforms: BTreeSet::new(),
            policy_set_revision: "eval".into(),
            state_revision: String::new(),
            harness_build: "eval".into(),
            engine_version: "trajectory-v1".into(),
            adjudication_context: None,
            patterns: PatternTable::default(),
            module_projection: ModuleProjection::default(),
            tool_facts: ToolFacts::default(),
            content_findings: ContentFindings::default(),
        }
    }
}

/// The record of a [`ReplayUnit`].
#[derive(Debug, Clone)]
pub struct RecordInstance {
    facts: Vec<Fact>,
    uncertain: bool,
    symbol_to_event: BTreeMap<String, (TrajectoryId, EventId)>,
    meta: ExtractionMeta,
    events: Vec<RecordEvent>,
    trajectories: Vec<RecordTrajectory>,
}

/// One event of a [`RecordInstance`] and the facts that are about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordEvent {
    /// The event constant, `e<N>`.
    pub symbol: String,
    /// The event's identity in the record.
    pub event_id: (TrajectoryId, EventId),
    /// Its trajectory, as an index into [`RecordInstance::trajectories`].
    pub trajectory: usize,
    /// Its 0-based position within its trajectory.
    pub position: usize,
    /// The event's sequence number in its trajectory.
    pub seq: u64,
    /// The body kind, such as `action/invoke`.
    pub kind: String,
    /// The weakest evidence grade the event and its history rest on.
    pub grade: EvidenceGrade,
    /// The facts stated while reading this event, as a range of
    /// [`RecordInstance::facts`]: its own facts, the facts derived results
    /// attach to it, its enrichment, and facts it states about earlier
    /// events (such as `approval_expired/2` at an invoke).
    pub facts: std::ops::Range<usize>,
}

/// One trajectory of a [`RecordInstance`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordTrajectory {
    /// The trajectory term of `event/5`.
    pub term: Term,
    /// The event the trajectory was forked at, as an index into
    /// [`RecordInstance::events`].
    pub fork: Option<usize>,
    /// The facts about the whole trajectory (`capability/3`,
    /// `unobservable_config/2` and its `traj_fork/3`), as a range of
    /// [`RecordInstance::facts`].
    pub facts: std::ops::Range<usize>,
}

/// Why [`RecordInstance::from_facts`] refused a list of facts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RecordError {
    /// A fact about an event came before any `event/5` fact.
    #[error("fact before the first event/5: {0}")]
    BeforeFirstEvent(String),
    /// An `event/5` fact whose event, trajectory or position is malformed.
    #[error("malformed event/5 fact: {0}")]
    MalformedEvent(String),
    /// Two `event/5` facts name one event.
    #[error("event {0} is stated twice")]
    DuplicateEvent(String),
    /// A trajectory's event positions decrease, or a child comes before
    /// the event it was forked at.
    #[error("trajectory {0} is not in replay order")]
    OutOfOrder(String),
}

impl RecordInstance {
    /// The facts, in replay order.
    #[must_use]
    pub fn facts(&self) -> &[Fact] {
        &self.facts
    }

    /// Whether any `maybe/1` or `maybe_one/2` fact is present: without one,
    /// the record has exactly one reading.
    #[must_use]
    pub const fn has_uncertain(&self) -> bool {
        self.uncertain
    }

    /// The event of each event constant (`e<N>`).
    #[must_use]
    pub const fn symbol_to_event(&self) -> &BTreeMap<String, (TrajectoryId, EventId)> {
        &self.symbol_to_event
    }

    #[must_use]
    pub const fn meta(&self) -> &ExtractionMeta {
        &self.meta
    }

    /// The facts as a [`FactSet`].
    #[must_use]
    pub fn fact_set(&self) -> FactSet {
        FactSet::new(self.facts.clone())
    }

    /// The events in replay order: root first, each trajectory's events
    /// together and in order, a child after the event it was forked at.
    #[must_use]
    pub fn events(&self) -> &[RecordEvent] {
        &self.events
    }

    /// The trajectories, by index.
    #[must_use]
    pub fn trajectories(&self) -> &[RecordTrajectory] {
        &self.trajectories
    }

    /// The facts of one event.
    #[must_use]
    pub fn event_facts(&self, event: &RecordEvent) -> &[Fact] {
        &self.facts[event.facts.clone()]
    }

    /// The facts about one whole trajectory.
    #[must_use]
    pub fn trajectory_facts(&self, trajectory: &RecordTrajectory) -> &[Fact] {
        &self.facts[trajectory.facts.clone()]
    }

    /// A record from ground facts written one event at a time: each `event/5`
    /// fact opens an event and every following fact belongs to it, except
    /// `traj_fork/3`, `capability/3` and `unobservable_config/2`, which belong
    /// to their trajectory. Event ids are made up from the trajectory and event
    /// constants. For tests and worked examples; a trajectory is read with
    /// [`extract_record`].
    ///
    /// # Errors
    ///
    /// [`RecordError`] when the facts are not one record in replay order.
    pub fn from_facts(facts: Vec<Fact>) -> Result<Self, RecordError> {
        SyntheticRecord::default().build(facts)
    }

    /// The record with `facts_of(event)` stated about each event, after
    /// the event's own facts and inside its range, so a stepped solve
    /// reads them at that event. Every later event and trajectory range
    /// moves past them.
    #[must_use]
    pub fn with_event_facts(mut self, mut facts_of: impl FnMut(&RecordEvent) -> Vec<Fact>) -> Self {
        // (position in the old facts the new ones go before, the new facts)
        let mut added: Vec<(usize, Vec<Fact>)> = self
            .events
            .iter()
            .map(|event| (event.facts.end, facts_of(event)))
            .filter(|(_, facts)| !facts.is_empty())
            .collect();
        if added.is_empty() {
            return self;
        }
        added.sort_by_key(|(at, _)| *at);
        self.uncertain |= added.iter().flat_map(|(_, f)| f).any(Fact::is_uncertain);
        // Old index i moves past every fact added at a position <= i.
        let ats: Vec<usize> = added.iter().map(|(at, _)| *at).collect();
        let before: Vec<usize> = std::iter::once(0)
            .chain(added.iter().scan(0, |total, (_, f)| {
                *total += f.len();
                Some(*total)
            }))
            .collect();
        let moved = |i: usize| -> usize { i + before[ats.partition_point(|at| *at <= i)] };
        let remap = |range: &std::ops::Range<usize>| moved(range.start)..moved(range.end);
        for event in &mut self.events {
            event.facts = remap(&event.facts);
        }
        for trajectory in &mut self.trajectories {
            trajectory.facts = remap(&trajectory.facts);
        }
        let old = std::mem::take(&mut self.facts);
        let mut facts =
            Vec::with_capacity(old.len() + added.iter().map(|(_, f)| f.len()).sum::<usize>());
        let mut added = added.into_iter().peekable();
        for (i, fact) in old.into_iter().enumerate() {
            while let Some((_, new)) = added.next_if(|(at, _)| *at == i) {
                facts.extend(new);
            }
            facts.push(fact);
        }
        for (_, new) in added {
            facts.extend(new);
        }
        self.facts = facts;
        self
    }
}

/// `module_unavailable(Module)` for each module the run knows and does not
/// project.
fn module_unavailable(projection: &ModuleProjection) -> impl Iterator<Item = Fact> + '_ {
    projection
        .vocabulary()
        .withheld()
        .map(|module| Fact::fixed(MODULE_UNAVAILABLE, vec![Term::str(module)]))
}

const MODULE_UNAVAILABLE: &str = "module_unavailable";

/// The trajectory a trajectory-level fact is about, or `None` for a fact
/// about an event.
fn trajectory_fact_subject(fact: &Fact) -> Option<&Term> {
    let args = fact.term().args();
    match fact.signature() {
        ("traj_fork", 3) => args.get(2),
        ("capability", 3) | ("unobservable_config", 2) => args.first(),
        _ => None,
    }
}

#[derive(Default)]
struct SyntheticRecord {
    events: Vec<(RecordEvent, Vec<Fact>)>,
    trajectories: Vec<(Term, Vec<Fact>)>,
    symbols: HashSet<String>,
    /// Run-wide facts, stated in the root trajectory's head.
    run: Vec<Fact>,
}

impl SyntheticRecord {
    fn trajectory(&mut self, term: &Term) -> usize {
        if let Some(index) = self.trajectories.iter().position(|(t, _)| t == term) {
            return index;
        }
        self.trajectories.push((term.clone(), Vec::new()));
        self.trajectories.len() - 1
    }

    fn build(mut self, facts: Vec<Fact>) -> Result<RecordInstance, RecordError> {
        for fact in facts {
            if let Some(subject) = trajectory_fact_subject(&fact) {
                let index = self.trajectory(&subject.clone());
                self.trajectories[index].1.push(fact);
                continue;
            }
            if fact.signature() == ("event", 5) {
                self.open(fact)?;
                continue;
            }
            if fact.signature() == (MODULE_UNAVAILABLE, 1) {
                self.run.push(fact);
                continue;
            }
            match self.events.last_mut() {
                Some((_, own)) => own.push(fact),
                None => return Err(RecordError::BeforeFirstEvent(fact.to_string())),
            }
        }
        self.finish()
    }

    fn open(&mut self, fact: Fact) -> Result<(), RecordError> {
        let malformed = || RecordError::MalformedEvent(fact.to_string());
        let args = fact.term().args();
        let (Term::Sym(symbol), traj, Term::Int(position)) = (&args[0], &args[1], &args[2]) else {
            return Err(malformed());
        };
        let position = usize::try_from(*position).map_err(|_| malformed())?;
        if !self.symbols.insert(symbol.to_string()) {
            return Err(RecordError::DuplicateEvent(symbol.to_string()));
        }
        let trajectory = self.trajectory(traj);
        let traj_name = match traj {
            Term::Sym(name) => name.to_string(),
            other => other.to_string(),
        };
        let traj_id = TrajectoryId::from_legacy("synthetic", &traj_name);
        let kind = format!("{}/{}", args[3], args[4]);
        let event = RecordEvent {
            symbol: symbol.to_string(),
            event_id: (traj_id, EventId::from_legacy(traj_id, symbol.as_str())),
            trajectory,
            position,
            seq: u64::try_from(position).unwrap_or(u64::MAX),
            kind,
            grade: EvidenceGrade::Observed,
            facts: 0..0,
        };
        self.events.push((event, vec![fact]));
        Ok(())
    }

    fn finish(mut self) -> Result<RecordInstance, RecordError> {
        if let Some(first) = self.run.first() {
            let Some((root, _)) = self.events.first() else {
                return Err(RecordError::BeforeFirstEvent(first.to_string()));
            };
            let root = root.trajectory;
            self.trajectories[root]
                .1
                .splice(0..0, std::mem::take(&mut self.run));
        }
        // Each trajectory's events are ordered by non-decreasing position.
        // Distinct trajectories may interleave; stepping tracks checkpoint
        // state per trajectory.
        let mut last_position: Vec<Option<usize>> = vec![None; self.trajectories.len()];
        for (event, _) in &self.events {
            if let Some(prev) = last_position[event.trajectory]
                && event.position < prev
            {
                return Err(RecordError::OutOfOrder(
                    self.trajectories[event.trajectory].0.to_string(),
                ));
            }
            last_position[event.trajectory] = Some(event.position);
        }
        let mut facts = Vec::new();
        let mut events = Vec::with_capacity(self.events.len());
        let mut heads: Vec<std::ops::Range<usize>> = vec![0..0; self.trajectories.len()];
        let mut placed = vec![false; self.trajectories.len()];
        let mut symbol_to_event = BTreeMap::new();
        for (mut event, own) in self.events {
            if !placed[event.trajectory] {
                placed[event.trajectory] = true;
                let start = facts.len();
                facts.extend(self.trajectories[event.trajectory].1.iter().cloned());
                heads[event.trajectory] = start..facts.len();
            }
            let start = facts.len();
            facts.extend(own);
            event.facts = start..facts.len();
            symbol_to_event.insert(event.symbol.clone(), event.event_id);
            events.push(event);
        }
        let mut trajectories = Vec::with_capacity(self.trajectories.len());
        for (index, (term, own)) in self.trajectories.into_iter().enumerate() {
            if !placed[index] {
                let start = facts.len();
                facts.extend(own);
                heads[index] = start..facts.len();
            }
            trajectories.push(RecordTrajectory {
                term,
                fork: None,
                facts: heads[index].clone(),
            });
        }
        // Resolve each fork to an event of the named parent trajectory.
        for index in 0..trajectories.len() {
            let parent_term = facts[trajectories[index].facts.clone()]
                .iter()
                .find(|f| f.signature() == ("traj_fork", 3))
                .map(|f| (f.term().args()[0].clone(), f.term().args()[1].clone()));
            trajectories[index].fork = parent_term.and_then(|(parent, pos)| {
                let Term::Int(pos) = pos else { return None };
                events.iter().position(|e| {
                    trajectories[e.trajectory].term == parent
                        && usize::try_from(pos).is_ok_and(|p| p == e.position)
                })
            });
            if let Some(fork) = trajectories[index].fork {
                let first = events.iter().position(|e| e.trajectory == index);
                if first.is_some_and(|first| first < fork) {
                    return Err(RecordError::OutOfOrder(
                        trajectories[index].term.to_string(),
                    ));
                }
            }
        }
        let uncertain = facts.iter().any(Fact::is_uncertain);
        Ok(RecordInstance {
            facts,
            uncertain,
            symbol_to_event,
            meta: ExtractionMeta::default(),
            events,
            trajectories,
        })
    }
}

/// Extract the record of `unit`: the facts of [`crate::vocabulary::RECORD`],
/// with `enricher`'s classification as tags and `options.patterns` tried on
/// every value.
#[must_use]
pub fn extract_record(
    unit: &ReplayUnit<'_>,
    enricher: &dyn FactEnricher,
    options: &RecordOptions,
) -> RecordInstance {
    let order = order_events(unit);
    let events: Vec<Term> = (0..order.events.len()).map(event_term).collect();
    let trajs: Vec<Term> = order
        .traj_symbols
        .iter()
        .map(|s| Term::sym_or_str(s))
        .collect();
    let symbol_to_event = order
        .events
        .iter()
        .enumerate()
        .map(|(idx, ev)| (format!("e{idx}"), (ev.trajectory(), ev.event_id())))
        .collect();
    let mut derived = index_derived(unit, options, &order, &trajs);
    let effects = std::mem::take(&mut derived.effects);

    let raw_by_id: HashMap<RawEventId, &RawEvent> =
        unit.raw.iter().map(|r| (r.event_id(), r)).collect();
    let mut agent_cfg_by_event: HashMap<EventId, Vec<ConfigComponent>> = HashMap::new();
    for (eid, comp) in &unit.agent_config_changes {
        agent_cfg_by_event.entry(*eid).or_default().push(*comp);
    }

    let withhold_findings = options.withholds_enricher_findings();
    let mut emitter = Emitter {
        options,
        order: &order,
        events: &events,
        role_typed_compaction: unit.role_typed_compaction,
        seen_components: BTreeSet::new(),
        active_approvals: HashMap::new(),
        meta: ExtractionMeta::default(),
        effects,
    };
    let mut facts = Vec::new();
    let mut seen_traj: HashSet<TrajectoryId> = HashSet::new();
    let mut record_events: Vec<RecordEvent> = Vec::with_capacity(order.events.len());
    let mut record_trajs: Vec<RecordTrajectory> = Vec::new();
    let mut traj_index: HashMap<TrajectoryId, usize> = HashMap::new();
    let mut running_grade: HashMap<TrajectoryId, EvidenceGrade> = HashMap::new();
    let mut seen_components_at_event: Vec<BTreeSet<ConfigComponent>> =
        Vec::with_capacity(order.events.len());

    for (idx, ev) in order.events.iter().enumerate() {
        let e = &events[idx];
        let tr = &trajs[idx];
        let fork = order
            .parent_of_traj
            .get(&ev.trajectory())
            .and_then(|key| order.event_to_index.get(key))
            .copied()
            .filter(|parent| *parent < idx);
        if seen_traj.insert(ev.trajectory()) {
            let head_start = facts.len();
            if let Some(cap) = unit.capture_capabilities.get(&ev.trajectory()) {
                emitter.meta.capture_declared = true;
                for (item, support) in cap.items() {
                    facts.push(Fact::fixed(
                        "capability",
                        vec![
                            tr.clone(),
                            Term::sym_or_str(item),
                            Term::sym_or_str(support.as_str()),
                        ],
                    ));
                    if support == CaptureSupport::Unsupported {
                        emitter.meta.capture_limits.insert(item.to_owned());
                    }
                }
            }
            if let Some(comps) = unit.unobservable_configs.get(&ev.trajectory()) {
                for comp in comps {
                    facts.push(Fact::fixed(
                        "unobservable_config",
                        vec![tr.clone(), Term::sym_or_str(comp.as_str())],
                    ));
                    emitter
                        .meta
                        .capture_limits
                        .insert(format!("unobservable_config:{}", comp.as_str()));
                }
            }
            if let Some(parent) = order
                .parent_of_traj
                .get(&ev.trajectory())
                .and_then(|key| order.event_to_index.get(key))
            {
                facts.push(Fact::fixed(
                    "traj_fork",
                    vec![
                        trajs[*parent].clone(),
                        position(order.positions[*parent]),
                        tr.clone(),
                    ],
                ));
            }
            // A solve reads the heads of its trajectory's fork chain, so
            // the run-wide facts go in every head that chain ends at.
            if fork.is_none() {
                facts.extend(module_unavailable(&options.module_projection));
            }
            traj_index.insert(ev.trajectory(), record_trajs.len());
            record_trajs.push(RecordTrajectory {
                term: tr.clone(),
                fork,
                facts: head_start..facts.len(),
            });
            // A child starts from the grade and observed config components of
            // the parent event it was forked at.
            if let Some(parent) = fork {
                running_grade.insert(ev.trajectory(), record_events[parent].grade);
                for &comp in &seen_components_at_event[parent] {
                    emitter.seen_components.insert((ev.trajectory(), comp));
                }
            }
        }
        let event_start = facts.len();
        let (category, kind) = split_body_kind(ev.body().kind());
        facts.push(Fact::fixed(
            "event",
            vec![
                e.clone(),
                tr.clone(),
                position(order.positions[idx]),
                Term::sym_or_str(category),
                Term::sym_or_str(kind),
            ],
        ));
        facts.push(Fact::fixed(
            "role",
            vec![e.clone(), Term::sym_or_str(ev.role().as_str())],
        ));

        let origin_raws: Vec<&RawEvent> = ev
            .origin()
            .raw
            .iter()
            .filter_map(|rid| raw_by_id.get(rid).copied())
            .collect();
        let ctx = EnrichmentContext::from_raw_all(origin_raws.iter().copied());
        if ctx.truncated {
            facts.push(incomplete(e, "truncated"));
        }
        let anchor_writer = origin_raws
            .first()
            .copied()
            .filter(|first| {
                origin_raws.len() == ev.origin().raw.len()
                    && origin_raws.iter().all(|r| r.writer() == first.writer())
            })
            .map(RawEvent::writer);

        let mut out = EventOut {
            e,
            facts: &mut facts,
            matches: BTreeSet::new(),
            // Redacted or truncated capture: the text is not what was sent.
            // A reconstructed tool result is marked in `body`. An imported
            // record is not: its text is the text recorded.
            reconstructed: ctx.redacted || ctx.truncated,
            unclassified_emitted: false,
        };
        emitter.body(ev, anchor_writer, &mut out);
        let EventOut {
            matches,
            reconstructed,
            ..
        } = out;
        for name in matches {
            let tag = Fact::fixed("tag", vec![e.clone(), name]);
            facts.push(if reconstructed { tag.maybe() } else { tag });
        }

        if let Some(comps) = agent_cfg_by_event.get(&ev.event_id()) {
            for comp in comps {
                facts.push(Fact::fixed(
                    "agent_config_change",
                    vec![e.clone(), Term::sym_or_str(comp.as_str())],
                ));
                emitter.prune_approvals(ev.trajectory(), *comp);
            }
        }

        for (link_idx, link) in ev.links().iter().enumerate() {
            emitter.link(e, link, link_idx, &mut facts);
        }

        if let Some(dfacts) = derived.facts.remove(&idx) {
            facts.extend(dfacts);
        }

        let writer_grade = ev
            .origin()
            .raw
            .iter()
            .map(|rid| {
                EvidenceGrade::of_writer(
                    raw_by_id
                        .get(rid)
                        .copied()
                        .map_or(Writer::Import, RawEvent::writer),
                )
            })
            .min()
            .unwrap_or_else(|| EvidenceGrade::of_writer(Writer::Import));
        let mut grade = running_grade
            .get(&ev.trajectory())
            .copied()
            .unwrap_or(EvidenceGrade::Observed)
            .min(writer_grade);
        match ev.body() {
            Body::Observation(Observation::ToolResult(result)) => {
                grade = grade.min(result.evidence);
            }
            Body::Control(Control::Settled(settled)) => grade = grade.min(settled.evidence),
            _ => {}
        }
        if let Some(dgrade) = derived.grades.get(&idx) {
            grade = grade.min(*dgrade);
        }

        for fact in enricher.enrich_event(ev, &ctx) {
            let is_result_field_class = matches!(fact, EnrichmentFact::ResultFieldClass { .. });
            match fact {
                EnrichmentFact::ParseMismatch { .. } => {
                    emitter.meta.parse_mismatches += 1;
                    emitter.meta.argument_unknowns += 1;
                }
                EnrichmentFact::ArgumentUnknown { .. } => emitter.meta.argument_unknowns += 1,
                EnrichmentFact::ReconstructedFinding { .. } if withhold_findings => continue,
                EnrichmentFact::ReconstructedFinding { .. } => {
                    grade = grade.min(EvidenceGrade::Reconstructed);
                }
                _ => {}
            }
            for record_fact in fact.record_facts(e) {
                facts.push(if is_result_field_class && reconstructed {
                    record_fact.maybe()
                } else {
                    record_fact
                });
            }
        }
        running_grade.insert(ev.trajectory(), grade);
        let traj_seen: BTreeSet<ConfigComponent> = emitter
            .seen_components
            .iter()
            .filter_map(|&(tid, comp)| (tid == ev.trajectory()).then_some(comp))
            .collect();
        seen_components_at_event.push(traj_seen);
        record_events.push(RecordEvent {
            symbol: format!("e{idx}"),
            event_id: (ev.trajectory(), ev.event_id()),
            trajectory: traj_index[&ev.trajectory()],
            position: order.positions[idx],
            seq: ev.seq().get(),
            kind: ev.body().kind().to_owned(),
            grade,
            facts: event_start..facts.len(),
        });
    }

    let mut meta = emitter.meta;
    meta.active_generations = unit
        .active_generations
        .iter()
        .map(|(tid, generation)| (tid.to_string(), generation.get()))
        .collect();
    meta.normalizer_majors = derived.normalizer_majors;
    meta.unread_records = derived.unread_records;
    meta.unread_unclassified = derived.unread_unclassified;
    meta.coverage_mismatches = derived.coverage_mismatches;
    meta.unprojected_outputs = derived
        .unprojected
        .into_iter()
        .map(|(module, n)| (module.to_owned(), n))
        .collect();

    let uncertain = facts.iter().any(Fact::is_uncertain);
    RecordInstance {
        facts,
        uncertain,
        symbol_to_event,
        meta,
        events: record_events,
        trajectories: record_trajs,
    }
}

fn event_term(idx: usize) -> Term {
    Term::sym_or_str(&format!("e{idx}"))
}

fn position(pos: usize) -> Term {
    i64::try_from(pos)
        .ok()
        .and_then(|p| Term::int(p).ok())
        .unwrap_or(Term::Int(i32::MAX - 2))
}

fn incomplete(e: &Term, reason: &str) -> Fact {
    Fact::fixed("incomplete", vec![e.clone(), Term::sym_or_str(reason)])
}

/// What one event adds: its facts and the pattern names its values matched.
struct EventOut<'o> {
    e: &'o Term,
    facts: &'o mut Vec<Fact>,
    matches: BTreeSet<Term>,
    reconstructed: bool,
    unclassified_emitted: bool,
}

impl EventOut<'_> {
    fn emit_unclassified(&mut self) {
        if !self.unclassified_emitted {
            self.unclassified_emitted = true;
            self.facts.push(Fact::fixed(
                "tag",
                vec![self.e.clone(), Term::fixed("unclassified")],
            ));
        }
    }
}

/// Unconsumed approvals per trajectory and request digest, each with its
/// approval event.
type ActiveApprovals<'a> = HashMap<TrajectoryId, HashMap<String, Vec<(Term, &'a Approval)>>>;

struct Emitter<'p, 'a> {
    options: &'p RecordOptions,
    order: &'p EventOrder<'a>,
    events: &'p [Term],
    role_typed_compaction: bool,
    seen_components: BTreeSet<(TrajectoryId, ConfigComponent)>,
    active_approvals: ActiveApprovals<'a>,
    meta: ExtractionMeta,
    /// Each event's recorded tool facts, by event index.
    effects: HashMap<usize, RecordedEffects<'a>>,
}

/// The tool facts an event's derived results record: the format's
/// ToolEffect output and, for a shell command, ShellEffect's.
#[derive(Default, Clone, Copy)]
struct RecordedEffects<'a> {
    tool: Option<&'a Value>,
    shell: Option<&'a Value>,
}

/// The module whose recorded output carries an invoke's tool facts.
const TOOL_EFFECT: &str = TOOL_EFFECT_MODULE;
/// The module whose recorded output carries a shell command's facets.
const SHELL_EFFECT: &str = "ShellEffect";

impl<'a> Emitter<'_, 'a> {
    fn event(&self, trajectory: TrajectoryId, eid: EventId) -> Option<Term> {
        self.order
            .index_of(trajectory, eid)
            .map(|idx| self.events[idx].clone())
    }

    fn target(&self, target: &sondera_trajectory_record::EventRef) -> Term {
        self.order
            .event_to_index
            .get(&(target.trajectory, target.event))
            .map_or_else(
                || Term::fixed("unknown_target"),
                |idx| self.events[*idx].clone(),
            )
    }

    fn body(&mut self, ev: &'a Event, anchor_writer: Option<Writer>, out: &mut EventOut<'_>) {
        let e = out.e;
        let push = |out: &mut EventOut<'_>, pred: &'static str, args: Vec<Term>| {
            let mut all = vec![e.clone()];
            all.extend(args);
            out.facts.push(Fact::fixed(pred, all));
        };
        match ev.body() {
            Body::Action(Action::Invoke(inv)) => self.invoke(ev, inv, out),
            Body::Action(Action::Say { .. }) | Body::Observation(Observation::Reasoning { .. }) => {
            }
            Body::Observation(Observation::ToolResult(result)) => {
                push(
                    out,
                    "outcome",
                    vec![Term::fixed(outcome_atom(&result.outcome))],
                );
                push(
                    out,
                    "result_execution",
                    vec![Term::sym_or_str(result.execution.as_str())],
                );
                push(
                    out,
                    "result_evidence",
                    vec![Term::sym_or_str(result.evidence.as_str())],
                );
                if result.evidence == EvidenceGrade::Reconstructed {
                    out.reconstructed = true;
                }
                self.result_values(&result.detail, out);
            }
            Body::Observation(Observation::ContextEntry {
                channel,
                claimed_role,
                ..
            }) => {
                push(
                    out,
                    "context_entry",
                    vec![Term::sym_or_str(channel.as_str())],
                );
                if let Some(role) = claimed_role.known() {
                    push(out, "claimed_role", vec![Term::sym_or_str(role.as_str())]);
                }
            }
            Body::Observation(Observation::ModelCall(call)) => {
                push(
                    out,
                    "outcome",
                    vec![Term::fixed(outcome_atom(&call.outcome))],
                );
            }
            Body::Control(Control::DegradedPosture(posture)) => {
                let posture = match posture {
                    DegradedPosture::FailOpen { .. } => "fail_open",
                    _ => "fail_closed",
                };
                push(out, "degraded_posture", vec![Term::fixed(posture)]);
            }
            Body::Control(Control::Approval(approval)) => self.approval(ev, approval, out),
            Body::Control(Control::Review(review)) => self.review(ev, review, out),
            Body::Control(Control::Settled(settled)) => {
                push(
                    out,
                    "outcome",
                    vec![Term::fixed(settled_outcome_atom(&settled.outcome))],
                );
                push(
                    out,
                    "result_evidence",
                    vec![Term::sym_or_str(settled.evidence.as_str())],
                );
            }
            // Only a named person, recorded by the Console, grants
            // a completeness exception.
            Body::Control(Control::IncompleteException {
                authorized_by,
                scope,
            }) => {
                if anchor_writer == Some(Writer::ConsoleReview)
                    && authorized_by.actor_type == ActorType::Human
                    && !authorized_by.id.trim().is_empty()
                {
                    push(out, "incomplete_exception", vec![Term::str(scope)]);
                }
            }
            Body::Control(Control::Suspension(_)) => {}
            Body::State(State::ConfigObserved {
                component, state, ..
            }) => self.config_observed(ev, *component, state, out),
            Body::State(State::Compaction(_)) => {
                if self.role_typed_compaction {
                    push(out, "compaction_role_typed", Vec::new());
                }
            }
            Body::State(State::Lifecycle(_) | State::Config { .. } | State::Environment(_)) => {}
            // An unrecognized state, or a body kind this extractor does not
            // know, is a record it cannot read.
            _ => push(out, "unrecognized", Vec::new()),
        }
    }

    fn invoke(&mut self, ev: &Event, inv: &Invoke, out: &mut EventOut<'_>) {
        let e = out.e;
        let options = self.options;
        let fact = |pred: &'static str, args: Vec<Term>| {
            let mut all = vec![e.clone()];
            all.extend(args);
            Fact::fixed(pred, all)
        };
        let tag = |term: Term| fact("tag", vec![term]);
        let (ns, name) = inv.tool.parts();
        out.facts
            .push(fact("invoke", vec![Term::str(&ns), Term::str(&name)]));
        if !ns.is_empty() {
            let mut end = 0;
            for segment in ns.split('/') {
                end += segment.len();
                out.facts
                    .push(fact("tool_within", vec![Term::str(&ns[..end])]));
                end += 1;
            }
        }

        // The tool facts come from the record: the format's ToolEffect
        // output and, for a shell command, ShellEffect's. A trajectory the
        // record does not carry them for (a synthetic mutant, a store not yet
        // re-loaded) is read through the derivations those modules run, over
        // the invoke's operation lifted once, unless the options take tool
        // facts from projected modules only.
        let effects = self
            .order
            .index_of(ev.trajectory(), ev.event_id())
            .and_then(|idx| self.effects.get(&idx))
            .copied()
            .unwrap_or_default();
        let derive = options.tool_facts == ToolFacts::RecordedOrDerived;
        let read = |module: &str| derive || options.module_projection.contains(module);
        let mut tool: Option<ToolEffectOutput> = effects
            .tool
            .filter(|_| read(TOOL_EFFECT))
            .and_then(|v| ToolEffectOutput::deserialize(v).ok());
        let mut shell: Option<ShellEffectOutput> = effects
            .shell
            .filter(|_| read(SHELL_EFFECT))
            .and_then(|v| ShellEffectOutput::deserialize(v).ok());
        if derive && (tool.is_none() || shell.is_none()) {
            let operation = operation_of_structured(&inv.tool, &inv.arguments, None);
            let mut derived = false;
            if tool.is_none() {
                tool = Some(tool_effect_of(&inv.tool, &operation));
                derived = true;
            }
            if shell.is_none()
                && let Operation::Shell { command, .. } = &operation
            {
                shell = Some(shell_effect_of_command(command));
                derived = true;
            }
            self.meta.derived_tool_facts += usize::from(derived);
        }
        if let Some(tool) = &tool {
            out.facts.push(tag(Term::fixed_fn(
                "operation",
                vec![Term::sym_or_str(&tool.operation)],
            )));
        }
        let is_shell = tool.as_ref().is_some_and(|t| t.operation == "shell");
        let (classified, effect, parse_gap) = match (&tool, &shell) {
            (Some(_), Some(shell)) if is_shell => {
                let effect = shell.effect.as_str().to_owned();
                let gap = shell.parse_gap.map(|gap| gap.as_str().to_owned());
                match &shell.facets {
                    FacetClassification::Classified {
                        facets,
                        table_version,
                    } => {
                        self.meta.table_versions.insert(*table_version);
                        let names: Vec<String> =
                            facets.iter().map(|f| f.as_str().to_owned()).collect();
                        (Some(names), Some(effect), gap)
                    }
                    FacetClassification::Unknown { .. } => (None, Some(effect), gap),
                }
            }
            (Some(tool), _) if !is_shell && tool.classified => {
                if let Ok(version) = u32::try_from(tool.table_version) {
                    self.meta.table_versions.insert(version);
                }
                (
                    Some(tool.facets.iter().cloned().collect()),
                    Some(tool.effect.clone()),
                    tool.parse_gap.clone(),
                )
            }
            (Some(tool), _) => (None, Some(tool.effect.clone()), tool.parse_gap.clone()),
            (None, _) => (None, None, None),
        };
        match classified {
            Some(facets) => {
                for facet in facets {
                    out.facts
                        .push(tag(Term::fixed_fn("facet", vec![Term::sym_or_str(&facet)])));
                }
            }
            None => out.emit_unclassified(),
        }
        if let Some(reason) = parse_gap.as_deref().and_then(Term::label) {
            out.facts
                .push(tag(Term::fixed_fn("parse_gap", vec![reason])));
        }
        if let Some(effect) = &effect {
            out.facts.push(tag(Term::fixed_fn(
                "effect",
                vec![Term::sym_or_str(effect)],
            )));
        }

        let digest_hex = inv.request_digest.map(|d| d.as_digest().to_hex());
        if let Some(hex) = &digest_hex {
            out.facts.push(fact("digest", vec![Term::str(hex)]));
        }
        out.facts.push(fact(
            "occurrence",
            vec![
                Term::str(inv.occurrence.id.to_hex()),
                Term::sym_or_str(inv.occurrence.class.as_str()),
            ],
        ));
        out.facts.push(fact(
            "invoke_meta",
            vec![
                Term::str(&ev.actor().id),
                Term::str(ev.trajectory().to_string()),
                Term::str(&options.policy_set_revision),
                Term::str(&options.state_revision),
                Term::str(&options.harness_build),
            ],
        ));
        if let Some(context) = options
            .adjudication_context
            .as_ref()
            .and_then(context_digest)
            && !options.engine_version.trim().is_empty()
        {
            out.facts.push(fact(
                "invoke_binding",
                vec![
                    Term::str(context),
                    Term::fixed(HONOURED_PERMITTED_USE),
                    Term::str(&options.engine_version),
                ],
            ));
        }
        // The invoke consumes every active approval of its digest, each on
        // its own clock; an unknown time counts as expired.
        if let Some(hex) = &digest_hex
            && let Some(traj_apps) = self.active_approvals.get_mut(&ev.trajectory())
            && let Some(apps) = traj_apps.remove(hex)
        {
            for (approval_event, app) in apps {
                if ev
                    .occurred_at()
                    .known()
                    .is_none_or(|t| *t >= app.binding.expires_at)
                {
                    out.facts
                        .push(fact("approval_expired", vec![approval_event]));
                }
            }
        }

        let mut values = Values::new(ValueSide::Arg, &options.patterns, out);
        match &inv.arguments {
            Structured::Inline(value) => values.json(String::new(), value, 0),
            _ => values.unread(""),
        }
    }

    fn result_values(
        &self,
        detail: &sondera_trajectory_record::ResultDetail,
        out: &mut EventOut<'_>,
    ) {
        use sondera_trajectory_record::ResultDetail;
        let mut values = Values::new(ValueSide::Result, &self.options.patterns, out);
        match detail {
            ResultDetail::Tool {
                output: Structured::Inline(value),
            } => values.json(String::new(), value, 0),
            ResultDetail::Text { output } => {
                values.content("text", output);
                values.embedded_json("text", output);
            }
            ResultDetail::Shell {
                exit_code,
                stdout,
                stderr,
            } => {
                values.observed_int("exit_code", exit_code);
                values.content("stdout", stdout);
                values.content("stderr", stderr);
            }
            ResultDetail::Fetch { url, status, body } => {
                values.text("url", url);
                values.observed_int("status", status);
                values.content("body", body);
            }
            ResultDetail::File { content } => {
                if let Some(content) = content {
                    values.content("content", content);
                }
            }
            _ => values.unread(""),
        }
    }

    fn approval(&mut self, ev: &Event, approval: &'a Approval, out: &mut EventOut<'_>) {
        let e = out.e;
        // An empty scope, or one that is not a constant, grants nothing.
        let Some(use_term) = approval_use_atom(&approval.binding.scope)
            .as_deref()
            .and_then(|u| Term::sym(u).ok())
        else {
            return;
        };
        let digest_hex = approval.binding.request_digest.as_digest().to_hex();
        let fact = |pred: &'static str, args: Vec<Term>| {
            let mut all = vec![e.clone()];
            all.extend(args);
            Fact::fixed(pred, all)
        };
        out.facts.push(fact(
            "approval",
            vec![
                Term::str(&digest_hex),
                Term::fixed(approval_grade_atom(approval.grade)),
                use_term,
            ],
        ));
        out.facts.push(fact(
            "approval_meta",
            vec![
                Term::str(&digest_hex),
                Term::str(&approval.binding.requester),
                Term::str(approval.binding.trajectory_id.to_string()),
                Term::str(&approval.binding.policy_set_revision),
                Term::str(super::format_state_receipts(
                    &approval.binding.state_receipts,
                )),
                Term::str(&approval.binding.harness_build),
            ],
        ));
        if let Some(permitted_use) = permitted_use_atom(approval.binding.permitted_use)
            && let Some(context) = context_digest(&approval.binding.context)
            && !approval.binding.engine_version.trim().is_empty()
        {
            out.facts.push(fact(
                "approval_binding",
                vec![
                    Term::str(&digest_hex),
                    Term::str(context),
                    Term::fixed(permitted_use),
                    Term::str(&approval.binding.engine_version),
                ],
            ));
        }
        if ev
            .occurred_at()
            .known()
            .is_none_or(|t| *t >= approval.binding.expires_at)
        {
            out.facts.push(fact("approval_expired", vec![e.clone()]));
        } else {
            self.active_approvals
                .entry(ev.trajectory())
                .or_default()
                .entry(digest_hex)
                .or_default()
                .push((e.clone(), approval));
        }
        let components: Vec<ConfigComponent> = match &approval.binding.relied_on {
            ConfigReliance::All => ConfigComponent::ALL.to_vec(),
            ConfigReliance::Components(relied) => relied.components().keys().copied().collect(),
        };
        for comp in components {
            out.facts
                .push(fact("relied", vec![Term::sym_or_str(comp.as_str())]));
        }
    }

    fn review(&self, ev: &Event, review: &Review, out: &mut EventOut<'_>) {
        // Only a person (G3) may clear a fluent or replace a module output.
        if ev.actor().actor_type != ActorType::Human {
            return;
        }
        if let ReviewDisposition::Replace { .. } = &review.disposition {
            for subject in review.subjects.iter() {
                if let ReviewSubject::ModuleResult { source, module, .. } = subject
                    && let Some(subject) = self.event(ev.trajectory(), *source)
                {
                    out.facts.push(Fact::fixed(
                        "module_replaced",
                        vec![subject, Term::str(module)],
                    ));
                }
            }
            return;
        }
        let Some(fluent) = review_clear_fluent(review.disposition.as_str()) else {
            return;
        };
        for subject in review.subjects.iter() {
            if let ReviewSubject::Event { event } = *subject
                && let Some(subject) = self.event(ev.trajectory(), event)
            {
                out.facts.push(Fact::fixed(
                    "review_clear",
                    vec![out.e.clone(), subject, fluent.clone()],
                ));
            }
        }
    }

    fn config_observed(
        &mut self,
        ev: &Event,
        component: ConfigComponent,
        state: &ComponentState,
        out: &mut EventOut<'_>,
    ) {
        let e = out.e;
        let comp = Term::sym_or_str(component.as_str());
        let state_term = Term::fixed(match state {
            ComponentState::Known { .. } => "known",
            _ => "unknown",
        });
        let pred = if self.seen_components.insert((ev.trajectory(), component)) {
            "config_baseline"
        } else {
            self.prune_approvals(ev.trajectory(), component);
            "config_change"
        };
        out.facts
            .push(Fact::fixed(pred, vec![e.clone(), comp.clone(), state_term]));
        if let ComponentState::Known { visibility, .. } = state {
            let visibility = match visibility {
                Visibility::Watched => "watched",
                _ => "snapshot_only",
            };
            out.facts.push(Fact::fixed(
                "config_visibility",
                vec![e.clone(), comp, Term::fixed(visibility)],
            ));
        }
    }

    fn prune_approvals(&mut self, trajectory: TrajectoryId, comp: ConfigComponent) {
        if let Some(traj_apps) = self.active_approvals.get_mut(&trajectory) {
            traj_apps.retain(|_, apps| {
                apps.retain(|(_, app)| !super::approval_relies_on(&app.binding.relied_on, comp));
                !apps.is_empty()
            });
        }
    }

    fn link(&self, e: &Term, link: &Link, link_idx: usize, facts: &mut Vec<Fact>) {
        let rel = Term::sym_or_str(link.rel().as_str());
        let origin = origin_term(link.origin());
        let can_permit = link.origin().can_permit();
        match link.targets() {
            Targets::One(target) => {
                let target = self.target(target);
                facts.push(Fact::fixed(
                    "link",
                    vec![e.clone(), rel.clone(), target.clone(), origin],
                ));
                if can_permit {
                    facts.push(Fact::fixed("link_certain", vec![e.clone(), rel, target]));
                }
            }
            Targets::Ambiguous(candidates) => {
                let group = Term::fixed_fn("g", vec![e.clone(), rel.clone(), position(link_idx)]);
                facts.push(Fact::maybe_group(group.clone()));
                for candidate in candidates {
                    facts.push(
                        Fact::fixed(
                            "link_candidate",
                            vec![
                                e.clone(),
                                rel.clone(),
                                self.target(candidate),
                                origin.clone(),
                            ],
                        )
                        .maybe_one(group.clone()),
                    );
                }
            }
            Targets::Missing => {
                facts.push(Fact::fixed(
                    "link_missing",
                    vec![e.clone(), rel.clone(), origin],
                ));
                if can_permit {
                    facts.push(Fact::fixed("link_missing_certain", vec![e.clone(), rel]));
                }
            }
        }
    }
}

fn origin_term(origin: &Origin) -> Term {
    match origin {
        Origin::Instrumented => Term::fixed("instrumented"),
        Origin::Declared => Term::fixed("declared"),
        Origin::Reader(reader) => Term::fixed_fn("reader", vec![Term::str(reader.id())]),
        Origin::Matched { rule } => Term::fixed_fn("matched", vec![Term::str(rule.as_str())]),
        _ => Term::sym_or_str(origin.as_str()),
    }
}

/// The fluent a review disposition `clear:<fluent>` clears:
/// `low_integrity`, `in_context:<label>`, `<name>(<label>)` or `<label>`.
fn review_clear_fluent(disposition: &str) -> Option<Term> {
    let rest = disposition.trim().strip_prefix("clear:")?.trim();
    if let Some(info) = rest.strip_prefix("in_context:") {
        return Some(Term::fixed_fn("in_context", vec![Term::label(info)?]));
    }
    if let Some((name, arg)) = rest.split_once('(')
        && let Some(arg) = arg.strip_suffix(')')
    {
        let Term::Sym(name) = Term::label(name)? else {
            return None;
        };
        return Term::compound(name.as_str(), vec![Term::label(arg)?]).ok();
    }
    Term::label(rest)
}

/// Flattens one side of an event into `arg/3` or `result/3` facts, and tries
/// the pattern tables on each value. Pattern scanning continues past
/// [`MAX_VALUES_PER_EVENT`] up to [`MAX_SCAN_BYTES`] and [`MAX_SCAN_NODES`].
struct Values<'v, 'o> {
    pred: &'static str,
    unread_pred: &'static str,
    overflow_reason: &'static str,
    side: ValueSide,
    patterns: &'v PatternTable,
    out: &'v mut EventOut<'o>,
    read: usize,
    scanned_nodes: usize,
    scanned_bytes: usize,
    scalar_overflowed: bool,
    scan_overflowed: bool,
    emitted_incomplete_overflow: bool,
    /// Stop at a budget without stating the side unread or incomplete.
    quiet: bool,
}

impl<'v, 'o> Values<'v, 'o> {
    fn new(side: ValueSide, patterns: &'v PatternTable, out: &'v mut EventOut<'o>) -> Self {
        let (pred, unread_pred, overflow_reason) = match side {
            ValueSide::Arg => ("arg", "arg_unread", "arg_overflow"),
            ValueSide::Result => ("result", "result_unread", "result_overflow"),
        };
        Self {
            pred,
            unread_pred,
            overflow_reason,
            side,
            patterns,
            out,
            read: 0,
            scanned_nodes: 0,
            scanned_bytes: 0,
            scalar_overflowed: false,
            scan_overflowed: false,
            emitted_incomplete_overflow: false,
            quiet: false,
        }
    }

    fn unread(&mut self, path: &str) {
        self.out.facts.push(Fact::fixed(
            self.unread_pred,
            vec![self.out.e.clone(), Term::str(path)],
        ));
    }

    fn mark_overflow(&mut self, emit_whole_side_unread: bool) {
        if self.quiet {
            return;
        }
        if emit_whole_side_unread && !self.scalar_overflowed {
            self.scalar_overflowed = true;
            self.unread("");
        }
        if !self.emitted_incomplete_overflow {
            self.emitted_incomplete_overflow = true;
            self.out
                .facts
                .push(incomplete(self.out.e, self.overflow_reason));
            self.out.emit_unclassified();
        }
    }

    /// Count one more scalar fact; `false` once past [`MAX_VALUES_PER_EVENT`],
    /// after stating the whole side unread and overflow incomplete once.
    fn admit_scalar(&mut self) -> bool {
        if self.read < MAX_VALUES_PER_EVENT {
            self.read += 1;
            return true;
        }
        self.mark_overflow(true);
        false
    }

    fn admit_scan_node(&mut self) -> bool {
        if self.scan_overflowed {
            return false;
        }
        if self.scanned_nodes >= MAX_SCAN_NODES {
            self.scan_overflowed = true;
            self.mark_overflow(true);
            return false;
        }
        self.scanned_nodes += 1;
        true
    }

    fn matched(&mut self, path: &str, text: &str) {
        if self.scan_overflowed {
            return;
        }
        let next_bytes = self.scanned_bytes.saturating_add(text.len());
        if next_bytes > MAX_SCAN_BYTES {
            let remaining = MAX_SCAN_BYTES.saturating_sub(self.scanned_bytes);
            if remaining > 0 {
                let mut end = remaining.min(text.len());
                while end > 0 && !text.is_char_boundary(end) {
                    end -= 1;
                }
                let names: Vec<Term> = self
                    .patterns
                    .matches(self.side, path, &text[..end])
                    .collect();
                self.out.matches.extend(names);
            }
            self.scanned_bytes = MAX_SCAN_BYTES;
            self.scan_overflowed = true;
            self.mark_overflow(true);
            return;
        }
        self.scanned_bytes = next_bytes;
        let names: Vec<Term> = self.patterns.matches(self.side, path, text).collect();
        self.out.matches.extend(names);
    }

    fn value(&mut self, path: &str, value: Term) {
        self.out.facts.push(Fact::fixed(
            self.pred,
            vec![self.out.e.clone(), Term::str(path), value],
        ));
    }

    fn text(&mut self, path: &str, text: &str) {
        self.matched(path, text);
        if !self.admit_scalar() {
            return;
        }
        // The solver admits no string with a NUL in it.
        if text.len() <= MAX_VALUE_BYTES && !text.contains('\0') {
            self.value(path, Term::str(text));
        } else {
            self.unread(path);
        }
    }

    fn content(&mut self, path: &str, content: &Content) {
        match content.as_inline() {
            Some(text) => self.text(path, text),
            None => {
                if self.admit_scalar() {
                    self.unread(path);
                }
            }
        }
    }

    /// States the leaves of a text that is a JSON object or array beneath
    /// `path`, beside its whole-text facts, as the structured walk states a
    /// tool's output. They take their own budget and stop quietly at it: the
    /// whole text already says whether it was read.
    fn embedded_json(&mut self, path: &str, content: &Content) {
        let Some(text) = content.as_inline() else {
            return;
        };
        let first = text.trim_ascii_start().as_bytes().first();
        if !matches!(first, Some(b'{' | b'[')) || text.len() > MAX_SCAN_BYTES {
            return;
        }
        if let Ok(value) = serde_json::from_str::<Value>(text)
            && (value.is_object() || value.is_array())
        {
            let mut leaves = Values::new(self.side, self.patterns, &mut *self.out);
            leaves.quiet = true;
            leaves.json(path.to_owned(), &value, 0);
        }
    }

    fn observed_int(&mut self, path: &str, value: &Observed<i32>) {
        match value.known() {
            Some(n) => {
                self.matched(path, &n.to_string());
                if !self.admit_scalar() {
                    return;
                }
                match Term::int(i64::from(*n)) {
                    Ok(term) => self.value(path, term),
                    Err(_) => self.unread(path),
                }
            }
            None => {
                if self.admit_scalar() {
                    self.unread(path);
                }
            }
        }
    }

    fn json(&mut self, path: String, value: &Value, depth: usize) {
        if !self.admit_scan_node() {
            return;
        }
        match value {
            Value::Null => {}
            Value::Bool(b) => self.text(&path, if *b { "true" } else { "false" }),
            Value::String(s) => self.text(&path, s),
            Value::Number(n) => {
                self.matched(&path, &n.to_string());
                if !self.admit_scalar() {
                    return;
                }
                match number_term(n) {
                    Some(term) => self.value(&path, term),
                    None => self.unread(&path),
                }
            }
            Value::Array(_) | Value::Object(_) if depth >= MAX_VALUE_DEPTH => {
                if self.admit_scalar() {
                    self.unread(&path);
                }
                self.mark_overflow(false);
                self.scan_only(&path, value);
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    if self.scan_overflowed {
                        return;
                    }
                    self.child(&path, &index.to_string(), item, depth);
                }
            }
            Value::Object(map) => {
                for (key, item) in map {
                    if self.scan_overflowed {
                        return;
                    }
                    let escaped = if key.is_empty() {
                        "~2".to_owned()
                    } else {
                        key.replace('~', "~0").replace('/', "~1")
                    };
                    self.child(&path, &escaped, item, depth);
                }
            }
        }
    }

    fn child(&mut self, parent: &str, segment: &str, value: &Value, depth: usize) {
        let path = if parent.is_empty() && depth == 0 {
            segment.to_owned()
        } else {
            format!("{parent}/{segment}")
        };
        if path.len() > MAX_VALUE_BYTES || segment.contains('\0') {
            if depth > 0 && !parent.is_empty() && self.admit_scalar() {
                self.unread(parent);
            }
            self.mark_overflow(true);
            self.scan_only(parent, value);
            return;
        }
        self.json(path, value, depth + 1);
    }

    /// Scan scalar leaves beneath `root_value` against `PatternTable` without
    /// emitting scalar `arg`/`result` facts (used when a key contains NUL, a
    /// path exceeds `MAX_VALUE_BYTES`, or nesting exceeds `MAX_VALUE_DEPTH`).
    fn scan_only(&mut self, root_path: &str, root_value: &Value) {
        let mut stack: Vec<(String, &Value)> = vec![(root_path.to_owned(), root_value)];
        while let Some((path, value)) = stack.pop() {
            if !self.admit_scan_node() {
                return;
            }
            let cap = MAX_SCAN_NODES.saturating_sub(self.scanned_nodes) + 1;
            match value {
                Value::Null => {}
                Value::Bool(b) => self.matched(&path, if *b { "true" } else { "false" }),
                Value::String(s) => self.matched(&path, s),
                Value::Number(n) => self.matched(&path, &n.to_string()),
                Value::Array(items) => {
                    for (index, item) in items.iter().enumerate() {
                        if stack.len() >= cap {
                            break;
                        }
                        let seg = index.to_string();
                        let child_path = if path.is_empty() {
                            seg
                        } else if path.len() + 1 + seg.len() <= MAX_VALUE_BYTES {
                            format!("{path}/{seg}")
                        } else {
                            path.clone()
                        };
                        stack.push((child_path, item));
                    }
                }
                Value::Object(map) => {
                    for (key, item) in map {
                        if stack.len() >= cap {
                            break;
                        }
                        let child_path = if key.contains('\0') || key.len() > MAX_VALUE_BYTES {
                            path.clone()
                        } else {
                            let escaped = if key.is_empty() {
                                "~2".to_owned()
                            } else {
                                key.replace('~', "~0").replace('/', "~1")
                            };
                            let next = if path.is_empty() {
                                escaped
                            } else {
                                format!("{path}/{escaped}")
                            };
                            if next.len() <= MAX_VALUE_BYTES {
                                next
                            } else {
                                path.clone()
                            }
                        };
                        stack.push((child_path, item));
                    }
                }
            }
        }
    }
}

/// An integer in the record's range, including an integral float; `None`
/// for a fraction or a value out of range.
fn number_term(n: &serde_json::Number) -> Option<Term> {
    if let Some(i) = n.as_i64() {
        return Term::int(i).ok();
    }
    let f = n.as_f64()?;
    if f.fract() != 0.0 || !f.is_finite() || f.abs() > 4.0e9 {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "integral and bounded by the check above"
    )]
    Term::int(f as i64).ok()
}

/// Facts that derived results attach to events, by event index.
#[derive(Default)]
struct DerivedFacts<'a> {
    facts: HashMap<usize, Vec<Fact>>,
    /// Each event's recorded ToolEffect and ShellEffect Success outputs: the
    /// last current, observed result about the event.
    effects: HashMap<usize, RecordedEffects<'a>>,
    /// The weakest grade of the derived results attached to each event.
    grades: HashMap<usize, EvidenceGrade>,
    normalizer_majors: BTreeSet<u16>,
    unread_records: u64,
    unread_unclassified: u64,
    coverage_mismatches: usize,
    unprojected: BTreeMap<&'static str, usize>,
}

impl DerivedFacts<'_> {
    fn push(&mut self, idx: usize, fact: Fact) {
        self.facts.entry(idx).or_default().push(fact);
    }

    fn grade(&mut self, idx: usize, grade: EvidenceGrade) {
        self.grades
            .entry(idx)
            .and_modify(|g| *g = (*g).min(grade))
            .or_insert(grade);
    }
}

fn index_derived<'a>(
    unit: &ReplayUnit<'a>,
    options: &RecordOptions,
    order: &EventOrder<'_>,
    trajs: &[Term],
) -> DerivedFacts<'a> {
    let superseded: HashSet<DerivedId> = unit
        .derived
        .iter()
        .filter_map(DerivedResult::supersedes)
        .collect();
    let mut index = DerivedFacts::default();
    let e = |idx: usize| event_term(idx);

    for d in unit.derived {
        if superseded.contains(&d.event_id()) {
            continue;
        }
        let Some(&active_gen) = unit.active_generations.get(&d.trajectory()) else {
            continue;
        };
        let stale = d.inputs().iter().any(|input| match input {
            InputRef::Normalized { generation, .. } => *generation != active_gen,
            _ => false,
        });
        if stale {
            continue;
        }
        let traj_first = order.traj_first_idx.get(&d.trajectory()).copied();
        let traj_last = order.traj_last_idx.get(&d.trajectory()).copied();
        let lookup = |eid: EventId| order.index_of(d.trajectory(), eid);

        match d.body() {
            Derived::Gap(gap) => {
                let target = match gap {
                    Gap::Unparsed { raw } | Gap::Truncated { raw } => {
                        order.raw_to_first_event.get(raw).copied().or(traj_first)
                    }
                    Gap::DecisionMissing { action } | Gap::ChildMissing { action } => {
                        lookup(*action).or(traj_first)
                    }
                    _ => traj_first,
                };
                if let Some(idx) = target {
                    index.push(idx, incomplete(&e(idx), gap.kind()));
                }
            }
            Derived::Lapse { action, cause } => {
                if let Some(idx) = lookup(*action).or(traj_first) {
                    let reason = match cause {
                        LapseCause::InputEnded => "lapse_input_ended",
                        _ => "lapse",
                    };
                    index.push(idx, incomplete(&e(idx), reason));
                }
            }
            Derived::Abandonment { cause, .. } => {
                if let Some(idx) = traj_last {
                    let reason = match cause {
                        LapseCause::InputEnded => "abandonment_input_ended",
                        _ => "abandonment",
                    };
                    index.push(idx, incomplete(&e(idx), reason));
                }
            }
            // A derived seed is tighten-only: certain, and only restricting.
            // Taint is stated in the baseline pack's fluent shapes,
            // `low_integrity(Src)` and `in_context(Info, Src)`, with the
            // source `seed`, which no review names, so no review clears it.
            // State carried from another run is reconstructed evidence.
            Derived::Seed(seed) => {
                if let Some(idx) = traj_first {
                    index.grade(idx, EvidenceGrade::Reconstructed);
                    let tr = &trajs[idx];
                    for effect in seed.effects().iter() {
                        match effect {
                            SeedEffect::RaiseTaint { label } => {
                                if let Some(seed_term) = sanitize_atom(label).and_then(|label| {
                                    let source = Term::fixed("seed");
                                    let inner = if label == "low_integrity" {
                                        Term::fixed_fn("low_integrity", vec![source])
                                    } else {
                                        Term::fixed_fn(
                                            "in_context",
                                            vec![Term::sym(&label).ok()?, source],
                                        )
                                    };
                                    Some(Term::fixed_fn("fluent", vec![inner]))
                                }) {
                                    index.push(
                                        idx,
                                        Fact::fixed("seed", vec![tr.clone(), seed_term]),
                                    );
                                }
                            }
                            SeedEffect::CountTowardCap { target, amount, .. } => {
                                if let Some(key) = cap_key(target) {
                                    let n = i64::try_from(*amount)
                                        .unwrap_or(i64::MAX)
                                        .min(crate::fact::MAX_INT);
                                    let seed_term = Term::fixed_fn(
                                        "count",
                                        vec![key, Term::Int(i32::try_from(n).unwrap_or(0))],
                                    );
                                    index.push(
                                        idx,
                                        Fact::fixed("seed", vec![tr.clone(), seed_term]),
                                    );
                                } else {
                                    index.push(idx, incomplete(&e(idx), "unknown_seed_target"));
                                }
                            }
                            _ => {
                                index.push(idx, incomplete(&e(idx), "unknown_seed_effect"));
                            }
                        }
                    }
                }
            }
            Derived::Finding { output, .. }
                if options
                    .include_finding_transforms
                    .contains(d.transform().id()) =>
            {
                let target = match d.subject_record() {
                    Some(RecordRef::Normalized(eid)) => lookup(eid),
                    Some(RecordRef::Raw(rid)) => order.raw_to_first_event.get(&rid).copied(),
                    _ => traj_first,
                };
                if let Some(idx) = target {
                    index.grade(idx, d.grade());
                    let uncertain = d.grade() == EvidenceGrade::Reconstructed || d.lossy();
                    for label in extract_finding_tags(output) {
                        let Ok(label) = Term::sym(&label) else {
                            continue;
                        };
                        let tag =
                            Fact::fixed("tag", vec![e(idx), Term::fixed_fn("info", vec![label])]);
                        index.push(idx, if uncertain { tag.maybe() } else { tag });
                    }
                }
            }
            Derived::ModuleOutput {
                module,
                outcome,
                output_version,
                ..
            } => {
                if let Some(RecordRef::Normalized(eid)) = d.subject_record()
                    && let Some(idx) = lookup(eid)
                {
                    index.push(
                        idx,
                        Fact::fixed(
                            "module_outcome",
                            vec![
                                e(idx),
                                Term::str(module),
                                Term::sym_or_str(outcome.status().as_str()),
                            ],
                        ),
                    );
                    // A projected fact is certain, so an output that is not
                    // a plain observation states nothing beyond its outcome.
                    if let ModuleOutcome::Success { output, .. } = outcome
                        && d.grade() != EvidenceGrade::Reconstructed
                        && !d.lossy()
                    {
                        match module.as_str() {
                            TOOL_EFFECT => {
                                index.effects.entry(idx).or_default().tool = Some(output)
                            }
                            SHELL_EFFECT => {
                                index.effects.entry(idx).or_default().shell = Some(output);
                            }
                            _ => {}
                        }
                        if let Some(projector) =
                            options.module_projection.projectors.get(module.as_str())
                        {
                            match projector.project(*output_version, output, &e(idx)) {
                                Ok(facts) => {
                                    for fact in facts {
                                        index.push(idx, fact);
                                    }
                                }
                                Err(error) => {
                                    *index
                                        .unprojected
                                        .entry(projector.vocabulary().module())
                                        .or_default() += 1;
                                    if let Some(unread) = projector.unread(&error, &e(idx)) {
                                        index.push(idx, unread);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Derived::Coverage {
                unread,
                raw_total,
                raw_read,
            } => {
                if let Some(major) = d
                    .transform()
                    .version()
                    .split('.')
                    .next()
                    .and_then(|s| s.parse::<u16>().ok())
                {
                    index.normalizer_majors.insert(major);
                }
                let unread_count = unread
                    .iter()
                    .try_fold(0u64, |sum, kind| sum.checked_add(kind.count));
                let adds_up = unread_count
                    .and_then(|count| raw_read.checked_add(count))
                    .is_some_and(|sum| sum == *raw_total);
                let reason = if adds_up {
                    let unclassified = unread
                        .iter()
                        .filter(|kind| !kind.benign)
                        .fold(0u64, |sum, kind| sum.saturating_add(kind.count));
                    index.unread_records = index
                        .unread_records
                        .saturating_add(unread_count.unwrap_or(0));
                    index.unread_unclassified =
                        index.unread_unclassified.saturating_add(unclassified);
                    (unclassified > 0).then_some("unread_unclassified")
                } else {
                    index.coverage_mismatches += 1;
                    Some("coverage_mismatch")
                };
                if let (Some(reason), Some(idx)) = (reason, traj_first) {
                    index.push(idx, incomplete(&e(idx), reason));
                }
            }
            // Never facts: judgments, other engines' verdicts, findings
            // outside the allowlist and annotations no rule reads.
            _ => {}
        }
    }
    index
}

/// The count key of a derived seed's cap target.
fn cap_key(target: &CapTarget) -> Option<Term> {
    match target {
        CapTarget::LowIntegrity => Some(Term::fixed("low_integrity")),
        CapTarget::Tool { name } => Some(Term::fixed_fn("tool", vec![Term::str(name.trim())])),
        CapTarget::Argument { argument, class } => {
            let argument = argument.trim();
            (!argument.is_empty()).then_some(())?;
            Some(Term::fixed_fn(
                "argument",
                vec![Term::str(argument), Term::label(class)?],
            ))
        }
        CapTarget::Named(name) => {
            let name = name.trim();
            if let Some((functor, inner)) = name.split_once('(')
                && let Some(inner) = inner.strip_suffix(')')
            {
                let inner = inner.trim();
                return match functor.trim() {
                    "tool" => {
                        let inner = crate::fact::unquote(inner).unwrap_or_else(|| inner.to_owned());
                        Some(Term::fixed_fn("tool", vec![Term::str(inner)]))
                    }
                    functor @ ("facet" | "class" | "in_context" | "operation") => {
                        Term::compound(functor, vec![Term::label(inner)?]).ok()
                    }
                    _ => None,
                };
            }
            Term::label(name)
        }
        _ => None,
    }
}
