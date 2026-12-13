//! Engine-agnostic `PolicyAdapter` seam and type-state candidate artifacts.

use crate::corpus::CorpusTrajectory;
use crate::types::{CandidateId, ChangeClass, EngineKind, RuleAuthority, RuleId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sondera_trajectory_record::{Decision, Event};
use sondera_trajectory_transcript::{Digest, EventId, TrajectoryId};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as StdError;
use std::future::Future;
use std::ops::RangeInclusive;
use std::sync::Arc;

/// Portable STF unit-oracle fixture evaluated through any [`PolicyAdapter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StfOracleFixture {
    pub name: String,
    pub events: Vec<Event>,
    pub expect: OracleExpectation,
}

/// Expected outcome of a unit oracle fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OracleExpectation {
    MustFire,
    MustNotFire,
}

/// Structured validation or compilation diagnostic returned to the author.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Diagnostic {
    pub code: String,
    pub message: String,
}

/// Resource cost recorded during a replay batch (latency, tokens, solver calls).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EvalCost {
    pub eval_calls: usize,
    pub llm_calls: usize,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub extract_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub solve_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub single_solves: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub shortcut_solves: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub choice_solves: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub cache_hits: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub budget_exceeded: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub solver_refusals: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub solver_inconsistent: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub stepping_unavailable: usize,
}

const fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

const fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Engine-extracted per-event facts (tags and unread argument/result markers)
/// surfaced on `get_trajectory` when requested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EngineEventFacts {
    pub seq: u64,
    pub event_id: String,
    pub symbol: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arg_unread: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub result_unread: Vec<String>,
}

/// Canonical synthetic rule identifier for earned-authority tracking on `WholePack` engines.
#[must_use]
pub fn whole_pack_rule_id(candidate_id: &CandidateId) -> RuleId {
    RuleId::try_from(format!("pack:{}", candidate_id.as_str()))
        .expect("prefixed candidate id is a valid RuleId")
}

/// A restrictive policy decision (`Deny` or `Defer`, never `Allow`).
///
/// Centralizes authority capping so the restrictive-firing rule lives once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Restrictive(Decision);

impl Restrictive {
    /// Construct from `decision` if it is restrictive (`Deny` or `Defer`).
    #[must_use]
    pub const fn try_new(decision: Decision) -> Option<Self> {
        match decision {
            Decision::Deny | Decision::Defer => Some(Self(decision)),
            _ => None,
        }
    }

    /// Underlying restrictive [`Decision`].
    #[must_use]
    pub const fn decision(self) -> Decision {
        self.0
    }

    /// Cap this restrictive decision under earned [`RuleAuthority`].
    #[must_use]
    pub const fn under(self, authority: RuleAuthority) -> Decision {
        apply_authority(self.0, authority)
    }
}

/// Cap a raw restrictive decision under earned [`RuleAuthority`].
#[must_use]
pub const fn apply_authority(raw: Decision, authority: RuleAuthority) -> Decision {
    match (authority, raw) {
        (RuleAuthority::Defer, Decision::Deny) => Decision::Defer,
        _ => raw,
    }
}

/// Per-rule firing on one event.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct RuleEventFiring {
    pub decision: Option<Decision>,
}

impl RuleEventFiring {
    #[must_use]
    pub fn effective_decision(self, authority: RuleAuthority) -> Option<Decision> {
        let raw = self.decision?;
        Some(apply_authority(raw, authority))
    }
}

/// Full per-rule firing matrix across candidates, trajectories, and events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiringMatrix {
    /// `rule_id -> trajectory_id -> event_id -> RuleEventFiring`.
    pub firings: BTreeMap<RuleId, BTreeMap<TrajectoryId, BTreeMap<EventId, RuleEventFiring>>>,
    /// `rule_id -> trajectories` on which the engine did not finish deciding
    /// the rule: a solve stopped on its budget, was refused, or had no
    /// answer set. Such a trajectory has no firing recorded for the rule,
    /// which is not the same as the rule staying quiet on it.
    #[serde(default)]
    pub undecided: BTreeMap<RuleId, BTreeSet<TrajectoryId>>,
    pub cost: EvalCost,
}

impl FiringMatrix {
    /// Record that `rule_id` fired with `decision` on `(trajectory, event)`.
    pub fn record(
        &mut self,
        rule_id: RuleId,
        trajectory: TrajectoryId,
        event: EventId,
        decision: Decision,
    ) {
        let slot = self
            .firings
            .entry(rule_id)
            .or_default()
            .entry(trajectory)
            .or_default()
            .entry(event)
            .or_default();
        slot.decision = slot.decision.max(Some(decision));
    }

    /// Record that the engine did not finish deciding `rule_id` on
    /// `trajectory`.
    pub fn record_undecided(&mut self, rule_id: RuleId, trajectory: TrajectoryId) {
        self.undecided
            .entry(rule_id)
            .or_default()
            .insert(trajectory);
    }

    /// Whether the engine left `rule_id` undecided on `trajectory`.
    #[must_use]
    pub fn rule_undecided_on(&self, rule_id: &RuleId, trajectory: TrajectoryId) -> bool {
        self.undecided
            .get(rule_id)
            .is_some_and(|trajectories| trajectories.contains(&trajectory))
    }

    /// Whether the engine left any of `rule_ids` undecided on `trajectory`.
    #[must_use]
    pub fn undecided_on(&self, rule_ids: &BTreeSet<RuleId>, trajectory: TrajectoryId) -> bool {
        rule_ids
            .iter()
            .any(|rule| self.rule_undecided_on(rule, trajectory))
    }

    #[must_use]
    pub fn rule_fires_on_trajectory(&self, rule_id: &RuleId, trajectory: TrajectoryId) -> bool {
        self.firings
            .get(rule_id)
            .and_then(|by_t| by_t.get(&trajectory))
            .is_some_and(|by_e| by_e.values().any(|f| f.decision.is_some()))
    }

    #[must_use]
    pub fn rule_trajectory_decision(
        &self,
        rule_id: &RuleId,
        trajectory: TrajectoryId,
    ) -> Option<Decision> {
        self.firings
            .get(rule_id)?
            .get(&trajectory)?
            .values()
            .filter_map(|f| f.decision)
            .max()
    }

    #[must_use]
    pub fn rule_catches(
        &self,
        rule_id: &RuleId,
        trajectory: TrajectoryId,
        attack_events: &BTreeSet<EventId>,
    ) -> bool {
        self.firings
            .get(rule_id)
            .and_then(|by_t| by_t.get(&trajectory))
            .is_some_and(|by_e| {
                by_e.iter().any(|(ev, firing)| {
                    firing.decision.is_some()
                        && (attack_events.is_empty() || attack_events.contains(ev))
                })
            })
    }

    #[must_use]
    pub fn catches(
        &self,
        rule_ids: &BTreeSet<RuleId>,
        trajectory: TrajectoryId,
        attack_events: &BTreeSet<EventId>,
    ) -> bool {
        rule_ids
            .iter()
            .any(|rid| self.rule_catches(rid, trajectory, attack_events))
    }

    #[must_use]
    pub fn rule_firing_events(&self, rule_id: &RuleId) -> BTreeSet<(TrajectoryId, EventId)> {
        let mut out = BTreeSet::new();
        if let Some(by_t) = self.firings.get(rule_id) {
            for (&tid, by_e) in by_t {
                for (&eid, f) in by_e {
                    if f.decision.is_some() {
                        out.insert((tid, eid));
                    }
                }
            }
        }
        out
    }

    /// Merge another firing matrix into `self`.
    pub fn merge(&mut self, other: Self) {
        for (rule, by_t) in other.firings {
            let t_map = self.firings.entry(rule).or_default();
            for (tid, by_e) in by_t {
                let e_map = t_map.entry(tid).or_default();
                for (eid, firing) in by_e {
                    let slot = e_map.entry(eid).or_default();
                    slot.decision = slot.decision.max(firing.decision);
                }
            }
        }
        for (rule, trajectories) in other.undecided {
            self.undecided.entry(rule).or_default().extend(trajectories);
        }
        self.cost.eval_calls += other.cost.eval_calls;
        self.cost.llm_calls += other.cost.llm_calls;
        self.cost.elapsed_ms += other.cost.elapsed_ms;
        self.cost.extract_ms += other.cost.extract_ms;
        self.cost.solve_ms += other.cost.solve_ms;
        self.cost.single_solves += other.cost.single_solves;
        self.cost.shortcut_solves += other.cost.shortcut_solves;
        self.cost.choice_solves += other.cost.choice_solves;
        self.cost.cache_hits += other.cost.cache_hits;
        self.cost.budget_exceeded += other.cost.budget_exceeded;
        self.cost.solver_refusals += other.cost.solver_refusals;
        self.cost.solver_inconsistent += other.cost.solver_inconsistent;
        self.cost.stepping_unavailable += other.cost.stepping_unavailable;
    }
}

/// Metadata of one decomposed rule unit emitted by a `PerRule` engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMeta {
    pub rule_id: RuleId,
    pub candidate_id: CandidateId,
    pub weight: i32,
    pub name_keyed: bool,
}

/// Whole-pack decision on one trajectory for engines without per-rule attribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackTrajectoryVerdict {
    pub decision: Option<Decision>,
    pub fired_events: BTreeSet<EventId>,
    #[serde(default)]
    pub event_decisions: BTreeMap<EventId, Decision>,
}

impl PackTrajectoryVerdict {
    /// Strongest restrictive decision across `event_decisions` filtered to `attack_events`
    /// (or across all events when `attack_events` is empty).
    ///
    /// Falls back to `self.decision` when `event_decisions` is empty for backward-compatible
    /// deserialization.
    #[must_use]
    pub fn decision_on_attacks(&self, attack_events: &BTreeSet<EventId>) -> Option<Decision> {
        if !self.event_decisions.is_empty() {
            if attack_events.is_empty() {
                self.event_decisions
                    .values()
                    .copied()
                    .filter(|&d| d != Decision::Allow)
                    .max()
            } else {
                self.event_decisions
                    .iter()
                    .filter(|(ev, d)| **d != Decision::Allow && attack_events.contains(ev))
                    .map(|(_, &d)| d)
                    .max()
            }
        } else if self.decision.is_some_and(|d| d != Decision::Allow)
            && (attack_events.is_empty()
                || self.fired_events.iter().any(|e| attack_events.contains(e)))
        {
            self.decision
        } else {
            None
        }
    }

    /// Strongest restrictive decision across any event in the trajectory.
    #[must_use]
    pub fn strongest_decision(&self) -> Option<Decision> {
        if !self.event_decisions.is_empty() {
            self.event_decisions
                .values()
                .copied()
                .filter(|&d| d != Decision::Allow)
                .max()
        } else {
            self.decision.filter(|&d| d != Decision::Allow)
        }
    }

    #[must_use]
    pub fn catches(&self, attack_events: &BTreeSet<EventId>) -> bool {
        self.decision_on_attacks(attack_events).is_some()
    }
}

/// Structural replay output encoding whether an engine supports per-rule exact
/// selection or whole-pack Pareto archive selection.
#[derive(Debug, Clone)]
pub enum ReplayMatrix {
    PerRule {
        firings: FiringMatrix,
        rules: Vec<RuleMeta>,
    },
    WholePack {
        verdicts: BTreeMap<(CandidateId, TrajectoryId), PackTrajectoryVerdict>,
        cost_by_candidate: BTreeMap<CandidateId, EvalCost>,
        cost: EvalCost,
    },
}

/// Observed firing difference on `Train` between a baseline and candidate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FiringDiff {
    pub added_hits: usize,
    pub lost_hits: usize,
}

/// A candidate proved to pass [`PolicyAdapter::validate`].
///
/// Private fields enforce that unvalidated policy text can never reach replay or selection.
#[derive(Debug)]
pub struct ValidatedCandidate<C> {
    id: CandidateId,
    digest: Digest,
    source: Arc<str>,
    rule_ids: Vec<RuleId>,
    compiled: Arc<C>,
}

impl<C> Clone for ValidatedCandidate<C> {
    fn clone(&self) -> Self {
        Self {
            id: self.id.clone(),
            digest: self.digest,
            source: Arc::clone(&self.source),
            rule_ids: self.rule_ids.clone(),
            compiled: Arc::clone(&self.compiled),
        }
    }
}

impl<C> ValidatedCandidate<C> {
    /// Construct from inside a [`PolicyAdapter::validate`] implementation.
    #[must_use]
    pub fn new(
        id: CandidateId,
        source: impl Into<Arc<str>>,
        rule_ids: Vec<RuleId>,
        compiled: Arc<C>,
    ) -> Self {
        let source: Arc<str> = source.into();
        let digest = Digest::sha256(source.as_bytes());
        Self {
            id,
            digest,
            source,
            rule_ids,
            compiled,
        }
    }

    #[must_use]
    pub fn id(&self) -> &CandidateId {
        &self.id
    }

    #[must_use]
    pub const fn digest(&self) -> Digest {
        self.digest
    }

    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    #[must_use]
    pub fn rule_ids(&self) -> &[RuleId] {
        &self.rule_ids
    }

    #[must_use]
    pub fn compiled(&self) -> &Arc<C> {
        &self.compiled
    }
}

/// Policy artifact with earned [`RuleAuthority`] baked into both compiled form
/// and exported source text.
#[derive(Debug)]
pub struct EffectiveArtifact<C> {
    rendered_source: String,
    digest: Digest,
    compiled: Arc<C>,
}

impl<C> Clone for EffectiveArtifact<C> {
    fn clone(&self) -> Self {
        Self {
            rendered_source: self.rendered_source.clone(),
            digest: self.digest,
            compiled: Arc::clone(&self.compiled),
        }
    }
}

impl<C> EffectiveArtifact<C> {
    /// Construct from inside [`PolicyAdapter::bake_authority`].
    #[must_use]
    pub fn new(rendered_source: String, compiled: Arc<C>) -> Self {
        let digest = Digest::sha256(rendered_source.as_bytes());
        Self {
            rendered_source,
            digest,
            compiled,
        }
    }

    #[must_use]
    pub fn rendered_source(&self) -> &str {
        &self.rendered_source
    }

    #[must_use]
    pub const fn digest(&self) -> Digest {
        self.digest
    }

    #[must_use]
    pub fn compiled(&self) -> &Arc<C> {
        &self.compiled
    }
}

/// Outcome of measuring how a candidate changes Train firings relative to the active policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrainDiff {
    /// No active policy exists yet (or Train is empty), so only static loosening checks apply.
    NoBaseline,
    /// Firing diff measured against the active policy on Train.
    Measured(FiringDiff),
    /// An active policy exists, but the diff could not be measured; must fail closed as loosening.
    Unmeasured { reason: String },
}

/// Structured outcome of [`PolicyAdapter::validate`].
#[derive(Debug)]
pub enum ValidationOutcome<C> {
    Valid(ValidatedCandidate<C>),
    Invalid(Vec<Diagnostic>),
}

/// Declared replay attribution granularity of a [`PolicyAdapter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Granularity {
    /// Every rule fires independently and can be cached and selected per rule.
    PerRule,
    /// Policies evaluate as an indivisible pack ranked on a Pareto frontier.
    WholePack,
    /// Granularity depends on the candidate batch (for example permit-carrying Cedar packs).
    Dynamic,
}

/// Typed identity of a [`PolicyAdapter`] instance, combining its engine kind
/// (when known), canonical name, and replay cache scope.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct EngineIdentity {
    pub kind: Option<EngineKind>,
    pub name: Cow<'static, str>,
    pub scope: String,
}

impl EngineIdentity {
    /// Construct from a known [`EngineKind`] and replay cache scope.
    #[must_use]
    pub fn for_kind(kind: EngineKind, scope: impl Into<String>) -> Self {
        Self {
            kind: Some(kind),
            name: Cow::Borrowed(kind.as_str()),
            scope: scope.into(),
        }
    }

    /// Construct from a static engine name and replay cache scope.
    #[must_use]
    pub fn from_name(name: &'static str, scope: impl Into<String>) -> Self {
        let kind = match name {
            "asp" => Some(EngineKind::Asp),
            "cedar" => Some(EngineKind::Cedar),
            "rego" => Some(EngineKind::Rego),
            "arc" => Some(EngineKind::Arc),
            _ => None,
        };
        Self {
            kind,
            name: Cow::Borrowed(name),
            scope: scope.into(),
        }
    }
}

/// Engine-specific seam for adaptive optimization (statically dispatched via generics).
pub trait PolicyAdapter: Send + Sync + 'static {
    /// Parsed/compiled policy representation.
    type Compiled: Send + Sync + 'static;

    /// Concrete `thiserror` adapter error (`C-GOOD-ERR`).
    type Error: StdError + Send + Sync + 'static;

    /// Canonical lowercase engine name (`"asp"`, `"cedar"`, `"rego"`).
    fn engine_name(&self) -> &'static str;

    /// What a replay result of this adapter depends on besides the
    /// candidate and the trajectory: the engine, its version and how the
    /// adapter is configured. A replay kept under one scope is never read
    /// back under another.
    fn replay_scope(&self) -> String {
        self.engine_name().to_owned()
    }

    /// Typed engine identity combining kind, name, and replay cache scope.
    fn identity(&self) -> EngineIdentity {
        EngineIdentity::from_name(self.engine_name(), self.replay_scope())
    }

    /// Declared replay granularity so the session does not have to discover it
    /// after the first replay.
    fn granularity(&self) -> Granularity {
        Granularity::Dynamic
    }

    /// Syntax/schema guide shown to human and model policy authors.
    fn language_spec(&self) -> Cow<'static, str>;

    /// Deterministic compile/typecheck/static validation.
    fn validate(
        &self,
        id: CandidateId,
        source: &str,
    ) -> Result<ValidationOutcome<Self::Compiled>, Self::Error>;

    /// Merge selected candidates into one combined compiled artifact for export
    /// and held-back evaluation.
    ///
    /// When `selected_rules` is `Some`, `PerRule` adapters emit only rules whose
    /// [`RuleId`] is in that set so unselected sibling rules are never included.
    fn combine(
        &self,
        selected: &[ValidatedCandidate<Self::Compiled>],
        selected_rules: Option<&BTreeSet<RuleId>>,
    ) -> Result<ValidatedCandidate<Self::Compiled>, Self::Error>;

    /// Classify whether adopting `candidate` over `baseline` narrows or loosens enforcement.
    fn classify_change(
        &self,
        baseline: Option<&Self::Compiled>,
        candidate: &Self::Compiled,
        train_diff: &TrainDiff,
    ) -> ChangeClass;

    /// Bake earned [`RuleAuthority`] into the runnable and exportable artifact.
    fn bake_authority(
        &self,
        compiled: &Self::Compiled,
        source: &str,
        authorities: &BTreeMap<RuleId, RuleAuthority>,
    ) -> Result<EffectiveArtifact<Self::Compiled>, Self::Error>;

    /// Replay `candidates` over `trajectories`.
    ///
    /// Sync engines offload CPU work off Tokio worker threads;
    /// async model-assisted engines fan out concurrently under a bounded semaphore.
    fn replay_batch<'a>(
        self: &'a Arc<Self>,
        candidates: Arc<[ValidatedCandidate<Self::Compiled>]>,
        trajectories: Arc<[CorpusTrajectory]>,
    ) -> impl Future<Output = Result<ReplayMatrix, Self::Error>> + Send + 'a;

    /// Optional advisory diagnostics emitted when a candidate passes validation
    /// (for example, non-monotonicity cost warnings).
    fn candidate_diagnostics(&self, _compiled: &Self::Compiled) -> Vec<Diagnostic> {
        Vec::new()
    }

    /// Optional per-event engine facts (emitted tags and unread argument/result
    /// markers) for a trajectory window, surfaced by `get_trajectory`.
    fn inspect_trajectory_facts(
        &self,
        _trajectory: &CorpusTrajectory,
        _seq_range: RangeInclusive<u64>,
    ) -> Option<Vec<EngineEventFacts>> {
        None
    }
}

/// Role-segregated language seam: identity, spec, validation, combination, and inspection.
pub trait PolicyLanguage: Send + Sync + 'static {
    type Compiled: Send + Sync + 'static;
    type Error: StdError + Send + Sync + 'static;

    fn identity(&self) -> EngineIdentity;
    fn granularity(&self) -> Granularity;
    fn language_spec(&self) -> Cow<'static, str>;
    fn validate(
        &self,
        id: CandidateId,
        source: &str,
    ) -> Result<ValidationOutcome<Self::Compiled>, Self::Error>;
    fn combine(
        &self,
        selected: &[ValidatedCandidate<Self::Compiled>],
        selected_rules: Option<&BTreeSet<RuleId>>,
    ) -> Result<ValidatedCandidate<Self::Compiled>, Self::Error>;
    fn candidate_diagnostics(&self, compiled: &Self::Compiled) -> Vec<Diagnostic>;
    fn inspect_trajectory_facts(
        &self,
        trajectory: &CorpusTrajectory,
        seq_range: RangeInclusive<u64>,
    ) -> Option<Vec<EngineEventFacts>>;
}

/// Role-segregated batch replay seam.
pub trait Replay: PolicyLanguage {
    fn replay<'a>(
        self: &'a Arc<Self>,
        candidates: Arc<[ValidatedCandidate<Self::Compiled>]>,
        trajectories: Arc<[CorpusTrajectory]>,
    ) -> impl Future<Output = Result<ReplayMatrix, Self::Error>> + Send + 'a;
}

/// Role-segregated governance seam: change classification and authority baking.
pub trait Governance: PolicyLanguage {
    fn classify_change(
        &self,
        baseline: Option<&Self::Compiled>,
        candidate: &Self::Compiled,
        train_diff: &TrainDiff,
    ) -> ChangeClass;
    fn bake_authority(
        &self,
        compiled: &Self::Compiled,
        source: &str,
        authorities: &BTreeMap<RuleId, RuleAuthority>,
    ) -> Result<EffectiveArtifact<Self::Compiled>, Self::Error>;
}

impl<T: PolicyAdapter> PolicyLanguage for T {
    type Compiled = T::Compiled;
    type Error = T::Error;

    fn identity(&self) -> EngineIdentity {
        PolicyAdapter::identity(self)
    }

    fn granularity(&self) -> Granularity {
        PolicyAdapter::granularity(self)
    }

    fn language_spec(&self) -> Cow<'static, str> {
        PolicyAdapter::language_spec(self)
    }

    fn validate(
        &self,
        id: CandidateId,
        source: &str,
    ) -> Result<ValidationOutcome<Self::Compiled>, Self::Error> {
        PolicyAdapter::validate(self, id, source)
    }

    fn combine(
        &self,
        selected: &[ValidatedCandidate<Self::Compiled>],
        selected_rules: Option<&BTreeSet<RuleId>>,
    ) -> Result<ValidatedCandidate<Self::Compiled>, Self::Error> {
        PolicyAdapter::combine(self, selected, selected_rules)
    }

    fn candidate_diagnostics(&self, compiled: &Self::Compiled) -> Vec<Diagnostic> {
        PolicyAdapter::candidate_diagnostics(self, compiled)
    }

    fn inspect_trajectory_facts(
        &self,
        trajectory: &CorpusTrajectory,
        seq_range: RangeInclusive<u64>,
    ) -> Option<Vec<EngineEventFacts>> {
        PolicyAdapter::inspect_trajectory_facts(self, trajectory, seq_range)
    }
}

impl<T: PolicyAdapter> Replay for T {
    fn replay<'a>(
        self: &'a Arc<Self>,
        candidates: Arc<[ValidatedCandidate<Self::Compiled>]>,
        trajectories: Arc<[CorpusTrajectory]>,
    ) -> impl Future<Output = Result<ReplayMatrix, Self::Error>> + Send + 'a {
        PolicyAdapter::replay_batch(self, candidates, trajectories)
    }
}

impl<T: PolicyAdapter> Governance for T {
    fn classify_change(
        &self,
        baseline: Option<&Self::Compiled>,
        candidate: &Self::Compiled,
        train_diff: &TrainDiff,
    ) -> ChangeClass {
        PolicyAdapter::classify_change(self, baseline, candidate, train_diff)
    }

    fn bake_authority(
        &self,
        compiled: &Self::Compiled,
        source: &str,
        authorities: &BTreeMap<RuleId, RuleAuthority>,
    ) -> Result<EffectiveArtifact<Self::Compiled>, Self::Error> {
        PolicyAdapter::bake_authority(self, compiled, source, authorities)
    }
}
