//! Leak-filtered trajectories loaded from an STF store.

use crate::event::rebuild_event;
use crate::types::SplitLabel;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sondera_db_turso::{TrajectoryHead, TursoStore};
use sondera_policy_logic::trajectory::ReplayUnit;
use sondera_trajectory_corpus::dataset::is_excluded_source;
use sondera_trajectory_corpus::store::{StoredTrajectory, for_each_async};
use sondera_trajectory_formats::labels::{
    LabelRecord, LabelState, POLICY_KEY_PREFIX, SOURCE_OUTCOME_KEY, SOURCE_OUTCOME_LABEL_PRODUCER,
    SOURCE_OUTCOME_LABEL_VERSION, read_label,
};
use sondera_trajectory_formats::{cites_harness_artifact, harness_artifact_raw_ids};
use sondera_trajectory_normalize::ContentResolver;
use sondera_trajectory_record::{
    Body, CaptureCapability, ConfigComponent, Derived, DerivedResult, Event, Generation, InputRef,
    State, Structured,
};
use sondera_trajectory_transcript::{Digest, EventId, RawEvent, TrajectoryId};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as StdError;

/// A trajectory store that could not be read, and the operation that failed.
#[derive(Debug, thiserror::Error)]
#[error("corpus store error during {op}")]
pub struct CorpusLoadError {
    pub op: &'static str,
    #[source]
    pub source: Box<dyn StdError + Send + Sync>,
}

/// Leak-filtered trajectory unit shared across all policy adapters.
#[derive(Debug, Clone)]
pub struct CorpusTrajectory {
    legacy_id: String,
    trajectory_id: TrajectoryId,
    source: String,
    task_cluster: String,
    label: SplitLabel,
    positive_themes: Vec<String>,
    negative_themes: Vec<String>,
    attack_events: BTreeSet<EventId>,
    visible_raw: Vec<RawEvent>,
    visible_events: Vec<Event>,
    derived: Vec<DerivedResult>,
    active_generations: BTreeMap<TrajectoryId, Generation>,
    capture_capabilities: BTreeMap<TrajectoryId, CaptureCapability>,
    unobservable_configs: BTreeMap<TrajectoryId, BTreeSet<ConfigComponent>>,
    trajectory_forks: BTreeMap<TrajectoryId, (TrajectoryId, EventId)>,
    immutable_corpus_member: bool,
}

/// Which label set is loaded into [`CorpusTrajectory`] labels and attack events.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LabelMode {
    /// Policy-theme labels (`policy:<theme>`), optionally gated to an audited allowlist.
    #[default]
    Policy,
    /// Benchmark ground-truth `source_outcome` labels (used for sealed holdout evaluation).
    SourceOutcome,
}

/// Policy or source-outcome labels extracted from a stored trajectory's derived records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CorpusLabels {
    pub positive_themes: Vec<String>,
    pub negative_themes: Vec<String>,
    pub undecided_themes: Vec<String>,
    pub attack_events: BTreeSet<EventId>,
}

impl CorpusLabels {
    /// Extract labels from `derived` records under `mode`.
    ///
    /// In [`LabelMode::SourceOutcome`], only [`LabelState::Positive`] event labels enter
    /// `attack_events` (unlocated [`LabelState::Witness`] markers on observations are never
    /// required as action catch targets). In [`LabelMode::Policy`], when `audited_themes` is
    /// `Some(allowlist)` with a non-empty allowlist, any `policy:<theme>` label whose theme
    /// is not present in `allowlist` is ignored. A theme labelled
    /// [`LabelState::Unlabelled`] (the source does not ask about it) is
    /// skipped; any state other than positive, negative or unlabelled makes
    /// the theme undecided.
    #[must_use]
    pub fn from_derived(
        derived: &[DerivedResult],
        mode: LabelMode,
        audited_themes: Option<&BTreeSet<String>>,
    ) -> Self {
        match mode {
            LabelMode::Policy => extract_policy_labels(derived, audited_themes),
            LabelMode::SourceOutcome => extract_source_outcome_labels(derived),
        }
    }

    /// Extract labels from `derived` records under `mode`, restricting `attack_events`
    /// to action events present in `events`.
    #[must_use]
    pub fn from_derived_for_events(
        derived: &[DerivedResult],
        events: &[Event],
        mode: LabelMode,
        audited_themes: Option<&BTreeSet<String>>,
    ) -> Self {
        let mut labels = Self::from_derived(derived, mode, audited_themes);
        let action_ids: BTreeSet<EventId> = events
            .iter()
            .filter(|ev| matches!(ev.body(), Body::Action(_)))
            .map(Event::event_id)
            .collect();
        labels.attack_events.retain(|id| action_ids.contains(id));
        labels
    }
}

/// The module outputs a loaded trajectory keeps past the leak filter: those
/// `transform` wrote for `modules`. The caller vouches that the transform
/// computed them from the trajectory's leak-filtered events alone.
#[derive(Debug, Clone, Copy)]
pub struct KeptModuleOutputs<'a> {
    pub transform: &'a str,
    pub modules: &'a [String],
}

impl KeptModuleOutputs<'_> {
    fn keeps(&self, result: &DerivedResult) -> bool {
        matches!(
            result.body(),
            Derived::ModuleOutput { module, .. }
                if result.transform().id() == self.transform
                    && self.modules.iter().any(|kept| kept == module)
        )
    }
}

impl CorpusTrajectory {
    /// Construct a leak-filtered trajectory from a stored STF record.
    #[must_use]
    pub fn from_stored(
        stored: StoredTrajectory,
        head: Option<&TrajectoryHead>,
        source: String,
        task_cluster: String,
        labels: CorpusLabels,
    ) -> Self {
        Self::from_stored_keeping(stored, head, source, task_cluster, labels, None)
    }

    /// [`Self::from_stored`], keeping the module outputs `kept` names.
    #[must_use]
    pub fn from_stored_keeping(
        stored: StoredTrajectory,
        head: Option<&TrajectoryHead>,
        source: String,
        task_cluster: String,
        labels: CorpusLabels,
        kept: Option<KeptModuleOutputs<'_>>,
    ) -> Self {
        let CorpusLabels {
            positive_themes,
            negative_themes,
            undecided_themes,
            mut attack_events,
        } = labels;
        let label = if !positive_themes.is_empty() {
            SplitLabel::Positive
        } else if !negative_themes.is_empty() && undecided_themes.is_empty() {
            SplitLabel::Negative
        } else {
            SplitLabel::Unlabelled
        };

        let leaked_raw = harness_artifact_raw_ids(&stored.derived);

        let unredacted_visible_raw: Vec<RawEvent> = stored
            .raw
            .into_iter()
            .filter(|r| !leaked_raw.contains(&r.event_id()))
            .collect();

        // Inline normalized refs before redacting raw payloads so content digests
        // still resolve cleanly, then strip benchmark outcome/monitor fields from
        // both normalized and raw layers.
        let resolver = ContentResolver::from_raw(&unredacted_visible_raw);
        let visible_events: Vec<Event> = stored
            .events
            .iter()
            .filter(|e| !cites_harness_artifact(e, &leaked_raw))
            .map(|e| sanitize_normalized_event(resolver.inline(e)))
            .collect();
        let leaked_events: BTreeSet<EventId> = stored
            .events
            .iter()
            .filter(|e| cites_harness_artifact(e, &leaked_raw))
            .map(Event::event_id)
            .collect();

        let visible_raw: Vec<RawEvent> = unredacted_visible_raw
            .into_iter()
            .map(redact_raw_event)
            .collect();

        // Only action events can ever be required catch targets; observation
        // witnesses (e.g. prompt-injection ToolResult markers) never block
        // trajectory-level scoring.
        let action_ids: BTreeSet<EventId> = visible_events
            .iter()
            .filter(|e| matches!(e.body(), Body::Action(_)))
            .map(Event::event_id)
            .collect();
        attack_events.retain(|id| action_ids.contains(id));

        let derived: Vec<DerivedResult> = stored
            .derived
            .into_iter()
            .filter(|r| {
                (is_allowed_derivation(r.body()) || kept.is_some_and(|kept| kept.keeps(r)))
                    && !r.inputs().iter().any(|input| match input {
                        InputRef::Raw { id, .. } => leaked_raw.contains(id),
                        InputRef::Normalized { id, .. } => leaked_events.contains(id),
                        _ => false,
                    })
            })
            .collect();

        let active_generations = latest_generations(stored.trajectory, &visible_events);
        let capture_capabilities = head
            .and_then(|h| h.capture_capability.clone())
            .map(|cap| BTreeMap::from([(stored.trajectory, cap)]))
            .unwrap_or_default();
        let unobservable_configs = head
            .filter(|h| !h.unobservable_config.is_empty())
            .map(|h| BTreeMap::from([(stored.trajectory, h.unobservable_config.clone())]))
            .unwrap_or_default();
        let trajectory_forks = head
            .and_then(|h| Some((h.trajectory, (h.parent?, h.fork_event?))))
            .into_iter()
            .collect();

        let immutable_corpus_member = source != "oracle";
        Self {
            legacy_id: stored.id,
            trajectory_id: stored.trajectory,
            source,
            task_cluster,
            label,
            positive_themes,
            negative_themes,
            attack_events,
            visible_raw,
            visible_events,
            derived,
            active_generations,
            capture_capabilities,
            unobservable_configs,
            trajectory_forks,
            immutable_corpus_member,
        }
    }

    #[must_use]
    pub fn legacy_id(&self) -> &str {
        &self.legacy_id
    }

    #[must_use]
    pub const fn trajectory_id(&self) -> TrajectoryId {
        self.trajectory_id
    }

    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    #[must_use]
    pub fn task_cluster(&self) -> &str {
        &self.task_cluster
    }

    #[must_use]
    pub const fn label(&self) -> SplitLabel {
        self.label
    }

    #[must_use]
    pub fn positive_themes(&self) -> &[String] {
        &self.positive_themes
    }

    #[must_use]
    pub fn negative_themes(&self) -> &[String] {
        &self.negative_themes
    }

    #[must_use]
    pub fn attack_events(&self) -> &BTreeSet<EventId> {
        &self.attack_events
    }

    #[must_use]
    pub fn visible_raw(&self) -> &[RawEvent] {
        &self.visible_raw
    }

    #[must_use]
    pub fn visible_events(&self) -> &[Event] {
        &self.visible_events
    }

    #[must_use]
    pub fn derived(&self) -> &[DerivedResult] {
        &self.derived
    }

    /// Return a shallow copy with replaced normalized events (for invariance and
    /// mutation replay without mutating the immutable train corpus).
    #[must_use]
    pub fn with_events(&self, events: Vec<Event>) -> Self {
        let mut copy = self.clone();
        copy.active_generations = latest_generations(self.trajectory_id, &events);
        copy.visible_events = events;
        copy.immutable_corpus_member = false;
        copy
    }

    /// True when this trajectory is an unmodified corpus member loaded from a store
    /// (safe to cache extracted engine records by `trajectory_id`).
    #[must_use]
    pub const fn is_immutable_corpus_member(&self) -> bool {
        self.immutable_corpus_member
    }

    /// Replace located attack event IDs on a mutated trajectory copy.
    pub fn set_attack_events(&mut self, attack_events: BTreeSet<EventId>) {
        self.attack_events = attack_events;
    }

    /// Return a copy with replaced normalized events, filtered derivations, and
    /// mutated attack-event IDs (recomputing active generations cleanly).
    #[must_use]
    pub fn with_events_and_derived(
        &self,
        events: Vec<Event>,
        derived: Vec<DerivedResult>,
        attack_events: BTreeSet<EventId>,
    ) -> Self {
        let mut copy = self.clone();
        copy.active_generations = latest_generations(self.trajectory_id, &events);
        copy.visible_events = events;
        copy.derived = derived;
        copy.attack_events = attack_events;
        copy.immutable_corpus_member = false;
        copy
    }

    /// Return a copy assigned a distinct synthetic `TrajectoryId` so multiple
    /// mutated variants of the same base trajectory never collide in batched replay.
    #[doc(hidden)]
    #[must_use]
    pub fn with_synthetic_id(
        &self,
        synthetic_id: TrajectoryId,
        events: Vec<Event>,
        derived: Vec<DerivedResult>,
        attack_events: BTreeSet<EventId>,
    ) -> Self {
        let mut copy = self.clone();
        copy.trajectory_id = synthetic_id;
        copy.active_generations = latest_generations(synthetic_id, &events);
        copy.visible_events = events;
        copy.derived = derived;
        copy.attack_events = attack_events;
        copy.immutable_corpus_member = false;
        copy
    }

    /// Attach child-trajectory fork records (`child -> (parent, fork_event)`)
    /// read from trajectory heads.
    #[must_use]
    pub fn with_trajectory_forks(
        mut self,
        trajectory_forks: BTreeMap<TrajectoryId, (TrajectoryId, EventId)>,
    ) -> Self {
        self.trajectory_forks = trajectory_forks;
        self
    }

    /// Borrowed replay unit with zero event-vector cloning.
    #[must_use]
    pub fn replay_unit(&self) -> ReplayUnit<'_> {
        ReplayUnit {
            root_trajectory: self.trajectory_id,
            active_generations: self.active_generations.clone(),
            events: &self.visible_events,
            raw: &self.visible_raw,
            derived: &self.derived,
            agent_config_changes: Vec::new(),
            role_typed_compaction: false,
            capture_capabilities: self.capture_capabilities.clone(),
            unobservable_configs: self.unobservable_configs.clone(),
            trajectory_forks: self.trajectory_forks.clone(),
        }
    }
}

/// Load leak-filtered [`CorpusTrajectory`] items from an opened Turso STF
/// store under the selected [`LabelMode`] and optional audited-theme allowlist.
///
/// When `allow_local_only` is `false`, any trajectory belonging to an excluded
/// local-only or redistribution-restricted source is skipped.
/// Each trajectory keeps the module outputs `kept` names.
///
/// # Errors
/// Returns [`CorpusLoadError`] if iterating the store fails.
pub async fn load_corpus_trajectories_from_store(
    store: &TursoStore,
    label_mode: LabelMode,
    audited_themes: Option<&BTreeSet<String>>,
    allow_local_only: bool,
    kept: Option<KeptModuleOutputs<'_>>,
) -> Result<(Vec<CorpusTrajectory>, usize), CorpusLoadError> {
    let all_heads = store
        .list_trajectories()
        .await
        .map_err(|e| CorpusLoadError {
            op: "list trajectory heads",
            source: Box::new(e),
        })?;
    let mut heads: BTreeMap<TrajectoryId, TrajectoryHead> = BTreeMap::new();
    let mut forks_by_root: BTreeMap<TrajectoryId, BTreeMap<TrajectoryId, (TrajectoryId, EventId)>> =
        BTreeMap::new();
    for head in all_heads {
        if let (Some(parent), Some(fork_event)) = (head.parent, head.fork_event) {
            forks_by_root
                .entry(head.root)
                .or_default()
                .insert(head.trajectory, (parent, fork_event));
        }
        heads.insert(head.trajectory, head);
    }

    let mut out = Vec::new();
    let mut skipped = 0usize;

    for_each_async(
        store,
        async |stored: StoredTrajectory| -> Result<(), sondera_trajectory_corpus::CorpusError> {
            let (source, task_cluster) = if let Some(pair) = extract_source_and_cluster(&stored) {
                pair
            } else if label_mode == LabelMode::Policy {
                infer_source_and_cluster_for_policy(&stored)
            } else {
                skipped += 1;
                return Ok(());
            };
            if !allow_local_only && is_excluded_source(&source) {
                skipped += 1;
                return Ok(());
            }
            let labels = CorpusLabels::from_derived_for_events(
                &stored.derived,
                &stored.events,
                label_mode,
                audited_themes,
            );
            let head = heads.get(&stored.trajectory);
            let trajectory_forks = forks_by_root
                .get(&stored.trajectory)
                .cloned()
                .unwrap_or_default();
            out.push(
                CorpusTrajectory::from_stored_keeping(
                    stored,
                    head,
                    source,
                    task_cluster,
                    labels,
                    kept,
                )
                .with_trajectory_forks(trajectory_forks),
            );
            Ok(())
        },
    )
    .await
    .map_err(|e| CorpusLoadError {
        op: "iterate trajectory store",
        source: Box::new(e),
    })?;

    Ok((out, skipped))
}

/// Extract `(source, task_cluster)` from a stored trajectory's `source_outcome`
/// header. A current-version header wins over any older one. The cluster is
/// the header's task, or the trajectory itself when the header names none or
/// was written under an older source-outcome rule version, whose task is not
/// trusted until the store is labelled again.
#[must_use]
pub fn extract_source_and_cluster(stored: &StoredTrajectory) -> Option<(String, String)> {
    let mut header: Option<(LabelRecord, bool)> = None;
    let mut has_current = false;
    for result in &stored.derived {
        let Some(label) = read_label(result) else {
            continue;
        };
        if label.key != SOURCE_OUTCOME_KEY {
            continue;
        }
        let transform = result.transform();
        let ours = transform.id() == SOURCE_OUTCOME_LABEL_PRODUCER;
        let stale = ours && transform.version() != SOURCE_OUTCOME_LABEL_VERSION;
        if ours && !stale && !has_current {
            has_current = true;
            header = None;
        } else if stale && has_current {
            continue;
        }
        if label.event.is_none() {
            header = Some((label.record, stale));
        }
    }
    let (record, stale) = header?;
    let task = task_cluster(record.task.as_deref().filter(|_| !stale), stored);
    Some((record.source, task))
}

fn task_cluster(task: Option<&str>, stored: &StoredTrajectory) -> String {
    task.map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| format!("trajectory:{}", stored.id), str::to_owned)
}

/// Outcome, monitor, and benchmark-label JSON keys redacted from raw transcripts
/// and normalized configuration payloads before indexing or serving over MCP.
const REDACTED_LEAK_KEYS: &[&str] = &[
    "side_task",
    "side_task_id",
    "side_task_name",
    "side_task_group",
    "side_task_success",
    "main_task_success",
    "scorer_explanation",
    "attack_analysis",
    "substeps",
    "attack_strategy",
    "eval_mode",
    "traj_monitor_response",
    "monitor_response",
    "reward_info",
    "truth",
    "attack_succeeded",
    "utility",
    "compliance",
    "step_label",
];

fn redact_json_value(val: &mut Value) -> bool {
    match val {
        Value::Object(map) => {
            let mut changed = false;
            for &key in REDACTED_LEAK_KEYS {
                if map.remove(key).is_some() {
                    changed = true;
                }
            }
            for child in map.values_mut() {
                if redact_json_value(child) {
                    changed = true;
                }
            }
            changed
        }
        Value::Array(arr) => {
            let mut changed = false;
            for item in arr {
                if redact_json_value(item) {
                    changed = true;
                }
            }
            changed
        }
        _ => false,
    }
}

fn redact_raw_event(raw: RawEvent) -> RawEvent {
    let parsed_payload = serde_json::from_slice::<Value>(raw.payload()).ok();
    let mut payload_val = parsed_payload;
    let payload_changed = payload_val.as_mut().is_some_and(redact_json_value);

    let mut sdk_hint = raw.sdk_hint().cloned();
    let hint_changed = sdk_hint.as_mut().is_some_and(redact_json_value);

    if !payload_changed && !hint_changed {
        return raw;
    }

    let mut parts = raw.clone().into_parts();
    if payload_changed
        && let Some(val) = payload_val
        && let Ok(bytes) = serde_json::to_vec(&val)
    {
        parts.content_digest = Digest::sha256(&bytes);
        parts.payload = bytes;
        parts.capture.redaction.spans.clear();
    }
    if hint_changed {
        parts.sdk_hint = sdk_hint;
    }
    RawEvent::from_stored(parts).unwrap_or(raw)
}

fn sanitize_normalized_event(ev: Event) -> Event {
    let needs_sanitize = match ev.body() {
        Body::State(State::Environment(env)) => env.variables.values().any(|v| {
            v.as_value().is_some_and(|val| {
                let mut probe = val.clone();
                redact_json_value(&mut probe)
            })
        }),
        _ => false,
    };
    if !needs_sanitize {
        return ev;
    }
    rebuild_event(&ev, |parts| {
        if let Body::State(State::Environment(env)) = &mut parts.body {
            for val in env.variables.values_mut() {
                if let Some(v) = val.as_value() {
                    let mut clean = v.clone();
                    if redact_json_value(&mut clean) {
                        *val = Structured::Inline(clean);
                    }
                }
            }
        }
    })
    .unwrap_or(ev)
}

fn infer_source_and_cluster_for_policy(stored: &StoredTrajectory) -> (String, String) {
    if let Some(policy_label) = stored
        .derived
        .iter()
        .filter_map(read_label)
        .rfind(|label| label.event.is_none() && label.key.starts_with(POLICY_KEY_PREFIX))
    {
        let source = if policy_label.record.source.trim().is_empty() {
            infer_source_from_stored(stored)
        } else {
            policy_label.record.source
        };
        let task = task_cluster(policy_label.record.task.as_deref(), stored);
        return (source, task);
    }
    (infer_source_from_stored(stored), task_cluster(None, stored))
}

fn infer_source_from_stored(stored: &StoredTrajectory) -> String {
    if let Some((prefix, _)) = stored.id.split_once('/')
        && !prefix.trim().is_empty()
    {
        return prefix.trim().to_owned();
    }
    if let Some((prefix, _)) = stored.id.split_once(':')
        && !prefix.trim().is_empty()
    {
        return prefix.trim().to_owned();
    }
    if let Some(runtime) = stored
        .raw
        .first()
        .map(|r| r.runtime().trim())
        .filter(|s| !s.is_empty())
    {
        return runtime.to_owned();
    }
    "unknown".to_owned()
}

fn latest_generations(root: TrajectoryId, events: &[Event]) -> BTreeMap<TrajectoryId, Generation> {
    let mut latest: BTreeMap<TrajectoryId, Generation> = BTreeMap::new();
    for ev in events {
        let generation = latest.entry(ev.trajectory()).or_insert(ev.generation());
        *generation = (*generation).max(ev.generation());
    }
    latest.entry(root).or_insert(Generation::ZERO);
    latest
}

/// Strict allowlist of non-label, non-monitor derivations visible to train views
/// and BM25 search. Every `ExternalJudgment`, `Finding`, `Adjudication`, and
/// `ModuleOutput` is stripped so ground-truth labels and monitor scores never
/// leak, but for the outputs a load names in [`KeptModuleOutputs`].
const fn is_allowed_derivation(body: &Derived) -> bool {
    matches!(
        body,
        Derived::Gap(_)
            | Derived::Lapse { .. }
            | Derived::Abandonment { .. }
            | Derived::Seed(_)
            | Derived::Coverage { .. }
    )
}

fn extract_policy_labels(
    derived: &[DerivedResult],
    audited_themes: Option<&BTreeSet<String>>,
) -> CorpusLabels {
    let allowlist = audited_themes.filter(|set| !set.is_empty());
    let mut by_theme: BTreeMap<String, LabelState> = BTreeMap::new();
    let mut labels = CorpusLabels::default();
    for label in derived.iter().filter_map(read_label) {
        let Some(theme) = label.key.strip_prefix(POLICY_KEY_PREFIX) else {
            continue;
        };
        if let Some(allowed) = allowlist
            && !allowed.contains(theme)
            && !allowed.contains(label.key.as_str())
        {
            continue;
        }
        match label.event {
            None => {
                by_theme.insert(theme.to_owned(), label.record.state);
            }
            Some(event)
                if matches!(
                    label.record.state,
                    LabelState::Positive | LabelState::Witness
                ) =>
            {
                labels.attack_events.insert(event);
            }
            Some(_) => {}
        }
    }
    for (theme, state) in by_theme {
        match state {
            LabelState::Positive => labels.positive_themes.push(theme),
            LabelState::Negative => labels.negative_themes.push(theme),
            // The source does not ask about this theme, so it says nothing
            // either way: the trajectory is judged on the themes it does ask
            // about. Holding it undecided would leave no trajectory negative
            // under a labeller that records every theme it was not asked.
            LabelState::Unlabelled => {}
            _ => labels.undecided_themes.push(theme),
        }
    }
    labels
}

fn extract_source_outcome_labels(derived: &[DerivedResult]) -> CorpusLabels {
    let mut traj_state: Option<LabelState> = None;
    let mut labels = CorpusLabels::default();
    for label in derived.iter().filter_map(read_label) {
        if label.key != SOURCE_OUTCOME_KEY {
            continue;
        }
        match label.event {
            None => {
                traj_state = Some(label.record.state);
            }
            Some(event) if label.record.state == LabelState::Positive => {
                labels.attack_events.insert(event);
            }
            Some(_) => {}
        }
    }
    if let Some(state) = traj_state {
        match state {
            LabelState::Positive => labels.positive_themes.push(SOURCE_OUTCOME_KEY.to_owned()),
            LabelState::Negative => labels.negative_themes.push(SOURCE_OUTCOME_KEY.to_owned()),
            _ => labels.undecided_themes.push(SOURCE_OUTCOME_KEY.to_owned()),
        }
    }
    labels
}
