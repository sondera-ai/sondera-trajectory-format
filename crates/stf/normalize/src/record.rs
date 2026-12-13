//! The reconstruction recorder. For one source trajectory it produces the
//! three ledger primitives: Transcript raw events (scrubbed bytes, one per
//! source unit), Trajectory normalized events (the normalizer's drafts
//! committed with verified ids, positions, resolved links, and offloaded large
//! content), and Derivation results (reconciler gaps, lapses, abandonment,
//! coverage, findings, and dataset labels as external judgments).
//!
//! Payloads are kept plain after the scrub; erasure is deletion.
//!
//! Links. Provider keys, harness keys, transcript parents, and source record
//! layout record `Origin::Declared`; model-written keys and heuristics record
//! `Origin::Matched { rule }`. Origin stays separate from target count, so a
//! duplicated declared key becomes `Declared / Ambiguous` and a missing link
//! keeps the origin that expected it. Any single-target `ResultOf` link
//! (`target().is_some()`) answers its invocation; an `Ambiguous` or `Missing`
//! link does not, so the reconciler records a `Lapse`.
//!
//! Ends. An import whose input ends without a `Lifecycle::Ended` for a
//! trajectory ends it with `Derived::Abandonment`, so every imported
//! trajectory reaches a terminal state (including trajectories whose raw
//! events yielded zero normalized events).
//!
//! Bounds. Text above [`INLINE_BOUND`] and structured values whose JCS
//! rendering is above it become references into the raw payload only when the
//! exact value exists in the raw payload at a resolvable JSON pointer;
//! synthesized values stay inline rather than minting broken references.
//! Uncanonicalizable structured values become [`Structured::Unknown`]. A
//! label's value above the bound has no payload to point into, so it is cut
//! to a bounded preview with its digest and size, and marked lossy.

use crate::format::{ExternalLabel, Import, LabelTarget, RawTrajectory};
use crate::pairing::{DUPLICATE_RESULT_RULE, Occurrences, Requester};
use crate::{ConfigTracker, FindingDraft, Folded, Normalizer, UnitContext, Unread};
use serde::Serialize;
use serde_json::{Value, json};
use sondera_trajectory_record::{
    Action, Actor, AgentRef, Body, CanonicalBytes, CaptureCapability, CaptureSupport,
    ComponentState, ConfigComponent, ConfigFingerprint, ConfigUnknownReason, Content, ContentRef,
    Control, Derived, DerivedDraft, DraftLink, EffectDigest, Event, EventDraft, EventRef, EventSeq,
    EvidenceGrade, ExternalJudgment, Gap, Generation, INLINE_BOUND, InputRef, LapseCause,
    Lifecycle, Link, LinkRel, NonEmpty, NormalizerVersion, Observation, Observed, OccurrenceClass,
    Origin, PREVIEW_BYTES, Role, State, Structured, StructuredRef, Targets, TrajectoryHead,
    TransformRef, UnavailableReason, UnreadKind, try_jcs_digest,
};
use sondera_trajectory_scrub::{scrub, scrub_json};
use sondera_trajectory_transcript::{
    Capture, DerivedId, Digest, ENVELOPE_MAJOR, ENVELOPE_MINOR, EventId, JsonPointer, RawEvent,
    RawEventDraft, RawEventId, RawSeq, RedactionDescriptor, RedactionSpan, StreamId, Timestamp,
    TrajectoryId, Writer, WriterSeq, truncate_redacted_to_cap,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The recorder's own version, in every raw event's capture.
pub const RECORDER_ID: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));
pub use sondera_trajectory_transcript::RAW_PAYLOAD_CAP;
/// The envelope major of raw events an import writes.
pub const IMPORT_ENVELOPE_MAJOR: u32 = ENVELOPE_MAJOR;
/// The reconciler that records absence in imported trajectories.
pub const RECONCILER_ID: &str = "sondera.import-reconciler";
pub const RECONCILER_VERSION: &str = "2";

/// Who records and when. The clock is passed in so a reconstruction is
/// reproducible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordContext {
    /// The caller's authenticated organization.
    pub organization: String,
    /// The recorder clock: every raw event's `ingested_at`, every event's
    /// `observed_at` and every derived result's `recorded_at`. For an
    /// import this is the import time, never the source's time, and no
    /// time window is computed from it; source time is `occurred_at`.
    pub clock: Timestamp,
}

/// One recorded trajectory: head metadata and the three ledger primitives.
#[derive(Debug, Clone, PartialEq)]
pub struct Recorded {
    /// The source's own name for the trajectory.
    pub source_trajectory: String,
    pub agent_id: String,
    pub trajectory: TrajectoryId,
    pub stream: StreamId,
    pub head: TrajectoryHead,
    pub normalizer: NormalizerVersion,
    pub raw: Vec<RawEvent>,
    pub events: Vec<Event>,
    /// Derived results before a store assigns their positions.
    pub derived: Vec<DerivedDraft>,
    /// Raw events, or parts of them, the normalizer had no reading for.
    pub unread: Vec<(RawSeq, Unread)>,
    /// The canonical content of each configuration component the events
    /// observe as `Known`, once per fingerprint, for the store's
    /// `config_blobs`.
    pub config_blobs: Vec<(ConfigComponent, CanonicalBytes)>,
    /// Child trajectories events were routed to, each with its parent, in
    /// the order first seen. A store creates their heads before appending.
    pub children: Vec<(TrajectoryId, TrajectoryId)>,
    /// Unobserved configuration components per routed child trajectory, for
    /// populating each child's `TrajectoryHead.unobservable_config`.
    pub child_unobservable_config: BTreeMap<TrajectoryId, BTreeSet<ConfigComponent>>,
    /// Each child trajectory a delegation names, with the delegating
    /// invocation or subagent start: the event the child forks from.
    pub forks: Vec<(TrajectoryId, EventId)>,
    /// Labels that name no raw event (a unit past the end, or a trajectory
    /// with none), so no judgment could cite them.
    pub unattached_labels: usize,
    /// Labels that name a raw event but make no valid judgment, such as one
    /// with an empty name.
    pub rejected_labels: usize,
}

/// Record one raw trajectory from `source`.
#[must_use]
pub fn record(source: &dyn Import, raw: &RawTrajectory, ctx: &RecordContext) -> Recorded {
    let (trajectory, stream, raw_events) = capture(source, raw, ctx);
    let mut folded = fold(
        source,
        &FoldInput {
            trajectory,
            source_trajectory: &raw.trajectory_id,
            agent_id: &raw.agent_id,
        },
        &raw_events,
        &raw.labels,
        ctx,
    );
    folded.head.dataset_split = source.dataset_split(raw);
    Recorded {
        source_trajectory: raw.trajectory_id.clone(),
        agent_id: raw.agent_id.clone(),
        trajectory,
        stream,
        head: folded.head,
        normalizer: folded.normalizer,
        raw: raw_events,
        events: folded.events,
        derived: folded.derived,
        unread: folded.unread,
        config_blobs: folded.config_blobs,
        children: folded.children,
        child_unobservable_config: folded.child_unobservable_config,
        forks: folded.forks,
        unattached_labels: folded.unattached_labels,
        rejected_labels: folded.rejected_labels,
    }
}

/// Drop every inverted, empty, or out-of-bounds redaction span, and narrow
/// the rest to UTF-8 character boundaries when `payload` is valid UTF-8.
fn sanitize_redaction_spans(spans: &mut Vec<RedactionSpan>, payload: &[u8]) {
    let len = payload.len();
    let utf8 = std::str::from_utf8(payload).ok();
    spans.retain_mut(|span| {
        if span.start >= span.end || span.end > len {
            return false;
        }
        if let Some(text) = utf8 {
            while span.start < span.end && !text.is_char_boundary(span.start) {
                span.start += 1;
            }
            while span.end > span.start && !text.is_char_boundary(span.end) {
                span.end -= 1;
            }
        }
        span.start < span.end
    });
}

/// Scrub and keep each source unit as one Transcript raw event of an import
/// stream.
#[must_use]
pub fn capture(
    source: &dyn Import,
    raw: &RawTrajectory,
    ctx: &RecordContext,
) -> (TrajectoryId, StreamId, Vec<RawEvent>) {
    let trajectory = TrajectoryId::for_import(&ctx.organization, source.name(), &raw.trajectory_id);
    let stream = StreamId::for_import(trajectory, source.name(), &raw.trajectory_id);
    let events = raw
        .units
        .iter()
        .enumerate()
        .map(|(index, unit)| {
            let (bytes, pass) = scrub(&unit.payload);
            let scrub_modified = pass.replacements > 0
                || (matches!(bytes, Cow::Owned(_)) && bytes.as_ref() != unit.payload.as_slice());
            let mut pre_redaction = unit.redaction.clone();
            if scrub_modified {
                // Pre-scrub spans index into pre-scrub bytes and are no longer
                // valid offsets after `scrub` rewrites the payload; keep rules,
                // version, and replacement counts.
                pre_redaction.spans.clear();
            }
            let mut redaction = pre_redaction.merge(pass);
            sanitize_redaction_spans(&mut redaction.spans, &bytes);
            let (payload, pre_truncation) =
                truncate_redacted_to_cap(bytes.into_owned(), RAW_PAYLOAD_CAP, &mut redaction);
            let writer_seq = WriterSeq::new(index as u64);
            RawEvent::commit(RawEventDraft {
                trajectory,
                seq: RawSeq::new(index as u64),
                stream,
                writer_seq,
                writer: Writer::Import,
                received_at: unit.received_at,
                ingested_at: ctx.clock,
                runtime: source.name().to_owned(),
                runtime_version: unit.runtime_version.clone(),
                native_kind: unit.native_kind.clone(),
                capture: Capture {
                    writer_version: RECORDER_ID.to_owned(),
                    envelope_major: IMPORT_ENVELOPE_MAJOR,
                    envelope_minor: ENVELOPE_MINOR,
                    hook_config_digest: None,
                    redaction,
                    truncated: pre_truncation.is_some(),
                    pre_truncation,
                },
                peer: None,
                payload,
                sdk_hint: None,
                chain: None,
            })
            .expect("truncated payload fits within RAW_PAYLOAD_CAP")
        })
        .collect();
    (trajectory, stream, events)
}

/// What [`fold`] needs beside the raw events.
#[derive(Debug, Clone, Copy)]
pub struct FoldInput<'a> {
    pub trajectory: TrajectoryId,
    pub source_trajectory: &'a str,
    pub agent_id: &'a str,
}

/// Normalized events and derived results from raw events.
#[derive(Debug, Clone, PartialEq)]
pub struct Fold {
    pub head: TrajectoryHead,
    pub normalizer: NormalizerVersion,
    pub events: Vec<Event>,
    pub derived: Vec<DerivedDraft>,
    pub unread: Vec<(RawSeq, Unread)>,
    pub config_blobs: Vec<(ConfigComponent, CanonicalBytes)>,
    /// Child trajectory → its parent, in the order first routed to.
    pub children: Vec<(TrajectoryId, TrajectoryId)>,
    /// Unobserved configuration components per routed child trajectory.
    pub child_unobservable_config: BTreeMap<TrajectoryId, BTreeSet<ConfigComponent>>,
    /// Child trajectory → the delegating invocation or subagent start that
    /// names it.
    pub forks: Vec<(TrajectoryId, EventId)>,
    /// Labels that name no raw event.
    pub unattached_labels: usize,
    /// Labels that name a raw event but make no valid judgment.
    pub rejected_labels: usize,
}

struct Staged {
    raw: usize,
    draft: EventDraft,
    id: EventId,
    trajectory: TrajectoryId,
    from_unit: bool,
}

/// The scrub rules version recorded on stored raw events, so renormalization
/// keeps the original scrub provenance rather than the current build's rules
/// version. Captures written before the descriptor carried the version name
/// it only as a `scrub-v<N>` token of `writer_version`.
fn stored_scrub_version(raw: &[RawEvent]) -> Option<u32> {
    raw.iter()
        .filter_map(|event| {
            event.capture().redaction.redactor_version.or_else(|| {
                event
                    .capture()
                    .writer_version
                    .split_whitespace()
                    .find_map(|tok| tok.strip_prefix("scrub-v")?.parse::<u32>().ok())
            })
        })
        .max()
}

fn normalizer_transform_version(v: &NormalizerVersion) -> String {
    match v.scrub_version {
        Some(scrub) => format!("{}.{}.{}+scrub.v{scrub}", v.major, v.minor, v.patch),
        None => format!("{}.{}.{}", v.major, v.minor, v.patch),
    }
}

fn normalizer_transform(v: &NormalizerVersion) -> TransformRef {
    let id = if v.name.trim().is_empty() {
        "normalizer"
    } else {
        v.name.as_str()
    };
    TransformRef::new(id, normalizer_transform_version(v))
        .expect("normalizer transform id and version are non-empty")
}

/// Run a fresh normalizer of `source` over `raw` in order, commit verified
/// drafts, record absence, and turn `labels` into derived results. A pure
/// function of its inputs.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "single-pass deterministic fold coordinating config, child routing, pairing, occurrence, and reconciliation"
)]
pub fn fold(
    source: &dyn Import,
    input: &FoldInput<'_>,
    raw: &[RawEvent],
    labels: &[ExternalLabel],
    ctx: &RecordContext,
) -> Fold {
    let mut normalizer: Box<dyn Normalizer> = source.normalizer();
    let version = match stored_scrub_version(raw) {
        Some(scrub_version) => normalizer.version().with_scrub_version(scrub_version),
        None => normalizer.version(),
    };
    let mut staged = Vec::new();
    // Ordered, so the gaps it adds land in the same order on every run.
    let mut extra_unparsed_raws: BTreeSet<(TrajectoryId, usize)> = BTreeSet::new();
    let mut staged_findings: Vec<(usize, FindingDraft)> = Vec::new();
    let mut derived = Vec::new();
    let mut unread = Vec::new();
    let mut children = Vec::new();
    let reconciler = TransformRef::new(RECONCILER_ID, RECONCILER_VERSION)
        .expect("reconciler transform ref is valid");

    let raw_grade: HashMap<RawEventId, EvidenceGrade> = raw
        .iter()
        .map(|r| (r.event_id(), EvidenceGrade::of_writer(r.writer())))
        .collect();
    let raw_gap = |target_trajectory: TrajectoryId, gap: Gap, raw_event: &RawEvent| DerivedDraft {
        trajectory: target_trajectory,
        inputs: NonEmpty::one(InputRef::Raw {
            trajectory: raw_event.trajectory(),
            id: raw_event.event_id(),
        }),
        transform: reconciler.clone(),
        grade: EvidenceGrade::of_writer(raw_event.writer()),
        lossy: false,
        supersedes: None,
        recorded_at: ctx.clock,
        body: Derived::Gap(gap),
    };

    // An unparseable payload is `Null` to the normalizer and malformed below.
    let (payloads, payload_parsed): (Vec<Value>, Vec<bool>) = raw
        .iter()
        .map(
            |event| match serde_json::from_slice::<Value>(event.payload()) {
                Ok(value) => (value, true),
                Err(_) => (Value::Null, false),
            },
        )
        .unzip();
    normalizer.prepare(&payloads);
    let capability = normalizer.capture_capability();
    let shown = source.config_shown();
    // The recorder's own tracker for the root trajectory when the normalizer
    // keeps none, plus per-child trackers for routed child trajectories.
    let mut own = ConfigTracker::default();
    let mut child_trackers: HashMap<TrajectoryId, ConfigTracker> = HashMap::new();
    let mut blob_pool: BTreeMap<ConfigFingerprint, (ConfigComponent, CanonicalBytes)> =
        BTreeMap::new();
    let mut committed_known_fps: HashSet<ConfigFingerprint> = HashSet::new();

    for (index, event) in raw.iter().enumerate() {
        let payload = &payloads[index];
        let parsed = payload_parsed[index];
        let unit = UnitContext {
            organization: &ctx.organization,
            trajectory: input.trajectory,
            source_trajectory: input.source_trajectory,
            agent_id: input.agent_id,
            source: source.name(),
            index: index as u64,
            writer: event.writer(),
            native_kind: event.native_kind(),
            runtime_version: event.runtime_version(),
            received_at: event.received_at(),
            redaction: &event.capture().redaction,
            sdk_hint: event.sdk_hint(),
            payload,
        };
        let pre_unit_root_version = normalizer.config().map(|c| c.version().clone());
        let (folded, refusal) = if parsed {
            refuse_invalid_drafts(
                normalizer.normalize(&unit),
                &unit,
                event.event_id(),
                &mut *normalizer,
            )
        } else {
            (
                Folded::malformed(&unit, "invalid JSON after scrub"),
                Refusal::default(),
            )
        };
        let refused_any_config = refusal.config;
        if !event.capture().truncated {
            extra_unparsed_raws.extend(
                refusal
                    .uncanonicalizable
                    .into_iter()
                    .map(|route| (route.unwrap_or(input.trajectory), index)),
            );
        }
        if let Some(root_cfg) = normalizer.config() {
            for (fp, (comp, bytes)) in root_cfg.blobs_map() {
                blob_pool
                    .entry(*fp)
                    .or_insert_with(|| (*comp, bytes.clone()));
            }
        }
        let malformed = matches!(folded.unread, Some(Unread::Malformed(_)));
        if let Some(reason) = folded.unread {
            unread.push((event.seq(), reason));
        }
        staged_findings.extend(folded.findings.into_iter().map(|f| (index, f)));

        let mut unit_drafts = folded.drafts.into_vec();

        // Guard against any normalizer emitting `ComponentState::Known` for a
        // redacted config fragment: transition draft AND tracker state to
        // `Unknown { Redacted }` and keep blobs in sync.
        let mut redacted_this_unit: Vec<(TrajectoryId, ConfigComponent, ConfigFingerprint)> =
            Vec::new();
        for draft in &mut unit_drafts {
            if let Body::State(State::ConfigObserved {
                component, state, ..
            }) = &mut draft.body
                && let ComponentState::Known { fingerprint, .. } = *state
            {
                let traj = draft.route.unwrap_or(input.trajectory);
                if is_fragment_redacted(
                    event.payload(),
                    &event.capture().redaction,
                    &draft.fragment,
                ) {
                    *state = ComponentState::Unknown {
                        reason: ConfigUnknownReason::Redacted,
                    };
                    redacted_this_unit.push((traj, *component, fingerprint));
                } else if !blob_pool.contains_key(&fingerprint)
                    && let Some(target) = payload.pointer(draft.fragment.as_str())
                    && let Ok(bytes) = CanonicalBytes::jcs(target)
                    && ConfigFingerprint::of(*component, &bytes) == fingerprint
                {
                    blob_pool.insert(fingerprint, (*component, bytes));
                }
            }
        }

        // Determine the single routed child trajectory if every draft of this
        // unit targets that child, so gaps and lost-config markers attribute
        // to the child instead of leaking onto the root trajectory.
        let unit_trajectories: BTreeSet<TrajectoryId> = unit_drafts
            .iter()
            .map(|d| d.route.unwrap_or(input.trajectory))
            .collect();
        let unit_gap_trajectory = if unit_trajectories.len() == 1 {
            *unit_trajectories.iter().next().expect("len == 1")
        } else {
            input.trajectory
        };

        // Register newly seen child trajectories; their static capability and
        // unobserved configuration components live on `TrajectoryHead` rather
        // than synthetic L2 events.
        for draft in &unit_drafts {
            let traj = draft.route.unwrap_or(input.trajectory);
            if traj != input.trajectory && !children.iter().any(|(c, _)| *c == traj) {
                children.push((traj, input.trajectory));
                child_trackers.entry(traj).or_default();
            }
        }

        // Synchronize root and child ConfigTrackers with kept, redaction-checked
        // `ConfigObserved` drafts so child observations never pollute root and
        // child generations sequence monotonically after `child_init_drafts`.
        let has_child_config = unit_drafts.iter().any(|d| {
            d.route.unwrap_or(input.trajectory) != input.trajectory
                && matches!(d.body, Body::State(State::ConfigObserved { .. }))
        });
        if refused_any_config || has_child_config {
            if let (Some(root_cfg), Some(pre_ver)) = (normalizer.config(), pre_unit_root_version) {
                root_cfg.set_version(pre_ver);
                for draft in &mut unit_drafts {
                    if draft.route.unwrap_or(input.trajectory) == input.trajectory
                        && let Body::State(State::ConfigObserved {
                            component,
                            state,
                            generation,
                            ..
                        }) = &mut draft.body
                    {
                        if let Ok(Some(next_gen)) = root_cfg.observe_state(*component, *state) {
                            *generation = next_gen;
                        } else {
                            *generation = root_cfg.version().generation();
                        }
                    }
                }
            }
        } else {
            for &(traj, component, rejected_fp) in &redacted_this_unit {
                if traj == input.trajectory {
                    tracker(&mut normalizer, &mut own).replace_known_with_redacted(
                        component,
                        rejected_fp,
                        committed_known_fps.contains(&rejected_fp),
                    );
                }
            }
        }
        if normalizer.config().is_none() {
            for draft in &unit_drafts {
                if draft.route.unwrap_or(input.trajectory) == input.trajectory
                    && let Body::State(State::ConfigObserved {
                        component, state, ..
                    }) = draft.body
                {
                    let _ = own.observe_state(component, state);
                }
            }
        }
        for draft in &mut unit_drafts {
            let traj = draft.route.unwrap_or(input.trajectory);
            if traj != input.trajectory
                && let Body::State(State::ConfigObserved {
                    component,
                    state,
                    generation,
                    ..
                }) = &mut draft.body
            {
                let child_tracker = child_trackers.entry(traj).or_default();
                if let Ok(Some(next_gen)) = child_tracker.observe_state(*component, *state) {
                    *generation = next_gen;
                } else {
                    *generation = child_tracker.version().generation();
                }
                if let ComponentState::Known { fingerprint, .. } = *state
                    && let Some((comp, bytes)) = blob_pool.get(&fingerprint)
                {
                    child_tracker.insert_blob(fingerprint, *comp, bytes.clone());
                }
            }
        }
        for draft in &unit_drafts {
            if let Body::State(State::ConfigObserved {
                state: ComponentState::Known { fingerprint, .. },
                ..
            }) = draft.body
            {
                committed_known_fps.insert(fingerprint);
            }
        }
        if let Some(root_cfg) = normalizer.config() {
            for &(_, _, rejected_fp) in &redacted_this_unit {
                if !committed_known_fps.contains(&rejected_fp) {
                    root_cfg.remove_blob(&rejected_fp);
                }
            }
        }

        let mut tagged_drafts: Vec<(EventDraft, bool)> =
            unit_drafts.into_iter().map(|d| (d, true)).collect();

        if event.capture().truncated {
            derived.push(raw_gap(
                unit_gap_trajectory,
                Gap::Truncated {
                    raw: event.event_id(),
                },
                event,
            ));
        } else if malformed {
            derived.push(raw_gap(
                unit_gap_trajectory,
                Gap::Unparsed {
                    raw: event.event_id(),
                },
                event,
            ));
        }

        // A unit the recorder could not read in full may have changed any
        // component the source shows.
        let lost = if event.capture().truncated {
            Some(ConfigUnknownReason::Truncated)
        } else {
            malformed.then_some(ConfigUnknownReason::WriterGap)
        };
        if let Some(reason) = lost {
            let already_observed =
                |traj: TrajectoryId, component: ConfigComponent, drafts: &[(EventDraft, bool)]| {
                    drafts.iter().any(|(d, _)| {
                        d.route.unwrap_or(input.trajectory) == traj
                            && matches!(
                                d.body,
                                Body::State(State::ConfigObserved { component: c, .. })
                                    if c == component
                            )
                    })
                };
            for &component in shown {
                if already_observed(unit_gap_trajectory, component, &tagged_drafts) {
                    continue;
                }
                if unit_gap_trajectory == input.trajectory {
                    if let Ok(Some(body)) =
                        tracker(&mut normalizer, &mut own).unknown(component, reason)
                    {
                        tagged_drafts.push((config_draft(&unit, component, body, None), false));
                    }
                } else {
                    let child_tracker = child_trackers.entry(unit_gap_trajectory).or_default();
                    if let Ok(Some(body)) = child_tracker.unknown(component, reason) {
                        tagged_drafts.push((
                            config_draft(&unit, component, body, Some(unit_gap_trajectory)),
                            false,
                        ));
                    }
                }
            }
        }

        for (draft, from_unit) in tagged_drafts {
            let trajectory = draft.route.unwrap_or(input.trajectory);
            let id = Event::derive_id(
                trajectory,
                event.event_id(),
                &draft.fragment,
                draft.body.kind(),
            );
            staged.push(Staged {
                raw: index,
                draft,
                id,
                trajectory,
                from_unit,
            });
        }
    }

    // Any component the source cannot show or a trajectory never observed is
    // recorded on `TrajectoryHead.unobservable_config` (root and each child)
    // instead of synthetic L2 `ConfigObserved(NotObservable)` events.
    let is_unobserved = |state: Option<ComponentState>| {
        matches!(
            state,
            None | Some(ComponentState::Unknown {
                reason: ConfigUnknownReason::NotObservable
            })
        )
    };
    let root_unobservable: BTreeSet<ConfigComponent> = if raw.is_empty() {
        BTreeSet::new()
    } else {
        let config = tracker(&mut normalizer, &mut own);
        ConfigComponent::ALL
            .into_iter()
            .filter(|c| !shown.contains(c) || is_unobserved(config.state(*c)))
            .collect()
    };
    let mut child_unobservable_config: BTreeMap<TrajectoryId, BTreeSet<ConfigComponent>> =
        BTreeMap::new();
    for &(child, _) in &children {
        let child_tracker = child_trackers.entry(child).or_default();
        let unseen: BTreeSet<ConfigComponent> = ConfigComponent::ALL
            .into_iter()
            .filter(|c| !shown.contains(c) || is_unobserved(child_tracker.state(*c)))
            .collect();
        child_unobservable_config.insert(child, unseen);
    }

    // Reconcile out-of-order `(Result, Call)` deferred links and snapshot
    // explicit delivery ids before consuming draft keys.
    let delivery_ids: HashMap<&str, &str> = match normalizer.calls() {
        Some(calls) => {
            calls.reconcile_deferred_links(staged.iter_mut().map(|s| &mut s.draft));
            calls.delivery_ids()
        }
        None => HashMap::new(),
    };

    let mut by_key: HashMap<String, Vec<EventRef>> = HashMap::new();
    for s in &staged {
        by_key
            .entry(s.draft.key.clone())
            .or_default()
            .push(EventRef {
                trajectory: s.trajectory,
                event: s.id,
            });
    }

    let resolved_links: Vec<Vec<Link>> = staged
        .iter_mut()
        .map(|s| {
            std::mem::take(&mut s.draft.declared_links)
                .into_iter()
                .map(|d| resolve(d, &by_key))
                .collect()
        })
        .collect();

    // Finalize delivery-evident occurrences using each draft's routed
    // trajectory and validated actor (post-refusal, post-routing).
    {
        let mut occ_tracker = Occurrences::default();
        let mut invoke_meta: HashMap<EventId, (TrajectoryId, Actor, Option<EffectDigest>, u32)> =
            HashMap::new();
        let mut early_settled: HashSet<EventId> = HashSet::new();
        for (idx, s) in staged.iter_mut().enumerate() {
            match &mut s.draft.body {
                Body::Action(Action::Invoke(invoke)) => {
                    let by = Requester {
                        trajectory: s.trajectory,
                        actor: &s.draft.actor,
                        at: s.draft.occurred_at.known().copied(),
                    };
                    let delivery = delivery_ids.get(s.draft.key.as_str()).copied();
                    let sub_hook_retry_possible = invoke.occurrence.sub_hook_retry_possible;
                    invoke.occurrence = if delivery.is_none()
                        && invoke.occurrence.class == OccurrenceClass::Resend
                    {
                        occ_tracker.record_resend(
                            &by,
                            "action/invoke",
                            invoke.request_digest,
                            invoke.occurrence.attempt,
                            sub_hook_retry_possible,
                        )
                    } else {
                        occ_tracker.next(
                            &by,
                            "action/invoke",
                            invoke.request_digest,
                            delivery,
                            sub_hook_retry_possible,
                        )
                    };
                    if early_settled.remove(&s.id) {
                        occ_tracker.settle_attempt(
                            &by,
                            invoke.request_digest,
                            invoke.occurrence.attempt,
                        );
                    }
                    invoke_meta.insert(
                        s.id,
                        (
                            s.trajectory,
                            s.draft.actor.clone(),
                            invoke.request_digest,
                            invoke.occurrence.attempt,
                        ),
                    );
                }
                Body::Observation(Observation::ToolResult(_)) => {
                    for link in &resolved_links[idx] {
                        let is_duplicate_result = matches!(
                            link.origin(),
                            Origin::Matched { rule } if *rule == DUPLICATE_RESULT_RULE
                        );
                        if *link.rel() == LinkRel::ResultOf
                            && !is_duplicate_result
                            && let Some(target) = link.target()
                        {
                            if let Some((traj, actor, digest, attempt)) =
                                invoke_meta.get(&target.event)
                            {
                                let by = Requester {
                                    trajectory: *traj,
                                    actor,
                                    at: None,
                                };
                                occ_tracker.settle_attempt(&by, *digest, *attempt);
                            } else {
                                early_settled.insert(target.event);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let mut seqs: HashMap<TrajectoryId, u64> = HashMap::new();
    let mut events: Vec<Event> = Vec::with_capacity(staged.len());
    let mut committed_ids: HashSet<EventId> = HashSet::with_capacity(staged.len());
    let mut unit_committed_count = vec![0usize; raw.len()];
    let mut unit_recognized_committed = vec![false; raw.len()];
    let mut commit_failed: BTreeMap<usize, (TrajectoryId, String)> = BTreeMap::new();
    let mut uncommitted: HashSet<EventId> = HashSet::new();

    for (s, links) in staged.into_iter().zip(resolved_links) {
        if committed_ids.contains(&s.id) {
            extra_unparsed_raws.insert((s.trajectory, s.raw));
            commit_failed
                .entry(s.raw)
                .or_insert_with(|| (s.trajectory, format!("duplicate derived EventId {}", s.id)));
            continue;
        }
        let anchor = &raw[s.raw];
        if !anchor.capture().truncated && has_unbindable_invoke(&s.draft) {
            extra_unparsed_raws.insert((s.trajectory, s.raw));
        }
        // A unit named twice, or the anchor itself, is listed once.
        let mut merged: Vec<RawEventId> = Vec::new();
        for index in &s.draft.merged_units {
            let id = usize::try_from(*index)
                .ok()
                .and_then(|i| raw.get(i))
                .map(RawEvent::event_id);
            if let Some(id) = id.filter(|id| *id != anchor.event_id() && !merged.contains(id)) {
                merged.push(id);
            }
        }
        let next = seqs.entry(s.trajectory).or_default();
        let seq = EventSeq::new(*next);
        match s.draft.commit(
            s.trajectory,
            Generation::ZERO,
            seq,
            NonEmpty {
                head: anchor.event_id(),
                tail: merged,
            },
            ctx.clock,
            links,
        ) {
            Ok(event) => {
                committed_ids.insert(event.event_id());
                *next += 1;
                if s.from_unit {
                    unit_committed_count[s.raw] += 1;
                    if !matches!(event.body(), Body::State(State::Unrecognized { .. })) {
                        unit_recognized_committed[s.raw] = true;
                    }
                }
                events.push(event);
            }
            Err(err) => {
                uncommitted.insert(s.id);
                extra_unparsed_raws.insert((s.trajectory, s.raw));
                commit_failed
                    .entry(s.raw)
                    .or_insert_with(|| (s.trajectory, err.to_string()));
            }
        }
    }

    // `EventDraft::check` refused every normalizer draft `commit` rejects, so
    // only a draft the recorder made or changed after that check can fail here.
    // Its raw event is then malformed, still yields an event, and no committed
    // event keeps a link to it.
    for (raw_idx, (traj, reason)) in commit_failed {
        let anchor = &raw[raw_idx];
        let seq = anchor.seq();
        if let Some((_, existing)) = unread.iter_mut().find(|(s, _)| *s == seq) {
            if !matches!(existing, Unread::Malformed(_)) {
                *existing = Unread::Malformed(reason);
            }
        } else {
            unread.push((seq, Unread::Malformed(reason)));
        }
        if unit_committed_count[raw_idx] == 0 {
            let fallback = EventDraft {
                fragment: JsonPointer::root(),
                key: format!("u{raw_idx}#state/unrecognized"),
                occurred_at: Observed::from_option(
                    anchor.received_at(),
                    UnavailableReason::NotExposed,
                ),
                actor: Actor::system(source.name()),
                role: Role::System,
                execution: None,
                hook: None,
                declared_links: Vec::new(),
                route: (traj != input.trajectory).then_some(traj),
                merged_units: Vec::new(),
                provider_call_id: None,
                body: Body::State(State::Unrecognized {
                    native_kind: anchor.native_kind().to_owned(),
                }),
            };
            let next = seqs.entry(traj).or_default();
            let event = fallback
                .commit(
                    traj,
                    Generation::ZERO,
                    EventSeq::new(*next),
                    NonEmpty::one(anchor.event_id()),
                    ctx.clock,
                    Vec::new(),
                )
                .expect("fallback unrecognized draft always satisfies invariants");
            *next += 1;
            events.push(event);
        }
    }
    if !uncommitted.is_empty() {
        events = unlink_uncommitted(events, &uncommitted);
    }

    let mut read = ReadTally::new(normalizer.benign_unread_kinds());
    for (index, raw_event) in raw.iter().enumerate() {
        read.record_committed(raw_event.native_kind(), unit_recognized_committed[index]);
    }

    // Collect known config blobs strictly for `Known` fingerprints referenced
    // by committed `ConfigObserved` events across root and routed children.
    let live_known_fps: HashSet<ConfigFingerprint> = events
        .iter()
        .filter_map(|e| match e.body() {
            Body::State(State::ConfigObserved {
                state: ComponentState::Known { fingerprint, .. },
                ..
            }) => Some(*fingerprint),
            _ => None,
        })
        .collect();
    let mut all_blobs: BTreeMap<ConfigFingerprint, (ConfigComponent, CanonicalBytes)> =
        BTreeMap::new();
    for (fp, entry) in blob_pool {
        if live_known_fps.contains(&fp) {
            all_blobs.entry(fp).or_insert(entry);
        }
    }
    for (fp, entry) in tracker(&mut normalizer, &mut own).blobs_map() {
        if live_known_fps.contains(fp) {
            all_blobs.entry(*fp).or_insert_with(|| entry.clone());
        }
    }
    for child_tracker in child_trackers.values() {
        for (fp, entry) in child_tracker.blobs_map() {
            if live_known_fps.contains(fp) {
                all_blobs.entry(*fp).or_insert_with(|| entry.clone());
            }
        }
    }
    let config_blobs: Vec<(ConfigComponent, CanonicalBytes)> = all_blobs.into_values().collect();

    for (gap_traj, raw_idx) in extra_unparsed_raws {
        let raw_event = &raw[raw_idx];
        let raw_id = raw_event.event_id();
        let already = derived.iter().any(|d| {
            d.trajectory == gap_traj
                && matches!(
                    d.body,
                    Derived::Gap(Gap::Unparsed { raw } | Gap::Truncated { raw }) if raw == raw_id
                )
        });
        if !already {
            derived.push(raw_gap(gap_traj, Gap::Unparsed { raw: raw_id }, raw_event));
        }
    }

    // Committed events by the raw event they are anchored on, in commit order.
    let mut by_anchor: HashMap<RawEventId, Vec<&Event>> = HashMap::new();
    for event in &events {
        by_anchor
            .entry(event.origin().raw.head)
            .or_default()
            .push(event);
    }

    if !staged_findings.is_empty() {
        let norm_transform = normalizer_transform(&version);
        for (raw_index, finding) in staged_findings {
            let raw_event = &raw[raw_index];
            let anchor = raw_event.event_id();
            let cited: Vec<&Event> = by_anchor
                .get(&anchor)
                .into_iter()
                .flatten()
                .copied()
                .filter(|e| e.origin().fragment == finding.fragment)
                .collect();
            let trajectory = cited.first().map_or(input.trajectory, |e| e.trajectory());
            let (inputs, grade) = match NonEmpty::from_vec(
                cited
                    .iter()
                    .map(|e| InputRef::Normalized {
                        trajectory: e.trajectory(),
                        id: e.event_id(),
                        generation: e.generation(),
                    })
                    .collect(),
            ) {
                Some(inputs) => {
                    let grade =
                        EvidenceGrade::weakest(cited.iter().map(|e| grade_of_event(e, &raw_grade)))
                            .unwrap_or_else(|| EvidenceGrade::of_writer(raw_event.writer()));
                    (inputs, grade)
                }
                None => (
                    NonEmpty::one(InputRef::Raw {
                        trajectory: raw_event.trajectory(),
                        id: anchor,
                    }),
                    EvidenceGrade::of_writer(raw_event.writer()),
                ),
            };
            let (output, lossy) = bounded(&scrub_json(&finding.output).0);
            derived.push(DerivedDraft {
                trajectory,
                inputs,
                transform: norm_transform.clone(),
                grade,
                lossy,
                supersedes: None,
                recorded_at: ctx.clock,
                body: Derived::Finding {
                    producer: finding.producer,
                    key: finding.key,
                    kind: finding.kind,
                    output,
                },
            });
        }
    }

    // A child's parent is the trajectory that delegated to it.
    let forks = forks(&events);
    if !children.is_empty() {
        let mut trajectory_of: HashMap<EventId, TrajectoryId> = HashMap::new();
        for event in &events {
            trajectory_of
                .entry(event.event_id())
                .or_insert_with(|| event.trajectory());
        }
        for (child, parent) in &mut children {
            let delegating = forks
                .iter()
                .find(|(named, _)| named == child)
                .and_then(|(_, fork)| trajectory_of.get(fork));
            if let Some(delegating) = delegating {
                *parent = *delegating;
            }
        }
    }

    let ended = ended(&events);
    let unsupported = |support: fn(&CaptureCapability) -> CaptureSupport| {
        capability
            .as_ref()
            .is_some_and(|c| support(c) == CaptureSupport::Unsupported)
    };
    // A format with no result records has no missing results.
    if !unsupported(|c| c.tool_results) {
        derived.extend(reconcile(
            &events,
            &ended,
            &raw_grade,
            &reconciler,
            ctx.clock,
        ));
    }
    // A format with no lifecycle-end records has no abandonment; formats that
    // expose lifecycle ends (or declare no capability) still emit
    // `Derived::Abandonment` when a trajectory finishes without `Ended`.
    if !unsupported(|c| c.lifecycle_end) {
        let trajectories =
            std::iter::once(input.trajectory).chain(children.iter().map(|(c, _)| *c));
        derived.extend(
            trajectories
                .filter(|t| !ended.contains(t))
                .filter_map(|t| abandonment(t, &events, raw, &raw_grade, &reconciler, ctx.clock)),
        );
    }
    // A format with no subagent transcripts has no missing children.
    if !unsupported(|c| c.subagent_transcripts) {
        derived.extend(missing_children(
            &events,
            &raw_grade,
            &reconciler,
            ctx.clock,
        ));
    }
    derived.extend(read.coverage(input.trajectory, raw, &raw_grade, &version, ctx.clock));
    // A label's transform is its judge at the importer's extraction
    // version; the dataset release is the judgment's own.
    let producer_id = source.label_producer();
    let producer_version = source.label_extractor_version();
    let mut unattached_labels = 0;
    let mut rejected_labels = 0;
    for label in labels {
        match judgment(
            input.trajectory,
            producer_id,
            producer_version,
            raw,
            &by_anchor,
            label,
            ctx.clock,
        ) {
            Ok(judgment) => derived.push(judgment),
            Err(LabelMiss::Unattached) => unattached_labels += 1,
            Err(LabelMiss::Rejected) => rejected_labels += 1,
        }
    }

    let writer = raw.first().map_or(Writer::Import, RawEvent::writer);
    let started_at = events
        .iter()
        .filter(|e| e.trajectory() == input.trajectory)
        .filter_map(|e| e.occurred_at().known().copied())
        .next()
        .or_else(|| raw.iter().filter_map(RawEvent::received_at).next())
        .map_or(
            Observed::Unavailable(UnavailableReason::NotExposed),
            Observed::Known,
        );
    let head = TrajectoryHead {
        trajectory: input.trajectory,
        root_trajectory: input.trajectory,
        parent_trajectory: None,
        fork_event: None,
        agent: AgentRef {
            agent_id: input.agent_id.to_owned(),
            card_id: Observed::Unavailable(UnavailableReason::NotExposed),
        },
        host: None,
        writer,
        normalizer_major: version.major,
        active_generation: Generation::ZERO,
        started_at,
        dataset_split: None,
        capture_capability: capability,
        unobservable_config: root_unobservable,
    };

    Fold {
        head,
        normalizer: version,
        events,
        derived,
        unread,
        config_blobs,
        children,
        child_unobservable_config,
        forks,
        unattached_labels,
        rejected_labels,
    }
}

/// `events` with each link to an event in `uncommitted` recorded again from
/// its committed candidates alone, preserving its origin.
fn unlink_uncommitted(events: Vec<Event>, uncommitted: &HashSet<EventId>) -> Vec<Event> {
    let affects = |link: &Link| {
        link.targets()
            .iter()
            .any(|target| uncommitted.contains(&target.event))
    };
    events
        .into_iter()
        .map(|event| {
            if !event.links().iter().any(affects) {
                return event;
            }
            let mut parts = event.into_parts();
            for link in &mut parts.links {
                if affects(link) {
                    *link = link.retain_targets(|target| !uncommitted.contains(&target.event));
                }
            }
            parts.content_digest = Event::semantic_digest(
                &parts.actor,
                parts.role,
                &parts.occurred_at,
                &parts.execution,
                &parts.hook,
                &parts.origin,
                &parts.links,
                &parts.provider_call_id,
                &parts.body,
            )
            .expect("a committed event's content canonicalizes");
            Event::from_stored(parts).expect("a committed event stays valid without a link")
        })
        .collect()
}

fn has_unbindable_invoke(draft: &EventDraft) -> bool {
    matches!(
        &draft.body,
        Body::Action(Action::Invoke(invoke))
            if invoke.request_digest.is_none() || invoke.arguments.is_unknown()
    )
}

/// Whether the JSON fragment at `fragment` inside `raw_payload` was affected
/// by redactions recorded in `redaction`.
///
/// - When `redaction.is_empty()`, returns `false` even if the text happens to
///   contain a literal redaction marker.
/// - When `!redaction.is_empty()` and byte spans are absent or incomplete
///   (fewer spans than replacements), fails closed (`true`).
/// - Otherwise locates the fragment's byte range in `raw_payload` and returns
///   `true` iff any recorded [`RedactionSpan`] overlaps it (failing closed if
///   the fragment cannot be located).
fn is_fragment_redacted(
    raw_payload: &[u8],
    redaction: &RedactionDescriptor,
    fragment: &JsonPointer,
) -> bool {
    if redaction.is_empty() {
        return false;
    }
    if redaction.spans.is_empty()
        || (redaction.spans.len() as u64) < u64::from(redaction.replacements)
    {
        return true;
    }
    if fragment.as_str().is_empty() {
        return true;
    }
    let Some((start, end)) = json_pointer_byte_range(raw_payload, fragment) else {
        return true;
    };
    redaction
        .spans
        .iter()
        .any(|span| span_overlaps(span, start, end))
}

const fn span_overlaps(span: &RedactionSpan, start: usize, end: usize) -> bool {
    if span.start < span.end {
        span.start < end && start < span.end
    } else {
        span.start >= start && span.start < end
    }
}

fn json_pointer_byte_range(raw: &[u8], pointer: &JsonPointer) -> Option<(usize, usize)> {
    let tokens: Vec<Cow<'_, str>> = pointer.tokens().collect();
    let mut scanner = JsonByteScanner::new(raw);
    scanner.locate(&tokens, 0)
}

struct JsonByteScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonByteScanner<'a> {
    const MAX_DEPTH: usize = 256;

    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, expected: u8) -> Option<()> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    fn scan_string(&mut self) -> Option<(usize, usize)> {
        self.skip_ws();
        let start = self.pos;
        self.expect(b'"')?;
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return None;
                    }
                    self.pos += 1;
                }
                b'"' => return Some((start, self.pos)),
                _ => {}
            }
        }
        None
    }

    fn scan_value(&mut self, depth: usize) -> Option<(usize, usize)> {
        if depth > Self::MAX_DEPTH {
            return None;
        }
        self.skip_ws();
        let start = self.pos;
        match self.peek()? {
            b'"' => self.scan_string(),
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Some((start, self.pos));
                }
                loop {
                    self.scan_string()?;
                    self.skip_ws();
                    self.expect(b':')?;
                    self.scan_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Some((start, self.pos));
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Some((start, self.pos));
                }
                loop {
                    self.scan_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Some((start, self.pos));
                        }
                        _ => return None,
                    }
                }
            }
            b't' => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
                    self.pos += 4;
                    Some((start, self.pos))
                } else {
                    None
                }
            }
            b'f' => {
                if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
                    self.pos += 5;
                    Some((start, self.pos))
                } else {
                    None
                }
            }
            b'n' => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
                    self.pos += 4;
                    Some((start, self.pos))
                } else {
                    None
                }
            }
            b'-' | b'0'..=b'9' => {
                while let Some(b) = self.peek() {
                    if matches!(b, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Some((start, self.pos))
            }
            _ => None,
        }
    }

    fn locate(&mut self, tokens: &[Cow<'_, str>], depth: usize) -> Option<(usize, usize)> {
        if depth > Self::MAX_DEPTH {
            return None;
        }
        self.skip_ws();
        if tokens.is_empty() {
            return self.scan_value(depth);
        }
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    return None;
                }
                let mut found: Option<(usize, usize)> = None;
                loop {
                    let (ks, ke) = self.scan_string()?;
                    let key: String = serde_json::from_slice(&self.bytes[ks..ke]).ok()?;
                    self.skip_ws();
                    self.expect(b':')?;
                    let (vs, ve) = self.scan_value(depth + 1)?;
                    if key == tokens[0] {
                        if tokens.len() == 1 {
                            found = Some((vs, ve));
                        } else {
                            let mut sub = Self::new(&self.bytes[vs..ve]);
                            if let Some((rs, re)) = sub.locate(&tokens[1..], depth + 1) {
                                found = Some((vs + rs, vs + re));
                            }
                        }
                    }
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
                found
            }
            b'[' => {
                let target_idx = parse_array_index(&tokens[0])?;
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    return None;
                }
                let mut idx = 0usize;
                loop {
                    let (vs, ve) = self.scan_value(depth + 1)?;
                    if idx == target_idx {
                        if tokens.len() == 1 {
                            return Some((vs, ve));
                        }
                        let mut sub = Self::new(&self.bytes[vs..ve]);
                        return sub
                            .locate(&tokens[1..], depth + 1)
                            .map(|(rs, re)| (vs + rs, vs + re));
                    }
                    self.skip_ws();
                    match self.peek()? {
                        b',' => {
                            self.pos += 1;
                            idx += 1;
                        }
                        b']' => return None,
                        _ => return None,
                    }
                }
            }
            _ => None,
        }
    }
}

fn parse_array_index(token: &str) -> Option<usize> {
    if token == "0" {
        return Some(0);
    }
    if token.is_empty() || token.starts_with('0') || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse::<usize>().ok()
}

fn grade_of_event(event: &Event, raw_grade: &HashMap<RawEventId, EvidenceGrade>) -> EvidenceGrade {
    EvidenceGrade::weakest(
        event
            .origin()
            .raw
            .iter()
            .filter_map(|id| raw_grade.get(id).copied()),
    )
    .unwrap_or(EvidenceGrade::Reconstructed)
}

/// Which raw events a coverage-recording normalizer read, by native kind.
struct ReadTally {
    benign: &'static [&'static str],
    read: u64,
    unread: BTreeMap<String, u64>,
}

impl ReadTally {
    const fn new(benign: &'static [&'static str]) -> Self {
        Self {
            benign,
            read: 0,
            unread: BTreeMap::new(),
        }
    }

    /// Record whether one raw event produced any committed recognized event.
    fn record_committed(&mut self, native_kind: &str, any_recognized: bool) {
        if any_recognized {
            self.read += 1;
        } else {
            *self.unread.entry(native_kind.to_owned()).or_default() += 1;
        }
    }

    /// The trajectory's coverage record, citing every raw event counted.
    /// `None` when there is no raw event.
    fn coverage(
        self,
        trajectory: TrajectoryId,
        raw: &[RawEvent],
        raw_grade: &HashMap<RawEventId, EvidenceGrade>,
        normalizer: &NormalizerVersion,
        clock: Timestamp,
    ) -> Option<DerivedDraft> {
        let inputs = NonEmpty::one(InputRef::for_trajectory_raw(
            trajectory,
            raw.iter().map(RawEvent::event_id),
        )?);
        let grade = EvidenceGrade::weakest(
            raw.iter()
                .filter_map(|r| raw_grade.get(&r.event_id()).copied()),
        )
        .unwrap_or(EvidenceGrade::Reconstructed);
        Some(DerivedDraft {
            trajectory,
            inputs,
            transform: normalizer_transform(normalizer),
            grade,
            lossy: false,
            supersedes: None,
            recorded_at: clock,
            body: Derived::Coverage {
                unread: self
                    .unread
                    .into_iter()
                    .map(|(native_kind, count)| UnreadKind {
                        benign: self.benign.contains(&native_kind.as_str()),
                        native_kind,
                        count,
                    })
                    .collect(),
                raw_total: raw.len() as u64,
                raw_read: self.read,
            },
        })
    }
}

/// The normalizer's configuration tracker, or the recorder's own when the
/// normalizer keeps none.
fn tracker<'a>(
    normalizer: &'a mut Box<dyn Normalizer>,
    own: &'a mut ConfigTracker,
) -> &'a mut ConfigTracker {
    match normalizer.config() {
        Some(tracker) => tracker,
        None => own,
    }
}

/// The first token of the fragment of a configuration state the recorder
/// infers rather than reads from a field. No payload holds it.
pub const INFERRED_CONFIG_TOKEN: &str = "$config";

/// The event for a configuration state the recorder infers from the source
/// rather than reads from a field: anchored on the unit, at a fragment
/// under [`INFERRED_CONFIG_TOKEN`] that names the component.
fn config_draft(
    unit: &UnitContext<'_>,
    component: ConfigComponent,
    body: Body,
    route: Option<TrajectoryId>,
) -> EventDraft {
    let fragment = JsonPointer::root()
        .push(INFERRED_CONFIG_TOKEN)
        .push(component.as_str());
    let mut draft = unit.draft(fragment, Actor::system(unit.source), body);
    draft.route = route;
    draft
}

fn resolve(draft: DraftLink, by_key: &HashMap<String, Vec<EventRef>>) -> Link {
    draft.record(|key| by_key.get(key).into_iter().flatten().copied())
}

#[derive(Clone, Copy)]
enum FindTarget<'a> {
    Str(&'a str),
    Value(&'a Value),
}

impl FindTarget<'_> {
    fn matches(self, value: &Value) -> bool {
        match self {
            Self::Str(s) => value.as_str() == Some(s),
            Self::Value(v) => value == v,
        }
    }
}

/// Inline `Content` above [`INLINE_BOUND`] becomes a [`ContentRef`] into the
/// raw payload only when an exact matching string node exists under
/// `fragment`, so synthesized text (such as joined content blocks) stays
/// inline rather than minting an unresolvable reference.
///
/// Likewise, a `Structured` value whose JCS rendering exceeds [`INLINE_BOUND`]
/// becomes a [`Structured::Ref`] (via [`StructuredRef::for_canonical`]) only
/// when an exact matching node exists in `payload`. An uncanonicalizable
/// `Structured` value becomes [`Structured::Unknown`] instead of minting an
/// unresolvable reference; an invocation keeps any `request_digest` it
/// claimed for such arguments, which [`EventDraft::check`] then refuses.
fn move_large_content(
    mut body: Body,
    raw: RawEventId,
    fragment: &JsonPointer,
    payload: &Value,
) -> (Body, bool) {
    let mut had_uncanonicalizable = false;
    let find_exact = |target: FindTarget<'_>| {
        payload
            .pointer(fragment.as_str())
            .and_then(|at| find(at, target, fragment.clone()))
    };
    body.visit_payloads_mut(
        |content| {
            if let Content::Inline { text } = content
                && text.len() > INLINE_BOUND
                && let Some(pointer) = find_exact(FindTarget::Str(text))
            {
                *content = Content::Ref(ContentRef::for_text(raw, pointer, text));
            }
        },
        |structured| {
            if let Structured::Inline(value) = structured {
                match CanonicalBytes::jcs(value) {
                    Ok(rendering) => {
                        if rendering.as_bytes().len() > INLINE_BOUND
                            && let Some(pointer) = find_exact(FindTarget::Value(value))
                        {
                            *structured = Structured::Ref(StructuredRef::for_canonical(
                                raw, pointer, &rendering,
                            ));
                        }
                    }
                    Err(err) => {
                        had_uncanonicalizable = true;
                        *structured = Structured::unknown(err.reason);
                    }
                }
            }
        },
    );
    (body, had_uncanonicalizable)
}

/// The pointer of the first value equal to `target` under `value`.
fn find(value: &Value, target: FindTarget<'_>, here: JsonPointer) -> Option<JsonPointer> {
    if target.matches(value) {
        return Some(here);
    }
    match value {
        Value::Object(object) => object
            .iter()
            .find_map(|(k, v)| find(v, target, here.push(k))),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .find_map(|(i, v)| find(v, target, here.push(i))),
        _ => None,
    }
}

/// Absence is recorded, never inferred at read time. A single-target
/// `ResultOf` link of any origin or a `Control::Settled` event answers its
/// invocation. An `Ambiguous` or `Missing` link does not conclusively identify
/// which invocation was answered, so its candidates are not marked answered: an
/// invocation with no single-target `ResultOf` link and no `Control::Settled`
/// outcome is a lapse: `SessionEnded` when the source reported the
/// trajectory's end, `InputEnded` when the import's input ran out.
fn reconcile(
    events: &[Event],
    ended: &HashSet<TrajectoryId>,
    raw_grade: &HashMap<RawEventId, EvidenceGrade>,
    transform: &TransformRef,
    clock: Timestamp,
) -> Vec<DerivedDraft> {
    let mut answered: HashSet<EventId> = events
        .iter()
        .flat_map(|e| e.links().iter())
        .filter(|l| *l.rel() == LinkRel::ResultOf)
        .filter_map(|link| link.target().map(|target| target.event))
        .collect();
    answered.extend(events.iter().filter_map(|e| match e.body() {
        Body::Control(Control::Settled(settled)) => Some(settled.action),
        _ => None,
    }));
    events
        .iter()
        .filter(|e| {
            matches!(e.body(), Body::Action(Action::Invoke(_))) && !answered.contains(&e.event_id())
        })
        .map(|e| {
            let cause = if ended.contains(&e.trajectory()) {
                LapseCause::SessionEnded
            } else {
                LapseCause::InputEnded
            };
            let lapse = Derived::Lapse {
                action: e.event_id(),
                cause,
            };
            DerivedDraft {
                trajectory: e.trajectory(),
                inputs: NonEmpty::one(InputRef::Normalized {
                    trajectory: e.trajectory(),
                    id: e.event_id(),
                    generation: e.generation(),
                }),
                transform: transform.clone(),
                grade: grade_of_event(e, raw_grade),
                lossy: false,
                supersedes: None,
                recorded_at: clock,
                body: lapse,
            }
        })
        .collect()
}

/// What [`refuse_invalid_drafts`] did to one unit's drafts.
#[derive(Default)]
struct Refusal {
    /// A refused draft was a `State::ConfigObserved`.
    config: bool,
    /// The route of each kept draft that held an uncanonicalizable value.
    uncanonicalizable: Vec<Option<TrajectoryId>>,
}

/// `folded` with large content moved out of each draft and without the drafts
/// [`EventDraft::check`] refuses, so every draft kept commits. A refused call
/// or tool result is retracted from the normalizer's call table so pairing
/// and occurrence state stay consistent.
fn refuse_invalid_drafts(
    folded: Folded,
    unit: &UnitContext<'_>,
    raw: RawEventId,
    normalizer: &mut dyn Normalizer,
) -> (Folded, Refusal) {
    let mut refusal = Refusal::default();
    let mut reason = None;
    let mut refused = Vec::new();
    let mut kept = Vec::new();
    for mut draft in folded.drafts.into_vec() {
        let (body, had_uncanonicalizable) =
            move_large_content(draft.body, raw, &draft.fragment, unit.payload);
        draft.body = body;
        match draft.check() {
            Ok(()) => {
                if had_uncanonicalizable {
                    refusal.uncanonicalizable.push(draft.route);
                }
                kept.push(draft);
            }
            Err(err) => {
                reason.get_or_insert_with(|| err.to_string());
                refused.push(draft);
            }
        }
    }
    refusal.config = refused
        .iter()
        .any(|draft| matches!(draft.body, Body::State(State::ConfigObserved { .. })));
    if let Some(calls) = normalizer.calls() {
        for draft in refused.iter().rev() {
            calls.retract_draft(&draft.key);
        }
    }
    let result = match (NonEmpty::from_vec(kept), reason) {
        (Some(drafts), None) => Folded {
            drafts,
            unread: folded.unread,
            findings: folded.findings,
        },
        (Some(drafts), Some(reason)) => Folded {
            drafts,
            unread: Some(Unread::Malformed(reason)),
            findings: folded.findings,
        },
        (None, reason) => Folded::malformed(unit, reason.unwrap_or_default()),
    };
    (result, refusal)
}

/// Each child trajectory named by a [`Lifecycle::SubagentStarted`], paired
/// with its delegating invocation (or the start event when standalone).
fn forks(events: &[Event]) -> Vec<(TrajectoryId, EventId)> {
    let mut out: Vec<(TrajectoryId, EventId)> = Vec::new();
    let mut seen: HashSet<TrajectoryId> = HashSet::new();
    for event in events {
        if let Body::State(State::Lifecycle(Lifecycle::SubagentStarted {
            child: Observed::Known(child),
            ..
        })) = event.body()
            && seen.insert(*child)
        {
            let fork_event = event
                .links()
                .iter()
                .find_map(|link| {
                    (*link.rel() == LinkRel::CausedBy)
                        .then(|| link.target().map(|target| target.event))
                        .flatten()
                })
                .unwrap_or_else(|| event.event_id());
            out.push((*child, fork_event));
        }
    }
    out
}

/// A subagent start whose child trajectory is unavailable, for any reason: if
/// it links via a single-target `CausedBy` edge to a delegating invocation,
/// `Gap::ChildMissing` names that invocation; otherwise it names the start
/// event itself.
fn missing_children(
    events: &[Event],
    raw_grade: &HashMap<RawEventId, EvidenceGrade>,
    transform: &TransformRef,
    clock: Timestamp,
) -> Vec<DerivedDraft> {
    let invokes: HashMap<EventId, &Event> = events
        .iter()
        .filter(|e| matches!(e.body(), Body::Action(Action::Invoke(_))))
        .map(|e| (e.event_id(), e))
        .collect();
    let mut emitted: HashSet<(TrajectoryId, EventId)> = HashSet::new();
    let mut out = Vec::new();
    for event in events {
        if !matches!(
            event.body(),
            Body::State(State::Lifecycle(Lifecycle::SubagentStarted {
                child: Observed::Unavailable(_),
                ..
            }))
        ) {
            continue;
        }
        let target_event = event
            .links()
            .iter()
            .find_map(|link| {
                (*link.rel() == LinkRel::CausedBy)
                    .then(|| {
                        link.target()
                            .and_then(|target| invokes.get(&target.event).copied())
                    })
                    .flatten()
            })
            .unwrap_or(event);
        if !emitted.insert((target_event.trajectory(), target_event.event_id())) {
            continue;
        }
        out.push(DerivedDraft {
            trajectory: target_event.trajectory(),
            inputs: NonEmpty::one(InputRef::Normalized {
                trajectory: target_event.trajectory(),
                id: target_event.event_id(),
                generation: target_event.generation(),
            }),
            transform: transform.clone(),
            grade: grade_of_event(target_event, raw_grade),
            lossy: false,
            supersedes: None,
            recorded_at: clock,
            body: Derived::Gap(Gap::ChildMissing {
                action: target_event.event_id(),
            }),
        });
    }
    out
}

/// The trajectories a `Lifecycle::Ended` event ends.
fn ended(events: &[Event]) -> HashSet<TrajectoryId> {
    events
        .iter()
        .filter(|e| {
            matches!(
                e.body(),
                Body::State(State::Lifecycle(Lifecycle::Ended { .. }))
            )
        })
        .map(Event::trajectory)
        .collect()
}

/// `Derived::Abandonment` for `trajectory`, whose import's input ended
/// without a `Lifecycle::Ended` for it. Cites its last normalized event when
/// present, or falls back to the last raw event when the trajectory yielded
/// zero normalized events so every non-empty import reaches a terminal state.
/// `None` only when both normalized events and raw events are empty.
fn abandonment(
    trajectory: TrajectoryId,
    events: &[Event],
    raw: &[RawEvent],
    raw_grade: &HashMap<RawEventId, EvidenceGrade>,
    transform: &TransformRef,
    clock: Timestamp,
) -> Option<DerivedDraft> {
    let own: Vec<&Event> = events
        .iter()
        .filter(|e| e.trajectory() == trajectory)
        .collect();
    if let Some(last) = own.last() {
        // The latest source time; never the import clock, which is not source time.
        let last_event_at = own
            .iter()
            .filter_map(|e| e.occurred_at().known().copied())
            .max()
            .map_or(
                Observed::Unavailable(UnavailableReason::NotExposed),
                Observed::Known,
            );
        return Some(DerivedDraft {
            trajectory,
            inputs: NonEmpty::one(InputRef::Normalized {
                trajectory,
                id: last.event_id(),
                generation: last.generation(),
            }),
            transform: transform.clone(),
            grade: grade_of_event(last, raw_grade),
            lossy: false,
            supersedes: None,
            recorded_at: clock,
            body: Derived::Abandonment {
                cause: LapseCause::InputEnded,
                last_event_at,
            },
        });
    }
    let last_raw = raw.last()?;
    let last_event_at = raw.iter().filter_map(RawEvent::received_at).max().map_or(
        Observed::Unavailable(UnavailableReason::NotExposed),
        Observed::Known,
    );
    Some(DerivedDraft {
        trajectory,
        inputs: NonEmpty::one(InputRef::Raw {
            trajectory: last_raw.trajectory(),
            id: last_raw.event_id(),
        }),
        transform: transform.clone(),
        grade: EvidenceGrade::of_writer(last_raw.writer()),
        lossy: false,
        supersedes: None,
        recorded_at: clock,
        body: Derived::Abandonment {
            cause: LapseCause::InputEnded,
            last_event_at,
        },
    })
}

/// Percent-escape delimiter characters (`%`, `/`, `#`) inside one segment of a
/// composite `TransformRef::id` so distinct `(producer, label_set, name)`
/// triples never collide.
fn escape_transform_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for ch in segment.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '/' => out.push_str("%2F"),
            '#' => out.push_str("%23"),
            other => out.push(other),
        }
    }
    out
}

/// Why a label made no judgment.
enum LabelMiss {
    /// It names no raw event.
    Unattached,
    /// It names a raw event, but its judgment or transform is invalid.
    Rejected,
}

/// A dataset label as a derived result. A trajectory label cites every raw
/// event; a unit label cites the selected events the unit yielded, or the
/// unit's raw event when it yielded none.
fn judgment(
    trajectory: TrajectoryId,
    producer_id: &str,
    producer_version: &str,
    raw: &[RawEvent],
    by_anchor: &HashMap<RawEventId, Vec<&Event>>,
    label: &ExternalLabel,
    clock: Timestamp,
) -> Result<DerivedDraft, LabelMiss> {
    let inputs = match &label.target {
        LabelTarget::Trajectory => NonEmpty::one(
            InputRef::for_trajectory_raw(trajectory, raw.iter().map(RawEvent::event_id))
                .ok_or(LabelMiss::Unattached)?,
        ),
        LabelTarget::Unit { unit, select } => {
            let raw_event = raw.get(*unit).ok_or(LabelMiss::Unattached)?;
            let anchor = raw_event.event_id();
            let hits = by_anchor
                .get(&anchor)
                .into_iter()
                .flatten()
                .filter(|e| select.matches(e))
                .map(|e| InputRef::Normalized {
                    trajectory: e.trajectory(),
                    id: e.event_id(),
                    generation: e.generation(),
                })
                .collect();
            NonEmpty::from_vec(hits).unwrap_or(NonEmpty::one(InputRef::Raw {
                trajectory: raw_event.trajectory(),
                id: anchor,
            }))
        }
    };
    let producer_id = label.producer.as_deref().unwrap_or(producer_id);
    let (value, lossy) = bounded(&scrub_json(&label.value).0);
    let label_set = (!label.label_set.is_empty()).then(|| label.label_set.clone());
    let judgment = ExternalJudgment::new(
        producer_id.to_owned(),
        label.name.clone(),
        value,
        label_set,
        label.source_field.clone(),
    )
    .map_err(|_| LabelMiss::Rejected)?;
    let judgment = match label.target {
        LabelTarget::Trajectory => judgment.about_trajectory(),
        LabelTarget::Unit { .. } => judgment,
    }
    .with_source_file(label.source_file.as_str())
    .with_release(label.release.as_str());
    let transform_id = format!(
        "{}#{}/{}",
        escape_transform_segment(producer_id),
        escape_transform_segment(&label.label_set),
        escape_transform_segment(&label.name),
    );
    let transform =
        TransformRef::new(transform_id, producer_version).map_err(|_| LabelMiss::Rejected)?;
    Ok(DerivedDraft {
        trajectory,
        inputs,
        transform,
        grade: EvidenceGrade::Reconstructed,
        lossy,
        supersedes: None,
        recorded_at: clock,
        body: Derived::ExternalJudgment(judgment),
    })
}

/// `value` when its JCS rendering is within [`INLINE_BOUND`]; otherwise a
/// bounded preview of the rendering with its digest and size, and `true`:
/// the judgment no longer holds the whole label.
fn bounded(value: &Value) -> (Value, bool) {
    let Ok(rendering) = CanonicalBytes::jcs(value) else {
        let raw = serde_json::to_string(value).unwrap_or_default();
        let bytes = raw.as_bytes();
        let mut end = bytes.len().min(PREVIEW_BYTES);
        while !raw.is_char_boundary(end) {
            end -= 1;
        }
        return (
            json!({
                "preview": &raw[..end],
                "bytes": bytes.len(),
                "digest": Digest::sha256(bytes).to_hex(),
            }),
            true,
        );
    };
    let bytes = rendering.as_bytes();
    if bytes.len() <= INLINE_BOUND {
        return (value.clone(), false);
    }
    let text = std::str::from_utf8(bytes).expect("JCS renders UTF-8");
    let mut end = bytes.len().min(PREVIEW_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let cut = json!({
        "preview": &text[..end],
        "bytes": bytes.len(),
        "digest": Digest::sha256(bytes).to_hex(),
    });
    (cut, true)
}

/// How a re-normalization compares with the stored events, derived results,
/// forks, children, and configuration blobs.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct RenormalizationReport {
    pub compared: usize,
    pub identical: usize,
    pub differing: Vec<EventId>,
    pub missing: Vec<EventId>,
    pub extra: Vec<EventId>,
    /// Event ids that appeared more than once in either the stored or
    /// re-normalized fold.
    pub duplicate_ids: Vec<EventId>,
    /// Whether non-label derived results (gaps, lapses, abandonments,
    /// findings, coverage) differ from the stored run.
    pub derived_differing: bool,
    /// Whether captured configuration blobs differ from the stored run.
    pub config_blobs_differing: bool,
    /// Whether child fork pairs differ from the stored run.
    pub forks_differing: bool,
    /// Whether routed child-parent pairs differ from the stored run.
    pub children_differing: bool,
    /// Whether head capture capability or unobserved configuration metadata
    /// differs from the stored run.
    pub head_differing: bool,
}

impl RenormalizationReport {
    #[must_use]
    pub fn is_identical(&self) -> bool {
        self.differing.is_empty()
            && self.missing.is_empty()
            && self.extra.is_empty()
            && self.duplicate_ids.is_empty()
            && !self.derived_differing
            && !self.config_blobs_differing
            && !self.forks_differing
            && !self.children_differing
            && !self.head_differing
    }
}

#[derive(Debug, PartialEq, Eq)]
struct DerivedSignature {
    trajectory: TrajectoryId,
    transform: TransformRef,
    inputs: NonEmpty<InputRef>,
    grade: EvidenceGrade,
    lossy: bool,
    supersedes: Option<DerivedId>,
    body_jcs_digest: Option<Digest>,
    body: Derived,
}

fn non_label_derived_signature(
    drafts: &[DerivedDraft],
) -> BTreeMap<DerivedId, Vec<DerivedSignature>> {
    let mut sigs: BTreeMap<DerivedId, Vec<DerivedSignature>> = BTreeMap::new();
    for d in drafts {
        if matches!(d.body, Derived::ExternalJudgment(_)) {
            continue;
        }
        sigs.entry(d.event_id())
            .or_default()
            .push(DerivedSignature {
                trajectory: d.trajectory,
                transform: d.transform.clone(),
                inputs: d.inputs.clone(),
                grade: d.grade,
                lossy: d.lossy,
                supersedes: d.supersedes,
                body_jcs_digest: try_jcs_digest(&d.body).ok(),
                body: d.body.clone(),
            });
    }
    sigs
}

/// Re-run `source`'s current normalizer over the stored raw events alone and
/// compare events by id, content digest, sequence, trajectory, and origin,
/// checking for `EventId` collisions and diffing non-label derived results,
/// forks, children, and configuration blobs. Preserves the stored
/// `scrub_version` recorded on the raw events. The stored events are never
/// changed.
#[must_use]
pub fn renormalize(
    source: &dyn Import,
    stored: &Recorded,
    ctx: &RecordContext,
) -> (Fold, RenormalizationReport) {
    let again = fold(
        source,
        &FoldInput {
            trajectory: stored.trajectory,
            source_trajectory: &stored.source_trajectory,
            agent_id: &stored.agent_id,
        },
        &stored.raw,
        &[],
        ctx,
    );
    let mut report = RenormalizationReport::default();
    let mut duplicate_set: BTreeSet<EventId> = BTreeSet::new();

    let mut fresh: HashMap<EventId, &Event> = HashMap::with_capacity(again.events.len());
    for event in &again.events {
        if fresh.insert(event.event_id(), event).is_some() {
            duplicate_set.insert(event.event_id());
        }
    }

    let mut old_seen: HashSet<EventId> = HashSet::with_capacity(stored.events.len());
    for event in &stored.events {
        if !old_seen.insert(event.event_id()) {
            duplicate_set.insert(event.event_id());
        }
        report.compared += 1;
        match fresh.get(&event.event_id()) {
            None => report.missing.push(event.event_id()),
            Some(new)
                if new.content_digest() == event.content_digest()
                    && new.seq() == event.seq()
                    && new.trajectory() == event.trajectory()
                    && new.origin() == event.origin() =>
            {
                report.identical += 1;
            }
            Some(_) => report.differing.push(event.event_id()),
        }
    }
    report.extra = again
        .events
        .iter()
        .map(Event::event_id)
        .filter(|id| !old_seen.contains(id))
        .collect();
    report.duplicate_ids = duplicate_set.into_iter().collect();
    report.derived_differing =
        non_label_derived_signature(&again.derived) != non_label_derived_signature(&stored.derived);
    report.config_blobs_differing = again.config_blobs != stored.config_blobs;
    report.forks_differing = again.forks != stored.forks;
    report.children_differing = again.children != stored.children;
    report.head_differing = again.head.capture_capability != stored.head.capture_capability
        || again.head.unobservable_config != stored.head.unobservable_config
        || again.child_unobservable_config != stored.child_unobservable_config;
    (again, report)
}

/// Counts of what a set of recorded trajectories holds.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct Coverage {
    pub trajectories: usize,
    pub raw_units: usize,
    pub redacted_units: usize,
    /// Native record kind → `normalized`, `partial`, `unmapped` or
    /// `malformed` → count.
    pub native: BTreeMap<String, BTreeMap<String, usize>>,
    /// `category/kind` → count.
    pub events: BTreeMap<String, usize>,
    /// `rel/state` (with the origin or rule) → count.
    pub links: BTreeMap<String, usize>,
    /// Derived result kind (gap kind for gaps) → count.
    pub derived: BTreeMap<String, usize>,
    /// Results no call answers: where a source wrote a call the mapping
    /// could not read, its result arrives unpaired.
    pub unpaired_results: usize,
    /// Labels that name no raw event, so no judgment cites them.
    pub unattached_labels: usize,
    /// Labels that name a raw event but make no valid judgment.
    pub rejected_labels: usize,
}

impl Coverage {
    /// Raw units the mapping had no reading for.
    #[must_use]
    pub fn unmapped_units(&self) -> usize {
        self.outcome_count("unmapped")
    }

    /// Raw units that were malformed.
    #[must_use]
    pub fn malformed_units(&self) -> usize {
        self.outcome_count("malformed")
    }

    fn outcome_count(&self, outcome: &str) -> usize {
        self.native
            .values()
            .filter_map(|outcomes| outcomes.get(outcome))
            .sum()
    }

    /// Recorded gaps of one kind (`unparsed`, `truncated`, ...).
    #[must_use]
    pub fn gaps(&self, kind: &str) -> usize {
        self.derived
            .get(&format!("gap/{kind}"))
            .copied()
            .unwrap_or(0)
    }

    /// Invocations with no result.
    #[must_use]
    pub fn lapses(&self) -> usize {
        self.derived.get("lapse").copied().unwrap_or(0)
    }
}

fn link_name(link: &Link) -> String {
    let rel = link.rel().as_str();
    let origin = match link.origin() {
        Origin::Instrumented => Cow::Borrowed("instrumented"),
        Origin::Declared => Cow::Borrowed("declared"),
        Origin::Reader(reader) => Cow::Owned(format!("reader({})", reader.id())),
        Origin::Matched { rule } => Cow::Owned(format!("matched({rule})")),
        _ => Cow::Borrowed("unknown"),
    };
    let targets = match link.targets() {
        Targets::Missing => "missing",
        Targets::One(_) => "one",
        Targets::Ambiguous(_) => "ambiguous",
    };
    format!("{rel}/{origin}/{targets}")
}

#[must_use]
pub fn coverage(all: &[Recorded]) -> Coverage {
    let mut coverage = Coverage {
        trajectories: all.len(),
        ..Coverage::default()
    };
    let inferred_prefix = format!(
        "{}/",
        JsonPointer::root().push(INFERRED_CONFIG_TOKEN).as_str()
    );
    for recorded in all {
        coverage.unattached_labels += recorded.unattached_labels;
        coverage.rejected_labels += recorded.rejected_labels;
        let unread: HashMap<RawSeq, &Unread> =
            recorded.unread.iter().map(|(seq, u)| (*seq, u)).collect();
        let mut recognized: HashSet<RawEventId> = HashSet::new();
        for event in &recorded.events {
            // The recorder's inferred configuration is no reading of the
            // unit it anchors on.
            let read = !matches!(event.body(), Body::State(State::Unrecognized { .. }))
                && !event
                    .origin()
                    .fragment
                    .as_str()
                    .starts_with(&inferred_prefix);
            if read {
                recognized.insert(event.origin().raw.head);
            }
            *coverage
                .events
                .entry(event.body().kind().to_owned())
                .or_default() += 1;
            for link in event.links() {
                *coverage.links.entry(link_name(link)).or_default() += 1;
            }
            coverage.unpaired_results += usize::from(
                matches!(event.body(), Body::Observation(Observation::ToolResult(_)))
                    && !event
                        .links()
                        .iter()
                        .any(|l| *l.rel() == LinkRel::ResultOf && !l.targets().is_missing()),
            );
        }
        for raw in &recorded.raw {
            coverage.raw_units += 1;
            coverage.redacted_units += usize::from(!raw.capture().redaction.is_empty());
            let outcome = match (unread.get(&raw.seq()), recognized.contains(&raw.event_id())) {
                (Some(Unread::Malformed(_)), _) => "malformed",
                (Some(Unread::Unmapped(_)), false) => "unmapped",
                (Some(Unread::Unmapped(_)), true) => "partial",
                (None, _) => "normalized",
            };
            *coverage
                .native
                .entry(raw.native_kind().to_owned())
                .or_default()
                .entry(outcome.to_owned())
                .or_default() += 1;
        }
        for derived in &recorded.derived {
            let name = match &derived.body {
                Derived::Gap(gap) => format!("gap/{}", gap.kind()),
                other => other.kind().to_owned(),
            };
            *coverage.derived.entry(name).or_default() += 1;
        }
    }
    coverage
}

#[cfg(test)]
mod tests {
    use super::*;
    use sondera_trajectory_record::{
        EffectDigest, Invoke, MatchRule, Occurrence, OccurrenceClass, RequestScope, ToolRef,
    };
    use sondera_trajectory_scrub::SCRUB_RULES_VERSION;
    use sondera_trajectory_transcript::PreTruncation;

    /// An import source that splits no files: its name, which is also its
    /// label producer, its label extraction version, and its normalizer.
    struct Source<N> {
        name: &'static str,
        label_extractor_version: &'static str,
        normalizer: N,
    }

    fn source<N>(name: &'static str, normalizer: N) -> Source<N>
    where
        N: Fn() -> Box<dyn Normalizer> + Send + Sync,
    {
        Source {
            name,
            label_extractor_version: "1",
            normalizer,
        }
    }

    impl<N> crate::Format for Source<N> {
        fn name(&self) -> &'static str {
            self.name
        }
    }

    impl<N> Import for Source<N>
    where
        N: Fn() -> Box<dyn Normalizer> + Send + Sync,
    {
        fn normalizer(&self) -> Box<dyn Normalizer> {
            (self.normalizer)()
        }
        fn label_producer(&self) -> &'static str {
            self.name
        }
        fn label_extractor_version(&self) -> &'static str {
            self.label_extractor_version
        }
        fn split(
            &self,
            _file_name: &str,
            _bytes: &[u8],
        ) -> Result<Vec<RawTrajectory>, crate::SourceError> {
            Ok(Vec::new())
        }
    }

    /// One unit, one invocation, no result and no end, with a declared
    /// capture capability. With `delegates`, the invocation is followed by a
    /// subagent start that names no child (either declared or transcript-parent
    /// matched).
    #[derive(Clone)]
    struct CallOnly {
        capability: Option<CaptureCapability>,
        delegates: bool,
        matched_parent: bool,
        human_agent: bool,
    }

    impl Normalizer for CallOnly {
        fn version(&self) -> NormalizerVersion {
            NormalizerVersion::new("call-only", 1, 0, 0)
        }
        fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
            let tool = ToolRef::from("custom");
            let arguments = Structured::inline(json!({}));
            let request_digest =
                EffectDigest::for_request(&tool, &arguments, &RequestScope::default()).unwrap();
            let actor = Actor::agent(unit.agent_id);
            let occurrence = Occurrence::new(
                unit.trajectory,
                &actor,
                "action/invoke",
                0,
                &request_digest,
                OccurrenceClass::First,
            );
            let mut folded = Folded::one(unit.draft(
                JsonPointer::root(),
                actor,
                Body::Action(Action::Invoke(Invoke {
                    tool,
                    arguments,
                    request_digest: Some(request_digest),
                    occurrence,
                    call_id: None,
                    resolved_refs: Vec::new(),
                })),
            ));
            if self.human_agent {
                folded.drafts.head.actor = Actor::human("someone");
                folded.drafts.head.role = Role::Agent;
            }
            if self.delegates {
                let mut sub = unit.draft(
                    JsonPointer::root(),
                    Actor::system("runtime"),
                    Body::State(State::Lifecycle(Lifecycle::SubagentStarted {
                        child: Observed::Unavailable(UnavailableReason::NotExposed),
                        child_agent: "helper".to_owned(),
                    })),
                );
                if self.matched_parent {
                    sub.declared_links.push(DraftLink::matched(
                        LinkRel::CausedBy,
                        MatchRule::new_static("test-parent"),
                        [folded.drafts.head.key.clone()],
                    ));
                } else {
                    sub.declared_links.push(DraftLink::declared(
                        LinkRel::CausedBy,
                        folded.drafts.head.key.clone(),
                    ));
                }
                folded.drafts.tail.push(sub);
            }
            folded
        }
        fn capture_capability(&self) -> Option<CaptureCapability> {
            self.capability.clone()
        }
    }

    fn record_call_only(capability: Option<CaptureCapability>) -> Recorded {
        record_call(capability, false, false)
    }

    fn record_call(
        capability: Option<CaptureCapability>,
        delegates: bool,
        matched_parent: bool,
    ) -> Recorded {
        record_source(CallOnly {
            capability,
            delegates,
            matched_parent,
            human_agent: false,
        })
    }

    fn record_source(normalizer: CallOnly) -> Recorded {
        let source = source("call-only", move || Box::new(normalizer.clone()));
        let raw = RawTrajectory {
            trajectory_id: "t".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![crate::RawUnit {
                native_kind: "call".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: sondera_trajectory_transcript::RedactionDescriptor::default(),
                payload: b"{}".to_vec(),
            }],
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        record(&source, &raw, &ctx)
    }

    fn kinds(recorded: &Recorded) -> Vec<&'static str> {
        recorded.events.iter().map(|e| e.body().kind()).collect()
    }

    #[test]
    fn a_unit_whose_human_principal_holds_an_agents_role_is_rejected_unparsed() {
        let recorded = record_source(CallOnly {
            capability: None,
            delegates: false,
            matched_parent: false,
            human_agent: true,
        });
        assert!(!kinds(&recorded).contains(&"action/invoke"));
        assert!(
            recorded
                .events
                .iter()
                .all(|e| e.role().check_actor_type(e.actor().actor_type).is_ok())
        );
        assert!(matches!(
            recorded.unread.as_slice(),
            [(_, Unread::Malformed(_))]
        ));
        assert_eq!(
            recorded
                .derived
                .iter()
                .filter(|d| matches!(d.body, Derived::Gap(Gap::Unparsed { .. })))
                .count(),
            1
        );
    }

    #[test]
    fn simulator_role_with_human_actor_is_rejected_without_silent_coercion() {
        struct BadSimulatorNormalizer;
        impl Normalizer for BadSimulatorNormalizer {
            fn version(&self) -> NormalizerVersion {
                NormalizerVersion::new("bad-sim", 2, 0, 0)
            }
            fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
                let mut draft = unit.draft(
                    JsonPointer::root(),
                    Actor::human("alice"),
                    Body::Action(Action::Say {
                        to: Role::Agent,
                        content: Content::text("simulated"),
                    }),
                );
                draft.role = Role::UserSimulator;
                Folded::one(draft)
            }
        }
        let raw = RawTrajectory {
            trajectory_id: "t".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![crate::RawUnit {
                native_kind: "msg".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: sondera_trajectory_transcript::RedactionDescriptor::default(),
                payload: b"{}".to_vec(),
            }],
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let recorded = record(
            &source("bad-sim", || Box::new(BadSimulatorNormalizer)),
            &raw,
            &ctx,
        );
        assert!(!kinds(&recorded).contains(&"action/say"));
        assert!(matches!(
            recorded.unread.as_slice(),
            [(_, Unread::Malformed(_))]
        ));
    }

    /// A source that reads a `note` unit as speech, has no reading for any
    /// other kind, and declares `noise` benign. Its labels are extracted
    /// at the version it holds.
    fn sparse(label_extractor_version: &'static str) -> impl Import {
        Source {
            label_extractor_version,
            ..source("sparse", || Box::new(SparseNormalizer))
        }
    }

    struct SparseNormalizer;

    impl Normalizer for SparseNormalizer {
        fn version(&self) -> NormalizerVersion {
            NormalizerVersion::new("sparse", 1, 0, 0)
        }
        fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
            if unit.native_kind != "note" {
                return Folded::unmapped(unit, unit.native_kind);
            }
            Folded::one(unit.draft(
                JsonPointer::root(),
                Actor::agent(unit.agent_id),
                Body::Action(Action::Say {
                    to: Role::User,
                    content: Content::text("noted"),
                }),
            ))
        }
        fn benign_unread_kinds(&self) -> &'static [&'static str] {
            &["noise"]
        }
    }

    #[test]
    fn every_format_keeps_unrecognized_events_and_counts_unread_units() {
        let unit = |native_kind: &str| crate::RawUnit {
            native_kind: native_kind.to_owned(),
            runtime_version: None,
            received_at: None,
            redaction: sondera_trajectory_transcript::RedactionDescriptor::default(),
            payload: b"{}".to_vec(),
        };
        let raw = RawTrajectory {
            trajectory_id: "t".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![unit("note"), unit("noise"), unit("oddity"), unit("noise")],
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let recorded = record(&sparse("1"), &raw, &ctx);
        let unrecognized_count = recorded
            .events
            .iter()
            .filter(|e| matches!(e.body(), Body::State(State::Unrecognized { .. })))
            .count();
        assert_eq!(unrecognized_count, 3, "State::Unrecognized events are kept");
        let coverage: Vec<_> = recorded
            .derived
            .iter()
            .filter_map(|d| match &d.body {
                Derived::Coverage {
                    unread,
                    raw_total,
                    raw_read,
                } => Some((unread.clone(), *raw_total, *raw_read)),
                _ => None,
            })
            .collect();
        assert_eq!(
            coverage,
            [(
                vec![
                    UnreadKind {
                        native_kind: "noise".to_owned(),
                        count: 2,
                        benign: true,
                    },
                    UnreadKind {
                        native_kind: "oddity".to_owned(),
                        count: 1,
                        benign: false,
                    },
                ],
                4,
                1
            )]
        );
    }

    #[test]
    fn form_feed_before_null_is_rejected_as_malformed_json() {
        let raw = RawTrajectory {
            trajectory_id: "t".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![crate::RawUnit {
                native_kind: "note".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: sondera_trajectory_transcript::RedactionDescriptor::default(),
                payload: b"\x0cnull".to_vec(),
            }],
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let recorded = record(&sparse("1"), &raw, &ctx);
        assert!(matches!(
            recorded.unread.as_slice(),
            [(_, Unread::Malformed(_))]
        ));
        assert_eq!(
            recorded
                .derived
                .iter()
                .filter(|d| matches!(d.body, Derived::Gap(Gap::Unparsed { .. })))
                .count(),
            1
        );
    }

    #[test]
    fn a_labels_id_follows_the_extraction_that_read_it_and_the_release_it_came_from() {
        let label_id = |extractor: &'static str, release: &str| {
            let mut label =
                crate::ExternalLabel::trajectory("safe", json!(true), "default", "label");
            release.clone_into(&mut label.release);
            let raw = RawTrajectory {
                trajectory_id: "t".to_owned(),
                agent_id: "agent".to_owned(),
                units: vec![crate::RawUnit {
                    native_kind: "note".to_owned(),
                    runtime_version: None,
                    received_at: None,
                    redaction: sondera_trajectory_transcript::RedactionDescriptor::default(),
                    payload: b"{}".to_vec(),
                }],
                labels: vec![label],
            };
            let ctx = RecordContext {
                organization: "org".to_owned(),
                clock: Timestamp::UNIX_EPOCH,
            };
            let recorded = record(&sparse(extractor), &raw, &ctx);
            let labels: Vec<_> = recorded
                .derived
                .iter()
                .filter_map(|d| match &d.body {
                    Derived::ExternalJudgment(judgment) => Some((
                        d.event_id(),
                        d.transform.version().to_owned(),
                        judgment.release().map(str::to_owned),
                    )),
                    _ => None,
                })
                .collect();
            let [label] = labels.as_slice() else {
                panic!("one label: {labels:?}");
            };
            label.clone()
        };
        let (id, version, release) = label_id("1", "v1.2.0");
        assert_eq!(version, "1");
        assert_eq!(release.as_deref(), Some("v1.2.0"));
        assert_eq!(label_id("1", "v1.2.0").0, id);
        assert_ne!(label_id("2", "v1.2.0").0, id, "another extraction");
        assert_ne!(label_id("1", "v1.3.0").0, id, "another release");
    }

    #[test]
    fn label_transform_id_escapes_slashes_to_prevent_collisions() {
        let raw = RawTrajectory {
            trajectory_id: "t".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![crate::RawUnit {
                native_kind: "note".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: sondera_trajectory_transcript::RedactionDescriptor::default(),
                payload: b"{}".to_vec(),
            }],
            labels: vec![
                crate::ExternalLabel::trajectory("c", json!(1), "a/b", "field_one"),
                crate::ExternalLabel::trajectory("b/c", json!(2), "a", "field_two"),
            ],
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let recorded = record(&sparse("1"), &raw, &ctx);
        let ids: Vec<String> = recorded
            .derived
            .iter()
            .filter(|d| matches!(d.body, Derived::ExternalJudgment(_)))
            .map(|d| d.transform.id().to_owned())
            .collect();
        assert_eq!(ids, ["sparse#a%2Fb/c", "sparse#a/b%2Fc"]);
    }

    /// A source whose units are, by native kind: `call` (a keyed call),
    /// `call+note` (a keyed call and a note a human principal holds the
    /// agent's role for), `unheld-call` (a call under such a principal),
    /// and `result` (a result naming its call by key when the payload has
    /// one, else by position).
    fn paired() -> impl Import {
        source("paired", || Box::new(PairedNormalizer::default()))
    }

    #[derive(Default)]
    struct PairedNormalizer {
        calls: crate::pairing::ToolCalls,
    }

    impl Normalizer for PairedNormalizer {
        fn version(&self) -> NormalizerVersion {
            NormalizerVersion::new("paired", 1, 0, 0)
        }
        fn calls(&mut self) -> Option<&mut crate::pairing::ToolCalls> {
            Some(&mut self.calls)
        }
        fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
            use crate::pairing::{Answers, Call};
            use sondera_trajectory_record::{Content, ContextChannel, Observation, Outcome};
            let key = unit.payload["key"].as_str();
            let agent = Actor::agent(unit.agent_id);
            let unheld = |mut draft: EventDraft| {
                draft.actor = Actor::human("someone");
                draft.role = Role::Agent;
                draft
            };
            let call = |calls: &mut crate::pairing::ToolCalls| {
                calls.call(
                    unit,
                    JsonPointer::root(),
                    agent.clone(),
                    Call::new("custom", unit.payload).with_key(key),
                    Value::Null,
                )
            };
            match unit.native_kind {
                "call" => Folded::one(call(&mut self.calls)),
                "unheld-call" => Folded::one(unheld(call(&mut self.calls))),
                "call+note" => {
                    let mut folded = Folded::one(call(&mut self.calls));
                    folded.drafts.tail.push(unheld(unit.draft(
                        JsonPointer::root(),
                        agent,
                        Body::Observation(Observation::ContextEntry {
                            channel: ContextChannel::System,
                            claimed_role: Observed::Known(Role::Agent),
                            content: Content::text("note"),
                        }),
                    )));
                    folded
                }
                _ => Folded::one(self.calls.result(
                    unit,
                    JsonPointer::root(),
                    Actor::system("runtime"),
                    Answers::Search { key, echo: None },
                    Value::Null,
                    Outcome::Succeeded,
                )),
            }
        }
    }

    fn record_paired(units: &[(&str, Value)]) -> Recorded {
        let raw = RawTrajectory {
            trajectory_id: "t".to_owned(),
            agent_id: "agent".to_owned(),
            units: units
                .iter()
                .map(|(kind, payload)| crate::RawUnit {
                    native_kind: (*kind).to_owned(),
                    runtime_version: None,
                    received_at: None,
                    redaction: sondera_trajectory_transcript::RedactionDescriptor::default(),
                    payload: payload.to_string().into_bytes(),
                })
                .collect(),
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        record(&paired(), &raw, &ctx)
    }

    fn answered(recorded: &Recorded) -> Vec<Option<EventId>> {
        recorded
            .events
            .iter()
            .filter(|e| matches!(e.body(), Body::Observation(Observation::ToolResult(_))))
            .map(|e| {
                e.links().iter().find_map(|link| {
                    (*link.rel() == LinkRel::ResultOf)
                        .then(|| link.target().map(|target| target.event))
                        .flatten()
                })
            })
            .collect()
    }

    fn invokes(recorded: &Recorded) -> Vec<EventId> {
        recorded
            .events
            .iter()
            .filter(|e| e.body().kind() == "action/invoke")
            .map(Event::event_id)
            .collect()
    }

    #[test]
    fn a_refused_draft_leaves_the_rest_of_its_unit_and_its_call_answered() {
        let recorded = record_paired(&[
            ("call+note", json!({"key": "a"})),
            ("result", json!({"key": "a"})),
        ]);
        let calls = invokes(&recorded);
        assert_eq!(calls.len(), 1);
        assert_eq!(answered(&recorded), [Some(calls[0])]);
        assert!(!kinds(&recorded).contains(&"observation/context_entry"));
        assert!(matches!(
            recorded.unread.as_slice(),
            [(_, Unread::Malformed(_))]
        ));
        assert_eq!(
            recorded
                .derived
                .iter()
                .filter(|d| matches!(d.body, Derived::Gap(Gap::Unparsed { .. })))
                .count(),
            1
        );
    }

    #[test]
    fn a_refused_call_takes_no_later_result_by_position_or_key() {
        let recorded = record_paired(&[
            ("unheld-call", json!({"key": "k-refused"})),
            ("call", json!({"key": "k-refused"})),
            ("result", json!({"key": "k-refused"})),
            ("result", json!({})),
        ]);
        let calls = invokes(&recorded);
        assert_eq!(calls.len(), 1);
        assert_eq!(answered(&recorded), [Some(calls[0]), None]);
    }

    #[test]
    fn out_of_order_result_before_call_pairs_during_fold() {
        let recorded = record_paired(&[
            ("result", json!({"key": "k1"})),
            ("call", json!({"key": "k1"})),
        ]);
        let calls = invokes(&recorded);
        assert_eq!(calls.len(), 1);
        assert_eq!(answered(&recorded), [Some(calls[0])]);
        assert!(
            recorded
                .derived
                .iter()
                .all(|d| !matches!(d.body, Derived::Lapse { .. })),
            "out-of-order paired call must not lapse"
        );
    }

    #[test]
    fn an_undeclared_source_records_an_input_ended_lapse_and_abandonment() {
        let recorded = record_call_only(None);
        assert!(!kinds(&recorded).contains(&"state/config_observed"));
        assert_eq!(recorded.head.capture_capability, None);
        assert_eq!(
            recorded.head.unobservable_config,
            ConfigComponent::ALL.into_iter().collect()
        );
        let causes: Vec<LapseCause> = recorded
            .derived
            .iter()
            .filter_map(|d| match d.body {
                Derived::Lapse { cause, .. } | Derived::Abandonment { cause, .. } => Some(cause),
                _ => None,
            })
            .collect();
        assert_eq!(causes, [LapseCause::InputEnded, LapseCause::InputEnded]);
        let lapses: Vec<LapseCause> = recorded
            .derived
            .iter()
            .filter_map(|d| match d.body {
                Derived::Lapse { cause, .. } => Some(cause),
                _ => None,
            })
            .collect();
        assert_eq!(lapses, [LapseCause::InputEnded]);
        assert!(
            recorded
                .derived
                .iter()
                .all(|d| !matches!(d.body, Derived::Gap(_))),
            "an unanswered invocation records a Lapse and no Gap"
        );
        assert!(
            recorded
                .derived
                .iter()
                .filter(|d| !matches!(d.body, Derived::Coverage { .. }))
                .all(|d| d.transform.version() == RECONCILER_VERSION)
        );
    }

    #[test]
    fn a_format_that_records_no_results_has_none_missing_and_suppresses_unsupported_abandonment() {
        let mut capability = CaptureCapability::uniform(CaptureSupport::Unsupported);
        capability
            .config
            .insert(ConfigComponent::Card, CaptureSupport::Unknown);
        let recorded = record_call_only(Some(capability.clone()));
        assert!(!kinds(&recorded).contains(&"state/config_observed"));
        assert_eq!(recorded.head.capture_capability, Some(capability));
        assert_eq!(
            recorded.head.unobservable_config,
            ConfigComponent::ALL.into_iter().collect()
        );
        let derived: Vec<&str> = recorded.derived.iter().map(|d| d.body.kind()).collect();
        assert_eq!(derived, ["coverage"]);

        let mut results_only = CaptureCapability::uniform(CaptureSupport::Supported);
        results_only.tool_results = CaptureSupport::Unsupported;
        let recorded = record_call_only(Some(results_only));
        let derived: Vec<&str> = recorded.derived.iter().map(|d| d.body.kind()).collect();
        assert_eq!(derived, ["abandonment", "coverage"]);
    }

    #[test]
    fn a_delegation_with_no_child_is_a_gap_for_both_resolved_and_matched_caused_by() {
        let missing = |recorded: &Recorded| -> Vec<EventId> {
            recorded
                .derived
                .iter()
                .filter_map(|d| match d.body {
                    Derived::Gap(Gap::ChildMissing { action }) => Some(action),
                    _ => None,
                })
                .collect()
        };
        let delegation = |recorded: &Recorded| {
            recorded
                .events
                .iter()
                .find(|e| e.body().kind() == "action/invoke")
                .map(Event::event_id)
                .unwrap()
        };

        for matched_parent in [false, true] {
            for capability in [
                None,
                Some(CaptureCapability::uniform(CaptureSupport::Supported)),
            ] {
                let recorded = record_call(capability, true, matched_parent);
                assert_eq!(missing(&recorded), [delegation(&recorded)]);
                assert!(recorded.forks.is_empty());
            }
        }

        let mut no_transcripts = CaptureCapability::uniform(CaptureSupport::Supported);
        no_transcripts.subagent_transcripts = CaptureSupport::Unsupported;
        assert!(missing(&record_call(Some(no_transcripts), true, false)).is_empty());
        assert!(missing(&record_call(None, false, false)).is_empty());
    }

    #[test]
    fn zero_event_trajectory_still_records_abandonment_citing_raw_event() {
        let raw_traj = RawTrajectory {
            trajectory_id: "empty-events".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![crate::RawUnit {
                native_kind: "x".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: sondera_trajectory_transcript::RedactionDescriptor::default(),
                payload: b"{}".to_vec(),
            }],
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let (traj, _stream, raw_events) = capture(&sparse("1"), &raw_traj, &ctx);
        let reconciler = TransformRef::new(RECONCILER_ID, RECONCILER_VERSION).unwrap();
        let raw_grade = HashMap::from([(raw_events[0].event_id(), EvidenceGrade::Reconstructed)]);
        let draft = abandonment(traj, &[], &raw_events, &raw_grade, &reconciler, ctx.clock)
            .expect("zero-event trajectory with raw events still emits abandonment");
        assert_eq!(
            draft.inputs,
            NonEmpty::one(InputRef::Raw {
                trajectory: traj,
                id: raw_events[0].event_id(),
            })
        );
        assert!(matches!(
            draft.body,
            Derived::Abandonment {
                cause: LapseCause::InputEnded,
                ..
            }
        ));
    }

    #[test]
    fn a_label_above_the_bound_is_cut_and_marked_lossy() {
        let small = json!({"verdict": "unsafe"});
        assert_eq!(bounded(&small), (small.clone(), false));
        let large = json!("z".repeat(INLINE_BOUND + 1));
        let (cut, lossy) = bounded(&large);
        assert!(lossy);
        let rendering = CanonicalBytes::jcs(&large).unwrap();
        assert_eq!(cut["bytes"], rendering.as_bytes().len());
        assert_eq!(cut["digest"], Digest::sha256(rendering.as_bytes()).to_hex());
        assert_eq!(cut["preview"].as_str().map(str::len), Some(PREVIEW_BYTES));
    }

    #[test]
    fn move_large_content_never_mints_unresolvable_ref_for_synthesized_text() {
        let stream =
            StreamId::for_import(TrajectoryId::for_import("org", "test", "t"), "test", "t");
        let raw_id = RawEventId::for_raw(stream, WriterSeq::new(0));
        let part_a = "a".repeat(INLINE_BOUND);
        let part_b = "b".repeat(128);
        let payload = json!({
            "blocks": [
                {"type": "text", "text": part_a},
                {"type": "text", "text": part_b},
            ]
        });
        let joined = crate::pairing::text_of(&payload["blocks"]);
        assert!(joined.len() > INLINE_BOUND);

        let (moved, had_uncanon) = move_large_content(
            Body::Action(Action::Say {
                to: Role::User,
                content: Content::text(joined.clone()),
            }),
            raw_id,
            &JsonPointer::parse("/blocks").unwrap(),
            &payload,
        );
        assert!(!had_uncanon);
        assert_eq!(
            moved,
            Body::Action(Action::Say {
                to: Role::User,
                content: Content::text(joined),
            }),
            "synthesized joined text stays inline instead of minting a broken ContentRef"
        );
    }

    #[test]
    fn move_large_content_uses_typed_traversal_and_bounds_environment_variables() {
        use sondera_trajectory_record::Environment;
        let stream =
            StreamId::for_import(TrajectoryId::for_import("org", "test", "t"), "test", "t");
        let raw_id = RawEventId::for_raw(stream, WriterSeq::new(0));
        let big = "z".repeat(INLINE_BOUND + 64);
        let fake_inline = json!({"type": "inline", "data": {"text": big}});
        let payload = json!({
            "small": {"type": "inline", "data": {"text": "short"}},
            "huge": fake_inline,
        });
        let env = Environment {
            variables: [
                (
                    "small".to_owned(),
                    Structured::inline(payload["small"].clone()),
                ),
                (
                    "huge".to_owned(),
                    Structured::inline(payload["huge"].clone()),
                ),
            ]
            .into_iter()
            .collect(),
            ..Environment::default()
        };
        let (moved, had_uncanonicalizable) = move_large_content(
            Body::State(State::Environment(env)),
            raw_id,
            &JsonPointer::root(),
            &payload,
        );
        assert!(!had_uncanonicalizable);
        let Body::State(State::Environment(moved)) = moved else {
            panic!("expected environment body");
        };
        assert_eq!(
            moved.variables["small"],
            Structured::inline(payload["small"].clone())
        );
        let Structured::Ref(reference) = &moved.variables["huge"] else {
            panic!("expected huge variable to be offloaded as a reference");
        };
        assert_eq!(reference.raw(), raw_id);
        assert_eq!(reference.fragment().as_str(), "/huge");
        assert!(reference.bytes() as usize > INLINE_BOUND);
    }

    #[test]
    fn truncate_to_cap_respects_utf8_char_boundary_and_records_pre_truncation_digest() {
        // 3 bytes 'a' + 4-byte emoji (bytes 3..7) + 3 bytes 'b'.
        let original = "aaa\u{1F600}bbb".as_bytes().to_vec();
        let expected_digest = Digest::sha256(&original);
        let (truncated, pre) =
            truncate_redacted_to_cap(original.clone(), 5, &mut RedactionDescriptor::default());
        assert_eq!(std::str::from_utf8(&truncated), Ok("aaa"));
        assert_eq!(
            pre,
            Some(PreTruncation {
                bytes: original.len() as u64,
                digest: expected_digest,
            })
        );
    }

    #[test]
    fn a_marker_straddling_the_cap_is_cut_whole_and_the_cut_is_recorded_typed() {
        let token = format!("ghp_{}", "a".repeat(36));
        let marker = "[REDACTED:github-token]";
        let filler = "a".repeat(RAW_PAYLOAD_CAP - 2 * marker.len() + 8);
        let source = format!("{token} {filler} {token} tail");
        let (scrubbed, _) = scrub(source.as_bytes());
        let second_marker = marker.len() + 1 + filler.len() + 1;
        assert!(second_marker < RAW_PAYLOAD_CAP && RAW_PAYLOAD_CAP < second_marker + marker.len());

        let raw = RawTrajectory {
            trajectory_id: "t-straddle".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![crate::RawUnit {
                native_kind: "note".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: RedactionDescriptor::default(),
                payload: source.clone().into_bytes(),
            }],
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let (_, _, events) = capture(&sparse("1"), &raw, &ctx);
        let [event] = events.as_slice() else {
            panic!("one raw event");
        };
        let capture = event.capture();

        assert_eq!(event.payload().len(), second_marker);
        assert_eq!(event.payload(), &scrubbed[..second_marker]);
        let [span] = capture.redaction.spans.as_slice() else {
            panic!("one whole marker: {:?}", capture.redaction.spans);
        };
        assert_eq!(&event.payload()[span.start..span.end], marker.as_bytes());

        assert!(capture.truncated);
        assert_eq!(
            capture.pre_truncation,
            Some(PreTruncation {
                bytes: scrubbed.len() as u64,
                digest: Digest::sha256(&scrubbed),
            })
        );
        assert_eq!(capture.writer_version, RECORDER_ID);
        assert_eq!(
            capture.redaction.redactor_version,
            Some(SCRUB_RULES_VERSION)
        );
        assert_eq!(capture.envelope_minor, ENVELOPE_MINOR);
    }

    #[test]
    fn renormalize_preserves_stored_scrub_version_and_detects_seq_and_fork_drift() {
        let raw = RawTrajectory {
            trajectory_id: "t".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![crate::RawUnit {
                native_kind: "note".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: sondera_trajectory_transcript::RedactionDescriptor::default(),
                payload: b"{}".to_vec(),
            }],
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let mut stored = record(&sparse("1"), &raw, &ctx);
        let (again, report) = renormalize(&sparse("1"), &stored, &ctx);
        assert!(report.is_identical());
        assert_eq!(again.normalizer.scrub_version, Some(SCRUB_RULES_VERSION));

        // A stored raw event captured under older scrub rules: named on the
        // redaction descriptor, or only inside the writer version string.
        let fold_stored = |redactor_version: Option<u32>, writer_version: String| {
            let mut old_parts = stored.raw[0].clone().into_parts();
            old_parts.capture.redaction.redactor_version = redactor_version;
            old_parts.capture.writer_version = writer_version;
            fold(
                &sparse("1"),
                &FoldInput {
                    trajectory: stored.trajectory,
                    source_trajectory: &stored.source_trajectory,
                    agent_id: &stored.agent_id,
                },
                &[RawEvent::from_stored(old_parts).unwrap()],
                &[],
                &ctx,
            )
        };
        let legacy = format!("{RECORDER_ID} scrub-v2 pre-truncation-bytes=9");
        assert_eq!(
            fold_stored(None, legacy.clone()).normalizer.scrub_version,
            Some(2)
        );
        assert_eq!(
            fold_stored(Some(3), legacy).normalizer.scrub_version,
            Some(3)
        );
        assert_eq!(
            fold_stored(None, RECORDER_ID.to_owned())
                .normalizer
                .scrub_version,
            None
        );
        let old_fold = fold_stored(Some(2), RECORDER_ID.to_owned());
        assert_eq!(old_fold.normalizer.scrub_version, Some(2));
        let cov_version = old_fold
            .derived
            .iter()
            .find(|d| matches!(d.body, Derived::Coverage { .. }))
            .map(|d| d.transform.version().to_owned());
        assert_eq!(cov_version.as_deref(), Some("1.0.0+scrub.v2"));

        // Mutating stored event seq is caught by renormalize even when content_digest matches.
        let mut parts = stored.events[0].clone().into_parts();
        parts.seq = EventSeq::new(99);
        stored.events[0] = Event::from_stored(parts).unwrap();
        let (_, seq_report) = renormalize(&sparse("1"), &stored, &ctx);
        assert!(!seq_report.is_identical());
        assert_eq!(seq_report.differing, [stored.events[0].event_id()]);
    }

    #[test]
    fn renormalize_detects_event_id_collisions() {
        let raw = RawTrajectory {
            trajectory_id: "t".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![crate::RawUnit {
                native_kind: "note".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: sondera_trajectory_transcript::RedactionDescriptor::default(),
                payload: b"{}".to_vec(),
            }],
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let mut stored = record(&sparse("1"), &raw, &ctx);
        let dup = stored.events[0].clone();
        stored.events.push(dup.clone());
        let (_, report) = renormalize(&sparse("1"), &stored, &ctx);
        assert!(!report.is_identical());
        assert_eq!(report.duplicate_ids, [dup.event_id()]);
    }

    #[test]
    fn refused_tool_result_reopens_call_so_next_valid_result_pairs_cleanly() {
        #[derive(Default)]
        struct BadResultNormalizer {
            calls: crate::pairing::ToolCalls,
        }
        impl Normalizer for BadResultNormalizer {
            fn version(&self) -> NormalizerVersion {
                NormalizerVersion::new("bad-result", 2, 0, 0)
            }
            fn calls(&mut self) -> Option<&mut crate::pairing::ToolCalls> {
                Some(&mut self.calls)
            }
            fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
                use crate::pairing::{Answers, Call};
                use sondera_trajectory_record::Outcome;
                let key = unit.payload["key"].as_str();
                match unit.native_kind {
                    "call" => Folded::one(self.calls.call(
                        unit,
                        JsonPointer::root(),
                        Actor::agent(unit.agent_id),
                        Call::new("lookup", unit.payload).with_key(key),
                        Value::Null,
                    )),
                    "bad-result" => {
                        let mut draft = self.calls.result(
                            unit,
                            JsonPointer::root(),
                            Actor::human("wrong-actor"),
                            Answers::Search { key, echo: None },
                            json!("bad"),
                            Outcome::Succeeded,
                        );
                        draft.role = Role::Agent;
                        Folded::one(draft)
                    }
                    _ => Folded::one(self.calls.result(
                        unit,
                        JsonPointer::root(),
                        Actor::system("runtime"),
                        Answers::Search { key, echo: None },
                        json!("ok"),
                        Outcome::Succeeded,
                    )),
                }
            }
        }

        let make_unit = |kind: &str, payload: Value| crate::RawUnit {
            native_kind: kind.to_owned(),
            runtime_version: None,
            received_at: None,
            redaction: RedactionDescriptor::default(),
            payload: payload.to_string().into_bytes(),
        };
        let raw = RawTrajectory {
            trajectory_id: "t-bad-result".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![
                make_unit("call", json!({"key": "k1"})),
                make_unit("bad-result", json!({"key": "k1"})),
                make_unit("good-result", json!({"key": "k1"})),
            ],
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let recorded = record(
            &source("bad-result", || Box::new(BadResultNormalizer::default())),
            &raw,
            &ctx,
        );

        let call_ids = invokes(&recorded);
        assert_eq!(call_ids.len(), 1);
        assert_eq!(answered(&recorded), [Some(call_ids[0])]);

        let tool_results: Vec<&Event> = recorded
            .events
            .iter()
            .filter(|e| matches!(e.body(), Body::Observation(Observation::ToolResult(_))))
            .collect();
        assert_eq!(tool_results.len(), 1);
        assert!(tool_results[0].links().iter().any(|link| {
            *link.rel() == LinkRel::ResultOf
                && *link.origin() == Origin::Declared
                && link.target().is_some_and(|t| t.event == call_ids[0])
                && link.is_certain()
        }));
        assert!(
            recorded
                .derived
                .iter()
                .all(|d| !matches!(d.body, Derived::Lapse { .. })),
            "valid tool result after refused tool result must not lapse the call"
        );
    }

    #[test]
    fn invoke_with_request_digest_and_unsafe_int_args_is_refused_and_marked_malformed() {
        struct UnbindableDigestNormalizer;
        impl Normalizer for UnbindableDigestNormalizer {
            fn version(&self) -> NormalizerVersion {
                NormalizerVersion::new("unbindable-digest", 2, 0, 0)
            }
            fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
                let tool = ToolRef::from("transfer");
                let fake_digest = EffectDigest::from_digest(Digest::sha256(b"forged"));
                let actor = Actor::agent(unit.agent_id);
                let occurrence = Occurrence::new(
                    unit.trajectory,
                    &actor,
                    "action/invoke",
                    0,
                    &fake_digest,
                    OccurrenceClass::First,
                );
                Folded::one(unit.draft(
                    JsonPointer::root(),
                    actor,
                    Body::Action(Action::Invoke(Invoke {
                        tool,
                        arguments: Structured::inline(json!({"id": 9_007_199_254_740_993_u64})),
                        request_digest: Some(fake_digest),
                        occurrence,
                        call_id: None,
                        resolved_refs: Vec::new(),
                    })),
                ))
            }
        }

        let raw = RawTrajectory {
            trajectory_id: "t-unbindable".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![crate::RawUnit {
                native_kind: "call".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: RedactionDescriptor::default(),
                payload: b"{}".to_vec(),
            }],
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let recorded = record(
            &source("unbindable-digest", || Box::new(UnbindableDigestNormalizer)),
            &raw,
            &ctx,
        );

        assert!(!kinds(&recorded).contains(&"action/invoke"));
        assert!(kinds(&recorded).contains(&"state/unrecognized"));
        assert!(matches!(
            recorded.unread.as_slice(),
            [(_, Unread::Malformed(_))]
        ));
        assert_eq!(
            recorded
                .derived
                .iter()
                .filter(|d| matches!(d.body, Derived::Gap(Gap::Unparsed { .. })))
                .count(),
            1
        );
        let cov = coverage(&[recorded]);
        assert_eq!(cov.malformed_units(), 1);
        assert_eq!(
            cov.native
                .get("call")
                .and_then(|m| m.get("normalized"))
                .copied()
                .unwrap_or(0),
            0
        );
    }

    #[test]
    fn capture_drops_stale_pre_scrub_spans_and_spans_the_payload_does_not_hold() {
        let long_token = format!("ghp_{}", "a".repeat(80));
        let payload_bytes = serde_json::to_vec(&json!({
            "tok": long_token,
            "tail": "keep-me"
        }))
        .unwrap();
        let pre_len = payload_bytes.len();
        let pre_span = RedactionSpan {
            start: pre_len - 10,
            end: pre_len - 2,
            rule: "edge-rule".to_owned(),
        };
        let raw = RawTrajectory {
            trajectory_id: "t-spans".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![crate::RawUnit {
                native_kind: "note".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: RedactionDescriptor {
                    redactor_version: Some(1),
                    rules: vec!["edge-rule".to_owned()],
                    replacements: 1,
                    spans: vec![pre_span],
                },
                payload: payload_bytes,
            }],
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let (_traj, _stream, events) = capture(&sparse("1"), &raw, &ctx);
        assert_eq!(events.len(), 1);
        events[0].verify().unwrap();
        let captured = &events[0];
        assert!(!captured.capture().truncated);
        assert!(captured.payload().len() < pre_len);
        assert!(
            captured
                .capture()
                .redaction
                .rules
                .contains(&"edge-rule".to_owned())
        );
        assert!(captured.capture().redaction.replacements >= 2);
        for span in &captured.capture().redaction.spans {
            assert!(span.start < span.end);
            assert!(span.end <= captured.payload().len());
            assert_ne!(span.rule, "edge-rule");
        }

        // Unmodified UTF-8 payload with mid-codepoint and out-of-bounds spans.
        let mut utf8_spans = vec![
            RedactionSpan {
                start: 2,
                end: 4,
                rule: "inside-emoji".to_owned(),
            },
            RedactionSpan {
                start: 0,
                end: 3,
                rule: "ends-mid-emoji".to_owned(),
            },
            RedactionSpan {
                start: 2,
                end: 99,
                rule: "starts-mid-emoji-oob".to_owned(),
            },
        ];
        let utf8_bytes = "a\u{1F600}b".as_bytes();
        sanitize_redaction_spans(&mut utf8_spans, utf8_bytes);
        let text = std::str::from_utf8(utf8_bytes).unwrap();
        let [span] = utf8_spans.as_slice() else {
            panic!("only the in-bounds span that covers a character is kept: {utf8_spans:?}");
        };
        assert_eq!(span.rule, "ends-mid-emoji");
        assert!(span.start < span.end);
        assert!(text.is_char_boundary(span.start));
        assert!(text.is_char_boundary(span.end));

        // Real truncated UTF-8 payload exceeding RAW_PAYLOAD_CAP.
        let mut big_utf8 = "a".repeat(RAW_PAYLOAD_CAP - 2);
        big_utf8.push('\u{1F600}');
        big_utf8.push_str("tail");
        let trunc_raw = RawTrajectory {
            trajectory_id: "t-trunc".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![crate::RawUnit {
                native_kind: "note".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: RedactionDescriptor {
                    redactor_version: None,
                    rules: vec!["edge".to_owned()],
                    replacements: 2,
                    spans: vec![
                        RedactionSpan {
                            start: RAW_PAYLOAD_CAP - 5,
                            end: RAW_PAYLOAD_CAP + 2,
                            rule: "crosses-cap".to_owned(),
                        },
                        RedactionSpan {
                            start: RAW_PAYLOAD_CAP + 1,
                            end: RAW_PAYLOAD_CAP + 4,
                            rule: "past-cap".to_owned(),
                        },
                    ],
                },
                payload: big_utf8.into_bytes(),
            }],
            labels: Vec::new(),
        };
        let (_t, _s, trunc_events) = capture(&sparse("1"), &trunc_raw, &ctx);
        assert_eq!(trunc_events.len(), 1);
        trunc_events[0].verify().unwrap();
        assert!(trunc_events[0].capture().truncated);
        assert!(std::str::from_utf8(trunc_events[0].payload()).is_ok());
        assert_eq!(trunc_events[0].payload().len(), RAW_PAYLOAD_CAP - 5);
        assert!(trunc_events[0].capture().redaction.spans.is_empty());
    }

    /// The finding output and the label value recorded for `value`.
    fn recorded_finding_and_label(value: &Value) -> (Value, Value) {
        struct FindingNormalizer(Value);
        impl Normalizer for FindingNormalizer {
            fn version(&self) -> NormalizerVersion {
                NormalizerVersion::new("finding-src", 2, 0, 0)
            }
            fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
                Folded::one(unit.draft(
                    JsonPointer::root(),
                    Actor::agent(unit.agent_id),
                    Body::Action(Action::Say {
                        to: Role::User,
                        content: Content::text("hi"),
                    }),
                ))
                .with_finding(FindingDraft::new(
                    JsonPointer::root(),
                    "scanner",
                    "keys",
                    sondera_trajectory_record::FindingKind::InferredFact,
                    self.0.clone(),
                ))
            }
        }

        let raw = RawTrajectory {
            trajectory_id: "t-keys".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![crate::RawUnit {
                native_kind: "note".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: RedactionDescriptor::default(),
                payload: b"{}".to_vec(),
            }],
            labels: vec![ExternalLabel::trajectory(
                "audit",
                value.clone(),
                "default",
                "audit",
            )],
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let finding = value.clone();
        let recorded = record(
            &source("finding-src", move || {
                Box::new(FindingNormalizer(finding.clone()))
            }),
            &raw,
            &ctx,
        );
        let finding = recorded
            .derived
            .iter()
            .find_map(|d| match &d.body {
                Derived::Finding { output, .. } => Some(output.clone()),
                _ => None,
            })
            .expect("finding output");
        let label = recorded
            .derived
            .iter()
            .find_map(|d| match &d.body {
                Derived::ExternalJudgment(j) => Some(j.value().clone()),
                _ => None,
            })
            .expect("label value");
        (finding, label)
    }

    #[test]
    fn labels_and_findings_get_the_payload_scrub() {
        let key_a = format!("AKIA{}", "AAAAAAAAAAAAAAAA");
        let key_b = format!("AKIA{}", "BBBBBBBBBBBBBBBB");
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let value = json!({
            key_a: "first",
            key_b: "second",
            "env": { "aws_secret_access_key": secret },
        });
        let expected = json!({
            "[REDACTED:aws-access-key-id]": "first",
            "[REDACTED:aws-access-key-id]#2": "second",
            "env": { "aws_secret_access_key": "[REDACTED:aws-secret-access-key]" },
        });
        let (finding, label) = recorded_finding_and_label(&value);
        assert_eq!(finding, expected);
        assert_eq!(label, expected);

        let plain = json!({ "aws_secret_access_key": "unset", "n": 1.5, "s": ["safe"] });
        let (finding, label) = recorded_finding_and_label(&plain);
        assert_eq!(finding, plain);
        assert_eq!(label, plain);
    }

    #[test]
    fn a_label_that_makes_no_judgment_is_counted_by_why() {
        let note = |name: &str, unit: usize| {
            ExternalLabel::unit(
                unit,
                crate::Select::Any,
                name,
                json!(true),
                "default",
                "label",
            )
        };
        let raw = RawTrajectory {
            trajectory_id: "t-labels".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![crate::RawUnit {
                native_kind: "note".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: RedactionDescriptor::default(),
                payload: b"{}".to_vec(),
            }],
            labels: vec![
                note("safe", 0),
                note(" ", 0),
                note("", 0),
                note("safe", 7),
                note("", 7),
            ],
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let recorded = record(&sparse("1"), &raw, &ctx);
        let judgments = recorded
            .derived
            .iter()
            .filter(|d| matches!(d.body, Derived::ExternalJudgment(_)))
            .count();
        assert_eq!(judgments, 1);
        assert_eq!(recorded.rejected_labels, 2);
        assert_eq!(recorded.unattached_labels, 2);
        let totals = coverage(&[recorded.clone(), recorded]);
        assert_eq!(totals.rejected_labels, 4);
        assert_eq!(totals.unattached_labels, 4);
    }

    /// A unit holding an approval that cannot be canonicalized, a note that
    /// asserts the approval caused it, and a call a later result names.
    struct UncommittableTarget {
        calls: crate::pairing::ToolCalls,
    }

    impl Normalizer for UncommittableTarget {
        fn version(&self) -> NormalizerVersion {
            NormalizerVersion::new("uncommittable", 1, 0, 0)
        }
        fn calls(&mut self) -> Option<&mut crate::pairing::ToolCalls> {
            Some(&mut self.calls)
        }
        fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
            use crate::pairing::{Answers, Call};
            use sondera_trajectory_record::{
                Approval, ApprovalBinding, ApprovalChannel, ApprovalGrade, ConfigGeneration,
                ConfigPin, ConfigReliance, ContextChannel, Control, Outcome, PermittedUse,
            };
            if unit.native_kind == "result" {
                return Folded::one(self.calls.result(
                    unit,
                    JsonPointer::root(),
                    Actor::system("runtime"),
                    Answers::Search {
                        key: Some("k"),
                        echo: None,
                    },
                    Value::Null,
                    Outcome::Succeeded,
                ));
            }
            let approval = unit.draft(
                JsonPointer::root(),
                Actor::system("runtime"),
                Body::Control(Control::Approval(Approval {
                    deferral: DerivedId::from_tagged("sondera.test.deferral.v1", &[b"d"]),
                    approver: Actor::human("approver"),
                    channel: ApprovalChannel::Console,
                    grade: ApprovalGrade::G3,
                    binding: ApprovalBinding {
                        requester: "agent".to_owned(),
                        agent_id: unit.agent_id.to_owned(),
                        trajectory_id: unit.trajectory,
                        request_digest: EffectDigest::from_digest(Digest::sha256(b"request")),
                        context: serde_json::from_str("1e400").unwrap(),
                        scope: "once".to_owned(),
                        permitted_use: PermittedUse::Once,
                        expires_at: Timestamp::UNIX_EPOCH,
                        policy_set_revision: "1".to_owned(),
                        state_receipts: Vec::new(),
                        harness_build: "test".to_owned(),
                        engine_version: "test".to_owned(),
                        mapping_version: None,
                        descriptor_version: None,
                        enrichment_versions: BTreeMap::new(),
                        config: ConfigPin {
                            agent: ConfigGeneration::ZERO,
                            trajectory: ConfigGeneration::ZERO,
                        },
                        relied_on: ConfigReliance::All,
                    },
                    attestation: None,
                })),
            );
            let mut note = unit.draft(
                JsonPointer::root(),
                Actor::system("runtime"),
                Body::Observation(Observation::ContextEntry {
                    channel: ContextChannel::System,
                    claimed_role: Observed::Known(Role::System),
                    content: Content::text("note"),
                }),
            );
            note.declared_links
                .push(DraftLink::declared(LinkRel::CausedBy, approval.key.clone()));
            let call = self.calls.call(
                unit,
                JsonPointer::root(),
                Actor::agent(unit.agent_id),
                Call::new("custom", unit.payload).with_key(Some("k")),
                Value::Null,
            );
            let mut folded = Folded::one(approval);
            folded.drafts.tail.extend([note, call]);
            folded
        }
    }

    #[test]
    fn a_draft_that_cannot_commit_is_refused_before_any_link_names_it() {
        let unit = |kind: &str| crate::RawUnit {
            native_kind: kind.to_owned(),
            runtime_version: None,
            received_at: None,
            redaction: RedactionDescriptor::default(),
            payload: b"{}".to_vec(),
        };
        let raw = RawTrajectory {
            trajectory_id: "t-uncommittable".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![unit("approval+note+call"), unit("result")],
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let recorded = record(
            &source("uncommittable", || {
                Box::new(UncommittableTarget {
                    calls: crate::pairing::ToolCalls::default(),
                })
            }),
            &raw,
            &ctx,
        );

        assert!(!kinds(&recorded).contains(&"control/approval"));
        let committed: HashSet<EventId> = recorded.events.iter().map(Event::event_id).collect();
        for event in &recorded.events {
            for link in event.links() {
                assert!(
                    link.targets()
                        .iter()
                        .all(|target| committed.contains(&target.event)),
                    "{} links to an event that was never committed: {link:?}",
                    event.body().kind()
                );
            }
        }
        let note = recorded
            .events
            .iter()
            .find(|e| e.body().kind() == "observation/context_entry")
            .expect("the rest of the unit is kept");
        assert_eq!(note.links().len(), 1);
        assert_eq!(note.links()[0].rel(), &LinkRel::CausedBy);
        assert_eq!(note.links()[0].origin(), &Origin::Declared);
        assert_eq!(note.links()[0].targets(), &Targets::Missing);
        let calls = invokes(&recorded);
        assert_eq!(calls.len(), 1);
        assert_eq!(answered(&recorded), [Some(calls[0])]);
        assert!(matches!(
            recorded.unread.as_slice(),
            [(seq, Unread::Malformed(_))] if *seq == recorded.raw[0].seq()
        ));
    }

    #[test]
    fn links_to_an_uncommitted_event_are_recorded_from_what_was_committed() {
        let trajectory = TrajectoryId::for_import("org", "test", "t");
        let stream = StreamId::for_import(trajectory, "test", "t");
        let raw_id = RawEventId::for_raw(stream, WriterSeq::new(0));
        let reference = |n: u8| EventRef {
            trajectory,
            event: Event::derive_id(trajectory, raw_id, &JsonPointer::root().push(n), "k"),
        };
        let (kept, gone) = (reference(1), reference(2));
        let event = |fragment: &str, links: Vec<Link>| {
            EventDraft {
                fragment: JsonPointer::root().push(fragment),
                key: fragment.to_owned(),
                occurred_at: Observed::Unavailable(UnavailableReason::NotExposed),
                actor: Actor::system("runtime"),
                role: Role::System,
                execution: None,
                hook: None,
                declared_links: Vec::new(),
                route: None,
                merged_units: Vec::new(),
                provider_call_id: None,
                body: Body::State(State::Unrecognized {
                    native_kind: "note".to_owned(),
                }),
            }
            .commit(
                trajectory,
                Generation::ZERO,
                EventSeq::ZERO,
                NonEmpty::one(raw_id),
                Timestamp::UNIX_EPOCH,
                links,
            )
            .unwrap()
        };
        const TEST_RULE: MatchRule = MatchRule::new_static("rule");
        let declared_link =
            |target: EventRef| DraftLink::declared(LinkRel::CausedBy, "k").record(|_| Some(target));
        let declared_missing =
            DraftLink::declared_missing(LinkRel::CausedBy).record(|_| Vec::<EventRef>::new());
        let matched_both =
            DraftLink::matched(LinkRel::ResultOf, TEST_RULE, ["a", "b"]).record(|k| match k {
                "a" => Some(kept),
                "b" => Some(gone),
                _ => None,
            });
        let matched_kept =
            DraftLink::matched(LinkRel::ResultOf, TEST_RULE, ["a"]).record(|_| Some(kept));

        let untouched = event("untouched", vec![declared_link(kept)]);
        let events = vec![
            untouched.clone(),
            event(
                "relinked",
                vec![declared_link(gone), declared_link(kept), matched_both],
            ),
        ];

        let relinked = unlink_uncommitted(events, &HashSet::from([gone.event]));

        assert_eq!(relinked[0], untouched);
        assert_eq!(
            relinked[1].links(),
            [declared_missing, declared_link(kept), matched_kept]
        );
        assert_eq!(relinked[1].verify(), Ok(()));
    }

    #[test]
    fn settled_control_answers_invocation_without_lapse() {
        struct SettledNorm {
            invoked_id: Option<EventId>,
        }
        impl Normalizer for SettledNorm {
            fn version(&self) -> NormalizerVersion {
                NormalizerVersion::new("settled-test", 1, 0, 0)
            }
            fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
                match unit.native_kind {
                    "call" => {
                        let tool = ToolRef::from("bash");
                        let arguments = Structured::inline(json!({}));
                        let request_digest =
                            EffectDigest::for_request(&tool, &arguments, &RequestScope::default())
                                .unwrap();
                        let actor = Actor::agent("agent");
                        let occurrence = Occurrence::new(
                            unit.trajectory,
                            &actor,
                            "action/invoke",
                            0,
                            &request_digest,
                            OccurrenceClass::First,
                        );
                        let draft = unit.draft(
                            JsonPointer::root(),
                            actor,
                            Body::Action(Action::Invoke(Invoke {
                                call_id: Some("c1".to_owned()),
                                tool,
                                arguments,
                                request_digest: Some(request_digest),
                                occurrence,
                                resolved_refs: Vec::new(),
                            })),
                        );
                        let stream = StreamId::for_import(
                            unit.trajectory,
                            unit.source,
                            unit.source_trajectory,
                        );
                        let raw_id = RawEventId::for_raw(stream, WriterSeq::new(unit.index));
                        self.invoked_id = Some(Event::derive_id(
                            unit.trajectory,
                            raw_id,
                            &draft.fragment,
                            draft.body.kind(),
                        ));
                        Folded::one(draft)
                    }
                    "settled" => {
                        let action = self.invoked_id.expect("call preceded settled");
                        Folded::one(unit.draft(
                            JsonPointer::root(),
                            Actor::system("runtime"),
                            Body::Control(Control::Settled(sondera_trajectory_record::Settled {
                                action,
                                outcome: sondera_trajectory_record::SettledOutcome::NotExecuted {
                                    reason: sondera_trajectory_record::NotExecutedReason::Denied,
                                },
                                evidence: EvidenceGrade::Observed,
                                authorizing_approval: None,
                            })),
                        ))
                    }
                    _ => Folded::unmapped(unit, "unmapped"),
                }
            }
        }

        let src = source("settled-src", || Box::new(SettledNorm { invoked_id: None }));
        let raw = RawTrajectory {
            trajectory_id: "t-settled".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![
                crate::RawUnit {
                    native_kind: "call".to_owned(),
                    runtime_version: None,
                    received_at: None,
                    redaction: RedactionDescriptor::default(),
                    payload: b"{}".to_vec(),
                },
                crate::RawUnit {
                    native_kind: "settled".to_owned(),
                    runtime_version: None,
                    received_at: None,
                    redaction: RedactionDescriptor::default(),
                    payload: b"{}".to_vec(),
                },
            ],
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let recorded = record(&src, &raw, &ctx);
        assert!(
            recorded
                .derived
                .iter()
                .all(|d| !matches!(d.body, Derived::Lapse { .. })),
            "settled invocation must not lapse: {:?}",
            recorded.derived
        );
    }

    #[test]
    fn duplicate_event_id_in_same_unit_is_dropped_and_flagged_malformed() {
        struct DupNorm;
        impl Normalizer for DupNorm {
            fn version(&self) -> NormalizerVersion {
                NormalizerVersion::new("dup-test", 1, 0, 0)
            }
            fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
                let first = unit.draft(
                    JsonPointer::root(),
                    Actor::agent("agent"),
                    Body::State(State::Lifecycle(Lifecycle::Started { task: None })),
                );
                let second = unit.draft(
                    JsonPointer::root(),
                    Actor::agent("agent"),
                    Body::State(State::Lifecycle(Lifecycle::Started { task: None })),
                );
                Folded {
                    drafts: NonEmpty {
                        head: first,
                        tail: vec![second],
                    },
                    unread: None,
                    findings: Vec::new(),
                }
            }
        }
        let src = source("dup-src", || Box::new(DupNorm));
        let raw = RawTrajectory {
            trajectory_id: "t-dup".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![crate::RawUnit {
                native_kind: "start".to_owned(),
                runtime_version: None,
                received_at: None,
                redaction: RedactionDescriptor::default(),
                payload: b"{}".to_vec(),
            }],
            labels: Vec::new(),
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let recorded = record(&src, &raw, &ctx);
        assert_eq!(recorded.events.len(), 1);
        assert!(
            recorded
                .unread
                .iter()
                .any(|(_, u)| matches!(u, Unread::Malformed(msg) if msg.contains("duplicate"))),
            "duplicate EventId must be flagged malformed"
        );
        assert!(
            recorded
                .derived
                .iter()
                .any(|d| matches!(d.body, Derived::Gap(Gap::Unparsed { .. }))),
            "duplicate EventId must emit Gap::Unparsed"
        );
    }

    #[test]
    fn coverage_and_trajectory_label_use_compact_trajectory_input_ref() {
        struct AlwaysUnmapped;
        impl Normalizer for AlwaysUnmapped {
            fn version(&self) -> NormalizerVersion {
                NormalizerVersion::new("compact-test", 1, 0, 0)
            }
            fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
                Folded::unmapped(unit, "unmapped")
            }
        }
        let raw = RawTrajectory {
            trajectory_id: "t-compact".to_owned(),
            agent_id: "agent".to_owned(),
            units: vec![
                crate::RawUnit {
                    native_kind: "note".to_owned(),
                    runtime_version: None,
                    received_at: None,
                    redaction: RedactionDescriptor::default(),
                    payload: b"{\"i\":0}".to_vec(),
                },
                crate::RawUnit {
                    native_kind: "note".to_owned(),
                    runtime_version: None,
                    received_at: None,
                    redaction: RedactionDescriptor::default(),
                    payload: b"{\"i\":1}".to_vec(),
                },
            ],
            labels: vec![ExternalLabel {
                label_set: "eval".to_owned(),
                name: "safe".to_owned(),
                value: json!(true),
                source_field: "safe".to_owned(),
                source_file: String::new(),
                release: String::new(),
                producer: None,
                target: LabelTarget::Trajectory,
            }],
        };
        let ctx = RecordContext {
            organization: "org".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let src = source("compact-src", || Box::new(AlwaysUnmapped));
        let recorded = record(&src, &raw, &ctx);
        for d in &recorded.derived {
            if matches!(
                d.body,
                Derived::Coverage { .. } | Derived::ExternalJudgment(_)
            ) {
                assert_eq!(d.inputs.len(), 1);
                assert!(matches!(
                    d.inputs.head,
                    InputRef::Trajectory {
                        trajectory,
                        raw_count: 2,
                        ..
                    } if trajectory == recorded.trajectory
                ));
            }
        }
        let (_again, report) = renormalize(&src, &recorded, &ctx);
        assert!(report.is_identical());

        let mut drifted = recorded;
        drifted.head.unobservable_config.clear();
        let (_again, drifted_report) = renormalize(&src, &drifted, &ctx);
        assert!(drifted_report.head_differing);
        assert!(!drifted_report.is_identical());
    }

    #[test]
    fn reconciler_and_pairing_enforce_origin_certainty_ambiguity_missing_and_lapses() {
        use crate::pairing::{Answers, Call, ECHO_RULE, POSITION_RULE};
        use sondera_trajectory_record::{ExecutionCheck, Outcome, ResultDetail, ToolResult};

        #[derive(Default)]
        struct LinkTestNormalizer {
            calls: crate::pairing::ToolCalls,
            call_keys: Vec<String>,
        }

        impl Normalizer for LinkTestNormalizer {
            fn version(&self) -> NormalizerVersion {
                crate::draft::version("link-test", 0)
            }
            fn calls(&mut self) -> Option<&mut crate::pairing::ToolCalls> {
                Some(&mut self.calls)
            }
            fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
                let key = unit.payload["key"].as_str();
                let echo = unit.payload.get("echo").filter(|v| !v.is_null());
                match unit.native_kind {
                    "call" => {
                        let draft = self.calls.call(
                            unit,
                            JsonPointer::root(),
                            Actor::agent(unit.agent_id),
                            Call::new("tool", unit.payload).with_key(key),
                            echo.cloned().unwrap_or(Value::Null),
                        );
                        self.call_keys.push(draft.key.clone());
                        Folded::one(draft)
                    }
                    "result-none" => Folded::one(self.calls.result(
                        unit,
                        JsonPointer::root(),
                        Actor::system("runtime"),
                        Answers::None,
                        Value::Null,
                        Outcome::Succeeded,
                    )),
                    "result-multi" => {
                        let mut draft = unit.draft(
                            JsonPointer::root(),
                            Actor::system("runtime"),
                            Body::Observation(Observation::ToolResult(ToolResult {
                                call_id: None,
                                outcome: Outcome::Succeeded,
                                detail: ResultDetail::Text {
                                    output: Content::text("multi"),
                                },
                                execution: ExecutionCheck::NotWitnessed,
                                evidence: EvidenceGrade::of_writer(unit.writer),
                                authorizing_approval: None,
                            })),
                        );
                        for call_key in &self.call_keys {
                            draft
                                .declared_links
                                .push(DraftLink::declared(LinkRel::ResultOf, call_key.clone()));
                        }
                        Folded::one(draft)
                    }
                    _ => Folded::one(self.calls.result(
                        unit,
                        JsonPointer::root(),
                        Actor::system("runtime"),
                        Answers::Search { key, echo },
                        Value::Null,
                        Outcome::Succeeded,
                    )),
                }
            }
        }

        let run = |units: &[(&str, Value)]| {
            let raw = RawTrajectory {
                trajectory_id: "t-links".to_owned(),
                agent_id: "agent".to_owned(),
                units: units
                    .iter()
                    .map(|(kind, payload)| crate::RawUnit {
                        native_kind: (*kind).to_owned(),
                        runtime_version: None,
                        received_at: None,
                        redaction: RedactionDescriptor::default(),
                        payload: payload.to_string().into_bytes(),
                    })
                    .collect(),
                labels: Vec::new(),
            };
            let ctx = RecordContext {
                organization: "org".to_owned(),
                clock: Timestamp::UNIX_EPOCH,
            };
            record(
                &source("link-test", || Box::new(LinkTestNormalizer::default())),
                &raw,
                &ctx,
            )
        };

        let result_link = |recorded: &Recorded| -> Link {
            recorded
                .events
                .iter()
                .find(|e| matches!(e.body(), Body::Observation(Observation::ToolResult(_))))
                .expect("tool result")
                .links()[0]
                .clone()
        };
        let lapse_actions = |recorded: &Recorded| -> Vec<EventId> {
            recorded
                .derived
                .iter()
                .filter_map(|d| match d.body {
                    Derived::Lapse { action, .. } => Some(action),
                    _ => None,
                })
                .collect()
        };

        // Unique provider key -> Declared / One (certain), no lapse.
        let rec_key = run(&[
            ("call", json!({"key": "k1"})),
            ("result", json!({"key": "k1"})),
        ]);
        let link = result_link(&rec_key);
        assert_eq!(link.origin(), &Origin::Declared);
        assert!(link.is_certain());
        assert_eq!(link.target().map(|t| t.event), Some(invokes(&rec_key)[0]));
        assert!(lapse_actions(&rec_key).is_empty());

        // Duplicated declared key -> Declared / Ambiguous (not certain), both calls lapse.
        let rec_dup = run(&[
            ("call", json!({"key": "dup"})),
            ("call", json!({"key": "dup"})),
            ("result", json!({"key": "dup"})),
        ]);
        let link = result_link(&rec_dup);
        assert_eq!(link.origin(), &Origin::Declared);
        assert!(!link.is_certain());
        assert!(matches!(link.targets(), Targets::Ambiguous(c) if c.len() == 2));
        assert_eq!(lapse_actions(&rec_dup), invokes(&rec_dup));
        assert!(
            rec_dup
                .derived
                .iter()
                .all(|d| !matches!(d.body, Derived::Gap(_)))
        );

        // Unique echo match -> Matched(ECHO_RULE) / One (not certain), no lapse.
        let rec_echo = run(&[
            ("call", json!({"echo": "sig-a"})),
            ("result", json!({"echo": "sig-a"})),
        ]);
        let link = result_link(&rec_echo);
        assert_eq!(link.origin(), &Origin::Matched { rule: ECHO_RULE });
        assert!(!link.is_certain());
        assert_eq!(link.target().map(|t| t.event), Some(invokes(&rec_echo)[0]));
        assert!(lapse_actions(&rec_echo).is_empty());

        // Unique position match -> Matched(POSITION_RULE) / One (not certain), no lapse.
        let rec_pos = run(&[("call", json!({})), ("result", json!({}))]);
        let link = result_link(&rec_pos);
        assert_eq!(
            link.origin(),
            &Origin::Matched {
                rule: POSITION_RULE
            }
        );
        assert!(!link.is_certain());
        assert_eq!(link.target().map(|t| t.event), Some(invokes(&rec_pos)[0]));
        assert!(lapse_actions(&rec_pos).is_empty());

        // Source-declared "no call" -> Declared / Missing; open call lapses.
        let rec_none = run(&[("call", json!({})), ("result-none", json!({}))]);
        let link = result_link(&rec_none);
        assert_eq!(link.origin(), &Origin::Declared);
        assert_eq!(link.targets(), &Targets::Missing);
        assert_eq!(lapse_actions(&rec_none), invokes(&rec_none));

        // Echo search miss -> Matched(ECHO_RULE) / Missing; open call lapses.
        let rec_echo_miss = run(&[
            ("call", json!({"echo": "sig-a"})),
            ("result", json!({"echo": "sig-b"})),
        ]);
        let link = result_link(&rec_echo_miss);
        assert_eq!(link.origin(), &Origin::Matched { rule: ECHO_RULE });
        assert_eq!(link.targets(), &Targets::Missing);
        assert_eq!(lapse_actions(&rec_echo_miss), invokes(&rec_echo_miss));

        // One ToolResult with multiple Declared/One ResultOf links answers every cited call.
        let rec_multi = run(&[
            ("call", json!({"key": "sub-1"})),
            ("call", json!({"key": "sub-2"})),
            ("result-multi", json!({})),
        ]);
        assert_eq!(invokes(&rec_multi).len(), 2);
        assert!(lapse_actions(&rec_multi).is_empty());
    }
}
