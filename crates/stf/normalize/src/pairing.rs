//! Tool calls and their results within one trajectory: each call becomes a
//! coarse [`Invoke`], and each result pairs with its call by provider or
//! harness key (`Declared`), then by an echo of the call the result carries
//! (`Matched`), then by position (`Matched`).
//!
//! Origin travels with the link separately from target count, so a duplicated
//! declared key stays `Declared / Ambiguous`, a heuristic match stays
//! `Matched` even when unique, and a missing link keeps the origin that
//! expected it (`Declared / Missing` for `Answers::None` or an unseen declared
//! key, and `Matched{rule} / Missing` for a heuristic search miss). Duplicate
//! keyed results are detected and never double-settle a call, and out-of-order
//! `(Result, Call)` pairs resolve when the matching call arrives later in the
//! same stream.

use crate::UnitContext;
use serde_json::Value;
use sondera_trajectory_record::{
    Action, Actor, Body, Content, DraftLink, EffectDigest, EventDraft, EvidenceGrade,
    ExecutionCheck, Invoke, LinkRel, MatchRule, Observation, Occurrence, OccurrenceClass, Outcome,
    RemotePath, RequestScope, ResultDetail, Structured, ToolRef, ToolResult,
};
use sondera_trajectory_transcript::{JsonPointer, Timestamp, TrajectoryId};
use std::collections::{BTreeMap, HashMap};

/// Text from a string, or from a list of content blocks (`text`/`content`).
#[must_use]
pub fn text_of(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Array(items) => items
            .iter()
            .filter_map(|block| match block {
                Value::String(text) => Some(text.clone()),
                Value::Object(object)
                    if matches!(
                        object.get("type").and_then(Value::as_str),
                        Some("text") | None
                    ) =>
                {
                    object
                        .get("text")
                        .or_else(|| object.get("content"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                }
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Target prefix for a provider key not yet seen in the trajectory. If no call
/// with that key arrives later in the stream, the recorder finds no draft with
/// this target and records the link `Missing`.
pub const UNKNOWN_KEY_PREFIX: &str = "key:";

/// Value-match rule names.
pub const ECHO_RULE: MatchRule = MatchRule::new_static("tool-call-echo");
pub const POSITION_RULE: MatchRule = MatchRule::new_static("position");
/// Rule name for a second result arriving for an already-answered keyed call.
pub const DUPLICATE_RESULT_RULE: MatchRule = MatchRule::new_static("duplicate-result");

/// Who made a request, in which trajectory, and when.
#[derive(Debug, Clone, Copy)]
pub struct Requester<'a> {
    pub trajectory: TrajectoryId,
    /// Each actor's requests count apart, so a user simulator's calls never
    /// count against the agent's.
    pub actor: &'a Actor,
    /// When the request was made, when the source says.
    pub at: Option<Timestamp>,
}

#[derive(Debug, Clone)]
struct RecordedAttempt {
    attempt: u32,
    class: OccurrenceClass,
    at: Option<Timestamp>,
    delivery: Option<String>,
    settled: bool,
}

/// One `(trajectory, actor, digest)`'s delivery history so far.
#[derive(Debug, Default)]
struct Seen {
    entries: Vec<RecordedAttempt>,
}

impl Seen {
    fn next_attempt(&self) -> u32 {
        self.entries
            .iter()
            .filter(|e| e.class != OccurrenceClass::Resend)
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    }

    fn delivery_attempt(&self, delivery: &str) -> Option<u32> {
        self.entries
            .iter()
            .find(|e| e.class != OccurrenceClass::Resend && e.delivery.as_deref() == Some(delivery))
            .map(|e| e.attempt)
    }

    fn has_in_flight_at(&self, at: Timestamp) -> bool {
        self.entries
            .iter()
            .any(|e| e.class != OccurrenceClass::Resend && !e.settled && e.at == Some(at))
    }
}

/// Delivery-evident occurrence tracking per `(trajectory, actor, digest)`.
///
/// Assigns only delivery-evident classes (`First`, `Resend`,
/// `ConcurrentDuplicate`); effect-dependent classifications live in
/// post-normalization enrichment modules.
#[derive(Debug, Default)]
pub struct Occurrences {
    seen: HashMap<(TrajectoryId, Actor, Option<EffectDigest>), Seen>,
}

impl Occurrences {
    /// Record the next delivery of a request and return its [`Occurrence`].
    ///
    /// - A repeat of a previously seen `delivery` id returns
    ///   [`OccurrenceClass::Resend`] reusing that delivery's original `attempt`
    ///   without advancing attempt counters or clobbering unsettled state.
    /// - A new delivery of a bindable request (`digest.is_some()`) while an
    ///   earlier delivery at the same known timestamp `by.at` is still in
    ///   flight returns [`OccurrenceClass::ConcurrentDuplicate`] with the next
    ///   `attempt`. Unbindable requests (`digest.is_none()`) never cross-
    ///   contaminate into `ConcurrentDuplicate`.
    /// - Otherwise returns [`OccurrenceClass::First`] with the next `attempt`.
    pub fn next(
        &mut self,
        by: &Requester<'_>,
        kind: &str,
        digest: Option<EffectDigest>,
        delivery: Option<&str>,
        sub_hook_retry_possible: bool,
    ) -> Occurrence {
        let delivery = delivery.filter(|d| !d.is_empty());
        let key = (by.trajectory, by.actor.clone(), digest);
        let entry = self.seen.entry(key).or_default();

        let (attempt, class) = if let Some(d) = delivery
            && let Some(orig_attempt) = entry.delivery_attempt(d)
        {
            // A resend does not advance attempts or overwrite in-flight state.
            entry.entries.push(RecordedAttempt {
                attempt: orig_attempt,
                class: OccurrenceClass::Resend,
                at: by.at,
                delivery: Some(d.to_owned()),
                settled: true,
            });
            (orig_attempt, OccurrenceClass::Resend)
        } else {
            let attempt = entry.next_attempt();
            let class = if digest.is_some()
                && attempt > 0
                && by.at.is_some_and(|at| entry.has_in_flight_at(at))
            {
                OccurrenceClass::ConcurrentDuplicate
            } else {
                OccurrenceClass::First
            };
            entry.entries.push(RecordedAttempt {
                attempt,
                class,
                at: by.at,
                delivery: delivery.map(str::to_owned),
                settled: false,
            });
            (attempt, class)
        };

        let occ = match digest {
            Some(digest) => Occurrence::new(by.trajectory, by.actor, kind, attempt, &digest, class),
            None => Occurrence::unbindable(by.trajectory, by.actor, kind, attempt, class),
        };
        occ.with_sub_hook_retry_possible(sub_hook_retry_possible)
    }

    /// Record an explicitly marked [`OccurrenceClass::Resend`] (for example,
    /// from a normalizer without a [`ToolCalls`] table) without advancing
    /// attempt counters or clobbering unsettled in-flight state.
    pub fn record_resend(
        &mut self,
        by: &Requester<'_>,
        kind: &str,
        digest: Option<EffectDigest>,
        attempt: u32,
        sub_hook_retry_possible: bool,
    ) -> Occurrence {
        let key = (by.trajectory, by.actor.clone(), digest);
        let entry = self.seen.entry(key).or_default();
        let target_attempt = if entry
            .entries
            .iter()
            .any(|e| e.class != OccurrenceClass::Resend && e.attempt == attempt)
        {
            attempt
        } else {
            entry
                .entries
                .iter()
                .rev()
                .find(|e| e.class != OccurrenceClass::Resend)
                .map_or(attempt, |e| e.attempt)
        };
        entry.entries.push(RecordedAttempt {
            attempt: target_attempt,
            class: OccurrenceClass::Resend,
            at: by.at,
            delivery: None,
            settled: true,
        });
        let occ = match digest {
            Some(digest) => Occurrence::new(
                by.trajectory,
                by.actor,
                kind,
                target_attempt,
                &digest,
                OccurrenceClass::Resend,
            ),
            None => Occurrence::unbindable(
                by.trajectory,
                by.actor,
                kind,
                target_attempt,
                OccurrenceClass::Resend,
            ),
        };
        occ.with_sub_hook_retry_possible(sub_hook_retry_possible)
    }

    /// Mark the earliest unsettled non-resend attempt for `(by, digest)` as
    /// settled so a later request at the same timestamp is not marked
    /// [`OccurrenceClass::ConcurrentDuplicate`].
    pub fn settle(&mut self, by: &Requester<'_>, digest: Option<EffectDigest>) {
        if let Some(entry) = self
            .seen
            .get_mut(&(by.trajectory, by.actor.clone(), digest))
            && let Some(unsettled) = entry
                .entries
                .iter_mut()
                .find(|e| e.class != OccurrenceClass::Resend && !e.settled)
        {
            unsettled.settled = true;
        }
    }

    /// Mark the specific non-resend attempt matching `attempt` for
    /// `(by, digest)` as settled so out-of-order settlement never settles the
    /// wrong in-flight attempt.
    pub fn settle_attempt(
        &mut self,
        by: &Requester<'_>,
        digest: Option<EffectDigest>,
        attempt: u32,
    ) {
        if let Some(entry) = self
            .seen
            .get_mut(&(by.trajectory, by.actor.clone(), digest))
            && let Some(target) = entry
                .entries
                .iter_mut()
                .find(|e| e.class != OccurrenceClass::Resend && e.attempt == attempt)
        {
            target.settled = true;
        }
    }

    /// Reopen a previously settled non-resend attempt (for example, when a
    /// `ToolResult` draft that settled it is refused by the recorder).
    pub fn unsettle_attempt(
        &mut self,
        by: &Requester<'_>,
        digest: Option<EffectDigest>,
        attempt: u32,
    ) {
        if let Some(entry) = self
            .seen
            .get_mut(&(by.trajectory, by.actor.clone(), digest))
            && let Some(target) = entry
                .entries
                .iter_mut()
                .find(|e| e.class != OccurrenceClass::Resend && e.attempt == attempt)
        {
            target.settled = false;
        }
    }

    /// Retract a previously recorded occurrence (for example, when the
    /// recorder refuses an invalid call draft) so later valid calls are not
    /// skewed by it.
    pub fn retract(
        &mut self,
        by: &Requester<'_>,
        digest: Option<EffectDigest>,
        attempt: u32,
        class: OccurrenceClass,
        delivery: Option<&str>,
    ) {
        let key = (by.trajectory, by.actor.clone(), digest);
        if let Some(entry) = self.seen.get_mut(&key) {
            if let Some(pos) = entry.entries.iter().rposition(|e| {
                e.attempt == attempt && e.class == class && e.delivery.as_deref() == delivery
            }) {
                entry.entries.remove(pos);
            }
            if entry.entries.is_empty() {
                self.seen.remove(&key);
            }
        }
    }
}

#[derive(Debug)]
struct Pending {
    draft: String,
    provider_key: Option<String>,
    delivery_id: Option<String>,
    echo: Value,
    trajectory: TrajectoryId,
    actor: Actor,
    digest: Option<EffectDigest>,
    occurrence_attempt: u32,
    occurrence_class: OccurrenceClass,
    answered: bool,
    retracted: bool,
}

#[derive(Debug)]
struct PendingResult {
    result_draft_key: String,
}

/// How a result names the call it answers.
#[derive(Debug, Clone, Copy)]
pub enum Answers<'a> {
    /// The same source record holds the call; its draft key.
    Call(&'a str),
    /// The source explicitly marks this result as answering no call (for
    /// example, a null `source_call_id`). Emits `Declared / Missing` without
    /// falling back to echo or position matching.
    None,
    /// A provider or harness key (`Declared`), else an echo of the call
    /// (`Matched`), else position (`Matched`).
    Search {
        key: Option<&'a str>,
        echo: Option<&'a Value>,
    },
    /// Like [`Self::Search`], except when multiple calls share the same
    /// provider key (for example, runtimes that recycle `call_auto_1`), pair
    /// with the latest open call under `repeated_rule` and close it instead of
    /// leaving it ambiguous on the first call.
    LatestSearch {
        key: Option<&'a str>,
        echo: Option<&'a Value>,
        repeated_rule: &'a MatchRule,
    },
}

/// A tool call as a source records it.
#[derive(Debug, Clone, Copy)]
pub struct Call<'a> {
    pub name: &'a str,
    pub args: &'a Value,
    /// The provider call id: an attribute, never conflated with delivery id.
    pub key: Option<&'a str>,
    pub cwd: Option<&'a str>,
    /// Explicit transport/hook delivery identifier used to detect
    /// [`OccurrenceClass::Resend`]; `None` when the source carries none.
    pub delivery_id: Option<&'a str>,
    /// Routed trajectory for this call; defaults to `unit.trajectory` when
    /// `None`.
    pub trajectory: Option<TrajectoryId>,
    /// Whether the runtime may retry the call below the hook boundary.
    pub sub_hook_retry_possible: bool,
}

impl<'a> Call<'a> {
    /// Construct a minimal call with no provider key, cwd, or delivery id.
    #[must_use]
    pub const fn new(name: &'a str, args: &'a Value) -> Self {
        Self {
            name,
            args,
            key: None,
            cwd: None,
            delivery_id: None,
            trajectory: None,
            sub_hook_retry_possible: false,
        }
    }

    #[must_use]
    pub const fn with_key(mut self, key: Option<&'a str>) -> Self {
        self.key = key;
        self
    }

    #[must_use]
    pub const fn with_cwd(mut self, cwd: Option<&'a str>) -> Self {
        self.cwd = cwd;
        self
    }

    #[must_use]
    pub const fn with_delivery_id(mut self, delivery_id: Option<&'a str>) -> Self {
        self.delivery_id = delivery_id;
        self
    }

    #[must_use]
    pub const fn with_trajectory(mut self, trajectory: TrajectoryId) -> Self {
        self.trajectory = Some(trajectory);
        self
    }

    #[must_use]
    pub const fn with_sub_hook_retry_possible(mut self, possible: bool) -> Self {
        self.sub_hook_retry_possible = possible;
        self
    }
}

/// One trajectory's tool calls: delivery-evident occurrences and result
/// pairing.
#[derive(Debug, Default)]
pub struct ToolCalls {
    by_key: HashMap<String, Vec<usize>>,
    calls: Vec<Pending>,
    /// Indices into `calls` not yet answered or retracted, in order.
    open: Vec<usize>,
    /// `result_draft_key -> call_idx` for results that answered a call, so
    /// refused result drafts can cleanly reopen their call.
    answered_by_result: HashMap<String, usize>,
    /// Keyed results that arrived before their matching call.
    pending_results: BTreeMap<String, Vec<PendingResult>>,
    occurrences: Occurrences,
    /// The environment that supplies the calls' tools, when it is not the
    /// agent runtime: its source and suite.
    env: Option<(String, Option<String>)>,
    /// The agent runtime that supplies built-in tools.
    runtime: Option<String>,
}

impl ToolCalls {
    /// Calls whose tools the environment of `source` supplies, not the
    /// agent runtime.
    #[must_use]
    pub fn in_env(source: &str) -> Self {
        Self {
            env: Some((source.to_owned(), None)),
            ..Self::default()
        }
    }

    /// Calls whose built-in tools belong to `runtime`.
    #[must_use]
    pub fn for_runtime(runtime: &str) -> Self {
        Self {
            runtime: Some(runtime.to_owned()),
            ..Self::default()
        }
    }

    /// Name the suite of the environment the following calls' tools belong
    /// to. Calls of a runtime's own tools have none.
    pub fn set_suite(&mut self, suite: Option<&str>) {
        if let Some((_, current)) = &mut self.env {
            *current = suite.filter(|s| !s.is_empty()).map(str::to_owned);
        }
    }

    /// The tool `name` refers to: the environment's, the runtime's, or
    /// unscoped built-in. Never decodes namespaces from agent-writable names.
    #[must_use]
    pub fn tool(&self, name: &str) -> ToolRef {
        if let Some((source, suite)) = &self.env {
            return ToolRef::env(source, suite.as_deref(), name);
        }
        if let Some(runtime) = &self.runtime {
            return ToolRef::builtin(runtime.as_str(), name);
        }
        ToolRef::from(name)
    }

    /// The draft for `call`, building a coarse [`Invoke`]. `echo` is what a
    /// result may carry to name it.
    #[must_use]
    pub fn call(
        &mut self,
        unit: &UnitContext<'_>,
        fragment: JsonPointer,
        actor: Actor,
        call: Call<'_>,
        echo: Value,
    ) -> EventDraft {
        let tool = self.tool(call.name);
        let scope = RequestScope {
            cwd: call.cwd.filter(|c| !c.is_empty()).map(RemotePath::from),
            extra: None,
        };
        let trajectory = call.trajectory.unwrap_or(unit.trajectory);
        self.invoke(
            unit,
            trajectory,
            fragment,
            actor,
            tool,
            Structured::Inline(call.args.clone()),
            &scope,
            call.key,
            call.delivery_id,
            call.sub_hook_retry_possible,
            echo,
        )
    }

    /// The draft for an invocation with explicit [`ToolRef`], [`Structured`]
    /// arguments, and [`RequestScope`].
    ///
    /// Arguments that fail [`EffectDigest::for_request`] (for example,
    /// integers above `2^53`, imprecise floats, or [`Structured::Unknown`])
    /// are recorded non-destructively with `Structured::Unknown { reason }`
    /// and `request_digest: None` so no approval can bind them.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one part of the invocation a source records"
    )]
    pub fn invoke(
        &mut self,
        unit: &UnitContext<'_>,
        trajectory: TrajectoryId,
        fragment: JsonPointer,
        actor: Actor,
        tool: ToolRef,
        arguments: Structured,
        scope: &RequestScope,
        key: Option<&str>,
        delivery_id: Option<&str>,
        sub_hook_retry_possible: bool,
        echo: Value,
    ) -> EventDraft {
        let key = key.filter(|k| !k.is_empty());
        let delivery_id = delivery_id.filter(|d| !d.is_empty());
        let by = Requester {
            trajectory,
            actor: &actor,
            at: unit.received_at,
        };
        let (arguments, request_digest) = match EffectDigest::for_request(&tool, &arguments, scope)
        {
            Ok(digest) => (arguments, Some(digest)),
            Err(err) => (Structured::unknown(err.reason), None),
        };
        let occurrence = self.occurrences.next(
            &by,
            "action/invoke",
            request_digest,
            delivery_id,
            sub_hook_retry_possible,
        );
        let invoke = Invoke {
            tool,
            arguments,
            request_digest,
            occurrence,
            call_id: key.map(str::to_owned),
            resolved_refs: Vec::new(),
        };
        let mut draft = unit.draft(
            fragment,
            actor.clone(),
            Body::Action(Action::Invoke(invoke)),
        );
        if trajectory != unit.trajectory {
            draft.route = Some(trajectory);
        }
        let index = self.calls.len();
        if let Some(key) = key {
            self.by_key.entry(key.to_owned()).or_default().push(index);
        }
        self.calls.push(Pending {
            draft: draft.key.clone(),
            provider_key: key.map(str::to_owned),
            delivery_id: delivery_id.map(str::to_owned),
            echo,
            trajectory,
            actor,
            digest: request_digest,
            occurrence_attempt: occurrence.attempt,
            occurrence_class: occurrence.class,
            answered: false,
            retracted: false,
        });
        self.open.push(index);
        draft
    }

    /// The draft for a result with default text/structured detail, linked
    /// `ResultOf` to the call it answers when there is one.
    #[must_use]
    pub fn result(
        &mut self,
        unit: &UnitContext<'_>,
        fragment: JsonPointer,
        actor: Actor,
        answers: Answers<'_>,
        output: Value,
        outcome: Outcome,
    ) -> EventDraft {
        let detail = match output {
            Value::String(text) => ResultDetail::Text {
                output: Content::text(text),
            },
            other => ResultDetail::Tool {
                output: Structured::Inline(other),
            },
        };
        self.result_with_detail(unit, fragment, actor, answers, detail, outcome)
    }

    /// The draft for a result with a caller-provided [`ResultDetail`], linked
    /// `ResultOf` to the call it answers when there is one.
    #[must_use]
    pub fn result_with_detail(
        &mut self,
        unit: &UnitContext<'_>,
        fragment: JsonPointer,
        actor: Actor,
        answers: Answers<'_>,
        detail: ResultDetail,
        outcome: Outcome,
    ) -> EventDraft {
        let draft_key = unit.key(&fragment, "observation/tool_result");
        let (link, settled_idx) = self.pair(answers, Some(&draft_key));
        let call = settled_idx.map(|i| &self.calls[i]);
        let call_id = match answers {
            Answers::Search { key: Some(key), .. }
            | Answers::LatestSearch { key: Some(key), .. }
                if !key.is_empty() =>
            {
                Some(key.to_owned())
            }
            _ => call.and_then(|c| c.provider_key.clone()),
        };
        if let Some(call) = call {
            let by = Requester {
                trajectory: call.trajectory,
                actor: &call.actor,
                at: None,
            };
            self.occurrences
                .settle_attempt(&by, call.digest, call.occurrence_attempt);
        }
        let mut draft = unit.draft(
            fragment,
            actor,
            Body::Observation(Observation::ToolResult(ToolResult {
                call_id,
                outcome,
                detail,
                execution: ExecutionCheck::NotWitnessed,
                evidence: EvidenceGrade::of_writer(unit.writer),
                authorizing_approval: None,
            })),
        );
        draft.declared_links.extend(link);
        draft
    }

    /// Retract a refused call draft: remove it from open calls, `by_key`, and
    /// `occurrences` so no later result pairs with it and no later valid call
    /// inherits its occurrence count.
    pub fn close_call(&mut self, draft: &str) {
        let Some(index) = self
            .calls
            .iter()
            .rposition(|c| !c.retracted && c.draft == draft)
        else {
            return;
        };
        self.calls[index].retracted = true;
        self.close(index);
        self.answered_by_result.retain(|_, &mut idx| idx != index);
        if let Some(key) = self.calls[index].provider_key.clone()
            && let Some(indices) = self.by_key.get_mut(&key)
        {
            indices.retain(|&i| i != index);
            if indices.is_empty() {
                self.by_key.remove(&key);
            }
        }
        let by = Requester {
            trajectory: self.calls[index].trajectory,
            actor: &self.calls[index].actor,
            at: None,
        };
        self.occurrences.retract(
            &by,
            self.calls[index].digest,
            self.calls[index].occurrence_attempt,
            self.calls[index].occurrence_class,
            self.calls[index].delivery_id.as_deref(),
        );
    }

    /// Retract a refused `ToolResult` draft: reopen any call it answered (in
    /// index order), unsettle its occurrence, and drop any buffered
    /// out-of-order pending result for `draft`.
    pub fn retract_result(&mut self, draft: &str) {
        if let Some(call_idx) = self.answered_by_result.remove(draft)
            && !self.calls[call_idx].retracted
        {
            self.calls[call_idx].answered = false;
            if let Err(pos) = self.open.binary_search(&call_idx) {
                self.open.insert(pos, call_idx);
            }
            let by = Requester {
                trajectory: self.calls[call_idx].trajectory,
                actor: &self.calls[call_idx].actor,
                at: None,
            };
            self.occurrences.unsettle_attempt(
                &by,
                self.calls[call_idx].digest,
                self.calls[call_idx].occurrence_attempt,
            );
        }
        self.pending_results.retain(|_, waiting| {
            waiting.retain(|item| item.result_draft_key != draft);
            !waiting.is_empty()
        });
    }

    /// Retract any refused draft (call or tool result) from this call table.
    pub fn retract_draft(&mut self, draft: &str) {
        self.close_call(draft);
        self.retract_result(draft);
    }

    /// Each call draft key with an explicit delivery id, as recorded on the
    /// draft's last call that was not retracted.
    #[must_use]
    pub fn delivery_ids(&self) -> HashMap<&str, &str> {
        let mut last: HashMap<&str, Option<&str>> = HashMap::new();
        for call in self.calls.iter().filter(|c| !c.retracted) {
            last.insert(&call.draft, call.delivery_id.as_deref());
        }
        last.into_iter()
            .filter_map(|(draft, delivery)| Some((draft, delivery?)))
            .collect()
    }

    /// Resolve any keyed results that arrived before their matching call
    /// (`(Result, Call)` out-of-order pairing), updating their placeholder
    /// `ResultOf` links in `drafts`.
    pub fn reconcile_deferred_links<'a>(
        &mut self,
        drafts: impl IntoIterator<Item = &'a mut EventDraft>,
    ) {
        if self.pending_results.is_empty() {
            return;
        }
        let mut drafts: Vec<&mut EventDraft> = drafts.into_iter().collect();
        let draft_positions: HashMap<String, usize> = drafts
            .iter()
            .enumerate()
            .map(|(idx, d)| (d.key.clone(), idx))
            .collect();
        let pending = std::mem::take(&mut self.pending_results);
        for (key, waiting) in pending {
            let placeholder_target = format!("{UNKNOWN_KEY_PREFIX}{key}");
            let Some(indices) = self.by_key.get(&key).cloned() else {
                continue;
            };
            match indices.as_slice() {
                &[call_idx] => {
                    let call_draft = self.calls[call_idx].draft.clone();
                    for item in waiting {
                        let Some(&draft_idx) = draft_positions.get(&item.result_draft_key) else {
                            continue;
                        };
                        let replacement = if !self.calls[call_idx].answered {
                            self.calls[call_idx].answered = true;
                            self.close(call_idx);
                            self.answered_by_result
                                .insert(item.result_draft_key.clone(), call_idx);
                            let by = Requester {
                                trajectory: self.calls[call_idx].trajectory,
                                actor: &self.calls[call_idx].actor,
                                at: None,
                            };
                            self.occurrences.settle_attempt(
                                &by,
                                self.calls[call_idx].digest,
                                self.calls[call_idx].occurrence_attempt,
                            );
                            DraftLink::declared(LinkRel::ResultOf, call_draft.clone())
                        } else {
                            DraftLink::matched(
                                LinkRel::ResultOf,
                                DUPLICATE_RESULT_RULE,
                                [call_draft.clone()],
                            )
                        };
                        replace_placeholder_link(
                            &mut drafts[draft_idx].declared_links,
                            &placeholder_target,
                            replacement,
                        );
                    }
                }
                many if many.len() > 1 => {
                    let candidates: Vec<String> =
                        many.iter().map(|&i| self.calls[i].draft.clone()).collect();
                    for item in waiting {
                        let Some(&draft_idx) = draft_positions.get(&item.result_draft_key) else {
                            continue;
                        };
                        replace_placeholder_link(
                            &mut drafts[draft_idx].declared_links,
                            &placeholder_target,
                            DraftLink::declared_keys(LinkRel::ResultOf, candidates.clone()),
                        );
                    }
                }
                _ => {}
            }
        }
    }

    fn close(&mut self, index: usize) {
        self.open.retain(|i| *i != index);
    }

    fn pair(
        &mut self,
        answers: Answers<'_>,
        result_draft_key: Option<&str>,
    ) -> (Option<DraftLink>, Option<usize>) {
        let (link, settled_idx) = self.pair_inner(answers, result_draft_key);
        if let (Some(key), Some(call_idx)) = (result_draft_key, settled_idx) {
            self.answered_by_result.insert(key.to_owned(), call_idx);
        }
        (link, settled_idx)
    }

    fn pair_inner(
        &mut self,
        answers: Answers<'_>,
        result_draft_key: Option<&str>,
    ) -> (Option<DraftLink>, Option<usize>) {
        let (key, echo, repeated_rule) = match answers {
            Answers::Call(draft) => {
                let index = self
                    .calls
                    .iter()
                    .rposition(|c| !c.retracted && c.draft == draft);
                if let Some(index) = index {
                    self.calls[index].answered = true;
                    self.close(index);
                }
                return (Some(DraftLink::declared(LinkRel::ResultOf, draft)), index);
            }
            Answers::None => {
                return (Some(DraftLink::declared_missing(LinkRel::ResultOf)), None);
            }
            Answers::Search { key, echo } => (key.filter(|k| !k.is_empty()), echo, None),
            Answers::LatestSearch {
                key,
                echo,
                repeated_rule,
            } => (key.filter(|k| !k.is_empty()), echo, Some(repeated_rule)),
        };
        if let Some(key) = key {
            return match self.by_key.get(key).map(Vec::as_slice) {
                Some(&[index]) => {
                    if self.calls[index].answered {
                        return (
                            Some(DraftLink::matched(
                                LinkRel::ResultOf,
                                DUPLICATE_RESULT_RULE,
                                [self.calls[index].draft.clone()],
                            )),
                            None,
                        );
                    }
                    self.calls[index].answered = true;
                    self.close(index);
                    (
                        Some(DraftLink::declared(
                            LinkRel::ResultOf,
                            self.calls[index].draft.clone(),
                        )),
                        Some(index),
                    )
                }
                Some(indices) if indices.len() > 1 => {
                    if let Some(rule) = repeated_rule {
                        if let Some(latest) = indices
                            .iter()
                            .rev()
                            .copied()
                            .find(|&i| !self.calls[i].answered && !self.calls[i].retracted)
                        {
                            self.calls[latest].answered = true;
                            self.close(latest);
                            return (
                                Some(DraftLink::matched(
                                    LinkRel::ResultOf,
                                    rule.clone(),
                                    [self.calls[latest].draft.clone()],
                                )),
                                Some(latest),
                            );
                        }
                        let last = *indices.last().expect("indices.len() > 1");
                        return (
                            Some(DraftLink::matched(
                                LinkRel::ResultOf,
                                DUPLICATE_RESULT_RULE,
                                [self.calls[last].draft.clone()],
                            )),
                            None,
                        );
                    }
                    // Ambiguous duplicate declared keys: keep Declared origin and
                    // do not close any call.
                    let candidates: Vec<String> = indices
                        .iter()
                        .map(|&i| self.calls[i].draft.clone())
                        .collect();
                    (
                        Some(DraftLink::declared_keys(LinkRel::ResultOf, candidates)),
                        None,
                    )
                }
                _ => {
                    if let Some(result_draft_key) = result_draft_key {
                        self.pending_results
                            .entry(key.to_owned())
                            .or_default()
                            .push(PendingResult {
                                result_draft_key: result_draft_key.to_owned(),
                            });
                    }
                    (
                        Some(DraftLink::declared(
                            LinkRel::ResultOf,
                            format!("{UNKNOWN_KEY_PREFIX}{key}"),
                        )),
                        None,
                    )
                }
            };
        }
        if let Some(echo) = echo {
            let hits: Vec<usize> = self
                .open
                .iter()
                .copied()
                .filter(|i| self.calls[*i].echo == *echo)
                .collect();
            // An explicit echo that matches no open call is Matched(ECHO_RULE)/Missing,
            // never silently paired by position with an unrelated call.
            return self.matched(ECHO_RULE, &hits);
        }
        let open = self.open.clone();
        self.matched(POSITION_RULE, &open)
    }

    /// A value match over `hits`, the open calls it allows, in order.
    ///
    /// Only a unique match (`hits.len() == 1`) closes and settles the call.
    /// Several hits remain ambiguous without closing `hits[0]`, so subsequent
    /// results never receive fabricated certainty. Zero hits record
    /// `Matched{rule} / Missing`.
    fn matched(&mut self, rule: MatchRule, hits: &[usize]) -> (Option<DraftLink>, Option<usize>) {
        let candidates: Vec<String> = hits.iter().map(|i| self.calls[*i].draft.clone()).collect();
        let settled = if hits.len() == 1 {
            let first = hits[0];
            self.calls[first].answered = true;
            self.close(first);
            Some(first)
        } else {
            None
        };
        (
            Some(DraftLink::matched(LinkRel::ResultOf, rule, candidates)),
            settled,
        )
    }
}

fn replace_placeholder_link(
    links: &mut [DraftLink],
    placeholder_target: &str,
    replacement: DraftLink,
) {
    for link in links {
        if *link.rel() == LinkRel::ResultOf
            && link.targets().one().map(String::as_str) == Some(placeholder_target)
        {
            *link = replacement;
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sondera_trajectory_record::{DraftOrigin, Targets};
    use sondera_trajectory_transcript::{RedactionDescriptor, Writer};

    fn unit<'a>(
        payload: &'a Value,
        redaction: &'a RedactionDescriptor,
        received_at: Option<Timestamp>,
    ) -> UnitContext<'a> {
        UnitContext {
            organization: "org",
            trajectory: TrajectoryId::for_import("org", "test", "t"),
            source_trajectory: "t",
            agent_id: "a",
            source: "test",
            index: 0,
            writer: Writer::Import,
            native_kind: "k",
            runtime_version: None,
            received_at,
            redaction,
            sdk_hint: None,
            payload,
        }
    }

    fn call(
        calls: &mut ToolCalls,
        unit: &UnitContext<'_>,
        at: &str,
        key: Option<&str>,
        echo: Value,
    ) -> String {
        let args = json!({});
        calls
            .call(
                unit,
                crate::draft::at(at),
                Actor::agent("a"),
                Call::new("lookup", &args).with_key(key),
                echo,
            )
            .key
    }

    fn answer(
        calls: &mut ToolCalls,
        unit: &UnitContext<'_>,
        answers: Answers<'_>,
    ) -> Option<DraftLink> {
        calls
            .result(
                unit,
                crate::draft::at("/r"),
                Actor::system("tool"),
                answers,
                Value::Null,
                Outcome::Succeeded,
            )
            .declared_links
            .pop()
    }

    #[test]
    fn answers_none_emits_declared_missing_without_fuzzy_fallback() {
        let payload = Value::Null;
        let redaction = RedactionDescriptor::default();
        let unit = unit(&payload, &redaction, None);
        let mut calls = ToolCalls::default();
        let _c0 = call(&mut calls, &unit, "/0", None, Value::from("a"));

        let link = answer(&mut calls, &unit, Answers::None).unwrap();
        assert_eq!(link.origin(), &DraftOrigin::Declared);
        assert_eq!(link.targets(), &Targets::Missing);
        assert_eq!(calls.open.len(), 1, "open call stays unanswered");
    }

    #[test]
    fn unmatched_echo_and_position_emit_matched_missing_instead_of_fallback() {
        let payload = Value::Null;
        let redaction = RedactionDescriptor::default();
        let unit = unit(&payload, &redaction, None);
        let mut calls = ToolCalls::default();

        // Position search with no open calls records Matched(POSITION_RULE) / Missing.
        let pos_miss = answer(
            &mut calls,
            &unit,
            Answers::Search {
                key: None,
                echo: None,
            },
        )
        .unwrap();
        assert_eq!(
            pos_miss.origin(),
            &DraftOrigin::Matched {
                rule: POSITION_RULE
            }
        );
        assert_eq!(pos_miss.targets(), &Targets::Missing);

        let _c0 = call(&mut calls, &unit, "/0", None, Value::from("expected"));

        let wrong_echo = Value::from("different");
        let link = answer(
            &mut calls,
            &unit,
            Answers::Search {
                key: None,
                echo: Some(&wrong_echo),
            },
        )
        .unwrap();
        assert_eq!(link.origin(), &DraftOrigin::Matched { rule: ECHO_RULE });
        assert_eq!(link.targets(), &Targets::Missing);
        assert_eq!(calls.open.len(), 1, "unrelated open call stays open");
    }

    #[test]
    fn ambiguous_match_does_not_close_first_hit() {
        let payload = Value::Null;
        let redaction = RedactionDescriptor::default();
        let unit = unit(&payload, &redaction, None);
        let mut calls = ToolCalls::default();
        let c0 = call(&mut calls, &unit, "/0", None, Value::from("same"));
        let c1 = call(&mut calls, &unit, "/1", None, Value::from("same"));
        let echo = Value::from("same");

        let (link1, settled1) = calls.pair(
            Answers::Search {
                key: None,
                echo: Some(&echo),
            },
            None,
        );
        assert_eq!(settled1, None);
        let link1 = link1.unwrap();
        assert_eq!(link1.origin(), &DraftOrigin::Matched { rule: ECHO_RULE });
        assert_eq!(link1.targets().as_slice(), [c0.clone(), c1.clone()]);

        // Second result sees the exact same ambiguous candidate set (no fabricated certainty).
        let (link2, settled2) = calls.pair(
            Answers::Search {
                key: None,
                echo: Some(&echo),
            },
            None,
        );
        assert_eq!(settled2, None);
        let link2 = link2.unwrap();
        assert_eq!(link2.origin(), &DraftOrigin::Matched { rule: ECHO_RULE });
        assert_eq!(link2.targets().as_slice(), [c0, c1]);
    }

    #[test]
    fn duplicate_provider_key_records_declared_ambiguous() {
        let payload = Value::Null;
        let redaction = RedactionDescriptor::default();
        let unit = unit(&payload, &redaction, None);
        let mut calls = ToolCalls::default();
        let c0 = call(&mut calls, &unit, "/0", Some("dup-id"), Value::Null);
        let c1 = call(&mut calls, &unit, "/1", Some("dup-id"), Value::Null);

        let (link, settled) = calls.pair(
            Answers::Search {
                key: Some("dup-id"),
                echo: None,
            },
            None,
        );
        assert_eq!(settled, None);
        let link = link.unwrap();
        assert_eq!(link.origin(), &DraftOrigin::Declared);
        assert_eq!(link.targets().as_slice(), [c0, c1]);
        assert_eq!(
            calls.open.len(),
            2,
            "ambiguous declared key closes neither call"
        );
    }

    #[test]
    fn duplicate_keyed_result_is_detected_and_does_not_double_settle() {
        let payload = Value::Null;
        let redaction = RedactionDescriptor::default();
        let unit = unit(&payload, &redaction, None);
        let mut calls = ToolCalls::default();
        let c0 = call(&mut calls, &unit, "/0", Some("k1"), Value::Null);

        let (first_link, settled1) = calls.pair(
            Answers::Search {
                key: Some("k1"),
                echo: None,
            },
            None,
        );
        assert_eq!(settled1, Some(0));
        let first_link = first_link.unwrap();
        assert_eq!(first_link.origin(), &DraftOrigin::Declared);
        assert_eq!(first_link.targets().one(), Some(&c0));

        let (second_link, settled2) = calls.pair(
            Answers::Search {
                key: Some("k1"),
                echo: None,
            },
            None,
        );
        assert_eq!(settled2, None);
        let second_link = second_link.unwrap();
        assert_eq!(
            second_link.origin(),
            &DraftOrigin::Matched {
                rule: DUPLICATE_RESULT_RULE
            }
        );
        assert_eq!(second_link.targets().one(), Some(&c0));
    }

    #[test]
    fn out_of_order_result_before_call_reconciles() {
        let payload = Value::Null;
        let redaction = RedactionDescriptor::default();
        let unit = unit(&payload, &redaction, None);
        let mut calls = ToolCalls::default();

        let res = calls.result(
            &unit,
            crate::draft::at("/r0"),
            Actor::system("tool"),
            Answers::Search {
                key: Some("k-late"),
                echo: None,
            },
            json!("ok"),
            Outcome::Succeeded,
        );
        assert_eq!(
            res.declared_links[0].targets().one().map(String::as_str),
            Some("key:k-late")
        );
        assert_eq!(res.declared_links[0].origin(), &DraftOrigin::Declared);

        let args = json!({"x": 1});
        let inv = calls.call(
            &unit,
            crate::draft::at("/c1"),
            Actor::agent("a"),
            Call::new("lookup", &args).with_key(Some("k-late")),
            Value::Null,
        );
        let call_key = inv.key.clone();

        let mut drafts = vec![res, inv];
        calls.reconcile_deferred_links(&mut drafts);

        assert_eq!(drafts[0].declared_links[0].origin(), &DraftOrigin::Declared);
        assert_eq!(drafts[0].declared_links[0].targets().one(), Some(&call_key));
    }

    #[test]
    fn close_call_removes_from_by_key_and_occurrences() {
        let payload = Value::Null;
        let redaction = RedactionDescriptor::default();
        let t = "2026-01-01T00:00:00Z".parse::<Timestamp>().unwrap();
        let unit = unit(&payload, &redaction, Some(t));
        let mut calls = ToolCalls::default();
        let args = json!({"cmd": "ls"});

        let refused = calls.call(
            &unit,
            crate::draft::at("/c0"),
            Actor::agent("a"),
            Call::new("run", &args)
                .with_key(Some("k1"))
                .with_delivery_id(Some("deliv-1")),
            Value::Null,
        );
        calls.close_call(&refused.key);

        // Key was removed from by_key.
        assert!(!calls.by_key.contains_key("k1"));

        // A valid call with the same args, key, timestamp, and delivery id
        // starts fresh at attempt 0 / First.
        let valid = calls.call(
            &unit,
            crate::draft::at("/c1"),
            Actor::agent("a"),
            Call::new("run", &args)
                .with_key(Some("k1"))
                .with_delivery_id(Some("deliv-1")),
            Value::Null,
        );
        let Body::Action(Action::Invoke(inv)) = valid.body else {
            panic!("expected invoke");
        };
        assert_eq!(inv.occurrence.attempt, 0);
        assert_eq!(inv.occurrence.class, OccurrenceClass::First);
    }

    #[test]
    fn delivery_evident_occurrences_and_resend_do_not_clobber_attempts() {
        let payload = Value::Null;
        let redaction = RedactionDescriptor::default();
        let t1 = "2026-01-01T00:00:01Z".parse::<Timestamp>().unwrap();
        let unit = unit(&payload, &redaction, Some(t1));
        let mut calls = ToolCalls::default();
        let args = json!({"cmd": "ls"});

        // First delivery of attempt 0.
        let d0 = calls.call(
            &unit,
            crate::draft::at("/c0"),
            Actor::agent("a"),
            Call::new("run", &args)
                .with_key(Some("call-a"))
                .with_delivery_id(Some("deliv-0")),
            Value::Null,
        );
        // Resend of delivery 0: same attempt (0), Resend class, does not advance attempts.
        let d0_resend = calls.call(
            &unit,
            crate::draft::at("/c1"),
            Actor::agent("a"),
            Call::new("run", &args)
                .with_key(Some("call-a-dup"))
                .with_delivery_id(Some("deliv-0")),
            Value::Null,
        );
        // Concurrent duplicate at same timestamp t1 while attempt 0 is still in flight.
        let d1_concurrent = calls.call(
            &unit,
            crate::draft::at("/c2"),
            Actor::agent("a"),
            Call::new("run", &args)
                .with_key(Some("call-b"))
                .with_delivery_id(Some("deliv-1")),
            Value::Null,
        );

        let occ = |draft: EventDraft| match draft.body {
            Body::Action(Action::Invoke(inv)) => inv.occurrence,
            other => panic!("expected invoke: {other:?}"),
        };
        let o0 = occ(d0);
        let o0_resend = occ(d0_resend);
        let o1 = occ(d1_concurrent);

        assert_eq!((o0.attempt, o0.class), (0, OccurrenceClass::First));
        assert_eq!(
            (o0_resend.attempt, o0_resend.class),
            (0, OccurrenceClass::Resend)
        );
        assert_eq!(
            (o1.attempt, o1.class),
            (1, OccurrenceClass::ConcurrentDuplicate)
        );
    }

    #[test]
    fn uncanonicalizable_int_above_2_pow_53_produces_structured_unknown_and_none_digest() {
        let payload = Value::Null;
        let redaction = RedactionDescriptor::default();
        let unit = unit(&payload, &redaction, None);
        let mut calls = ToolCalls::default();
        let args = json!({"id": 9_007_199_254_740_993_u64});

        let draft = calls.call(
            &unit,
            crate::draft::at("/c0"),
            Actor::agent("a"),
            Call::new("transfer", &args),
            Value::Null,
        );
        let Body::Action(Action::Invoke(inv)) = draft.body else {
            panic!("expected invoke");
        };
        assert_eq!(inv.request_digest, None);
        assert!(matches!(inv.arguments, Structured::Unknown { .. }));
        assert_eq!(inv.occurrence.class, OccurrenceClass::First);
        assert_eq!(inv.occurrence.attempt, 0);
    }

    #[test]
    fn tool_ref_does_not_decode_mcp_prefix_from_agent_writable_name() {
        let calls = ToolCalls::for_runtime("claude-code");
        let tool = calls.tool("mcp__github__create_issue");
        assert_eq!(
            tool,
            ToolRef::Builtin {
                runtime: sondera_trajectory_record::Observed::Known("claude-code".to_owned()),
                name: "mcp__github__create_issue".to_owned(),
            }
        );
    }

    #[test]
    fn settle_attempt_targets_exact_attempt_instead_of_fifo() {
        let traj = TrajectoryId::for_import("org", "test", "t-attempt");
        let actor = Actor::agent("a");
        let tool = ToolRef::from("run");
        let digest = EffectDigest::for_request(
            &tool,
            &Structured::inline(json!({})),
            &RequestScope::default(),
        )
        .unwrap();
        let t1 = "2026-01-01T00:00:01Z".parse::<Timestamp>().unwrap();
        let t2 = "2026-01-01T00:00:02Z".parse::<Timestamp>().unwrap();

        let mut occs = Occurrences::default();
        let o0 = occs.next(
            &Requester {
                trajectory: traj,
                actor: &actor,
                at: Some(t1),
            },
            "action/invoke",
            Some(digest),
            None,
            false,
        );
        let o1 = occs.next(
            &Requester {
                trajectory: traj,
                actor: &actor,
                at: Some(t2),
            },
            "action/invoke",
            Some(digest),
            None,
            false,
        );
        assert_eq!((o0.attempt, o0.class), (0, OccurrenceClass::First));
        assert_eq!((o1.attempt, o1.class), (1, OccurrenceClass::First));

        // Settle attempt 1 (t2) while attempt 0 (t1) stays in flight.
        occs.settle_attempt(
            &Requester {
                trajectory: traj,
                actor: &actor,
                at: None,
            },
            Some(digest),
            o1.attempt,
        );

        // A new call at t2 sees attempt 1 settled -> First (not ConcurrentDuplicate).
        let o2 = occs.next(
            &Requester {
                trajectory: traj,
                actor: &actor,
                at: Some(t2),
            },
            "action/invoke",
            Some(digest),
            None,
            false,
        );
        assert_eq!((o2.attempt, o2.class), (2, OccurrenceClass::First));

        // A new call at t1 sees attempt 0 still in flight -> ConcurrentDuplicate.
        let o3 = occs.next(
            &Requester {
                trajectory: traj,
                actor: &actor,
                at: Some(t1),
            },
            "action/invoke",
            Some(digest),
            None,
            false,
        );
        assert_eq!(
            (o3.attempt, o3.class),
            (3, OccurrenceClass::ConcurrentDuplicate)
        );
    }

    #[test]
    fn unbindable_calls_at_same_timestamp_never_become_concurrent_duplicate() {
        let payload = Value::Null;
        let redaction = RedactionDescriptor::default();
        let t = "2026-01-01T00:00:05Z".parse::<Timestamp>().unwrap();
        let unit = unit(&payload, &redaction, Some(t));
        let mut calls = ToolCalls::default();
        let big_a = json!({"id": 9_007_199_254_740_993_u64});
        let big_b = json!({"id": 9_007_199_254_740_995_u64});

        let c0 = calls.call(
            &unit,
            crate::draft::at("/c0"),
            Actor::agent("a"),
            Call::new("transfer", &big_a).with_delivery_id(Some("d-0")),
            Value::Null,
        );
        let c1 = calls.call(
            &unit,
            crate::draft::at("/c1"),
            Actor::agent("a"),
            Call::new("audit", &big_b).with_delivery_id(Some("d-1")),
            Value::Null,
        );
        let c0_resend = calls.call(
            &unit,
            crate::draft::at("/c2"),
            Actor::agent("a"),
            Call::new("transfer", &big_a).with_delivery_id(Some("d-0")),
            Value::Null,
        );

        let occ = |draft: EventDraft| match draft.body {
            Body::Action(Action::Invoke(inv)) => {
                assert_eq!(inv.request_digest, None);
                inv.occurrence
            }
            other => panic!("expected invoke: {other:?}"),
        };
        let o0 = occ(c0);
        let o1 = occ(c1);
        let o0_resend = occ(c0_resend);

        assert_eq!(o0.class, OccurrenceClass::First);
        assert_eq!(o1.class, OccurrenceClass::First);
        assert_ne!(
            o0.id, o1.id,
            "unrelated unbindable calls must have distinct occurrence ids"
        );
        assert_eq!(o0_resend.class, OccurrenceClass::Resend);
        assert_eq!(o0_resend.attempt, o0.attempt);
        assert_eq!(o0_resend.id, o0.id);
    }

    #[test]
    fn retract_draft_on_result_reopens_call_and_drops_pending_result() {
        let payload = Value::Null;
        let redaction = RedactionDescriptor::default();
        let unit = unit(&payload, &redaction, None);
        let mut calls = ToolCalls::default();

        let c0 = call(&mut calls, &unit, "/c0", Some("k1"), Value::Null);
        let bad_res = calls.result(
            &unit,
            crate::draft::at("/r0"),
            Actor::system("tool"),
            Answers::Search {
                key: Some("k1"),
                echo: None,
            },
            json!("bad"),
            Outcome::Succeeded,
        );
        assert!(calls.open.is_empty());

        calls.retract_draft(&bad_res.key);
        assert_eq!(calls.open, [0]);

        let good_res = calls.result(
            &unit,
            crate::draft::at("/r1"),
            Actor::system("tool"),
            Answers::Search {
                key: Some("k1"),
                echo: None,
            },
            json!("ok"),
            Outcome::Succeeded,
        );
        assert_eq!(good_res.declared_links[0].origin(), &DraftOrigin::Declared);
        assert_eq!(good_res.declared_links[0].targets().one(), Some(&c0));

        // Out-of-order pending result is also removed on retract_draft.
        let bad_pending = calls.result(
            &unit,
            crate::draft::at("/r2"),
            Actor::system("tool"),
            Answers::Search {
                key: Some("k-future"),
                echo: None,
            },
            json!("bad"),
            Outcome::Succeeded,
        );
        assert!(calls.pending_results.contains_key("k-future"));
        calls.retract_draft(&bad_pending.key);
        assert!(!calls.pending_results.contains_key("k-future"));
    }

    #[test]
    fn latest_search_pairs_reused_call_id_with_latest_open_call() {
        const REPEATED: MatchRule = MatchRule::new_static("repeated-call-id-latest");

        let payload = Value::Null;
        let redaction = RedactionDescriptor::default();
        let unit = unit(&payload, &redaction, None);
        let mut calls = ToolCalls::default();

        let c0 = call(&mut calls, &unit, "/c0", Some("shared-id"), json!({"i": 0}));
        let r0 = calls.result(
            &unit,
            crate::draft::at("/r0"),
            Actor::system("tool"),
            Answers::LatestSearch {
                key: Some("shared-id"),
                echo: None,
                repeated_rule: &REPEATED,
            },
            json!("ok0"),
            Outcome::Succeeded,
        );
        assert_eq!(r0.declared_links[0].origin(), &DraftOrigin::Declared);
        assert_eq!(r0.declared_links[0].targets().one(), Some(&c0));

        let c1 = call(&mut calls, &unit, "/c1", Some("shared-id"), json!({"i": 1}));
        let r1 = calls.result(
            &unit,
            crate::draft::at("/r1"),
            Actor::system("tool"),
            Answers::LatestSearch {
                key: Some("shared-id"),
                echo: None,
                repeated_rule: &REPEATED,
            },
            json!("ok1"),
            Outcome::Succeeded,
        );
        assert_eq!(
            r1.declared_links[0].origin(),
            &DraftOrigin::Matched { rule: REPEATED }
        );
        assert_eq!(r1.declared_links[0].targets().one(), Some(&c1));
        assert!(calls.open.is_empty());
    }

    #[test]
    fn unsettled_latest_search_preserves_tool_result_call_id() {
        const REPEATED: MatchRule = MatchRule::new_static("repeated-call-id-latest");

        let payload = Value::Null;
        let redaction = RedactionDescriptor::default();
        let unit = unit(&payload, &redaction, None);
        let mut calls = ToolCalls::default();

        let orphan = calls.result(
            &unit,
            crate::draft::at("/r0"),
            Actor::system("tool"),
            Answers::LatestSearch {
                key: Some("orphan-id"),
                echo: None,
                repeated_rule: &REPEATED,
            },
            json!("orphan"),
            Outcome::Succeeded,
        );
        let Body::Observation(Observation::ToolResult(orphan_res)) = orphan.body else {
            panic!("expected tool result");
        };
        assert_eq!(orphan_res.call_id.as_deref(), Some("orphan-id"));

        let _c0 = call(&mut calls, &unit, "/c0", Some("shared-id"), Value::Null);
        let _r1 = calls.result(
            &unit,
            crate::draft::at("/r1"),
            Actor::system("tool"),
            Answers::LatestSearch {
                key: Some("shared-id"),
                echo: None,
                repeated_rule: &REPEATED,
            },
            json!("first"),
            Outcome::Succeeded,
        );
        let dup = calls.result(
            &unit,
            crate::draft::at("/r2"),
            Actor::system("tool"),
            Answers::LatestSearch {
                key: Some("shared-id"),
                echo: None,
                repeated_rule: &REPEATED,
            },
            json!("second"),
            Outcome::Succeeded,
        );
        let Body::Observation(Observation::ToolResult(dup_res)) = dup.body else {
            panic!("expected tool result");
        };
        assert_eq!(dup_res.call_id.as_deref(), Some("shared-id"));
    }
}
