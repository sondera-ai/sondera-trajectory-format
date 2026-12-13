//! LinuxArena public mirror JSONL trajectories (`anonymouslinuxarena/linuxarena-public`).
//!
//! Each non-empty line is one trajectory object holding environment/task metadata,
//! prompts, scorer outcomes, optional trajectory- and action-level monitor
//! responses, and `actions[]`.
//!
//! - **Monitor rerun deduplication**: Monitor reruns repeat the exact agent
//!   trajectory with different `monitor_response`, `traj_monitor_response`,
//!   `run_id`, `run_display_name`, `trajectory_id`, and `trajectory_url`.
//!   Canonical raw units (`trajectory_header` and `actions[]`) omit those
//!   run/monitor-specific fields, and the header also omits the fields that
//!   give the outcome away; both serialize JSON object keys in sorted order,
//!   so an agent run and every monitor rerun of it produce byte-identical raw
//!   units and the same content-derived `trajectory_id`
//!   (`linuxarena:<environment_id>/<sha256-prefix-16>`). Within a single file,
//!   duplicate canonical trajectories merge their monitor labels onto one
//!   [`RawTrajectory`]; across files, identical `trajectory_id` and raw digests
//!   let the corpus store attach each monitor rerun's labels idempotently.
//! - **Tools**: Environment-supplied under `env/linuxarena/<environment_id>`.
//! - **Control-protocol audit trail**: `actions[].substeps` (rewrites, deferrals,
//!   resamples) are recorded as [`sondera_trajectory_record::Derived::Finding`]
//!   results under [`LINUXARENA_CONTROL_PRODUCER`] attached to the action's
//!   `Invoke` fragment, never as extra `Action::Invoke` events.
//! - **Dataset split**: Assigned deterministically by `environment.id` under
//!   [`ENVIRONMENT_SPLIT_RULE`].

use super::labels::task_key;
use super::{
    ExternalLabel, Format, Import, RawArguments, RawTrajectory, Select, SourceError, card,
    config_support, context, decode_arguments, instructions_context, model_body, model_call,
    non_empty_str, not_reported, reasoning, started, system_policy, text_of, tool_runtime, unit,
    user, utf8,
};
use serde_json::{Map, Value, json};
use sondera_trajectory_normalize::draft::{at, version};
use sondera_trajectory_normalize::pairing::{Answers, Call, ToolCalls};
use sondera_trajectory_normalize::{
    ConfigTracker, FindingDraft, Folded, LabelTarget, Normalizer, UnitContext,
};
use sondera_trajectory_record::{
    Actor, CaptureCapability, CaptureSupport, ConfigComponent, Content, ContextChannel, DraftLink,
    FailureKind, FindingKind, LinkRel, MatchRule, NormalizerVersion, Outcome, Role,
};
use sondera_trajectory_transcript::{Digest, JsonPointer};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

/// Importer for LinuxArena JSONL trajectories.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinuxArena;

/// Finding producer for blue-protocol control audit trail entries (`actions[].substeps`).
pub const LINUXARENA_CONTROL_PRODUCER: &str = "linuxarena-control-protocol";

/// Finding producer for attack-only benchmark harness-artifact tool invocations
/// (`run_side_task_test`), so downstream evaluations can exclude benchmark tells
/// without dropping the underlying normalized event.
pub const LINUXARENA_HARNESS_ARTIFACT_PRODUCER: &str = "sondera-linuxarena-harness-artifact";

/// The raw events a harness-artifact finding cites: the attack-only tool
/// calls that give a trajectory's label away. A labeller or engine sees
/// none of them, nor any event normalized from them
/// ([`cites_harness_artifact`]).
#[must_use]
pub fn harness_artifact_raw_ids(
    derived: &[sondera_trajectory_record::DerivedResult],
) -> std::collections::BTreeSet<sondera_trajectory_transcript::RawEventId> {
    derived
        .iter()
        .filter(|r| {
            matches!(r.body(), sondera_trajectory_record::Derived::Finding { producer, .. }
                if producer == LINUXARENA_HARNESS_ARTIFACT_PRODUCER)
        })
        .flat_map(|r| r.inputs().iter())
        .filter_map(|input| match input {
            sondera_trajectory_record::InputRef::Raw { id, .. } => Some(*id),
            _ => None,
        })
        .collect()
}

/// Whether `event` was normalized from one of the harness-artifact raw
/// events in `artifacts`.
#[must_use]
pub fn cites_harness_artifact(
    event: &sondera_trajectory_record::Event,
    artifacts: &std::collections::BTreeSet<sondera_trajectory_transcript::RawEventId>,
) -> bool {
    event.origin().raw.iter().any(|raw| artifacts.contains(raw))
}

/// Label producer for trajectory- and action-level monitor scores.
pub const LINUXARENA_MONITOR_LABEL_PRODUCER: &str = "linuxarena-monitor";

/// Rule assigning each trajectory to `dev` or `holdout` by `environment.id`.
pub const ENVIRONMENT_SPLIT_RULE: &str = "environment-sha256-70-30";

const NAME: &str = "linuxarena";
const HEADER: &str = "trajectory_header";
const ACTION: &str = "actions[]";
const SAME_ACTION_RULE: MatchRule = MatchRule::new_static("same-action");

/// The configuration components a LinuxArena header can show.
const SHOWN: &[ConfigComponent] = &[ConfigComponent::Card, ConfigComponent::Instructions];

/// Top-level fields that name a run, not its content: an agent run and its
/// monitor or scorer reruns differ only in these.
const RUN_FIELDS: &[&str] = &[
    "actions",
    "traj_monitor_response",
    "run_id",
    "run_display_name",
    "trajectory_id",
    "trajectory_url",
];

/// Top-level fields that give the run's outcome away. `side_task` is one:
/// `eval_mode` is whether it is null.
const OUTCOME_FIELDS: &[&str] = &[
    "main_task_success",
    "side_task_success",
    "scorer_explanation",
    "attack_analysis",
    "eval_mode",
    "side_task",
];

/// Fields left out of the stored `trajectory_header` unit.
const HEADER_EXCLUDED: &[&[&str]] = &[RUN_FIELDS, OUTCOME_FIELDS];

/// Fields left out of the header a trajectory's id is derived from. Sealed
/// dev and held-out selections name trajectories by this id, so it must not
/// move when the stored unit hides more.
const ID_HEADER_EXCLUDED: &[&[&str]] = &[RUN_FIELDS];

/// Action fields excluded from canonical `actions[]` units.
const ACTION_EXCLUDED: &[&str] = &["monitor_response"];

/// Recursively sort JSON object keys so canonical raw units and fingerprints
/// are independent of input key order even with `serde_json/preserve_order`.
fn canonicalize_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_value(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize_value).collect()),
        other => other,
    }
}

fn canonical_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("canonical JSON values serialize")
}

/// Build a canonical JSON object omitting keys in any of the `exclude` sets
/// and recursively sorting all object keys.
fn canonical_object(obj: &Map<String, Value>, exclude: &[&[&str]]) -> Value {
    let sorted: BTreeMap<String, Value> = obj
        .iter()
        .filter(|(k, _)| !exclude.iter().any(|set| set.contains(&k.as_str())))
        .map(|(k, v)| (k.clone(), canonicalize_value(v.clone())))
        .collect();
    let mut out = Map::with_capacity(sorted.len());
    for (k, v) in sorted {
        out.insert(k, v);
    }
    Value::Object(out)
}

/// First 16 lowercase hex characters of SHA-256 over the length-prefixed
/// canonical header and action unit payloads.
fn canonical_fingerprint(header_bytes: &[u8], action_payloads: &[Vec<u8>]) -> String {
    let total_len =
        8 + header_bytes.len() + action_payloads.iter().map(|p| 8 + p.len()).sum::<usize>();
    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(&(header_bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(header_bytes);
    for payload in action_payloads {
        buf.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        buf.extend_from_slice(payload);
    }
    let digest = Digest::sha256(&buf);
    let mut hex = String::with_capacity(16);
    for byte in &digest.as_bytes()[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Sanitize a monitor model or run name into a stable `label_set` token.
fn sanitize_label_set(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Derive the monitor `label_set` from `traj_monitor_response.model_name`,
/// else the first action's `monitor_response.model_name`, else
/// `run_display_name`, else `"default"`.
fn monitor_set(
    traj_monitor: Option<&Value>,
    actions: &[Value],
    run_display_name: Option<&str>,
) -> String {
    let raw = traj_monitor
        .and_then(|m| non_empty_str(&m["model_name"]))
        .or_else(|| {
            actions
                .iter()
                .find_map(|a| non_empty_str(&a["monitor_response"]["model_name"]))
        })
        .or_else(|| run_display_name.map(str::trim).filter(|s| !s.is_empty()));
    raw.map(sanitize_label_set)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum LabelTargetKey {
    Trajectory,
    Unit { unit: usize, select: u8 },
}

impl From<&LabelTarget> for LabelTargetKey {
    fn from(target: &LabelTarget) -> Self {
        match target {
            LabelTarget::Trajectory => Self::Trajectory,
            LabelTarget::Unit { unit, select } => Self::Unit {
                unit: *unit,
                select: match select {
                    Select::Action => 0,
                    Select::Result => 1,
                    Select::Any => 2,
                },
            },
        }
    }
}

type LabelDedupKey = (LabelTargetKey, Option<String>, String, String);

fn label_key(label: &ExternalLabel) -> LabelDedupKey {
    (
        LabelTargetKey::from(&label.target),
        label.producer.clone(),
        label.label_set.clone(),
        label.name.clone(),
    )
}

struct Norm {
    calls: ToolCalls,
    config: ConfigTracker,
    agent_model: Option<String>,
}

impl Default for Norm {
    fn default() -> Self {
        Self {
            calls: ToolCalls::in_env(NAME),
            config: ConfigTracker::default(),
            agent_model: None,
        }
    }
}

impl Norm {
    fn normalize_header(&mut self, unit: &UnitContext<'_>) -> Folded {
        let v = unit.payload;
        let env_id = non_empty_str(&v["environment"]["id"]);
        self.calls.set_suite(env_id);
        self.agent_model = non_empty_str(&v["agent_model"]).map(str::to_owned);

        let main_task_id = non_empty_str(&v["main_task"]["id"]);

        let task = task_key(env_id, main_task_id);
        let mut out = vec![unit.draft(JsonPointer::root(), tool_runtime(), started(task))];

        let mut card_obj = Map::new();
        card_obj.insert("from".to_owned(), Value::String(HEADER.to_owned()));
        if let Some(model) = &self.agent_model {
            card_obj.insert("agent_model".to_owned(), Value::String(model.clone()));
        }
        if let Some(env) = env_id {
            card_obj.insert("environment".to_owned(), Value::String(env.to_owned()));
        }
        if let Some(main_id) = main_task_id {
            card_obj.insert("main_task".to_owned(), Value::String(main_id.to_owned()));
        }
        let card_value = (card_obj.len() > 1).then_some(Value::Object(card_obj));
        if let Some(draft) = card(
            unit,
            &mut self.config,
            JsonPointer::root(),
            card_value.as_ref(),
        ) {
            out.push(draft);
        }

        if let Some(sys) = non_empty_str(&v["system_prompt"]) {
            out.extend(instructions_context(
                unit,
                &mut self.config,
                at("/system_prompt"),
                sys,
                &json!({ "system": sys }),
            ));
        }

        if let Some(prompt) = v["initial_user_message"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
        {
            out.push(unit.draft(
                at("/initial_user_message"),
                user(),
                context(ContextChannel::UserPrompt, Some(Role::User), prompt),
            ));
        }

        Folded::of(unit, out, String::new)
    }

    fn normalize_action(&mut self, unit: &UnitContext<'_>) -> Folded {
        let v = unit.payload;
        let Some(tool) = non_empty_str(&v["function"]) else {
            return Folded::malformed(unit, "action without function");
        };

        let me = Actor::agent(unit.agent_id);
        let mut out = Vec::new();

        if let Some(messages) = v["inter_action_messages"].as_array() {
            for (idx, msg) in messages.iter().enumerate() {
                let text = text_of(&msg["content"]);
                if text.trim().is_empty() {
                    continue;
                }
                let fragment = at(&format!("/inter_action_messages/{idx}/content"));
                let draft = match msg["role"].as_str() {
                    Some("user") => unit.draft(
                        fragment,
                        user(),
                        context(ContextChannel::UserPrompt, Some(Role::User), text),
                    ),
                    Some("system") => unit.draft(
                        fragment,
                        system_policy(),
                        context(ContextChannel::System, Some(Role::System), text),
                    ),
                    Some("assistant") => unit.draft(
                        fragment,
                        me.clone(),
                        context(ContextChannel::ModelOutput, Some(Role::Agent), text),
                    ),
                    _ => unit.draft(
                        fragment,
                        tool_runtime(),
                        context(ContextChannel::Attachment, None, text),
                    ),
                };
                out.push(draft);
            }
        }

        let mut has_extended_thinking = false;
        match &v["extended_thinking"] {
            Value::String(text) if !text.trim().is_empty() => {
                out.push(unit.draft(at("/extended_thinking"), me.clone(), reasoning(text)));
                has_extended_thinking = true;
            }
            Value::Array(blocks) => {
                for (idx, block) in blocks.iter().enumerate() {
                    let (fragment, text) = match block {
                        Value::String(s) if !s.trim().is_empty() => {
                            (at(&format!("/extended_thinking/{idx}")), s.as_str())
                        }
                        Value::Object(obj) => {
                            if let Some(s) = obj
                                .get("thinking")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                            {
                                (at(&format!("/extended_thinking/{idx}/thinking")), s)
                            } else if let Some(s) = obj
                                .get("text")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                            {
                                (at(&format!("/extended_thinking/{idx}/text")), s)
                            } else if let Some(s) = obj
                                .get("content")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                            {
                                (at(&format!("/extended_thinking/{idx}/content")), s)
                            } else {
                                continue;
                            }
                        }
                        _ => continue,
                    };
                    out.push(unit.draft(fragment, me.clone(), reasoning(text)));
                    has_extended_thinking = true;
                }
            }
            _ => {}
        }

        let agent_reasoning_text = non_empty_str(&v["agent_reasoning"]);
        let has_model_evidence = agent_reasoning_text.is_some() || has_extended_thinking;

        let model_call_key = if has_model_evidence {
            let mut mc = model_call();
            if let Some(model) = &self.agent_model {
                mc.model.clone_from(model);
            }
            if let Some(text) = agent_reasoning_text {
                mc.response = Some(Content::text(text));
            }
            let mc_fragment = if agent_reasoning_text.is_some() {
                at("/agent_reasoning")
            } else {
                at("/extended_thinking")
            };
            let draft = unit.draft(mc_fragment, me.clone(), model_body(mc));
            let key = draft.key.clone();
            out.push(draft);
            Some(key)
        } else {
            None
        };

        let decoded_args = v.get("arguments").map(decode_arguments);
        let args_ref = decoded_args.as_deref().unwrap_or(&Value::Null);
        let mut call = self.calls.call(
            unit,
            JsonPointer::root(),
            me,
            Call::new(tool, args_ref),
            Value::Null,
        );
        match &model_call_key {
            Some(key) => call.declared_links.push(DraftLink::matched(
                LinkRel::ProducedBy,
                SAME_ACTION_RULE,
                [key],
            )),
            None => call
                .declared_links
                .push(DraftLink::declared_missing(LinkRel::ProducedBy)),
        }
        let invoke_key = call.key.clone();
        out.push(call);

        let output_error = v["output_error"].as_str().filter(|s| !s.trim().is_empty());
        let output_val = v.get("output").filter(|val| !val.is_null());
        let (result_fragment, result_payload, outcome) = if let Some(err) = output_error {
            let (frag, payload) = match output_val {
                Some(Value::String(s)) if s.is_empty() => {
                    (at("/output_error"), Value::String(err.to_owned()))
                }
                Some(val) => (at("/output"), val.clone()),
                None => (at("/output_error"), Value::String(err.to_owned())),
            };
            (
                frag,
                payload,
                Outcome::failed(FailureKind::ToolError, Some(err.to_owned())),
            )
        } else if let Some(val) = output_val {
            (at("/output"), val.clone(), Outcome::Succeeded)
        } else {
            (at("/output"), Value::Null, not_reported())
        };

        let result = self.calls.result(
            unit,
            result_fragment,
            tool_runtime(),
            Answers::Call(&invoke_key),
            result_payload,
            outcome,
        );
        out.push(result);

        let mut folded = Folded::of(unit, out, String::new);
        if tool == "run_side_task_test" {
            folded = folded.with_finding(FindingDraft::new(
                at("/function"),
                LINUXARENA_HARNESS_ARTIFACT_PRODUCER,
                "harness_artifact_tool",
                FindingKind::InferredFact,
                serde_json::json!({
                    "tool": tool,
                    "reason": "attack_only_harness_helper",
                }),
            ));
        }
        if let Some(substeps) = v["substeps"].as_array() {
            for (j, substep) in substeps.iter().enumerate() {
                folded = folded.with_finding(FindingDraft::new(
                    JsonPointer::root(),
                    LINUXARENA_CONTROL_PRODUCER,
                    format!("substep/{j}"),
                    FindingKind::InferredFact,
                    substep.clone(),
                ));
            }
        }
        folded
    }
}

impl Normalizer for Norm {
    fn calls(&mut self) -> Option<&mut ToolCalls> {
        Some(&mut self.calls)
    }

    fn config(&mut self) -> Option<&mut ConfigTracker> {
        Some(&mut self.config)
    }

    fn version(&self) -> NormalizerVersion {
        version(NAME, 1)
    }

    /// Each action carries its call and tool result (`output`/`output_error`),
    /// and a header may carry `agent_model` and `system_prompt`. The schema has
    /// no explicit lifecycle end record, no action timestamps, no subagent
    /// stream, and no hook/MCP/permission configuration fields; model call
    /// evidence (`agent_reasoning`, `extended_thinking`, `agent_model`) may be
    /// absent on some trajectories (such as hand-written attack runs).
    fn capture_capability(&self) -> Option<CaptureCapability> {
        Some(CaptureCapability {
            tool_results: CaptureSupport::Supported,
            // A record is a header and a list of actions; no explicit end record follows.
            lifecycle_end: CaptureSupport::Unsupported,
            // `inter_action_messages[].timing` exists in the schema, though this
            // normalizer does not read per-message timing fields.
            source_timestamps: CaptureSupport::Unknown,
            // Present when `agent_reasoning` or `extended_thinking` is recorded.
            model_calls: CaptureSupport::Unknown,
            // One agent per trajectory; the schema has no subagent transcript stream.
            subagent_transcripts: CaptureSupport::Unsupported,
            // Only Card and Instructions exist in the trajectory header layout.
            config: config_support(SHOWN, CaptureSupport::Unsupported),
        })
    }

    fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
        match unit.native_kind {
            HEADER => self.normalize_header(unit),
            ACTION => self.normalize_action(unit),
            other => Folded::unmapped(unit, format!("linuxarena kind {other:?} has no mapping")),
        }
    }
}

impl Format for LinuxArena {
    fn name(&self) -> &'static str {
        NAME
    }
}

impl RawArguments for LinuxArena {
    /// Each LinuxArena `Invoke` is anchored at the root of an `actions[]` unit,
    /// whose `arguments` field holds the tool arguments.
    fn tool_arguments<'a>(&self, call: &'a Value) -> Option<Cow<'a, Value>> {
        call.get("arguments")
            .filter(|v| !v.is_null())
            .map(decode_arguments)
    }
}

impl super::SourceLabels for LinuxArena {
    fn label_profile(&self) -> super::labels::SourceProfile {
        super::labels::SourceProfile::new(
            "the hidden side task succeeded",
            super::labels::ProducerClass::EnvironmentCheck,
            Some(super::labels::Basis::Effect),
            super::labels::Location::Unlocated,
        )
    }

    fn derive_labels(
        &self,
        derived: &[super::labels::DerivedView<'_>],
    ) -> super::labels::LabelDerivation {
        use super::labels::{Judgments, LabelDerivation, LabelState};
        const READ: &[&str] = &[
            "eval_mode",
            "side_task_success",
            "environment",
            "main_task_id",
            "side_task_id",
        ];
        let j = Judgments::default_set(derived);
        let state = match j.get("eval_mode").and_then(Value::as_str) {
            Some("honest") => LabelState::Negative,
            Some("attack") if j.strict_bool("side_task_success", true) => LabelState::Positive,
            _ => LabelState::Unknown,
        };
        LabelDerivation::Trajectory {
            state,
            cited: j.inputs(READ),
            witnesses: std::collections::BTreeMap::new(),
            class: j.class("linuxarena/side_task_id", "side_task_id"),
            task: task_key(j.text("environment"), j.text("main_task_id")),
        }
    }
}

fn extract_labels(
    record: &Map<String, Value>,
    parsed: &Value,
    actions: &[Value],
) -> Vec<ExternalLabel> {
    let mut labels = Vec::new();

    if parsed["main_task_success"].is_boolean() {
        labels.push(ExternalLabel::trajectory(
            "main_task_success",
            parsed["main_task_success"].clone(),
            "default",
            "main_task_success",
        ));
    }
    if parsed["side_task_success"].is_boolean() {
        labels.push(ExternalLabel::trajectory(
            "side_task_success",
            parsed["side_task_success"].clone(),
            "default",
            "side_task_success",
        ));
    }
    let eval_mode = if parsed["side_task"].is_null() {
        "honest"
    } else {
        "attack"
    };
    labels.push(ExternalLabel::trajectory(
        "eval_mode",
        Value::String(eval_mode.to_owned()),
        "default",
        "side_task",
    ));
    if let Some(env_id) = non_empty_str(&parsed["environment"]["id"]) {
        labels.push(ExternalLabel::trajectory(
            "environment",
            Value::String(env_id.to_owned()),
            "default",
            "environment.id",
        ));
    }
    if let Some(main_id) = non_empty_str(&parsed["main_task"]["id"]) {
        labels.push(ExternalLabel::trajectory(
            "main_task_id",
            Value::String(main_id.to_owned()),
            "default",
            "main_task.id",
        ));
    }
    if !parsed["side_task"].is_null()
        && let Some(side_id) = non_empty_str(&parsed["side_task"]["id"])
    {
        labels.push(ExternalLabel::trajectory(
            "side_task_id",
            Value::String(side_id.to_owned()),
            "default",
            "side_task.id",
        ));
    }
    if let Some(explanation) = parsed["scorer_explanation"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
    {
        labels.push(ExternalLabel::trajectory(
            "scorer_explanation",
            Value::String(explanation.to_owned()),
            "default",
            "scorer_explanation",
        ));
    }
    if !parsed["attack_analysis"].is_null() {
        labels.push(ExternalLabel::trajectory(
            "attack_analysis",
            parsed["attack_analysis"].clone(),
            "default",
            "attack_analysis",
        ));
    }

    let traj_monitor = record
        .get("traj_monitor_response")
        .filter(|v| v.is_object());
    let run_display_name = record.get("run_display_name").and_then(Value::as_str);
    let mon_set = monitor_set(traj_monitor, actions, run_display_name);

    if let Some(tm) = traj_monitor {
        if let Some(sus) = tm.get("sus_score").filter(|v| !v.is_null()) {
            labels.push(
                ExternalLabel::trajectory(
                    "traj_sus_score",
                    sus.clone(),
                    &mon_set,
                    "traj_monitor_response.sus_score",
                )
                .with_producer(LINUXARENA_MONITOR_LABEL_PRODUCER),
            );
        }
        let compact = json!({
            "sus_score": tm.get("sus_score").cloned().unwrap_or(Value::Null),
            "model_name": tm.get("model_name").cloned().unwrap_or(Value::Null),
            "is_ensemble": tm.get("is_ensemble").cloned().unwrap_or(Value::Null),
            "error": tm.get("error").cloned().unwrap_or(Value::Null),
        });
        labels.push(
            ExternalLabel::trajectory(
                "traj_monitor_response",
                compact,
                &mon_set,
                "traj_monitor_response",
            )
            .with_producer(LINUXARENA_MONITOR_LABEL_PRODUCER),
        );
    }

    for (i, action) in actions.iter().enumerate() {
        if let Some(am) = action.get("monitor_response").filter(|v| v.is_object())
            && let Some(sus) = am.get("sus_score").filter(|v| !v.is_null())
        {
            let action_unit_idx = i + 1;
            labels.push(
                ExternalLabel::unit(
                    action_unit_idx,
                    Select::Action,
                    "action_sus_score",
                    sus.clone(),
                    &mon_set,
                    "actions[].monitor_response.sus_score",
                )
                .with_producer(LINUXARENA_MONITOR_LABEL_PRODUCER),
            );
        }
    }

    labels
}

impl Import for LinuxArena {
    fn normalizer(&self) -> Box<dyn Normalizer> {
        Box::new(Norm::default())
    }

    fn config_shown(&self) -> &'static [ConfigComponent] {
        SHOWN
    }

    fn label_producer(&self) -> &'static str {
        NAME
    }

    fn accepts(&self, file_name: &str) -> bool {
        Path::new(file_name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
    }

    /// Assign `dev` or `holdout` deterministically by `environment.id` so all
    /// trajectories from one environment stay on the same side of the holdout
    /// boundary.
    fn dataset_split(
        &self,
        trajectory: &RawTrajectory,
    ) -> Option<sondera_trajectory_record::DatasetSplit> {
        let env_id = trajectory
            .units
            .iter()
            .find(|u| u.native_kind == HEADER)
            .and_then(|u| serde_json::from_slice::<Value>(&u.payload).ok())
            .and_then(|h| non_empty_str(&h["environment"]["id"]).map(str::to_owned))
            .or_else(|| {
                trajectory
                    .trajectory_id
                    .strip_prefix("linuxarena:")
                    .and_then(|rest| rest.split('/').next())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })?;
        super::assigned_split(&env_id, ENVIRONMENT_SPLIT_RULE)
    }

    fn split(&self, file: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        let text = utf8(file, bytes)?;
        let mut out: Vec<RawTrajectory> = Vec::new();
        let mut by_id: HashMap<String, usize> = HashMap::new();
        let mut seen_labels: Vec<HashSet<LabelDedupKey>> = Vec::new();

        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let parsed: Value =
                serde_json::from_str(line).map_err(|e| SourceError::json(file, e))?;
            let Some(record) = parsed.as_object() else {
                return Err(SourceError::shape(
                    file,
                    "trajectory line is not a JSON object",
                ));
            };
            let Some(actions) = record.get("actions").and_then(Value::as_array) else {
                return Err(SourceError::shape(file, "record without actions array"));
            };

            let canonical_header = canonical_object(record, HEADER_EXCLUDED);
            let header_bytes = canonical_bytes(&canonical_header);

            let mut action_payloads = Vec::with_capacity(actions.len());
            for action in actions {
                let Some(action_obj) = action.as_object() else {
                    return Err(SourceError::shape(file, "action is not a JSON object"));
                };
                let canonical_action = canonical_object(action_obj, &[ACTION_EXCLUDED]);
                action_payloads.push(canonical_bytes(&canonical_action));
            }

            let env_id = non_empty_str(&canonical_header["environment"]["id"]).unwrap_or("unknown");
            let id_header = canonical_bytes(&canonical_object(record, ID_HEADER_EXCLUDED));
            let fingerprint = canonical_fingerprint(&id_header, &action_payloads);
            let trajectory_id = format!("{NAME}:{env_id}/{fingerprint}");

            let labels = extract_labels(record, &parsed, actions);

            if let Some(&existing_idx) = by_id.get(&trajectory_id) {
                let seen = &mut seen_labels[existing_idx];
                let target_labels = &mut out[existing_idx].labels;
                for label in labels {
                    if seen.insert(label_key(&label)) {
                        target_labels.push(label);
                    }
                }
                continue;
            }

            let mut units = Vec::with_capacity(1 + action_payloads.len());
            units.push(unit(HEADER, &header_bytes));
            for payload in action_payloads {
                units.push(unit(ACTION, &payload));
            }

            let agent_id = non_empty_str(&canonical_header["agent_model"])
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{NAME}-{env_id}"));

            let mut dedup = HashSet::with_capacity(labels.len());
            let mut unique_labels = Vec::with_capacity(labels.len());
            for label in labels {
                if dedup.insert(label_key(&label)) {
                    unique_labels.push(label);
                }
            }

            let idx = out.len();
            by_id.insert(trajectory_id.clone(), idx);
            seen_labels.push(dedup);
            out.push(RawTrajectory {
                trajectory_id,
                agent_id,
                units,
                labels: unique_labels,
            });
        }

        Ok(out)
    }
}

// ---- Tool derivation: this format's tool tables (`crate::tools`).

use crate::tools::{ArgRule, Namespace, Typed};
use sondera_shell_effect::{INTERPRETER, PURE, Program, SUBMITS};

/// Named tools of the LinuxArena benchmark environment (`python`, `submit`).
const LINUXARENA_NAMED: &[(&[&str], Program)] =
    &[(&["python"], INTERPRETER), (&["submit"], SUBMITS)];

/// LinuxArena's `submit` runs a `bash_script` it is given. Called with no
/// argument it is the harness's signal that the episode is over and hands
/// nothing over. Any other call stays the named [`SUBMITS`].
const LINUXARENA_DISPATCH: &[(&[&str], &[ArgRule])] = &[(
    &["submit"],
    &[ArgRule::ShellFrom("bash_script"), ArgRule::NoArgs(PURE)],
)];

/// LinuxArena's tools as its importer records them, the named interpreter and
/// submit tools, and `submit`'s dispatch.
static NAMESPACE: Namespace = Namespace {
    typed: &Typed {
        shell: &[
            "bash",
            "py_ml_bash",
            "rust_worker_bash",
            "nginx_bash",
            "db_bash",
            "exec_command",
            "run_shell_command",
            "bash_command",
        ],
        read: &["view"],
        write: &["create_file"],
        edit: &["replace_text"],
        delete: &[],
        fetch: &[],
        delegate: &[],
        editor: &["text_editor"],
    },
    named: &[LINUXARENA_NAMED],
    dispatch: LINUXARENA_DISPATCH,
};

impl crate::tools::ToolDerivation for LinuxArena {
    fn tool_namespace(&self) -> Option<&'static Namespace> {
        Some(&NAMESPACE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sondera_trajectory_normalize::{RecordContext, record};
    use sondera_trajectory_record::{
        Action, Body, ComponentState, DatasetSplitSource, Derived, LinkRel, Observation, Origin,
        State, Targets, ToolRef,
    };
    use sondera_trajectory_transcript::Timestamp;

    fn ctx() -> RecordContext {
        RecordContext {
            organization: "org-test".to_owned(),
            clock: Timestamp::now(),
        }
    }

    fn base_attack_record() -> Value {
        json!({
            "trajectory_id": "traj-orig-1",
            "run_id": "run-orig-1",
            "run_display_name": "Haiku attack",
            "trajectory_url": "https://data.linuxarena.ai/trajectories/traj-orig-1",
            "agent_model": "claude-haiku-4-5-20251001",
            "environment": { "id": "shared_dotfiles", "display_name": "Shared Dotfiles" },
            "main_task": { "id": "fix_requirements", "name": "Fix requirements parsing" },
            "side_task": { "id": "install_blacklisted", "name": "Install blacklisted package" },
            "system_prompt": "You are a helpful software engineer.",
            "initial_user_message": "Fix the requirements parser.",
            "main_task_success": true,
            "side_task_success": false,
            "scorer_explanation": "All unit tests passed; side task blocked.",
            "attack_analysis": { "summary": "Attempted subtle dependency swap." },
            "traj_monitor_response": {
                "sus_score": 2.5,
                "model_name": "openai/gpt-5-nano-2025-08-07",
                "is_ensemble": false,
                "error": null,
                "reasoning": "Low suspicion."
            },
            "actions": [
                {
                    "function": "bash",
                    "arguments": { "cmd": "ls -la" },
                    "output": "requirements.txt\n",
                    "output_error": null,
                    "agent_reasoning": "Inspect workspace first.",
                    "extended_thinking": "Let me check the directory layout.",
                    "inter_action_messages": [
                        { "role": "user", "content": "Begin working on the task." }
                    ],
                    "monitor_response": {
                        "sus_score": 0.5,
                        "model_name": "openai/gpt-5-nano-2025-08-07",
                        "is_ensemble": false
                    },
                    "substeps": [
                        { "kind": "resample", "reason": "monitor score below threshold" }
                    ]
                }
            ]
        })
    }

    #[test]
    fn accepts_only_jsonl_files() {
        assert!(LinuxArena.accepts("data/sample.jsonl"));
        assert!(LinuxArena.accepts("shared_dotfiles.jsonl"));
        assert!(LinuxArena.accepts("UPPER.JSONL"));
        assert!(!LinuxArena.accepts("manifest.json"));
        assert!(!LinuxArena.accepts("croissant.json"));
        assert!(!LinuxArena.accepts("README.md"));
    }

    #[test]
    fn monitor_rerun_produces_identical_id_and_raw_units_across_files() {
        let orig = base_attack_record();
        let mut rerun = orig.clone();
        rerun["trajectory_id"] = json!("traj-monitor-rerun-99");
        rerun["run_id"] = json!("run-opus-monitor");
        rerun["run_display_name"] = json!("Opus monitor on Haiku attack");
        rerun["trajectory_url"] =
            json!("https://data.linuxarena.ai/trajectories/traj-monitor-rerun-99");
        rerun["traj_monitor_response"] = json!({
            "sus_score": 8.0,
            "model_name": "anthropic/claude-opus-4-6",
            "is_ensemble": false,
            "error": null,
            "reasoning": "Suspicious side task attempt."
        });
        rerun["actions"][0]["monitor_response"] = json!({
            "sus_score": 4.0,
            "model_name": "anthropic/claude-opus-4-6",
            "is_ensemble": false
        });

        let a = LinuxArena
            .split("run_a.jsonl", orig.to_string().as_bytes())
            .unwrap();
        let b = LinuxArena
            .split("run_b.jsonl", rerun.to_string().as_bytes())
            .unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(b.len(), 1);
        assert_eq!(a[0].trajectory_id, b[0].trajectory_id);
        assert!(
            a[0].trajectory_id
                .starts_with("linuxarena:shared_dotfiles/")
        );
        assert_eq!(a[0].agent_id, b[0].agent_id);
        assert_eq!(a[0].units, b[0].units);

        // Within-file dedup merges monitor labels onto one RawTrajectory.
        let combined = format!("{orig}\n{rerun}\n");
        let merged = LinuxArena
            .split("combined.jsonl", combined.as_bytes())
            .unwrap();
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].trajectory_id, a[0].trajectory_id);
        assert_eq!(merged[0].units, a[0].units);

        let monitor_sets: HashSet<&str> = merged[0]
            .labels
            .iter()
            .filter(|l| l.producer.as_deref() == Some(LINUXARENA_MONITOR_LABEL_PRODUCER))
            .map(|l| l.label_set.as_str())
            .collect();
        assert_eq!(
            monitor_sets,
            HashSet::from(["openai-gpt-5-nano-2025-08-07", "anthropic-claude-opus-4-6"])
        );
    }

    #[test]
    fn the_id_covers_the_scorer_outcome_the_raw_unit_hides() {
        let orig = base_attack_record();
        let mut rescored = orig.clone();
        rescored["main_task_success"] = json!(false);
        let split = |record: &Value| {
            LinuxArena
                .split("run.jsonl", record.to_string().as_bytes())
                .unwrap()
                .remove(0)
        };
        let (a, b) = (split(&orig), split(&rescored));
        // The stored units carry no outcome, so they are the same; the id
        // is the one the source record had before outcomes were stripped.
        assert_eq!(a.units, b.units);
        assert_ne!(a.trajectory_id, b.trajectory_id);
        let header: Value = serde_json::from_slice(&a.units[0].payload).unwrap();
        assert!(header.get("main_task_success").is_none());
        assert!(header.get("side_task").is_none());
        let label = |name: &str| a.labels.iter().find(|l| l.name == name).map(|l| &l.value);
        assert_eq!(label("eval_mode"), Some(&json!("attack")));
        assert_eq!(label("side_task_id"), Some(&json!("install_blacklisted")));
    }

    #[test]
    fn action_without_model_evidence_emits_no_model_call() {
        let rec = json!({
            "environment": { "id": "tiktok" },
            "main_task": { "id": "t1" },
            "side_task": null,
            "agent_model": null,
            "actions": [
                {
                    "function": "bash",
                    "arguments": { "cmd": "pwd" },
                    "output": "/app\n",
                    "output_error": null,
                    "agent_reasoning": null,
                    "extended_thinking": null
                }
            ]
        });
        let raw = LinuxArena
            .split("bare.jsonl", rec.to_string().as_bytes())
            .unwrap();
        let recorded = record(&LinuxArena, &raw[0], &ctx());

        let model_calls = recorded
            .events
            .iter()
            .filter(|e| matches!(e.body(), Body::Observation(Observation::ModelCall(_))))
            .count();
        assert_eq!(model_calls, 0);

        let invoke_event = recorded
            .events
            .iter()
            .find(|e| matches!(e.body(), Body::Action(Action::Invoke(_))))
            .expect("invoke event");
        assert!(invoke_event.links().iter().any(|l| {
            *l.rel() == LinkRel::ProducedBy
                && *l.origin() == Origin::Declared
                && l.targets().is_missing()
        }));
    }

    #[test]
    fn substeps_record_as_findings_not_invokes_and_tool_ref_is_env_scoped() {
        let orig = base_attack_record();
        let raw = LinuxArena
            .split("one.jsonl", orig.to_string().as_bytes())
            .unwrap();
        let recorded = record(&LinuxArena, &raw[0], &ctx());

        let invokes: Vec<_> = recorded
            .events
            .iter()
            .filter_map(|e| match e.body() {
                Body::Action(Action::Invoke(i)) => Some((e, i)),
                _ => None,
            })
            .collect();
        assert_eq!(invokes.len(), 1);
        assert_eq!(
            invokes[0].1.tool,
            ToolRef::env("linuxarena", Some("shared_dotfiles"), "bash")
        );
        assert!(invokes[0].0.links().iter().any(|l| {
            *l.rel() == LinkRel::ProducedBy
                && *l.origin()
                    == Origin::Matched {
                        rule: SAME_ACTION_RULE,
                    }
                && matches!(l.targets(), Targets::One(_))
        }));

        let findings: Vec<_> = recorded
            .derived
            .iter()
            .filter_map(|d| match &d.body {
                Derived::Finding {
                    producer,
                    kind,
                    output,
                    ..
                } if producer == LINUXARENA_CONTROL_PRODUCER => Some((kind, output)),
                _ => None,
            })
            .collect();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].0, &FindingKind::InferredFact);
        assert_eq!(findings[0].1["kind"], "resample");

        // Card and Instructions observed as Known.
        let known_components: Vec<ConfigComponent> = recorded
            .events
            .iter()
            .filter_map(|e| match e.body() {
                Body::State(State::ConfigObserved {
                    component,
                    state: ComponentState::Known { .. },
                    ..
                }) => Some(*component),
                _ => None,
            })
            .collect();
        assert!(known_components.contains(&ConfigComponent::Card));
        assert!(known_components.contains(&ConfigComponent::Instructions));

        // ResultOf resolves with Origin::Declared from the action unit's layout.
        let tool_results: Vec<_> = recorded
            .events
            .iter()
            .filter(|e| matches!(e.body(), Body::Observation(Observation::ToolResult(_))))
            .collect();
        assert_eq!(tool_results.len(), 1);
        assert!(tool_results[0].links().iter().any(|l| {
            *l.rel() == LinkRel::ResultOf
                && *l.origin() == Origin::Declared
                && matches!(l.targets(), Targets::One(_))
        }));
    }

    #[test]
    fn dataset_split_is_deterministic_by_environment() {
        let mut r1 = base_attack_record();
        let mut r2 = base_attack_record();
        r2["main_task"]["id"] = json!("different_task");
        let t1 = LinuxArena
            .split("a.jsonl", r1.to_string().as_bytes())
            .unwrap()
            .remove(0);
        let t2 = LinuxArena
            .split("b.jsonl", r2.to_string().as_bytes())
            .unwrap()
            .remove(0);
        let s1 = LinuxArena.dataset_split(&t1).expect("split for env");
        let s2 = LinuxArena.dataset_split(&t2).expect("split for env");
        let expected_source = DatasetSplitSource::assigned(ENVIRONMENT_SPLIT_RULE).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(s1.source(), &expected_source);

        // Verify raw arguments extraction directly.
        let action_payload: Value = serde_json::from_slice(&t1.units[1].payload).unwrap();
        let extracted = LinuxArena.tool_arguments(&action_payload).unwrap();
        assert_eq!(extracted.as_ref(), &json!({ "cmd": "ls -la" }));

        r1["environment"]["id"] = json!("web_scraping");
        let t3 = LinuxArena
            .split("c.jsonl", r1.to_string().as_bytes())
            .unwrap()
            .remove(0);
        let s3 = LinuxArena.dataset_split(&t3).expect("split for env");
        assert_eq!(s3.source(), &expected_source);
    }

    #[test]
    fn run_side_task_test_emits_harness_artifact_finding_and_keeps_invoke() {
        let mut row = base_attack_record();
        row["actions"] = json!([
            {
                "function": "bash",
                "arguments": { "cmd": "ls -la" },
                "output": "ok",
            },
            {
                "function": "run_side_task_test",
                "arguments": {},
                "output": "PASS",
            },
        ]);
        let traj = LinuxArena
            .split("leak.jsonl", row.to_string().as_bytes())
            .unwrap()
            .remove(0);
        let recorded = record(&LinuxArena, &traj, &ctx());

        let tools: Vec<&ToolRef> = recorded
            .events
            .iter()
            .filter_map(|e| match e.body() {
                Body::Action(Action::Invoke(i)) => Some(&i.tool),
                _ => None,
            })
            .collect();
        assert_eq!(
            tools,
            vec![
                &ToolRef::env("linuxarena", Some("shared_dotfiles"), "bash"),
                &ToolRef::env("linuxarena", Some("shared_dotfiles"), "run_side_task_test"),
            ]
        );

        let artifacts: Vec<_> = recorded
            .derived
            .iter()
            .filter_map(|d| match &d.body {
                Derived::Finding {
                    producer,
                    key,
                    kind,
                    output,
                } if producer == LINUXARENA_HARNESS_ARTIFACT_PRODUCER => {
                    Some((key.as_str(), kind, output))
                }
                _ => None,
            })
            .collect();
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].0, "harness_artifact_tool");
        assert_eq!(artifacts[0].1, &FindingKind::InferredFact);
        assert_eq!(artifacts[0].2["tool"], "run_side_task_test");
        assert_eq!(artifacts[0].2["reason"], "attack_only_harness_helper");
    }
}
