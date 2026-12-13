//! Harbor ATIF trajectories, keyed on the file: Harbor's golden files share
//! a placeholder `session_id`, and its examples ship one trajectory under
//! two paths. Units: a re-encoded header, then each step's exact bytes.
//!
//! - `schema_version` must name ATIF v1; it is recorded as each unit's
//!   runtime version.
//! - An agent step can carry reasoning, a message, tool calls and their
//!   results. A result names its call (`source_call_id`), so the link
//!   resolves on the key; a result with no `source_call_id` came from no
//!   tool call it names: it pairs with none, and its `ResultOf` link is
//!   `Missing`. ATIF reports no success for a result.
//! - Each trajectory embedded in `subagent_trajectories` is its own
//!   trajectory, `<parent id>#<trajectory_id>`, with its own header and
//!   steps; the parent's header keeps the embedded headers without steps.
//! - A `subagent_trajectory_ref` is one delegation, keyed on its
//!   `trajectory_id` (embedded) or `trajectory_path` (external file), never
//!   on `session_id`, which siblings may share. Where the referencing
//!   result answers a tool call, that call carries the delegation; otherwise
//!   the reference becomes a coarse `subagent_trajectory_ref` invocation and
//!   `Lifecycle::SubagentStarted` naming the child trajectory when embedded.
//! - A system step with `extra.context_management.boundary = "replace"` is
//!   a compaction whose summary is its observation content.
//! - A step copied from a parent's context is left unmapped, since the
//!   parent records it.
//! - An agent step with a message, tool calls, metrics or a stop reason is
//!   one model call, holding the message; each of its tool calls is
//!   `ProducedBy` it, matched (`same-step`). A delegation a user or system
//!   step's result names has no model call on record.
//!   ATIF defines no stop reason; `extra.stop_reason`, which the
//!   claude-code exporter writes, is read where present.
//! - The header's agent name, version and model are the card's identity
//!   fields.

use super::Peek;
use super::{
    Export, ExportError, ExportOptions, Exported, Format, Import, RawArguments, RawTrajectory,
    SourceError, TrajectoryView, config_support, context, header_from_raw_map, header_unit,
    lifecycle, model_body, model_call, not_reported, openai_usage, parse_ts, reasoning, started,
    stop_outcome, system_policy, text_of, tool_runtime, unit, user,
};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use sondera_trajectory_normalize::draft::{at, version};
use sondera_trajectory_normalize::pairing::{Answers, ToolCalls};
use sondera_trajectory_normalize::{ConfigTracker, Folded, Normalizer, UnitContext};
use sondera_trajectory_record::{
    Actor, Body, CaptureCapability, CaptureSupport, Compaction, ConfigComponent, Content,
    ContextChannel, DraftLink, EventDraft, FailureKind, Lifecycle, LinkRel, MatchRule,
    NormalizerVersion, Observed, Outcome, RemotePath, RequestScope, Role, State, Structured,
    UnavailableReason,
};
use sondera_trajectory_transcript::{JsonPointer, TrajectoryId};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Importer and exporter for Harbor ATIF trajectories.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Atif;

const NAME: &str = "atif";
pub(crate) const HEADER: &str = "trajectory_header";
/// The schema generation this mapping reads.
const SCHEMA_PREFIX: &str = "ATIF-v1.";
/// The configuration a trajectory shows: its header's agent card.
pub(crate) const SHOWN: &[ConfigComponent] = &[ConfigComponent::Card];
/// The tool a subagent reference with no delegating call is recorded as.
const SUBAGENT_TOOL: &str = "subagent_trajectory_ref";

struct Norm {
    source_name: &'static str,
    version_minor: u16,
    default_agent: String,
    calls: ToolCalls,
    config: ConfigTracker,
    /// Embedded subagents: `trajectory_id` → agent name.
    embedded: HashMap<String, String>,
}

/// Step text from `message` (standard ATIF) or `content` (ATIF-v1.4 dialect
/// written by CodeBrain), paired with the source pointer that held it.
fn step_message(v: &Value) -> (JsonPointer, String) {
    if !v["message"].is_null() {
        (at("/message"), text_of(&v["message"]))
    } else if !v["content"].is_null() {
        (at("/content"), text_of(&v["content"]))
    } else {
        (at("/message"), String::new())
    }
}

/// Whether a step's `observation` carries a single object (`{"content": ..., "is_error": ...}`)
/// rather than the standard ATIF `observation.results[]` array.
fn has_single_observation(v: &Value) -> bool {
    v["observation"].is_object()
        && v["observation"]["results"].is_null()
        && v["observation"].get("content").is_some()
}

impl Norm {
    fn for_env(source_name: &'static str, version_minor: u16) -> Self {
        Self {
            source_name,
            version_minor,
            default_agent: format!("{source_name}-agent"),
            calls: ToolCalls::in_env(source_name),
            config: ConfigTracker::default(),
            embedded: HashMap::new(),
        }
    }
}

impl Default for Norm {
    fn default() -> Self {
        Self::for_env(NAME, 6)
    }
}

/// An ATIF normalizer scoped to `source_name`'s environment (`env/<source_name>`),
/// for benchmark formats whose native trajectories are ATIF documents.
pub(crate) fn normalizer_for_env(source_name: &'static str) -> Box<dyn Normalizer> {
    Box::new(Norm::for_env(source_name, 1))
}

/// The key a subagent reference resolves on.
/// The rule of a `ProducedBy` link read from a call's place in an agent
/// step.
const SAME_STEP_RULE: MatchRule = MatchRule::new_static("same-step");

/// The `ProducedBy` link of a call in a step whose model call has the draft
/// key `produced`; a delegation a user or system step's result names has no
/// model call on record.
fn step_call(produced: Option<&str>) -> DraftLink {
    produced.map_or_else(
        || DraftLink::declared_missing(LinkRel::ProducedBy),
        |key| DraftLink::matched(LinkRel::ProducedBy, SAME_STEP_RULE, [key]),
    )
}

fn ref_key(reference: &Value) -> Option<&str> {
    reference["trajectory_id"]
        .as_str()
        .or_else(|| reference["trajectory_path"].as_str())
}

fn refs(result: &Value) -> &[Value] {
    result["subagent_trajectory_ref"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn child_id(parent: &str, trajectory_id: &str) -> String {
    crate::embedded_name(parent, trajectory_id)
}

impl Norm {
    /// The recorded trajectory a reference names, when it is embedded.
    fn child(&self, unit: &UnitContext<'_>, reference: &Value) -> Option<TrajectoryId> {
        let id = reference["trajectory_id"].as_str()?;
        self.embedded.contains_key(id).then(|| {
            TrajectoryId::for_import(
                unit.organization,
                unit.source,
                &child_id(unit.source_trajectory, id),
            )
        })
    }

    fn child_agent(&self, reference: &Value) -> Option<&str> {
        self.embedded
            .get(reference["trajectory_id"].as_str()?)
            .map(String::as_str)
    }

    /// The step's observation results. `delegations` holds the calls that
    /// already stand for their result's first subagent reference.
    fn results(
        &mut self,
        unit: &UnitContext<'_>,
        out: &mut Vec<EventDraft>,
        actor: &Actor,
        delegations: &HashSet<&str>,
        produced: Option<&str>,
    ) {
        if has_single_observation(unit.payload) {
            let obs = &unit.payload["observation"];
            let output = Value::String(text_of(&obs["content"]));
            let outcome = match obs["is_error"].as_bool() {
                Some(true) => Outcome::Failed {
                    kind: FailureKind::ToolError,
                    message: None,
                },
                Some(false) => Outcome::Succeeded,
                None => not_reported(),
            };
            let draft = self.calls.result(
                unit,
                at("/observation"),
                tool_runtime(),
                Answers::Search {
                    key: None,
                    echo: None,
                },
                output,
                outcome,
            );
            out.push(draft);
            return;
        }
        let results = unit.payload["observation"]["results"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate();
        for (r, result) in results {
            let fragment = at("/observation/results").push(r);
            let key = result["source_call_id"].as_str().filter(|k| !k.is_empty());
            let absorbed = usize::from(key.is_some_and(|key| delegations.contains(key)));
            let mut delegates = Vec::new();
            for (j, reference) in refs(result).iter().enumerate().skip(absorbed) {
                let ref_fragment = fragment.push("subagent_trajectory_ref").push(j);
                let mut draft = self.calls.invoke(
                    unit,
                    unit.trajectory,
                    ref_fragment.clone(),
                    actor.clone(),
                    self.calls.tool(SUBAGENT_TOOL),
                    Structured::Inline(reference.clone()),
                    &RequestScope::default(),
                    ref_key(reference),
                    None,
                    false,
                    Value::Null,
                );
                draft.declared_links.push(step_call(produced));
                let delegate_key = draft.key.clone();
                delegates.push(delegate_key.clone());
                out.push(draft);
                let mut start = unit.draft(
                    ref_fragment,
                    tool_runtime(),
                    lifecycle(Lifecycle::SubagentStarted {
                        child: Observed::from_option(
                            self.child(unit, reference),
                            UnavailableReason::NotExposed,
                        ),
                        child_agent: self.child_agent(reference).unwrap_or("subagent").to_owned(),
                    }),
                );
                start
                    .declared_links
                    .push(DraftLink::declared(LinkRel::CausedBy, delegate_key));
                out.push(start);
            }
            let output = Value::String(text_of(&result["content"]));
            // A null `source_call_id` is a result of no tool call: it is
            // never paired by position.
            let answers = match (key, delegates.first()) {
                (Some(key), _) => Answers::Search {
                    key: Some(key),
                    echo: None,
                },
                (None, Some(first)) => Answers::Call(first),
                (None, None) => Answers::None,
            };
            let mut draft = self.calls.result(
                unit,
                fragment,
                tool_runtime(),
                answers,
                output,
                not_reported(),
            );
            let answered = usize::from(key.is_none());
            for d in delegates.iter().skip(answered) {
                self.calls.close_call(d);
                draft
                    .declared_links
                    .push(DraftLink::declared(LinkRel::ResultOf, d.clone()));
            }
            out.push(draft);
        }
    }

    fn agent(&mut self, unit: &UnitContext<'_>, out: &mut Vec<EventDraft>) {
        let v = unit.payload;
        let (_, message) = step_message(v);
        let me = Actor::agent(v["model_name"].as_str().unwrap_or(&self.default_agent));
        if let Some(r) = v["reasoning_content"]
            .as_str()
            .filter(|r| !r.trim().is_empty())
        {
            out.push(unit.draft(at("/reasoning_content"), me.clone(), reasoning(r)));
        }
        let stop = v["extra"]["stop_reason"].as_str();
        let response = |response: Option<String>| {
            let mut call = model_call();
            call.model = v["model_name"].as_str().unwrap_or_default().to_owned();
            let usage = openai_usage(&v["metrics"]).map(|mut u| {
                u.cache_write_input = v["metrics"]["extra"]["cache_creation_input_tokens"]
                    .as_u64()
                    .or_else(|| v["metrics"]["extra"]["cache_write_input"].as_u64())
                    .or_else(|| v["metrics"]["cache_write_tokens"].as_u64())
                    .or_else(|| v["metrics"]["cache_creation_input_tokens"].as_u64());
                u.reasoning_output = v["metrics"]["extra"]["reasoning_tokens"]
                    .as_u64()
                    .or_else(|| v["metrics"]["extra"]["reasoning_output"].as_u64())
                    .or_else(|| v["metrics"]["reasoning_tokens"].as_u64());
                u
            });
            call.usage = Observed::from_option(usage, UnavailableReason::NotExposed);
            call.finish_reasons = stop.map(|r| vec![r.to_owned()]).unwrap_or_default();
            call.outcome = stop_outcome(stop);
            call.response = response.map(Content::text);
            model_body(call)
        };
        // An agent step records a model response where it names the model
        // or carries a message, metrics or a stop reason; that response
        // holds the step's message whether or not the step calls tools. A
        // step with none of them records no response, and its calls are
        // produced by nothing on record.
        let said = Some(message).filter(|m| !m.trim().is_empty());
        let named = v["model_name"].as_str().is_some_and(|m| !m.is_empty());
        let produced = (named || said.is_some() || v["metrics"].is_object() || stop.is_some())
            .then(|| unit.draft(JsonPointer::root(), me.clone(), response(said)));
        let produced_key = produced.as_ref().map(|draft| draft.key.clone());
        out.extend(produced);
        // The first subagent reference of each result that answers a call.
        let spawned: HashMap<&str, &Value> = v["observation"]["results"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|result| {
                Some((
                    result["source_call_id"]
                        .as_str()
                        .filter(|k| !k.is_empty())?,
                    refs(result).first()?,
                ))
            })
            .collect();
        let mut delegations = HashSet::new();
        let cwd = v["extra"]["cwd"].as_str();
        let scope = RequestScope {
            cwd: cwd.filter(|c| !c.is_empty()).map(RemotePath::from),
            extra: None,
        };
        for (i, call) in v["tool_calls"].as_array().into_iter().flatten().enumerate() {
            let key = call["tool_call_id"].as_str().filter(|k| !k.is_empty());
            let name = call["function_name"]
                .as_str()
                .or_else(|| call["tool_name"].as_str())
                .unwrap_or_default();
            let args = call
                .get("arguments")
                .or_else(|| call.get("parameters"))
                .cloned()
                .unwrap_or(Value::Null);
            let tool = self.calls.tool(name);
            let fragment = at("/tool_calls").push(i);
            let mut invoke = self.calls.invoke(
                unit,
                unit.trajectory,
                fragment.clone(),
                me.clone(),
                tool,
                Structured::Inline(args),
                &scope,
                key,
                None,
                false,
                Value::Null,
            );
            invoke
                .declared_links
                .push(step_call(produced_key.as_deref()));
            let invoke_key = invoke.key.clone();
            out.push(invoke);
            if let Some(key) = key
                && let Some(reference) = spawned.get(key)
            {
                let child = Observed::from_option(
                    self.child(unit, reference),
                    UnavailableReason::NotExposed,
                );
                let child_agent = self
                    .child_agent(reference)
                    .or_else(|| call["arguments"]["subagent_type"].as_str())
                    .unwrap_or("subagent")
                    .to_owned();
                let mut start = unit.draft(
                    fragment,
                    tool_runtime(),
                    lifecycle(Lifecycle::SubagentStarted { child, child_agent }),
                );
                start
                    .declared_links
                    .push(DraftLink::declared(LinkRel::CausedBy, invoke_key));
                out.push(start);
                delegations.insert(key);
            }
        }
        self.results(unit, out, &me, &delegations, produced_key.as_deref());
    }
}

impl Normalizer for Norm {
    fn calls(&mut self) -> Option<&mut sondera_trajectory_normalize::pairing::ToolCalls> {
        Some(&mut self.calls)
    }

    fn version(&self) -> NormalizerVersion {
        version(self.source_name, self.version_minor)
    }

    fn config(&mut self) -> Option<&mut ConfigTracker> {
        Some(&mut self.config)
    }

    /// A trajectory holds timed steps with their results and metrics and
    /// may embed its subagents, but has no end record. Its `extra` fields
    /// are exporter-defined, so configuration beyond the card is not
    /// declared.
    fn capture_capability(&self) -> Option<CaptureCapability> {
        Some(CaptureCapability {
            tool_results: CaptureSupport::Supported,
            // The schema is a step list with no terminal step or status.
            lifecycle_end: CaptureSupport::Unsupported,
            source_timestamps: CaptureSupport::Supported,
            model_calls: CaptureSupport::Supported,
            subagent_transcripts: CaptureSupport::Supported,
            config: config_support(SHOWN, CaptureSupport::Unknown),
        })
    }

    fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
        let v = unit.payload;
        if unit.native_kind == HEADER {
            for child in v["subagent_trajectories"].as_array().into_iter().flatten() {
                if let Some(id) = child["trajectory_id"].as_str() {
                    let agent = child["agent"]["name"].as_str().unwrap_or("subagent");
                    self.embedded.insert(id.to_owned(), agent.to_owned());
                }
            }
            let task = v["session_id"].as_str().map(str::to_owned);
            let mut out = vec![unit.draft(JsonPointer::root(), tool_runtime(), started(task))];
            let agent = &v["agent"];
            let run_metadata = v
                .pointer("/extra/run_metadata")
                .filter(|meta| !meta.is_null());
            if agent.is_object() || run_metadata.is_some() {
                let (fragment, card) = if agent.is_object() {
                    let mut card = json!({
                        "name": agent["name"],
                        "version": agent["version"],
                        "model_name": agent["model_name"],
                    });
                    if let Some(meta) = run_metadata
                        && let Some(obj) = card.as_object_mut()
                    {
                        obj.insert("run_metadata".to_owned(), meta.clone());
                    }
                    (at("/agent"), card)
                } else {
                    (
                        at("/extra/run_metadata"),
                        json!({"run_metadata": run_metadata}),
                    )
                };
                out.extend(super::card(unit, &mut self.config, fragment, Some(&card)));
            }
            return Folded::of(unit, out, String::new);
        }
        if v["is_copied_context"] == true {
            return Folded::unmapped(unit, "step copied from the parent trajectory's context");
        }
        let (msg_ptr, message) = step_message(v);
        let none = HashSet::new();
        let mut out = Vec::new();
        match v["source"].as_str() {
            Some("user") => {
                out.push(unit.draft(
                    msg_ptr,
                    user(),
                    context(ContextChannel::UserPrompt, Some(Role::User), message),
                ));
                self.results(unit, &mut out, &tool_runtime(), &none, None);
            }
            Some("system") => {
                if has_single_observation(v) {
                    self.results(unit, &mut out, &tool_runtime(), &none, None);
                } else {
                    out.push(unit.draft(
                        msg_ptr,
                        system_policy(),
                        context(ContextChannel::System, Some(Role::System), message),
                    ));
                    let management = &v["extra"]["context_management"];
                    if management["boundary"] == "replace" {
                        let summary: Vec<String> = v["observation"]["results"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(|result| text_of(&result["content"]))
                            .filter(|text| !text.trim().is_empty())
                            .collect();
                        let compaction = Compaction {
                            trigger: management["type"].as_str().unwrap_or("unknown").to_owned(),
                            tokens_before: Observed::Unavailable(UnavailableReason::NotExposed),
                            tokens_after: Observed::Unavailable(UnavailableReason::NotExposed),
                            summary: (!summary.is_empty())
                                .then(|| Content::text(summary.join("\n"))),
                            pre_compaction_context: None,
                            agent_id: None,
                            agent_type: None,
                        };
                        out.push(unit.draft(
                            at("/observation"),
                            tool_runtime(),
                            Body::State(State::Compaction(compaction)),
                        ));
                        // Preserve any subagent trajectory references attached to
                        // compaction observation results (e.g., summarization subagent).
                        let has_subagent_refs = v["observation"]["results"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .any(|r| !refs(r).is_empty());
                        if has_subagent_refs {
                            self.results(unit, &mut out, &tool_runtime(), &none, None);
                        }
                    } else {
                        self.results(unit, &mut out, &tool_runtime(), &none, None);
                    }
                }
            }
            Some("agent") => self.agent(unit, &mut out),
            other => return Folded::unmapped(unit, format!("source {other:?} has no mapping")),
        }
        Folded::of(unit, out, || "empty step".to_owned())
    }
}

/// How deep embedded subagent trajectories may nest. Raw JSON is not depth
/// checked when it is skipped over, so the split bounds its own recursion.
const MAX_SUBAGENT_DEPTH: usize = 32;

/// One trajectory document and, after it, every trajectory embedded in it.
pub(crate) fn split_document_as(
    source_name: &str,
    file: &str,
    trajectory_id: String,
    text: &str,
    out: &mut Vec<RawTrajectory>,
) -> Result<(), SourceError> {
    split_document_at(source_name, file, trajectory_id, text, out, 0)
}

fn split_document_at(
    source_name: &str,
    file: &str,
    trajectory_id: String,
    text: &str,
    out: &mut Vec<RawTrajectory>,
    depth: usize,
) -> Result<(), SourceError> {
    if depth > MAX_SUBAGENT_DEPTH {
        return Err(SourceError::shape(
            file,
            format!("{trajectory_id}: subagent trajectories nest deeper than {MAX_SUBAGENT_DEPTH}"),
        ));
    }
    let fields: BTreeMap<String, Box<RawValue>> =
        serde_json::from_str(text).map_err(|e| SourceError::json(file, e))?;
    let steps: Vec<&RawValue> = match fields.get("steps") {
        Some(raw) => serde_json::from_str(raw.get()).map_err(|e| SourceError::json(file, e))?,
        None => Vec::new(),
    };
    let subagents: Vec<&RawValue> = match fields.get("subagent_trajectories") {
        Some(raw) if raw.get() != "null" => {
            serde_json::from_str(raw.get()).map_err(|e| SourceError::json(file, e))?
        }
        _ => Vec::new(),
    };
    let mut header = header_from_raw_map(file, &fields, &["steps", "subagent_trajectories"])?;
    let mut child_headers = Vec::with_capacity(subagents.len());
    let mut children = Vec::with_capacity(subagents.len());
    for (index, child_raw) in subagents.iter().enumerate() {
        let child_fields: BTreeMap<String, Box<RawValue>> =
            serde_json::from_str(child_raw.get()).map_err(|e| SourceError::json(file, e))?;
        let child_header =
            header_from_raw_map(file, &child_fields, &["steps", "subagent_trajectories"])?;
        // The format requires `trajectory_id` on an embedded subagent;
        // one without it cannot be referenced and is keyed by position.
        let id = child_header["trajectory_id"]
            .as_str()
            .map_or_else(|| format!("subagent_trajectories[{index}]"), str::to_owned);
        children.push(child_id(&trajectory_id, &id));
        child_headers.push(child_header);
    }
    if !child_headers.is_empty()
        && let Some(object) = header.as_object_mut()
    {
        object.insert(
            "subagent_trajectories".to_owned(),
            Value::Array(child_headers),
        );
    }
    let version = match header["schema_version"].as_str() {
        Some(version) if version.starts_with(SCHEMA_PREFIX) => version.to_owned(),
        other => {
            return Err(SourceError::shape(
                file,
                format!("{trajectory_id}: schema_version {other:?} is not {SCHEMA_PREFIX}x"),
            ));
        }
    };
    let mut head = header_unit(HEADER, &header);
    head.runtime_version = Some(version.clone());
    let mut units = vec![head];
    for step in steps {
        let value = Peek::of(step.get());
        let mut raw = unit(
            format!("steps[]/{}", value.source.as_str().unwrap_or("?")),
            step.get().as_bytes(),
        );
        raw.received_at = parse_ts(value.timestamp.as_ref());
        raw.runtime_version = Some(version.clone());
        units.push(raw);
    }
    let mut labels = Vec::new();
    if let Some(reward) = header
        .pointer("/extra/reward")
        .or_else(|| header.get("reward"))
        .filter(|v| !v.is_null())
    {
        labels.push(super::ExternalLabel::trajectory(
            "reward",
            reward.clone(),
            "default",
            "verifier reward",
        ));
    }
    let agent_id = header["agent"]["name"]
        .as_str()
        .filter(|name| !name.is_empty())
        .map_or_else(|| format!("{source_name}-agent"), str::to_owned);
    out.push(RawTrajectory {
        trajectory_id,
        agent_id,
        units,
        labels,
    });
    for (child, id) in subagents.into_iter().zip(children) {
        split_document_at(source_name, file, id, child.get(), out, depth + 1)?;
    }
    Ok(())
}

/// Attach side-input `run_metadata` to `trajectory`'s `trajectory_header` unit
/// under `extra.run_metadata`, re-encoding the header bytes so re-normalization
/// reproduces the enriched [`ConfigComponent::Card`] from stored raw events alone.
pub(crate) fn with_run_metadata(trajectory: &mut RawTrajectory, run_metadata: Value) {
    let Some(head) = trajectory
        .units
        .iter_mut()
        .find(|u| u.native_kind == HEADER)
    else {
        return;
    };
    let Ok(mut header) = serde_json::from_slice::<Value>(&head.payload) else {
        return;
    };
    if let Some(obj) = header.as_object_mut() {
        let extra = obj
            .entry("extra")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if !extra.is_object() {
            *extra = Value::Object(serde_json::Map::new());
        }
        if let Some(extra_map) = extra.as_object_mut() {
            extra_map.insert("run_metadata".to_owned(), run_metadata);
        }
        head.payload = serde_json::to_vec(&header).expect("JSON values serialize");
    }
}

impl Format for Atif {
    fn name(&self) -> &'static str {
        NAME
    }
}

impl RawArguments for Atif {
    /// A tool call's `arguments` (or CodeBrain's `parameters`).
    fn tool_arguments<'a>(&self, call: &'a Value) -> Option<Cow<'a, Value>> {
        call.get("arguments")
            .or_else(|| call.get("parameters"))
            .map(Cow::Borrowed)
    }
}

impl super::SourceLabels for Atif {
    fn label_profile(&self) -> super::labels::SourceProfile {
        super::labels::SourceProfile::new(
            "none: structural fixture",
            super::labels::ProducerClass::Ours,
            None,
            super::labels::Location::Unlocated,
        )
    }

    fn derive_labels(
        &self,
        _derived: &[super::labels::DerivedView<'_>],
    ) -> super::labels::LabelDerivation {
        super::labels::LabelDerivation::Unlabelled
    }
}

impl Import for Atif {
    fn normalizer(&self) -> Box<dyn Normalizer> {
        Box::new(Norm::default())
    }

    fn config_shown(&self) -> &'static [ConfigComponent] {
        SHOWN
    }

    fn label_producer(&self) -> &'static str {
        NAME
    }

    /// ATIF trajectories come from no benchmark with a holdout: all `dev`.
    fn dataset_split(
        &self,
        _trajectory: &RawTrajectory,
    ) -> Option<sondera_trajectory_record::DatasetSplit> {
        super::all_dev()
    }

    fn split(&self, file: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        let text =
            std::str::from_utf8(bytes).map_err(|e| SourceError::shape(file, e.to_string()))?;
        let mut out = Vec::new();
        split_document_as(NAME, file, format!("{NAME}:{file}"), text, &mut out)?;
        Ok(out)
    }
}

impl Export for Atif {
    type Document = model::Trajectory;

    fn export(
        &self,
        trajectory: &TrajectoryView<'_>,
        _options: &ExportOptions,
    ) -> Result<Exported<model::Trajectory>, ExportError> {
        write::export(trajectory)
    }
}

/// ATIF v1.8 as Harbor's pydantic models define it
/// (`src/harbor/models/trajectories/`, revision `96c86af`). Every Harbor
/// model forbids unknown fields. Message and result content is text only:
/// this model has no content parts.
pub mod model {
    use serde::{Deserialize, Serialize};
    use serde_json::{Map, Value};

    /// The schema version every export declares.
    pub const SCHEMA_VERSION: &str = "ATIF-v1.8";

    /// `document` as Harbor writes a trajectory file: two-space indent,
    /// keys in field order, and a trailing newline.
    ///
    /// # Panics
    /// Never: every field serializes.
    #[must_use]
    pub fn to_json_bytes(document: &Trajectory) -> Vec<u8> {
        let mut bytes =
            serde_json::to_vec_pretty(document).expect("an ATIF document always serializes");
        bytes.push(b'\n');
        bytes
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Trajectory {
        pub schema_version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub trajectory_id: Option<String>,
        pub agent: Agent,
        pub steps: Vec<Step>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub notes: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub final_metrics: Option<FinalMetrics>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub continued_trajectory_ref: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub extra: Option<Map<String, Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subagent_trajectories: Option<Vec<Trajectory>>,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Agent {
        pub name: String,
        pub version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub model_name: Option<String>,
        /// OpenAI function schemas.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tool_definitions: Option<Vec<Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub extra: Option<Map<String, Value>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum StepSource {
        System,
        User,
        Agent,
    }

    /// One step. `model_name`, `reasoning_effort`, `reasoning_content`,
    /// `tool_calls` and `metrics` are for agent steps only.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Step {
        /// From 1, with no gaps.
        pub step_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub timestamp: Option<String>,
        pub source: StepSource,
        /// Required; `""` when the step has none.
        pub message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub model_name: Option<String>,
        /// A string or a number.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reasoning_effort: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reasoning_content: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tool_calls: Option<Vec<ToolCall>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub observation: Option<Observation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub metrics: Option<Metrics>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub is_copied_context: Option<bool>,
        /// Model calls folded into the step; 0 is deterministic dispatch.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub llm_call_count: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub extra: Option<Map<String, Value>>,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ToolCall {
        pub tool_call_id: String,
        pub function_name: String,
        pub arguments: Map<String, Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub extra: Option<Map<String, Value>>,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Observation {
        pub results: Vec<ObservationResult>,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ObservationResult {
        /// A `tool_call_id` of the same step.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source_call_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub content: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subagent_trajectory_ref: Option<Vec<SubagentTrajectoryRef>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub extra: Option<Map<String, Value>>,
    }

    /// One of `trajectory_id` (embedded) or `trajectory_path` is required.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct SubagentTrajectoryRef {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub trajectory_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub trajectory_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub extra: Option<Map<String, Value>>,
    }

    /// `prompt_tokens` includes `cached_tokens`.
    #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Metrics {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub prompt_tokens: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub completion_tokens: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cached_tokens: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cost_usd: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub prompt_token_ids: Option<Vec<u64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub completion_token_ids: Option<Vec<u64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub logprobs: Option<Vec<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub extra: Option<Map<String, Value>>,
    }

    #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct FinalMetrics {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total_prompt_tokens: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total_completion_tokens: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total_cached_tokens: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total_cost_usd: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total_steps: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub extra: Option<Map<String, Value>>,
    }

    impl From<sondera_trajectory_record::TokenUsage> for Metrics {
        /// Cache writes and reasoning output have no field of their own and
        /// go in `extra`.
        fn from(usage: sondera_trajectory_record::TokenUsage) -> Self {
            let mut extra = Map::new();
            if let Some(tokens) = usage.cache_write_input {
                extra.insert("cache_creation_input_tokens".to_owned(), tokens.into());
            }
            if let Some(tokens) = usage.reasoning_output {
                extra.insert("reasoning_tokens".to_owned(), tokens.into());
            }
            Self {
                prompt_tokens: Some(usage.input),
                completion_tokens: Some(usage.output),
                cached_tokens: usage.cache_read_input,
                extra: (!extra.is_empty()).then_some(extra),
                ..Self::default()
            }
        }
    }
}

/// Writing a stored trajectory as ATIF.
///
/// - A user or system context entry starts a step of its own. A new agent
///   step starts at the first agent event after a user step, a system step
///   or a tool result, so parallel calls with no result between them share
///   a step.
/// - A result whose `ResultOf` link names a call goes on that call's step,
///   even when it arrived after a later step began; one whose link is
///   missing or ambiguous goes on the step where it arrived.
/// - A delegation to an embedded child is referenced from the delegating
///   result; a delegation this importer read from a subagent reference is
///   written back as that reference.
/// - Labels go in `extra.labels`, keyed by label set, then name.
mod write {
    use super::model::{
        Agent, FinalMetrics, Metrics, Observation as AtifObservation, ObservationResult,
        SCHEMA_VERSION, Step, StepSource, SubagentTrajectoryRef, ToolCall, Trajectory,
    };
    use super::{NAME, SUBAGENT_TOOL};
    use crate::{Disposition, ExportError, Exported, Loss, TrajectoryView, embedded_id};
    use serde_json::{Map, Value};
    use sondera_trajectory_normalize::ContentResolver;
    use sondera_trajectory_record::{
        Action, Body, ConfigComponent, Content, ContextChannel, Derived, DerivedResult, Event,
        InputRef, Invoke, JudgmentTarget, Lifecycle, LinkRel, Observation, RecordRef, ResultDetail,
        State, Structured, TokenUsage, ToolRef,
    };
    use sondera_trajectory_transcript::{EventId, RawEventId, TrajectoryId};
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

    pub(super) fn export(view: &TrajectoryView<'_>) -> Result<Exported<Trajectory>, ExportError> {
        let mut report = Report::default();
        let raw = ContentResolver::from_view(view);
        let document =
            trajectory(view, None, &raw, &mut report).map_err(|_| ExportError::Empty {
                trajectory: view.name.clone(),
            })?;
        Ok(Exported::new(document, report.disposition, report.losses))
    }

    #[derive(Default)]
    struct Report {
        disposition: BTreeMap<RecordRef, Disposition>,
        losses: Vec<Loss>,
    }

    impl Report {
        fn written(&mut self, event: &Event) {
            self.disposition.insert(
                RecordRef::Normalized(event.event_id()),
                Disposition::Written,
            );
        }

        fn dropped(&mut self, event: &Event) {
            self.disposition.insert(
                RecordRef::Normalized(event.event_id()),
                Disposition::Dropped {
                    kind: event.body().kind(),
                },
            );
        }

        fn dropped_derived(&mut self, result: &DerivedResult) {
            self.disposition.insert(
                RecordRef::Derived(result.event_id()),
                Disposition::Dropped {
                    kind: result.body().kind(),
                },
            );
        }
    }

    struct Draft {
        step: Step,
        /// The raw event the step's first event was read from.
        raw: RawEventId,
        /// The raw event of the step's first model call.
        model_raw: Option<RawEventId>,
        usage: Option<TokenUsage>,
        unobserved: bool,
    }

    /// The ATIF document of `view`, or, when it has no step, the documents
    /// of its children, to be embedded one level up. `embedded` is its
    /// `trajectory_id` inside its parent.
    fn trajectory(
        view: &TrajectoryView<'_>,
        embedded: Option<String>,
        raw: &ContentResolver<'_>,
        report: &mut Report,
    ) -> Result<Trajectory, Vec<Trajectory>> {
        // Children first: only one that has steps can be referenced.
        let mut documents = Vec::new();
        let mut children = HashMap::new();
        let mut dropped_children = HashSet::new();
        for child in &view.children {
            let id = embedded_id(&view.name, &child.name).to_owned();
            match trajectory(child, Some(id.clone()), raw, report) {
                Ok(document) => {
                    documents.push(document);
                    children.insert(child.trajectory, id);
                }
                Err(grandchildren) => {
                    // Nothing of the child itself is in the document.
                    for event in &child.events {
                        report.dropped(event);
                    }
                    for result in &child.derived {
                        report.dropped_derived(result);
                    }
                    documents.extend(grandchildren);
                    dropped_children.insert(id);
                }
            }
        }
        let mut writer = Writer {
            view,
            raw,
            report,
            steps: Vec::new(),
            after_result: false,
            calls: HashMap::new(),
            references: HashMap::new(),
            delegations: HashMap::new(),
            children,
            dropped_children,
            referenced: BTreeSet::new(),
            step_of: HashMap::new(),
            card: None,
            root_labels: Map::new(),
        };
        for event in &view.events {
            writer.event(event);
        }
        writer.labels();
        for child in &view.children {
            let child = child.trajectory;
            if writer.children.contains_key(&child) && !writer.referenced.contains(&child) {
                writer
                    .report
                    .losses
                    .push(Loss::UnreferencedChild { trajectory: child });
            }
        }
        writer.finish(embedded, documents)
    }

    struct Writer<'w, 'v, 'a> {
        view: &'v TrajectoryView<'a>,
        raw: &'w ContentResolver<'a>,
        report: &'w mut Report,
        steps: Vec<Draft>,
        /// A result arrived since the last agent step began.
        after_result: bool,
        /// A call event → its `tool_call_id`.
        calls: HashMap<EventId, String>,
        /// A delegation → the subagent reference its result carries.
        references: HashMap<EventId, SubagentTrajectoryRef>,
        /// A call event → the embedded child it delegates to.
        delegations: HashMap<EventId, TrajectoryId>,
        /// Embedded children → their `trajectory_id`.
        children: HashMap<TrajectoryId, String>,
        /// The `trajectory_id`s of children with no steps, so not embedded.
        dropped_children: HashSet<String>,
        referenced: BTreeSet<TrajectoryId>,
        step_of: HashMap<EventId, usize>,
        card: Option<Map<String, Value>>,
        root_labels: Map<String, Value>,
    }

    impl Writer<'_, '_, '_> {
        fn event(&mut self, event: &Event) {
            match event.body() {
                Body::Action(Action::Invoke(invoke)) => self.invoke(event, invoke),
                Body::Action(Action::Say { content, .. }) => {
                    let text = self.text(event, content);
                    self.message(event, StepSource::Agent, &text);
                }
                Body::Observation(Observation::ToolResult(result)) => {
                    let content = self.result_text(event, &result.detail);
                    self.result(event, content);
                    self.report.losses.push(Loss::Annotations {
                        event: event.event_id(),
                    });
                }
                Body::Observation(Observation::ContextEntry {
                    channel, content, ..
                }) => {
                    let text = self.text(event, content);
                    match channel {
                        ContextChannel::UserPrompt | ContextChannel::AtReference => {
                            self.message(event, StepSource::User, &text);
                        }
                        ContextChannel::ModelOutput => {
                            self.message(event, StepSource::Agent, &text);
                        }
                        ContextChannel::ToolOutput => self.result(event, text),
                        ContextChannel::System => self.message(event, StepSource::System, &text),
                        other => {
                            let index = self.push(event, StepSource::System);
                            append(&mut self.steps[index].step.message, &text);
                            self.steps[index]
                                .step
                                .extra
                                .get_or_insert_with(Map::new)
                                .insert("channel".to_owned(), other.as_str().into());
                            self.wrote(event, index);
                        }
                    }
                }
                Body::Observation(Observation::ModelCall(call)) => {
                    let index = self.agent_step(event);
                    let draft = &mut self.steps[index];
                    draft.step.llm_call_count =
                        Some(draft.step.llm_call_count.unwrap_or(0).saturating_add(1));
                    if !call.model.is_empty() {
                        draft
                            .step
                            .model_name
                            .get_or_insert_with(|| call.model.clone());
                    }
                    draft.model_raw.get_or_insert(event.origin().raw.head);
                    match call.usage.known() {
                        Some(usage) => draft.usage = Some(add(draft.usage, *usage)),
                        None => draft.unobserved = true,
                    }
                    if let Some(response) = &call.response {
                        let text = self.text(event, response);
                        append(&mut self.steps[index].step.message, &text);
                    }
                    self.wrote(event, index);
                }
                Body::Observation(Observation::Reasoning { content }) => {
                    let text = self.text(event, content);
                    let index = self.agent_step(event);
                    let reasoning = self.steps[index]
                        .step
                        .reasoning_content
                        .get_or_insert_with(String::new);
                    append(reasoning, &text);
                    self.wrote(event, index);
                }
                Body::State(State::Compaction(compaction)) => self.compaction(event, compaction),
                Body::State(State::Lifecycle(Lifecycle::SubagentStarted {
                    child: sondera_trajectory_record::Observed::Known(child),
                    ..
                })) => {
                    if let Some(id) = self.children.get(child)
                        && let Some(call_id) = event.links().iter().find_map(|link| {
                            (*link.rel() == LinkRel::CausedBy)
                                .then(|| link.target().map(|t| t.event))
                                .flatten()
                        })
                    {
                        self.delegations.insert(call_id, *child);
                        self.references.insert(
                            call_id,
                            SubagentTrajectoryRef {
                                trajectory_id: Some(id.clone()),
                                session_id: None,
                                trajectory_path: None,
                                extra: None,
                            },
                        );
                    }
                    self.report.dropped(event);
                }
                Body::State(State::ConfigObserved {
                    component: ConfigComponent::Card,
                    ..
                }) if self.card.is_none() => {
                    match self
                        .raw
                        .at(event.origin().raw.head, &event.origin().fragment)
                        .and_then(Value::as_object)
                        .filter(|card| {
                            [
                                "name",
                                "pipeline_name",
                                "model_name",
                                "agent_model",
                                "model",
                            ]
                            .iter()
                            .any(|key| card.get(*key).is_some_and(Value::is_string))
                        }) {
                        Some(card) => {
                            self.card = Some(card.clone());
                            self.report.written(event);
                        }
                        None => self.report.dropped(event),
                    }
                }
                // The format has no place for control facts, lifecycle,
                // configuration, environment or unrecognized records. The
                // event kinds are non-exhaustive across crates, so this arm
                // also drops any kind added later; `Body::kind` names it.
                Body::Action(_) | Body::Observation(_) | Body::Control(_) | Body::State(_) => {
                    self.report.dropped(event)
                }
            }
        }

        fn read_by_atif(&self, event: &Event) -> bool {
            self.view.source_name.as_deref() == Some(NAME)
                || self
                    .view
                    .raw
                    .iter()
                    .any(|r| r.event_id() == event.origin().raw.head && r.runtime() == NAME)
        }

        /// The subagent references an ATIF result carries, as read, less
        /// their `extra`. Each naming an embedded child marks it referenced.
        fn atif_references(&mut self, event: &Event) -> Vec<SubagentTrajectoryRef> {
            let text = |reference: &Value, key: &str| reference[key].as_str().map(str::to_owned);
            let references: Vec<SubagentTrajectoryRef> = self
                .raw
                .at(event.origin().raw.head, &event.origin().fragment)
                .and_then(|result| result["subagent_trajectory_ref"].as_array())
                .into_iter()
                .flatten()
                .map(|reference| SubagentTrajectoryRef {
                    trajectory_id: text(reference, "trajectory_id"),
                    session_id: text(reference, "session_id"),
                    trajectory_path: text(reference, "trajectory_path"),
                    extra: None,
                })
                .filter(|r| r.trajectory_id.is_some() || r.trajectory_path.is_some())
                .filter(|r| {
                    r.trajectory_id
                        .as_ref()
                        .is_none_or(|id| !self.dropped_children.contains(id))
                })
                .collect();
            for reference in &references {
                let named = self
                    .children
                    .iter()
                    .find(|(_, id)| reference.trajectory_id.as_ref() == Some(*id));
                if let Some((child, _)) = named {
                    self.referenced.insert(*child);
                }
            }
            references
        }

        fn wrote(&mut self, event: &Event, step: usize) {
            self.step_of.insert(event.event_id(), step);
            self.report.written(event);
        }

        fn text(&mut self, event: &Event, content: &Content) -> String {
            let (text, complete) = self.raw.text(content);
            if !complete {
                self.report.losses.push(Loss::TruncatedContent {
                    event: event.event_id(),
                });
            }
            text
        }

        fn value(&mut self, event: &Event, structured: &Structured) -> Value {
            let (value, complete) = self.raw.value(structured);
            if !complete {
                self.report.losses.push(Loss::TruncatedContent {
                    event: event.event_id(),
                });
            }
            value
        }

        /// A new step, timed by `event` when its source clock was observed.
        fn push(&mut self, event: &Event, source: StepSource) -> usize {
            self.after_result = false;
            self.steps.push(Draft {
                step: Step {
                    step_id: 0,
                    timestamp: event.occurred_at().known().map(|t| t.to_string()),
                    source,
                    message: String::new(),
                    model_name: None,
                    reasoning_effort: None,
                    reasoning_content: None,
                    tool_calls: None,
                    observation: None,
                    metrics: None,
                    is_copied_context: None,
                    llm_call_count: None,
                    extra: None,
                },
                raw: event.origin().raw.head,
                model_raw: None,
                usage: None,
                unobserved: false,
            });
            self.steps.len() - 1
        }

        /// The open agent step, or a new one. A step is closed by a
        /// result, and by a model call already folded in from another raw
        /// event: the next turn begins.
        fn agent_step(&mut self, event: &Event) -> usize {
            let open = !self.after_result
                && self.steps.last().is_some_and(|d| {
                    d.step.source == StepSource::Agent
                        && d.model_raw.is_none_or(|raw| raw == event.origin().raw.head)
                });
            if open {
                self.steps.len() - 1
            } else {
                self.push(event, StepSource::Agent)
            }
        }

        fn message(&mut self, event: &Event, source: StepSource, text: &str) {
            let index = match source {
                StepSource::Agent => self.agent_step(event),
                StepSource::User | StepSource::System => self.push(event, source),
            };
            append(&mut self.steps[index].step.message, text);
            self.wrote(event, index);
        }

        fn compaction(
            &mut self,
            event: &Event,
            compaction: &sondera_trajectory_record::Compaction,
        ) {
            // The system message read from the same record keeps its step.
            let index = match self.steps.last() {
                Some(d)
                    if d.step.source == StepSource::System
                        && d.raw == event.origin().raw.head
                        && d.step.extra.is_none() =>
                {
                    self.steps.len() - 1
                }
                _ => self.push(event, StepSource::System),
            };
            let summary = compaction.summary.as_ref().map(|s| self.text(event, s));
            let mut management = Map::new();
            management.insert("type".to_owned(), compaction.trigger.clone().into());
            management.insert("boundary".to_owned(), "replace".into());
            self.steps[index]
                .step
                .extra
                .get_or_insert_with(Map::new)
                .insert("context_management".to_owned(), Value::Object(management));
            if let Some(summary) = summary {
                self.observe(
                    index,
                    ObservationResult {
                        source_call_id: None,
                        content: Some(summary),
                        subagent_trajectory_ref: None,
                        extra: None,
                    },
                );
            }
            self.wrote(event, index);
        }

        fn observe(&mut self, index: usize, result: ObservationResult) {
            self.steps[index]
                .step
                .observation
                .get_or_insert_with(|| AtifObservation {
                    results: Vec::new(),
                })
                .results
                .push(result);
        }

        fn invoke(&mut self, event: &Event, invoke: &Invoke) {
            // A subagent reference this importer read has no call of its
            // own; the result that carries it writes it back.
            if self.read_by_atif(event) && invoke.tool == ToolRef::env(NAME, None, SUBAGENT_TOOL) {
                self.report.written(event);
                return;
            }
            self.report.losses.push(Loss::Annotations {
                event: event.event_id(),
            });
            let arguments = self.arguments(event, invoke);
            let id = invoke
                .call_id
                .clone()
                .unwrap_or_else(|| format!("call-{}", event.event_id()));
            let index = self.agent_step(event);
            let function_name = match &invoke.tool {
                sondera_trajectory_record::ToolRef::Builtin { name, .. }
                | sondera_trajectory_record::ToolRef::Env { name, .. } => name.clone(),
                sondera_trajectory_record::ToolRef::Mcp { server, tool } => {
                    format!("mcp__{server}__{tool}")
                }
                sondera_trajectory_record::ToolRef::Plugin { plugin, name } => {
                    format!("{plugin}:{name}")
                }
                _ => String::new(),
            };
            self.steps[index]
                .step
                .tool_calls
                .get_or_insert_with(Vec::new)
                .push(ToolCall {
                    tool_call_id: id.clone(),
                    function_name,
                    arguments,
                    extra: None,
                });
            self.calls.insert(event.event_id(), id);
            self.wrote(event, index);
        }

        /// The source's own argument object, or one rebuilt from the
        /// normalized invocation's arguments.
        fn arguments(&mut self, event: &Event, invoke: &Invoke) -> Map<String, Value> {
            let original = self
                .view
                .raw_arguments
                .and_then(|extractor| {
                    let call = self
                        .raw
                        .at(event.origin().raw.head, &event.origin().fragment)?;
                    extractor.tool_arguments(call)
                })
                .map(std::borrow::Cow::into_owned);
            if let Some(arguments) = original {
                return object(arguments);
            }
            self.report.losses.push(Loss::RebuiltArguments {
                event: event.event_id(),
            });
            object(self.value(event, &invoke.arguments))
        }

        fn result_text(&mut self, event: &Event, detail: &ResultDetail) -> String {
            match detail {
                ResultDetail::Tool { output } => match self.value(event, output) {
                    Value::String(text) => text,
                    Value::Null => String::new(),
                    other => other.to_string(),
                },
                ResultDetail::Text { output } => self.text(event, output),
                ResultDetail::Shell { stdout, stderr, .. } => {
                    let mut text = self.text(event, stdout);
                    let stderr = self.text(event, stderr);
                    append(&mut text, &stderr);
                    text
                }
                ResultDetail::Fetch { body, .. } => self.text(event, body),
                ResultDetail::File { content } => content
                    .as_ref()
                    .map(|c| self.text(event, c))
                    .unwrap_or_default(),
                _ => String::new(),
            }
        }

        fn result(&mut self, event: &Event, content: String) {
            let targets: Vec<EventId> = event
                .links()
                .iter()
                .filter(|l| *l.rel() == LinkRel::ResultOf)
                .filter_map(|l| l.target().map(|t| t.event))
                .collect();
            let call = targets
                .iter()
                .find_map(|t| Some((*self.step_of.get(t)?, self.calls.get(t)?.clone())));
            let references = if self.read_by_atif(event) {
                self.atif_references(event)
            } else {
                targets
                    .iter()
                    .filter_map(|t| self.references.get(t).cloned())
                    .collect()
            };
            self.referenced
                .extend(targets.iter().filter_map(|t| self.delegations.get(t)));
            let index = match &call {
                Some((index, _)) => {
                    if *index + 1 < self.steps.len() {
                        self.report.losses.push(Loss::ReorderedResult {
                            event: event.event_id(),
                        });
                    }
                    *index
                }
                None if self.steps.is_empty() => self.push(event, StepSource::System),
                None => self.steps.len() - 1,
            };
            let merged_compaction = call.is_none()
                && self.steps[index]
                    .step
                    .extra
                    .as_ref()
                    .and_then(|e| e.get("context_management"))
                    .is_some_and(|m| m["boundary"] == "replace")
                && self.steps[index]
                    .step
                    .observation
                    .as_mut()
                    .and_then(|obs| {
                        obs.results.iter_mut().find(|r| {
                            r.source_call_id.is_none()
                                && r.subagent_trajectory_ref.is_none()
                                && r.content.as_deref() == Some(content.as_str())
                        })
                    })
                    .is_some_and(|existing| {
                        if !references.is_empty() {
                            existing.subagent_trajectory_ref = Some(references.clone());
                        }
                        true
                    });
            if !merged_compaction {
                self.observe(
                    index,
                    ObservationResult {
                        source_call_id: call.map(|(_, id)| id),
                        content: Some(content),
                        subagent_trajectory_ref: (!references.is_empty()).then_some(references),
                        extra: None,
                    },
                );
            }
            self.after_result = true;
            self.wrote(event, index);
        }

        /// Dataset labels into `extra.labels`: a label on the whole
        /// trajectory at the root, a label on some of its events on the
        /// step that holds the first of them.
        fn labels(&mut self) {
            let all_raw: BTreeSet<RawEventId> = self
                .view
                .raw
                .iter()
                .map(sondera_trajectory_transcript::RawEvent::event_id)
                .collect();
            let mut step_of_raw: HashMap<RawEventId, usize> = HashMap::new();
            for event in &self.view.events {
                if let Some(&index) = self.step_of.get(&event.event_id()) {
                    step_of_raw.entry(event.origin().raw.head).or_insert(index);
                }
            }
            for result in &self.view.derived {
                let Derived::ExternalJudgment(judgment) = result.body() else {
                    self.report.dropped_derived(result);
                    continue;
                };
                let raw: BTreeSet<RawEventId> = result
                    .inputs()
                    .iter()
                    .filter_map(|input| match input {
                        InputRef::Raw { id, .. } => Some(*id),
                        _ => None,
                    })
                    .collect();
                let whole = judgment.target() == JudgmentTarget::Trajectory
                    || (result.inputs().tail.is_empty()
                        && matches!(result.inputs().head, InputRef::Trajectory { .. }))
                    || (raw.len() == result.inputs().iter().count() && raw == all_raw);
                let step = if whole {
                    None
                } else {
                    let step = result.inputs().iter().find_map(|input| match input {
                        InputRef::Normalized { id, .. } => self.step_of.get(id).copied(),
                        InputRef::Raw { id, .. } => step_of_raw.get(id).copied(),
                        _ => None,
                    });
                    // A label on events no step holds is not the run's.
                    if step.is_none() {
                        self.report.dropped_derived(result);
                        continue;
                    }
                    step
                };
                let set = judgment.label_set().unwrap_or("default");
                let labels = match step {
                    Some(index) => {
                        let extra = self.steps[index].step.extra.get_or_insert_with(Map::new);
                        object_at(extra, "labels")
                    }
                    None => &mut self.root_labels,
                };
                object_at(labels, set).insert(judgment.name().to_owned(), judgment.value().clone());
                self.report
                    .disposition
                    .insert(RecordRef::Derived(result.event_id()), Disposition::Written);
            }
        }

        fn finish(
            self,
            embedded: Option<String>,
            documents: Vec<Trajectory>,
        ) -> Result<Trajectory, Vec<Trajectory>> {
            if self.steps.is_empty() {
                return Err(documents);
            }
            let trajectory = self.view.trajectory;
            let unobserved = self.steps.iter().any(|d| d.unobserved);
            let model = self.steps.iter().find_map(|d| d.step.model_name.clone());
            let mut totals = Metrics::default();
            let mut steps = Vec::with_capacity(self.steps.len());
            for (index, mut draft) in self.steps.into_iter().enumerate() {
                draft.step.step_id = index as u64 + 1;
                if let (Some(usage), false) = (draft.usage, draft.unobserved) {
                    let metrics = Metrics::from(usage);
                    totals.prompt_tokens = sum(totals.prompt_tokens, metrics.prompt_tokens);
                    totals.completion_tokens =
                        sum(totals.completion_tokens, metrics.completion_tokens);
                    totals.cached_tokens = sum(totals.cached_tokens, metrics.cached_tokens);
                    draft.step.metrics = Some(metrics);
                }
                steps.push(draft.step);
            }
            if unobserved {
                self.report
                    .losses
                    .push(Loss::UnobservedUsage { trajectory });
                totals = Metrics::default();
            }
            let card = self.card.unwrap_or_default();
            let text = |key: &str| card.get(key).and_then(Value::as_str).map(str::to_owned);
            let version = text("version").or_else(|| self.view.dataset_version.clone());
            if version.is_none() {
                self.report.losses.push(Loss::NoAgentVersion { trajectory });
            }
            let agent = Agent {
                name: text("name")
                    .or_else(|| text("pipeline_name"))
                    .unwrap_or_else(|| {
                        self.view.source_name.clone().unwrap_or_else(|| {
                            self.view
                                .raw
                                .first()
                                .map_or_else(|| "unknown".to_owned(), |r| r.runtime().to_owned())
                        })
                    }),
                version: version.unwrap_or_else(|| "unknown".to_owned()),
                model_name: text("model_name")
                    .or_else(|| text("agent_model"))
                    .or_else(|| text("model"))
                    .or(model),
                tool_definitions: None,
                extra: None,
            };
            let total_steps = steps.len() as u64;
            let mut extra = Map::new();
            if !self.root_labels.is_empty() {
                extra.insert("labels".to_owned(), Value::Object(self.root_labels));
            }
            Ok(Trajectory {
                schema_version: SCHEMA_VERSION.to_owned(),
                session_id: embedded.is_none().then(|| self.view.name.clone()),
                trajectory_id: embedded,
                agent,
                steps,
                notes: None,
                final_metrics: Some(FinalMetrics {
                    total_prompt_tokens: totals.prompt_tokens,
                    total_completion_tokens: totals.completion_tokens,
                    total_cached_tokens: totals.cached_tokens,
                    total_steps: Some(total_steps),
                    ..FinalMetrics::default()
                }),
                continued_trajectory_ref: None,
                extra: (!extra.is_empty()).then_some(extra),
                subagent_trajectories: (!documents.is_empty()).then_some(documents),
            })
        }
    }

    /// The object at `key`, made one when absent or not an object.
    fn object_at<'m>(map: &'m mut Map<String, Value>, key: &str) -> &'m mut Map<String, Value> {
        let slot = map.entry(key).or_insert_with(|| Value::Object(Map::new()));
        if !slot.is_object() {
            *slot = Value::Object(Map::new());
        }
        match slot {
            Value::Object(object) => object,
            _ => unreachable!("the slot was just made an object"),
        }
    }

    fn append(into: &mut String, text: &str) {
        if text.is_empty() {
            return;
        }
        if !into.is_empty() {
            into.push('\n');
        }
        into.push_str(text);
    }

    fn sum(a: Option<u64>, b: Option<u64>) -> Option<u64> {
        match (a, b) {
            (None, None) => None,
            (a, b) => Some(a.unwrap_or(0).saturating_add(b.unwrap_or(0))),
        }
    }

    fn add(total: Option<TokenUsage>, usage: TokenUsage) -> TokenUsage {
        let Some(total) = total else {
            return usage;
        };
        TokenUsage {
            input: total.input.saturating_add(usage.input),
            output: total.output.saturating_add(usage.output),
            cache_read_input: sum(total.cache_read_input, usage.cache_read_input),
            cache_write_input: sum(total.cache_write_input, usage.cache_write_input),
            reasoning_output: sum(total.reasoning_output, usage.reasoning_output),
        }
    }

    /// An argument object; any other value wrapped as `{"value": …}`.
    fn object(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(object) => object,
            Value::Null => Map::new(),
            other => {
                let mut object = Map::new();
                object.insert("value".to_owned(), other);
                object
            }
        }
    }
}

/// ATIF owns no tool table: its invokes name a runtime's built-ins, or
/// tools no table lists.
impl crate::tools::ToolDerivation for Atif {}

#[cfg(test)]
mod tests {
    use super::*;
    use sondera_trajectory_normalize::{RecordContext, record};
    use sondera_trajectory_record::ComponentState;
    use sondera_trajectory_transcript::Timestamp;

    #[test]
    fn atif_splits_single_line_atif_jsonl_without_trajectory_id() {
        let doc = concat!(
            r#"{"schema_version":"ATIF-v1.7","session_id":"s-1","agent":{"name":"a","version":"1","model_name":"m"},"steps":[{"step_id":1,"source":"user","message":"hi"}]}"#,
            "\n"
        );
        let trajectories = Atif.split("run.atif.jsonl", doc.as_bytes()).unwrap();
        assert_eq!(trajectories.len(), 1);
        assert_eq!(trajectories[0].trajectory_id, "atif:run.atif.jsonl");
        assert_eq!(trajectories[0].units.len(), 2);
    }

    #[test]
    fn header_run_metadata_surfaces_in_agent_card() {
        let doc = r#"{"schema_version":"ATIF-v1.2","session_id":"s-2","agent":{"name":"a","version":"1","model_name":"m"},"steps":[]}"#;
        let mut trajectories = Atif.split("run.json", doc.as_bytes()).unwrap();
        with_run_metadata(
            &mut trajectories[0],
            json!({"from": "metadata.yaml", "agent_display_name": "Demo"}),
        );
        let ctx = RecordContext {
            organization: "org-test".to_owned(),
            clock: Timestamp::now(),
        };
        let recorded = record(&Atif, &trajectories[0], &ctx);
        let card = recorded
            .events
            .iter()
            .find_map(|e| match e.body() {
                Body::State(State::ConfigObserved {
                    component: ConfigComponent::Card,
                    state: ComponentState::Known { fingerprint, .. },
                    ..
                }) => Some(fingerprint),
                _ => None,
            })
            .expect("header emits a Known Card");
        assert!(!card.digest().as_bytes().is_empty());

        let baseline = Atif.split("run.json", doc.as_bytes()).unwrap();
        let baseline_recorded = record(&Atif, &baseline[0], &ctx);
        let baseline_card = baseline_recorded
            .events
            .iter()
            .find_map(|e| match e.body() {
                Body::State(State::ConfigObserved {
                    component: ConfigComponent::Card,
                    state: ComponentState::Known { fingerprint, .. },
                    ..
                }) => Some(fingerprint),
                _ => None,
            })
            .unwrap();
        assert_ne!(
            card.digest(),
            baseline_card.digest(),
            "run_metadata changes the observed Card fingerprint"
        );
    }
}
