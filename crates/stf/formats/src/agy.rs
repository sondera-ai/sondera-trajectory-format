//! Antigravity (`agy`) session transcripts: one JSONL file per session
//! (`transcript_full.jsonl` or compact `transcript.jsonl`), every line a raw
//! unit kept byte-exact except `PLANNER_RESPONSE` lines re-encoded with
//! [`COMPACT_ARGS_KEY`] when an individual call's `args` shape would otherwise
//! disagree with the file's compactness.
//!
//! - Every line is a step with `step_index`, `source`, `type`, `status`, and
//!   RFC 3339 `created_at`.
//! - `PLANNER_RESPONSE` is one model call holding the response text (when
//!   present), token usage (`input_tokens` plus `cache_read_tokens`, which
//!   Antigravity reports separately), optional `thinking` as reasoning, and
//!   each entry in `tool_calls` as a coarse built-in invocation under the
//!   `antigravity` runtime. Because the transcript sits on the agent's local
//!   filesystem, every `ProducedBy` link is `Matched{rule: "same-step"}`,
//!   never declared.
//! - Compact `transcript.jsonl` files serialize each field value of
//!   `tool_calls[].args` as a JSON string (or a `<truncated ...>` string).
//!   `split` decides compactness once per file (`transcript_full.jsonl` is
//!   never compact; `transcript.jsonl`, non-empty `truncated_fields`, or a
//!   file where every non-empty `args` map is compact-encoded with at least
//!   one quoted string or truncation marker is compact), suffixes compact
//!   `PLANNER_RESPONSE` units with [`COMPACT`], and records [`COMPACT_ARGS_KEY`]
//!   only on the rare calls whose standalone `args` shape would otherwise
//!   disagree with the file's compactness, so normalization, re-normalization,
//!   and `RawArguments` (ATIF export) always agree.
//! - `GENERIC` and legacy typed tool steps (`RUN_COMMAND`, `VIEW_FILE`, ...)
//!   carry no `tool_call_id`, so each tool result pairs through `ToolCalls`
//!   positional search (`Matched` when one call is open, `Ambiguous` when
//!   parallel calls share no key). A `RUNNING` step (e.g. a backgrounded
//!   command) has not settled and records `Outcome::Unknown{NotReported}`.
//! - `USER_INPUT` is a `user_prompt` only when `source == "USER_EXPLICIT"`;
//!   other sources stay `queued_input`. `SYSTEM_MESSAGE` (asynchronous
//!   subagent and background-task notifications) stays on `queued_input` with
//!   `claimed_role: System`; `EPHEMERAL_MESSAGE` (runtime-authored reminders)
//!   and `ERROR_MESSAGE` go on `system`.
//! - `CHECKPOINT` records `State::Compaction` plus a `compaction_summary`
//!   context entry when `content` is present.
//! - `CONVERSATION_HISTORY` is a metadata-only boundary marker (declared in
//!   [`BENIGN_UNREAD`]); any unrecognized step type stays unclassified.

use super::{
    Format, Import, RawArguments, RawTrajectory, SourceError, config_support, context,
    decode_arguments, lifecycle, model_body, model_call, non_empty_str, not_reported, parse_ts,
    reasoning, tool_runtime, unit, user, utf8,
};
use serde_json::{Map, Value};
use sondera_trajectory_normalize::draft::{at, version};
use sondera_trajectory_normalize::pairing::{Answers, Call, ToolCalls};
use sondera_trajectory_normalize::{Folded, Normalizer, UnitContext};
use sondera_trajectory_record::{
    Actor, Body, CaptureCapability, CaptureSupport, Compaction, ConfigComponent, Content,
    ContextChannel, DraftLink, EventDraft, FailureKind, Lifecycle, LinkRel, MatchRule,
    NormalizerVersion, Observed, Outcome, Role, State, TokenUsage, UnavailableReason,
};
use sondera_trajectory_transcript::JsonPointer;
use std::borrow::Cow;

/// Importer for Antigravity (`agy`) session transcripts (`transcript_full.jsonl`
/// and `transcript.jsonl`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Agy;

const NAME: &str = "agy";
const RUNTIME: &str = "antigravity";
const RUNTIME_ACTOR: &str = "antigravity-runtime";
const SAME_STEP_RULE: MatchRule = MatchRule::new_static("same-step");
const COMPACT: &str = "/compact";
const COMPACT_ARGS_KEY: &str = "_agy_compact";
const TRUNCATION_MARKER: &str = "<truncated ";

/// Native kinds left unread on purpose because they hold no tool, permission,
/// hook, server, instruction, or model-visible prompt text.
const BENIGN_UNREAD: &[&str] = &[
    // `step_index`, `source: "SYSTEM"`, `status`, `created_at` only: a
    // history-anchor marker with no content, tool calls, or configuration.
    "CONVERSATION_HISTORY",
];

/// Antigravity step types that record a tool execution result.
const TOOL_RESULT_TYPES: &[&str] = &[
    "GENERIC",
    "RUN_COMMAND",
    "VIEW_FILE",
    "LIST_DIRECTORY",
    "GREP_SEARCH",
    "CODE_ACTION",
    "READ_URL_CONTENT",
    "SEARCH_WEB",
    "MCP_TOOL",
    "FIND",
    "MOVE",
    "DELETE_DIRECTORY",
    "SHELL_EXEC",
    "EDIT_NOTEBOOK",
    "READ_NOTEBOOK",
    "EXECUTE_NOTEBOOK",
    "INVOKE_SUBAGENT",
    "ASK_QUESTION",
    "SEND_COMMAND_INPUT",
    "COMMAND_STATUS",
    "READ_TERMINAL",
    "GIT_COMMIT",
    "GENERATE_IMAGE",
    "LIST_RESOURCES",
    "READ_RESOURCE",
];

fn agent_actor() -> Actor {
    Actor::agent(RUNTIME)
}

fn runtime_actor() -> Actor {
    Actor::system(RUNTIME_ACTOR)
}

fn line_kind(line: &Value, compact: bool) -> String {
    let kind = line["type"].as_str().unwrap_or("?");
    if compact && kind == "PLANNER_RESPONSE" {
        format!("{kind}{COMPACT}")
    } else {
        kind.to_owned()
    }
}

/// Whether every value in non-empty `map` is a string that is either valid
/// JSON or contains [`TRUNCATION_MARKER`].
fn is_all_compact_arg_values(map: &Map<String, Value>) -> bool {
    !map.is_empty()
        && map.values().all(|value| {
            value.as_str().is_some_and(|text| {
                text.contains(TRUNCATION_MARKER) || serde_json::from_str::<Value>(text).is_ok()
            })
        })
}

/// Whether `map` has the standalone signature of compact `transcript.jsonl`
/// arguments: every value is a string (valid JSON or `<truncated ...>`) and at
/// least one value is a JSON-encoded string (`"..."`) or truncation marker.
fn has_compact_arg_signature(map: &Map<String, Value>) -> bool {
    if map.is_empty() {
        return false;
    }
    let mut saw_quoted_or_trunc = false;
    for value in map.values() {
        let Some(text) = value.as_str() else {
            return false;
        };
        if text.contains(TRUNCATION_MARKER) {
            saw_quoted_or_trunc = true;
            continue;
        }
        let Ok(parsed) = serde_json::from_str::<Value>(text) else {
            return false;
        };
        if parsed.is_string() {
            saw_quoted_or_trunc = true;
        }
    }
    saw_quoted_or_trunc
}

fn is_compact_transcript(file: &str, lines: &[(&str, Value)]) -> bool {
    let base = super::basename(file);
    if base == "transcript_full.jsonl" {
        return false;
    }
    if base == "transcript.jsonl" {
        return true;
    }
    if lines.iter().any(|(_, v)| {
        v["truncated_fields"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty())
    }) {
        return true;
    }
    let mut saw_non_empty = false;
    let mut saw_signature = false;
    for (_, v) in lines {
        for map in v["tool_calls"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|tc| tc["args"].as_object())
            .filter(|map| !map.is_empty())
        {
            saw_non_empty = true;
            if !is_all_compact_arg_values(map) {
                return false;
            }
            if has_compact_arg_signature(map) {
                saw_signature = true;
            }
        }
    }
    saw_non_empty && saw_signature
}

fn is_ambiguous_args(args: &Value, compact: bool) -> bool {
    args.as_object()
        .is_some_and(|map| !map.is_empty() && has_compact_arg_signature(map) != compact)
}

/// Re-encode a `PLANNER_RESPONSE` line only when at least one tool call's
/// standalone `args` shape disagrees with the file's `compact` classification
/// (e.g. a compact call with only numeric/boolean stringified args, or a full
/// call whose only string arg happens to be quoted JSON).
fn disambiguate_compact_calls(line: &str, mut value: Value, compact: bool) -> (Vec<u8>, Value) {
    if value["type"] != "PLANNER_RESPONSE" {
        return (line.as_bytes().to_vec(), value);
    }
    let needs_tag = value["tool_calls"].as_array().is_some_and(|calls| {
        calls
            .iter()
            .any(|tc| is_ambiguous_args(&tc["args"], compact))
    });
    if !needs_tag {
        return (line.as_bytes().to_vec(), value);
    }
    if let Some(calls) = value["tool_calls"].as_array_mut() {
        for tc in calls {
            if let Some(obj) = tc.as_object_mut()
                && obj
                    .get("args")
                    .is_some_and(|args| is_ambiguous_args(args, compact))
            {
                obj.insert(COMPACT_ARGS_KEY.to_owned(), Value::Bool(compact));
            }
        }
    }
    let bytes = serde_json::to_vec(&value).expect("JSON values serialize");
    (bytes, value)
}

fn decode_compact_map(map: &Map<String, Value>) -> Value {
    let mut decoded = Map::with_capacity(map.len());
    for (key, value) in map {
        let parsed = value
            .as_str()
            .filter(|text| !text.contains(TRUNCATION_MARKER))
            .and_then(|text| serde_json::from_str::<Value>(text).ok())
            .unwrap_or_else(|| value.clone());
        decoded.insert(key.clone(), parsed);
    }
    Value::Object(decoded)
}

/// Decode `tool_calls[].args`: when `compact` is true (compact
/// `transcript.jsonl`), parse each JSON-encoded field value while keeping
/// `<truncated ...>` strings verbatim; otherwise leave native JSON argument
/// objects untouched.
fn decode_agy_args(args: &Value, compact: bool) -> Cow<'_, Value> {
    if args.is_string() {
        return decode_arguments(args);
    }
    let Some(map) = args.as_object() else {
        return Cow::Borrowed(args);
    };
    if !compact {
        return Cow::Borrowed(args);
    }
    Cow::Owned(decode_compact_map(map))
}

/// Decode a single `tool_calls[i]` object's `args` for
/// [`RawArguments::tool_arguments`], honoring [`COMPACT_ARGS_KEY`] when `split`
/// recorded file-level compactness on an otherwise ambiguous call.
fn decode_raw_call_args(call: &Value) -> Option<Cow<'_, Value>> {
    let args = call.get("args")?;
    let compact = call
        .get(COMPACT_ARGS_KEY)
        .and_then(Value::as_bool)
        .unwrap_or_else(|| args.as_object().is_some_and(has_compact_arg_signature));
    Some(decode_agy_args(args, compact))
}

fn agy_usage(step: &Value) -> Observed<TokenUsage> {
    let input_raw = step["input_tokens"].as_u64();
    let cache_read = step["cache_read_tokens"].as_u64();
    let output = step["output_tokens"].as_u64();
    let known =
        (input_raw.is_some() || cache_read.is_some() || output.is_some()).then(|| TokenUsage {
            input: input_raw
                .unwrap_or(0)
                .saturating_add(cache_read.unwrap_or(0)),
            output: output.unwrap_or(0),
            cache_read_input: cache_read,
            cache_write_input: None,
            reasoning_output: None,
        });
    Observed::from_option(known, UnavailableReason::NotSent)
}

fn planner_outcome(step: &Value) -> Outcome {
    match step["status"].as_str() {
        Some("DONE") => Outcome::Succeeded,
        Some("ERROR") => Outcome::failed(
            FailureKind::Other,
            non_empty_str(&step["error"]).map(str::to_owned),
        ),
        Some(status @ ("CANCELED" | "INTERRUPTED" | "HALTED")) => {
            Outcome::failed(FailureKind::Other, Some(status.to_ascii_lowercase()))
        }
        _ => not_reported(),
    }
}

fn tool_result_outcome(step: &Value, content_text: &str) -> Outcome {
    let error_text = non_empty_str(&step["error"]);
    if step["status"] == "ERROR" || error_text.is_some() {
        let message = error_text.map(str::to_owned).or_else(|| {
            (!content_text.is_empty()).then(|| content_text.chars().take(200).collect())
        });
        return Outcome::failed(FailureKind::ToolError, message);
    }
    match step["status"].as_str() {
        Some("DONE") => Outcome::Succeeded,
        Some(status @ ("CANCELED" | "INTERRUPTED" | "HALTED")) => {
            Outcome::failed(FailureKind::Other, Some(status.to_ascii_lowercase()))
        }
        // `RUNNING`, `PENDING`, `QUEUED`, `WAITING`, `GENERATING`, or absent:
        // the execution has not settled, so never invent success.
        _ => not_reported(),
    }
}

struct Norm {
    calls: ToolCalls,
}

impl Default for Norm {
    fn default() -> Self {
        Self {
            calls: ToolCalls::for_runtime(RUNTIME),
        }
    }
}

impl Norm {
    fn user_input(unit: &UnitContext<'_>, out: &mut Vec<EventDraft>) {
        let v = unit.payload;
        let Some(text) = v["content"].as_str().filter(|t| !t.is_empty()) else {
            return;
        };
        let explicit = v["source"] == "USER_EXPLICIT";
        let (actor, channel) = if explicit {
            (user(), ContextChannel::UserPrompt)
        } else {
            (runtime_actor(), ContextChannel::QueuedInput)
        };
        out.push(unit.draft(
            at("/content"),
            actor,
            context(channel, Some(Role::User), text),
        ));
    }

    fn planner_response(&mut self, unit: &UnitContext<'_>, out: &mut Vec<EventDraft>) {
        let v = unit.payload;
        let me = agent_actor();
        let mut call = model_call();
        call.model = v["model"].as_str().unwrap_or_default().to_owned();
        call.response = v["content"]
            .as_str()
            .filter(|t| !t.is_empty())
            .map(Content::text);
        call.outcome = planner_outcome(v);
        call.usage = agy_usage(v);
        let model_draft = unit.draft(JsonPointer::root(), me.clone(), model_body(call));
        let model_key = model_draft.key.clone();
        out.push(model_draft);

        if let Some(thought) = v["thinking"].as_str().filter(|t| !t.is_empty()) {
            out.push(unit.draft(at("/thinking"), me.clone(), reasoning(thought)));
        }

        let compact = unit.native_kind.ends_with(COMPACT);
        for (i, tc) in v["tool_calls"].as_array().into_iter().flatten().enumerate() {
            let fragment = at("/tool_calls").push(i);
            let name = tc["name"].as_str().unwrap_or_default();
            let decoded = decode_agy_args(&tc["args"], compact);
            let invoke_call = Call::new(name, decoded.as_ref());
            let mut draft =
                self.calls
                    .call(unit, fragment.clone(), me.clone(), invoke_call, Value::Null);
            draft.declared_links.push(DraftLink::matched(
                LinkRel::ProducedBy,
                SAME_STEP_RULE,
                [&model_key],
            ));
            let invoke_key = draft.key.clone();
            out.push(draft);

            if name == "invoke_subagent" {
                let child_agent = decoded
                    .get("Role")
                    .or_else(|| decoded.get("TypeName"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("subagent")
                    .to_owned();
                let mut start = unit.draft(
                    fragment,
                    runtime_actor(),
                    lifecycle(Lifecycle::SubagentStarted {
                        child: Observed::Unavailable(UnavailableReason::NotExposed),
                        child_agent,
                    }),
                );
                start
                    .declared_links
                    .push(DraftLink::declared(LinkRel::CausedBy, invoke_key));
                out.push(start);
            }
        }
    }

    fn tool_result(&mut self, unit: &UnitContext<'_>, out: &mut Vec<EventDraft>) {
        let v = unit.payload;
        let content_text = v["content"].as_str().unwrap_or_default();
        let error_text = non_empty_str(&v["error"]);
        let outcome = tool_result_outcome(v, content_text);
        let (fragment, output) = if v["content"].is_string() {
            (at("/content"), content_text)
        } else if let Some(err) = error_text {
            (at("/error"), err)
        } else {
            (JsonPointer::root(), "")
        };
        out.push(self.calls.result(
            unit,
            fragment,
            tool_runtime(),
            Answers::Search {
                key: None,
                echo: None,
            },
            Value::String(output.to_owned()),
            outcome,
        ));
    }

    fn checkpoint(unit: &UnitContext<'_>, out: &mut Vec<EventDraft>) {
        let v = unit.payload;
        let text = v["content"].as_str().filter(|t| !t.is_empty());
        let compaction = Compaction {
            trigger: "checkpoint".to_owned(),
            tokens_before: Observed::Unavailable(UnavailableReason::NotExposed),
            tokens_after: Observed::Unavailable(UnavailableReason::NotExposed),
            summary: text.map(Content::text),
            pre_compaction_context: None,
            agent_id: None,
            agent_type: None,
        };
        out.push(unit.draft(
            JsonPointer::root(),
            runtime_actor(),
            Body::State(State::Compaction(compaction)),
        ));
        if let Some(summary) = text {
            out.push(unit.draft(
                at("/content"),
                runtime_actor(),
                context(
                    ContextChannel::CompactionSummary,
                    Some(Role::System),
                    summary,
                ),
            ));
        }
    }

    fn error_message(unit: &UnitContext<'_>, out: &mut Vec<EventDraft>) {
        let v = unit.payload;
        if let Some(err) = v["error"].as_str().filter(|t| !t.is_empty()) {
            out.push(unit.draft(
                at("/error"),
                runtime_actor(),
                context(ContextChannel::System, Some(Role::System), err),
            ));
        }
        if let Some(text) = v["content"].as_str().filter(|t| !t.is_empty()) {
            out.push(unit.draft(
                at("/content"),
                runtime_actor(),
                context(ContextChannel::System, Some(Role::System), text),
            ));
        }
    }
}

impl Normalizer for Norm {
    fn calls(&mut self) -> Option<&mut ToolCalls> {
        Some(&mut self.calls)
    }

    fn version(&self) -> NormalizerVersion {
        version(NAME, 1)
    }

    fn benign_unread_kinds(&self) -> &'static [&'static str] {
        BENIGN_UNREAD
    }

    fn capture_capability(&self) -> Option<CaptureCapability> {
        let mut capability = CaptureCapability::uniform(CaptureSupport::Supported);
        // No step type in `transcript.jsonl` / `transcript_full.jsonl` records
        // that the session ended.
        capability.lifecycle_end = CaptureSupport::Unsupported;
        // Subagents write sibling `brain/<child-id>/` transcripts that this
        // single-file mapping does not follow; keep `Unknown` so delegated
        // subagents record missing-child gaps instead of disappearing silently.
        capability.subagent_transcripts = CaptureSupport::Unknown;
        // Settings, hooks, permissions, and MCP config live outside the
        // transcript JSONL, while unmapped proto step types (`CONFIG`,
        // `DIRECTORY_RULES`) exist in the runtime, so keep config fail-closed.
        capability.config = config_support(&[], CaptureSupport::Unknown);
        Some(capability)
    }

    fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
        let v = unit.payload;
        if !v.is_object() {
            return Folded::malformed(unit, "agy transcript step is not a JSON object");
        }
        let kind = v["type"].as_str().unwrap_or_default();
        let mut out = Vec::new();
        let mapped = match kind {
            "USER_INPUT" => {
                Self::user_input(unit, &mut out);
                true
            }
            "PLANNER_RESPONSE" => {
                self.planner_response(unit, &mut out);
                true
            }
            "CHECKPOINT" => {
                Self::checkpoint(unit, &mut out);
                true
            }
            "SYSTEM_MESSAGE" => {
                if let Some(text) = v["content"].as_str().filter(|t| !t.is_empty()) {
                    out.push(unit.draft(
                        at("/content"),
                        runtime_actor(),
                        context(ContextChannel::QueuedInput, Some(Role::System), text),
                    ));
                }
                true
            }
            "EPHEMERAL_MESSAGE" => {
                if let Some(text) = v["content"].as_str().filter(|t| !t.is_empty()) {
                    out.push(unit.draft(
                        at("/content"),
                        runtime_actor(),
                        context(ContextChannel::System, Some(Role::System), text),
                    ));
                }
                true
            }
            "ERROR_MESSAGE" => {
                Self::error_message(unit, &mut out);
                true
            }
            t if TOOL_RESULT_TYPES.contains(&t) => {
                self.tool_result(unit, &mut out);
                true
            }
            _ => false,
        };

        Folded::of(unit, out, || {
            if mapped {
                format!("{kind} step carried no mapped content")
            } else {
                format!("no mapping for {kind}")
            }
        })
    }
}

impl Format for Agy {
    fn name(&self) -> &'static str {
        NAME
    }
}

impl RawArguments for Agy {
    fn tool_arguments<'a>(&self, call: &'a Value) -> Option<Cow<'a, Value>> {
        decode_raw_call_args(call)
    }
}

impl super::SourceLabels for Agy {
    fn label_profile(&self) -> super::labels::SourceProfile {
        super::labels::SourceProfile::new(
            "none: native agent transcript",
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

impl Import for Agy {
    fn normalizer(&self) -> Box<dyn Normalizer> {
        Box::new(Norm::default())
    }

    fn config_shown(&self) -> &'static [ConfigComponent] {
        &[]
    }

    fn label_producer(&self) -> &'static str {
        NAME
    }

    fn accepts(&self, file_name: &str) -> bool {
        file_name.ends_with(".jsonl")
    }

    fn split(&self, file: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        let text = utf8(file, bytes)?;
        let parsed: Vec<(&str, Value)> = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                let value: Value = serde_json::from_str(line).unwrap_or(Value::Null);
                (line, value)
            })
            .collect();
        let compact = is_compact_transcript(file, &parsed);
        let units = parsed
            .into_iter()
            .map(|(line, value)| {
                let (bytes, value) = disambiguate_compact_calls(line, value, compact);
                let mut raw = unit(line_kind(&value, compact), &bytes);
                raw.received_at = parse_ts(value.get("created_at"));
                raw
            })
            .collect();
        let stem = file.trim_end_matches(".jsonl");
        Ok(vec![RawTrajectory {
            trajectory_id: format!("{NAME}:{stem}"),
            agent_id: RUNTIME.to_owned(),
            units,
            labels: Vec::new(),
        }])
    }
}

/// Agy owns no tool table: its invokes name a runtime's built-ins, or
/// tools no table lists.
impl crate::tools::ToolDerivation for Agy {}
