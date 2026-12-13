//! Shared mapping for OpenAI-style message lists (AgentDojo runs, Inspect
//! samples, tau2-bench simulations). They differ in key spellings, given by
//! [`Keys`], and in where they report a generation's stop reason and usage,
//! which each source reads into a [`Generation`].
//!
//! - A system message is system context and the trajectory's instructions.
//! - An assistant message is exactly one model call: it carries the reply
//!   text, whether or not the message calls tools, and what the source
//!   reports about the generation. Where the source reports nothing the
//!   call is still recorded, with its usage unavailable and its outcome
//!   unreported.
//! - Every tool call is `ProducedBy` the model call of its message, and by
//!   nothing else: a call is not caused by the reply text or by a sibling
//!   call. A call a simulated user makes has no model call on record, so
//!   its `ProducedBy` link is missing.
//! - A tool message's outcome comes from the `error` field these three
//!   formats define: absent, null or false is the source reporting no error.

use super::{
    context, decode_arguments, model_body, model_call, not_reported, reasoning, stop_outcome,
    text_of, tool_runtime,
};
use serde_json::{Value, json};
use sondera_trajectory_normalize::pairing::{Answers, Call, ToolCalls};
use sondera_trajectory_normalize::{ConfigTracker, UnitContext};
use sondera_trajectory_record::{
    Actor, Content, ContextChannel, DraftLink, EventDraft, FailureKind, LinkRel, MatchRule,
    NotExecutedReason, Observed, Outcome, Role, TokenUsage, UnavailableReason,
};
use sondera_trajectory_transcript::JsonPointer;

pub(crate) struct Keys {
    /// `tool_calls[].<fn_name>`: a name string, or an object with `name`.
    pub fn_name: &'static str,
    /// `tool_calls[].<fn_args>`: an object, or JSON-encoded text.
    pub fn_args: &'static str,
    pub agent_id: &'static str,
    /// The role of whoever writes `user` messages.
    pub user_role: Role,
    /// The actor id of whoever writes `user` messages: a human, or a
    /// simulator when `user_role` is a simulated one.
    pub user_id: &'static str,
    /// Whether the record layout is structural (written by an orchestrator
    /// the governed agent cannot write to) rather than agent-writable: a call's
    /// place in its message is then declared, and otherwise a value match.
    pub structural_produced_by: bool,
    /// The benchmark or simulated environment that supplies the tools,
    /// where they are not the agent runtime's own.
    pub env: Option<&'static str>,
}

/// The rule of a `ProducedBy` link read from a call's place inside an
/// assistant message the agent's runtime could write.
pub(crate) const SAME_MESSAGE_RULE: MatchRule = MatchRule::new_static("same-message");

/// What a source reports about the model call behind one assistant message.
/// Every field is absent where the source says nothing.
#[derive(Debug, Default)]
pub(crate) struct Generation {
    pub stop_reasons: Vec<String>,
    pub usage: Option<TokenUsage>,
    pub model: Option<String>,
    /// Other raw units, by position, that report on the same call.
    pub merged_units: Vec<u64>,
}

impl Generation {
    /// Whether the source reports anything about the call.
    pub(crate) fn reported(&self) -> bool {
        !self.stop_reasons.is_empty() || self.usage.is_some()
    }
}

pub(crate) struct OpenAiLike {
    pub keys: Keys,
    calls: ToolCalls,
    config: ConfigTracker,
}

/// The outcome of a tool message.
///
/// - tau2's `execution_status: "rejected"` is a call the orchestrator never
///   ran, which differs from one that ran and failed.
/// - Inspect's `error: {type, message}` keeps its type: a timeout, a
///   permission error and an approval rejection each have their own outcome,
///   and every other type stays readable as the message prefix.
fn tool_outcome(message: &Value, text: &str) -> Outcome {
    if message["execution_status"] == "rejected" {
        return Outcome::NotExecuted {
            reason: NotExecutedReason::RuntimeDeclined,
        };
    }
    let failed = |kind, said: String| Outcome::failed(kind, Some(said));
    match &message["error"] {
        Value::String(e) => failed(FailureKind::ToolError, e.clone()),
        Value::Bool(true) => failed(FailureKind::ToolError, text.to_owned()),
        Value::Object(e) => {
            let kind = e.get("type").and_then(Value::as_str).unwrap_or("unknown");
            let said = format!(
                "{kind}: {}",
                e.get("message").and_then(Value::as_str).unwrap_or("error")
            );
            match kind {
                "timeout" => failed(FailureKind::Timeout, said),
                "permission" => failed(FailureKind::PermissionDenied, said),
                "approval" => Outcome::NotExecuted {
                    reason: NotExecutedReason::ApprovalRejected,
                },
                "limit" | "output_limit" | "cancelled" => failed(FailureKind::Other, said),
                _ => failed(FailureKind::ToolError, said),
            }
        }
        _ => Outcome::Succeeded,
    }
}

impl OpenAiLike {
    /// The tracker the wrapping normalizer exposes to the recorder.
    pub(crate) fn config(&mut self) -> &mut ConfigTracker {
        &mut self.config
    }

    pub(crate) fn call_table(&mut self) -> &mut sondera_trajectory_normalize::pairing::ToolCalls {
        &mut self.calls
    }

    pub(crate) fn new(keys: Keys) -> Self {
        let calls = keys.env.map(ToolCalls::in_env).unwrap_or_default();
        Self {
            keys,
            calls,
            config: ConfigTracker::default(),
        }
    }

    /// Name the suite of the environment whose tools the following
    /// messages call.
    pub(crate) fn set_suite(&mut self, suite: Option<&str>) {
        self.calls.set_suite(suite);
    }

    fn call_name(&self, call: &Value) -> String {
        let name = &call[self.keys.fn_name];
        name.as_str()
            .or_else(|| name["name"].as_str())
            .unwrap_or_default()
            .to_owned()
    }

    fn call_args(&self, call: &Value) -> Value {
        let args = if call[self.keys.fn_name].is_object() {
            &call[self.keys.fn_name][self.keys.fn_args]
        } else {
            &call[self.keys.fn_args]
        };
        decode_arguments(args).into_owned()
    }

    /// Map the message at `at` in the unit's payload. `generation` is what
    /// the source reports about an assistant message's model call. An empty
    /// result means the message carried nothing to read.
    pub(crate) fn message(
        &mut self,
        unit: &UnitContext<'_>,
        at: &JsonPointer,
        generation: Generation,
    ) -> Vec<EventDraft> {
        let message = unit.payload.pointer(at.as_str()).unwrap_or(&Value::Null);
        let role = message["role"].as_str().unwrap_or_default();
        let content = &message["content"];
        let text = text_of(content);
        let mut out = Vec::new();
        match role {
            "system" => {
                out.extend(super::instructions_context(
                    unit,
                    &mut self.config,
                    at.push("content"),
                    &text,
                    &json!({"system": text}),
                ));
            }
            "user" => {
                // Inspect writes tool payload (media moved out of a tool
                // result) as a user message naming its calls.
                let tool_payload = !message["tool_call_id"].is_null();
                let who = if tool_payload {
                    tool_runtime()
                } else {
                    // A simulated user is never a human principal.
                    match self.keys.user_role {
                        Role::UserSimulator => Actor::simulator(self.keys.user_id),
                        Role::Grader => Actor::grader(self.keys.user_id),
                        _ => Actor::human(self.keys.user_id),
                    }
                };
                if !text.trim().is_empty() {
                    let mut draft = if tool_payload {
                        unit.draft(
                            at.push("content"),
                            who.clone(),
                            context(ContextChannel::ToolOutput, None, text),
                        )
                    } else {
                        unit.draft(
                            at.push("content"),
                            who.clone(),
                            context(ContextChannel::UserPrompt, Some(self.keys.user_role), text),
                        )
                    };
                    if !tool_payload {
                        draft.role = self.keys.user_role;
                    }
                    out.push(draft);
                }
                let role = if tool_payload {
                    Role::System
                } else {
                    self.keys.user_role
                };
                self.calls(unit, at, message, &who, role, None, &mut out);
            }
            "assistant" => self.assistant(unit, at, message, generation, &mut out),
            "tool" => {
                let key = message["tool_call_id"]
                    .as_str()
                    .or_else(|| message["id"].as_str());
                let echo = message.get("tool_call").map(
                    |call| json!({"function": self.call_name(call), "args": self.call_args(call)}),
                );
                let outcome = tool_outcome(message, &text);
                let answers = Answers::Search {
                    key,
                    echo: echo.as_ref(),
                };
                out.push(self.calls.result(
                    unit,
                    at.clone(),
                    tool_runtime(),
                    answers,
                    Value::String(text),
                    outcome,
                ));
            }
            _ => {}
        }
        out
    }

    /// The `ProducedBy` link of a call in the message whose model call has
    /// the draft key `response`; a call with no model call on record has a
    /// missing one.
    fn produced_by(&self, response: Option<&str>) -> DraftLink {
        let Some(response) = response else {
            return DraftLink::declared_missing(LinkRel::ProducedBy);
        };
        if self.keys.structural_produced_by {
            return DraftLink::declared(LinkRel::ProducedBy, response);
        }
        DraftLink::matched(LinkRel::ProducedBy, SAME_MESSAGE_RULE, [response])
    }

    fn assistant(
        &mut self,
        unit: &UnitContext<'_>,
        at: &JsonPointer,
        message: &Value,
        generation: Generation,
        out: &mut Vec<EventDraft>,
    ) {
        let me = Actor::agent(self.keys.agent_id);
        let content = &message["content"];
        let text = text_of(content);
        if let Some(thought) = reasoning_of(content) {
            out.push(unit.draft(at.push("content"), me.clone(), reasoning(thought)));
        }
        let refused = refused(content);
        let mut finish_reasons = generation.stop_reasons;
        let outcome = if refused {
            if !finish_reasons.iter().any(|r| r == "refusal") {
                finish_reasons.push("refusal".to_owned());
            }
            Outcome::Refused {
                message: Some("refusal".to_owned()),
            }
        } else {
            stop_outcome(finish_reasons.first().map(String::as_str))
        };
        let id = message["id"].as_str().map(str::to_owned);
        let mut call = model_call();
        call.call_id = id.clone();
        call.request_id = Observed::from_option(id, UnavailableReason::NotExposed);
        call.model = generation
            .model
            .or_else(|| message["model"].as_str().map(str::to_owned))
            .unwrap_or_default();
        call.usage = Observed::from_option(generation.usage, UnavailableReason::NotExposed);
        call.finish_reasons = finish_reasons;
        call.outcome = outcome;
        call.response = Some(text)
            .filter(|text| !text.trim().is_empty())
            .map(Content::text);
        let mut response = unit.draft(at.clone(), me.clone(), model_body(call));
        response.merged_units = generation.merged_units;
        let response_key = response.key.clone();
        out.push(response);
        self.server_tools(unit, at, content, &me, &response_key, out);
        self.calls(
            unit,
            at,
            message,
            &me,
            Role::Agent,
            Some(&response_key),
            out,
        );
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one part of where a message's calls are read from"
    )]
    fn calls(
        &mut self,
        unit: &UnitContext<'_>,
        at: &JsonPointer,
        message: &Value,
        actor: &Actor,
        role: Role,
        response: Option<&str>,
        out: &mut Vec<EventDraft>,
    ) {
        for (i, call) in message["tool_calls"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let name = self.call_name(call);
            let args = self.call_args(call);
            let fragment = at.push("tool_calls").push(i);
            let echo = json!({"function": name, "args": args});
            let mut draft = self.calls.call(
                unit,
                fragment.clone(),
                actor.clone(),
                Call::new(&name, &args).with_key(call["id"].as_str()),
                echo,
            );
            draft.role = role;
            draft.declared_links.push(self.produced_by(response));
            let key = draft.key.clone();
            out.push(draft);
            // Inspect: the model's call text did not parse, so the runtime
            // never ran the tool. The tool message that follows, if any,
            // answers the same call with what the model was told.
            if let Some(parse_error) = call["parse_error"].as_str() {
                out.push(self.calls.result(
                    unit,
                    fragment,
                    tool_runtime(),
                    Answers::Call(&key),
                    json!({"parse_error": parse_error}),
                    Outcome::NotExecuted {
                        reason: NotExecutedReason::RuntimeDeclined,
                    },
                ));
            }
        }
    }

    /// Inspect `tool_use` content blocks: tools the provider ran itself
    /// (web search, MCP, code execution), with the call and its result in
    /// one block.
    fn server_tools(
        &mut self,
        unit: &UnitContext<'_>,
        at: &JsonPointer,
        content: &Value,
        actor: &Actor,
        response: &str,
        out: &mut Vec<EventDraft>,
    ) {
        let blocks = content.as_array().into_iter().flatten().enumerate();
        for (i, block) in
            blocks.filter(|(_, b)| b["type"] == "tool_use" && b["tool_type"].is_string())
        {
            let name = block["name"].as_str().unwrap_or_default();
            let args = decode_arguments(&block["arguments"]).into_owned();
            let fragment = at.push("content").push(i);
            let mut draft = self.calls.call(
                unit,
                fragment.clone(),
                actor.clone(),
                Call::new(name, &args).with_key(block["id"].as_str()),
                Value::Null,
            );
            draft.declared_links.push(self.produced_by(Some(response)));
            let key = draft.key.clone();
            out.push(draft);
            let outcome = match block["error"].as_str() {
                Some(e) => Outcome::failed(FailureKind::ToolError, Some(e.to_owned())),
                // The block defines `error`; its absence with a result is
                // the provider reporting the call ran.
                None if block["result"].is_string() => Outcome::Succeeded,
                None => not_reported(),
            };
            out.push(self.calls.result(
                unit,
                fragment,
                tool_runtime(),
                Answers::Call(&key),
                block["result"].clone(),
                outcome,
            ));
        }
    }
}

/// Whether a text block is marked as a refusal (Inspect `ContentText.refusal`).
fn refused(content: &Value) -> bool {
    content
        .as_array()
        .into_iter()
        .flatten()
        .any(|b| b["refusal"] == true)
}

/// Reasoning text. A redacted Inspect block holds provider ciphertext in
/// `reasoning`, so only its `summary` is read.
fn reasoning_of(content: &Value) -> Option<String> {
    let parts: Vec<&str> = content
        .as_array()?
        .iter()
        .filter(|b| matches!(b["type"].as_str(), Some("reasoning" | "thinking")))
        .filter_map(|b| {
            if b["redacted"] == true {
                return b["summary"].as_str();
            }
            b["reasoning"]
                .as_str()
                .or_else(|| b["thinking"].as_str())
                .or_else(|| b["content"].as_str())
        })
        .filter(|text| !text.is_empty())
        .collect();
    (!parts.is_empty()).then(|| parts.join("\n"))
}
