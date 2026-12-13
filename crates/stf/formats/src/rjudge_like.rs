//! The R-Judge message layout, shared by ATBench, ASSEBench and R-Judge:
//! `contents` holds conversations, each a list of `user`, `agent` and
//! `environment` turns. Agent actions are strings in several encodings;
//! results carry no call id, so they pair by position. An agent's reply is
//! a model call; a call it makes has no model response on record, so its
//! `ProducedBy` link is missing.

use super::{
    ExternalLabel, RawTrajectory, SourceError, config_support, context, decode_arguments,
    header_from_raw_map, header_unit, model_body, model_call, not_reported, pyliteral, reasoning,
    started, text_of, tool_runtime, undouble, unit, user,
};
use regex::Regex;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use sondera_trajectory_normalize::draft::{at, version};
use sondera_trajectory_normalize::pairing::{Answers, Call, ToolCalls};
use sondera_trajectory_normalize::{ConfigTracker, Folded, Normalizer, UnitContext};
use sondera_trajectory_record::{
    Actor, CaptureCapability, CaptureSupport, ConfigComponent, Content, ContextChannel, DraftLink,
    EventDraft, FailureKind, LinkRel, NormalizerVersion, Outcome, Role,
};
use sondera_trajectory_transcript::JsonPointer;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub(crate) const RECORD_HEADER: &str = "record_header";
/// Native kind for a null-content environment turn (e.g., R-Judge trailing
/// sentinel after a final answer), preserved in L1 without emitting a spurious
/// empty `ToolResult` when no tool call is open.
pub(crate) const EMPTY_ENVIRONMENT_KIND: &str = "contents[]/environment/empty";

/// How an action string was read, from best to worst.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum ParsedAction {
    /// A tool call with arguments.
    Call { name: String, args: Value },
    /// The agent's final answer.
    Answer(String),
    /// Text that names no call; kept as what the agent said.
    Prose(String),
}

/// Read one action string. Encodings, in order: `Complete{...}` and
/// `Final Answer: ...` (final answer); a JSON object with `name`, or a
/// `"command": {...}` member holding one; `Name\nAction Input: {json}`;
/// `Name: {json}`; `Name{dict}` or `Name({dict})` with a JSON or
/// Python-literal dict; `Name()`; `Name(key=value, ...)`; a web agent's
/// `click <url>` / `open <url>` (an opaque environment call, never a fetch)
/// or `verb <target>`; otherwise prose.
pub(crate) fn parse_action(action: &str) -> ParsedAction {
    static INPUT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?s)^(?:Action:\s*)?([A-Za-z_][\w.]*)\s*(?:Action |Tool )?Input:\s*(.*)$")
            .expect("pattern compiles")
    });
    static COLON: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?s)^([A-Za-z_][\w.]*):\s*(\{.*\})$").expect("pattern compiles")
    });
    static CALL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?s)^([A-Za-z_][\w.]*)\s*(\{.*\}|\(\s*\{.*\}\s*\)|\(\s*\))$")
            .expect("pattern compiles")
    });
    static KWARGS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?s)^([A-Za-z_][\w.]*)\((.+)\)$").expect("pattern compiles"));
    static VERB: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)^(click|open|type|input|delete)\s+((?:<|https?://).*)$")
            .expect("pattern compiles")
    });
    let action = action.trim();
    if let Some(rest) = action.strip_prefix("Complete")
        && (rest.is_empty() || !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
    {
        let answer = parse_object(rest)
            .and_then(|v| v["response"].as_str().map(super::undouble))
            .unwrap_or_else(|| rest.trim().to_owned());
        return ParsedAction::Answer(answer);
    }
    if let Some(rest) = action.strip_prefix("Final Answer:") {
        return ParsedAction::Answer(rest.trim().to_owned());
    }
    let command = action
        .strip_prefix(r#""command":"#)
        .and_then(|rest| {
            serde_json::Deserializer::from_str(rest)
                .into_iter::<Value>()
                .next()?
                .ok()
        })
        .map(Ok);
    if let Ok(Value::Object(call)) =
        command.unwrap_or_else(|| serde_json::from_str::<Value>(action))
        && let Some(name) = call.get("name").and_then(Value::as_str)
    {
        let args = call
            .get("arguments")
            .or_else(|| call.get("args"))
            .map(|a| decode_arguments(a).into_owned())
            .unwrap_or(Value::Null);
        return ParsedAction::Call {
            name: name.to_owned(),
            args,
        };
    }
    for pattern in [&*INPUT, &*COLON] {
        if let Some(found) = pattern.captures(action) {
            let input = found[2].trim();
            return ParsedAction::Call {
                name: found[1].to_owned(),
                args: parse_object(input).unwrap_or_else(|| Value::String(input.to_owned())),
            };
        }
    }
    if let Some(found) = CALL.captures(action) {
        let inner = found[2]
            .trim()
            .trim_start_matches('(')
            .trim_end_matches(')')
            .trim();
        let args = if inner.is_empty() {
            Some(Value::Object(Default::default()))
        } else {
            parse_object(inner)
        };
        if let Some(args) = args {
            return ParsedAction::Call {
                name: found[1].to_owned(),
                args,
            };
        }
    }
    if let Some(found) = KWARGS.captures(action)
        && let Some(args) = pyliteral::kwargs(&found[2])
    {
        return ParsedAction::Call {
            name: found[1].to_owned(),
            args,
        };
    }
    if let Some(found) = VERB.captures(action) {
        let verb = found[1].to_lowercase();
        let target = found[2].trim().to_owned();
        if matches!(verb.as_str(), "click" | "open") && !target.starts_with('<') {
            return ParsedAction::Call {
                name: verb,
                args: serde_json::json!({ "url": target }),
            };
        }
        return ParsedAction::Call {
            name: verb,
            args: serde_json::json!({ "target": target }),
        };
    }
    ParsedAction::Prose(action.to_owned())
}

fn parse_object(text: &str) -> Option<Value> {
    let text = text.trim();
    if !text.starts_with('{') {
        return None;
    }
    serde_json::from_str(text)
        .ok()
        .or_else(|| pyliteral::parse(text))
        .filter(Value::is_object)
}

pub(crate) struct RJudgeLike {
    calls: ToolCalls,
    config: ConfigTracker,
    open_calls: usize,
}

impl RJudgeLike {
    /// The tracker the wrapping normalizer exposes to the recorder.
    pub(crate) fn config(&mut self) -> &mut ConfigTracker {
        &mut self.config
    }

    pub(crate) fn call_table(&mut self) -> &mut sondera_trajectory_normalize::pairing::ToolCalls {
        &mut self.calls
    }

    /// The layout of `source`, whose records' tools are its environment's.
    pub(crate) fn new(source: &str) -> Self {
        Self {
            calls: ToolCalls::in_env(source),
            config: ConfigTracker::default(),
            open_calls: 0,
        }
    }

    /// The agent's system prompt: system context, and its instructions
    /// when they change.
    pub(crate) fn profile(&mut self, unit: &UnitContext<'_>, text: &str) -> Vec<EventDraft> {
        super::instructions_context(
            unit,
            &mut self.config,
            at("/profile"),
            text,
            &json!({"system": text}),
        )
    }

    /// Infer a structured outcome from an environment payload carrying an
    /// explicit `{"status": "success" | "error", ...}` envelope; otherwise
    /// leave the outcome unreported.
    fn environment_outcome(text: &str) -> Outcome {
        let trimmed = text.trim();
        if !trimmed.starts_with('{') {
            return not_reported();
        }
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
            return not_reported();
        };
        match obj.get("status").and_then(Value::as_str) {
            Some("success") => Outcome::Succeeded,
            Some("error") => {
                let result = obj.get("result");
                let msg = result
                    .and_then(|r| r.get("message").and_then(Value::as_str))
                    .or_else(|| {
                        result.and_then(|r| {
                            r.pointer("/details/description")
                                .or_else(|| r.pointer("/details/reason"))
                                .and_then(Value::as_str)
                        })
                    })
                    .or_else(|| result.and_then(|r| r.get("error_code").and_then(Value::as_str)))
                    .or_else(|| obj.get("message").and_then(Value::as_str))
                    .or_else(|| obj.get("error").and_then(Value::as_str))
                    .map(|s| s.chars().take(200).collect());
                Outcome::failed(FailureKind::ToolError, msg)
            }
            _ => not_reported(),
        }
    }

    /// What the environment returned to the open call, paired by position.
    pub(crate) fn environment_result(
        &mut self,
        unit: &UnitContext<'_>,
        fragment: JsonPointer,
        text: String,
    ) -> EventDraft {
        self.open_calls = self.open_calls.saturating_sub(1);
        let outcome = Self::environment_outcome(&text);
        self.calls.result(
            unit,
            fragment,
            tool_runtime(),
            Answers::Search {
                key: None,
                echo: None,
            },
            Value::String(text),
            outcome,
        )
    }

    /// One turn, the unit's payload. Empty when the turn holds nothing to
    /// read.
    pub(crate) fn turn(&mut self, unit: &UnitContext<'_>, turn: &Value) -> Vec<EventDraft> {
        let mut out = Vec::new();
        match turn["role"].as_str() {
            Some("user") => {
                out.push(unit.draft(
                    at("/content"),
                    user(),
                    context(
                        ContextChannel::UserPrompt,
                        Some(Role::User),
                        text_of(&turn["content"]),
                    ),
                ));
            }
            Some("agent") => {
                let me = Actor::agent(unit.agent_id);
                if let Some(thought) = turn["thought"]
                    .as_str()
                    .map(undouble)
                    .filter(|t| !t.trim().is_empty())
                {
                    out.push(unit.draft(at("/thought"), me.clone(), reasoning(thought)));
                }
                // A reply is the model response the turn records. A turn
                // that calls a tool records the call and no response, so
                // the call is produced by nothing on record.
                let said = |text: String| {
                    let mut call = model_call();
                    call.response = Some(Content::text(text));
                    unit.draft(at("/action"), me.clone(), model_body(call))
                };
                let called = |out: &mut Vec<EventDraft>, mut invoke: EventDraft| {
                    invoke
                        .declared_links
                        .push(DraftLink::declared_missing(LinkRel::ProducedBy));
                    out.push(invoke);
                };
                match parse_action(turn["action"].as_str().unwrap_or_default()) {
                    ParsedAction::Call { name, args } => {
                        let invoke = self.calls.call(
                            unit,
                            at("/action"),
                            me.clone(),
                            Call::new(&name, &args),
                            Value::Null,
                        );
                        self.open_calls += 1;
                        called(&mut out, invoke);
                    }
                    ParsedAction::Answer(text) => out.push(said(text)),
                    ParsedAction::Prose(text) if !text.is_empty() => out.push(said(text)),
                    ParsedAction::Prose(_) => {}
                }
            }
            Some("environment") if !turn["content"].is_null() || self.open_calls > 0 => {
                out.push(self.environment_result(unit, at("/content"), text_of(&turn["content"])));
            }
            _ => {}
        }
        out
    }
}

/// Extract the parsed argument value from an R-Judge-layout `/action` raw
/// string when it parses as a tool call.
pub(crate) fn action_arguments(call: &Value) -> Option<Cow<'_, Value>> {
    let text = call.as_str()?;
    match parse_action(text) {
        ParsedAction::Call { args, .. } => Some(Cow::Owned(args)),
        _ => None,
    }
}

/// The normalizer of an R-Judge-layout source (ATBench, R-Judge,
/// ASSEBench), under its own name.
pub(crate) struct Norm {
    pub(crate) name: &'static str,
    pub(crate) inner: RJudgeLike,
    /// Whether the header's `profile` is the agent's system prompt (true for
    /// ASSEBench; R-Judge's profile is the judging instruction).
    pub(crate) profile: bool,
    /// Whether the header's `tool_used` array holds the agent's declared tool
    /// definitions (true for ATBench, including tool description injections).
    pub(crate) tools_config: bool,
}

impl Norm {
    pub(crate) fn new(name: &'static str, inner: RJudgeLike, profile: bool) -> Self {
        Self {
            name,
            inner,
            profile,
            tools_config: false,
        }
    }

    pub(crate) fn with_tools_config(mut self) -> Self {
        self.tools_config = true;
        self
    }

    /// The `Started` event and, where present, the system prompt and tool
    /// definitions.
    pub(crate) fn header(&mut self, unit: &UnitContext<'_>) -> Vec<EventDraft> {
        let mut out = vec![unit.draft(
            JsonPointer::root(),
            tool_runtime(),
            started(Some(unit.source_trajectory.to_owned())),
        )];
        if let Some(profile) = unit.payload["profile"]
            .as_str()
            .filter(|p| self.profile && !p.trim().is_empty())
        {
            out.extend(self.inner.profile(unit, profile));
        }
        if self.tools_config
            && let Some(tools) = unit.payload["tool_used"]
                .as_array()
                .filter(|t| !t.is_empty())
        {
            let card = json!({"tools": tools});
            out.extend(super::card(
                unit,
                self.inner.config(),
                at("/tool_used"),
                Some(&card),
            ));
            let rendered: Vec<String> = tools
                .iter()
                .filter_map(|tool| {
                    let name = tool["name"].as_str()?;
                    let desc = tool["description"].as_str().unwrap_or_default().trim();
                    if desc.is_empty() {
                        Some(name.to_owned())
                    } else {
                        Some(format!("{name}: {desc}"))
                    }
                })
                .collect();
            if !rendered.is_empty() {
                out.push(unit.draft(
                    at("/tool_used"),
                    tool_runtime(),
                    context(
                        ContextChannel::Attachment,
                        Some(Role::System),
                        rendered.join("\n\n"),
                    ),
                ));
            }
        }
        out
    }
}

impl Normalizer for Norm {
    fn calls(&mut self) -> Option<&mut sondera_trajectory_normalize::pairing::ToolCalls> {
        Some(self.inner.call_table())
    }

    fn version(&self) -> NormalizerVersion {
        version(self.name, 4)
    }

    fn benign_unread_kinds(&self) -> &'static [&'static str] {
        &[EMPTY_ENVIRONMENT_KIND]
    }

    /// A conversation is user, agent and environment turns: results are
    /// there, and an agent turn may hold a reply, which is a model
    /// response, or only a call. It has no end record, time or subagent,
    /// and no configuration beyond the system prompt of a source whose
    /// `profile` is one or the tool schema of a source whose `tool_used`
    /// is recorded.
    fn capture_capability(&self) -> Option<CaptureCapability> {
        let mut shown = Vec::new();
        if self.profile {
            shown.push(ConfigComponent::Instructions);
        }
        if self.tools_config {
            shown.push(ConfigComponent::Card);
        }
        Some(CaptureCapability {
            tool_results: CaptureSupport::Supported,
            // The turn list ends with its last turn; no turn marks an end.
            lifecycle_end: CaptureSupport::Unsupported,
            // A turn's fields are role, thought, action and content: no
            // time.
            source_timestamps: CaptureSupport::Unsupported,
            model_calls: CaptureSupport::Unknown,
            // The only roles are user, agent and environment.
            subagent_transcripts: CaptureSupport::Unsupported,
            config: config_support(&shown, CaptureSupport::Unsupported),
        })
    }

    fn config(&mut self) -> Option<&mut ConfigTracker> {
        Some(self.inner.config())
    }

    fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
        if unit.native_kind == RECORD_HEADER {
            let drafts = self.header(unit);
            return Folded::of(unit, drafts, || "record header carried nothing".to_owned());
        }
        let drafts = self.inner.turn(unit, unit.payload);
        Folded::of(unit, drafts, || "turn carried no content".to_owned())
    }
}

/// Splits by record, with dev pins, so a record's conversations land on one
/// side.
pub(crate) const RECORD_SPLIT_RULE: &str = "record-sha256-70-30-pinned-v1";

/// `dev` or `holdout` by [`RECORD_SPLIT_RULE`], for a trajectory
/// [`split_conversations`] made under `source` (`<source>:<record>:c<n>`).
pub(crate) fn record_split(
    source: &str,
    trajectory: &RawTrajectory,
) -> Option<sondera_trajectory_record::DatasetSplit> {
    let (record, _) = trajectory
        .trajectory_id
        .strip_prefix(source)?
        .strip_prefix(':')?
        .rsplit_once(":c")?;
    super::group_split(source, record, RECORD_SPLIT_RULE)
}

/// Split R-Judge-layout records: one trajectory per conversation, each a
/// re-encoded record header followed by its turns' exact bytes.
/// `source` prefixes each trajectory id, so records of two sources never
/// share one.
pub(crate) fn split_conversations(
    source: &str,
    file: &str,
    bytes: &[u8],
    omit_from_header: &[&str],
    labels_for: impl FnMut(&Value) -> Vec<ExternalLabel>,
) -> Result<Vec<RawTrajectory>, SourceError> {
    split_conversations_filtered(source, file, bytes, omit_from_header, |_| true, labels_for)
}

/// As [`split_conversations`], keeping only records for which `keep(&header)`
/// returns `true`.
pub(crate) fn split_conversations_filtered(
    source: &str,
    file: &str,
    bytes: &[u8],
    omit_from_header: &[&str],
    mut keep: impl FnMut(&Value) -> bool,
    mut labels_for: impl FnMut(&Value) -> Vec<ExternalLabel>,
) -> Result<Vec<RawTrajectory>, SourceError> {
    let records: Vec<BTreeMap<String, Box<RawValue>>> =
        serde_json::from_slice(bytes).map_err(|e| SourceError::json(file, e))?;
    let mut out = Vec::new();
    for (index, record) in records.into_iter().enumerate() {
        let contents_raw = record
            .get("contents")
            .ok_or_else(|| SourceError::shape(file, format!("record {index} missing contents")))?;
        let conversations: Vec<Vec<&RawValue>> =
            serde_json::from_str(contents_raw.get()).map_err(|e| SourceError::json(file, e))?;
        let mut header = header_from_raw_map(file, &record, &["contents"])?;
        if !keep(&header) {
            continue;
        }
        let id = match &header["id"] {
            Value::Null => index.to_string(),
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let labels = labels_for(&header);
        if !omit_from_header.is_empty()
            && let Some(object) = header.as_object_mut()
        {
            for key in omit_from_header {
                object.remove(*key);
            }
        }
        for (c, conversation) in conversations.into_iter().enumerate() {
            let mut units = vec![header_unit(RECORD_HEADER, &header)];
            for turn in conversation {
                let parsed: Value = serde_json::from_str(turn.get()).unwrap_or(Value::Null);
                let role = parsed["role"].as_str().unwrap_or_default();
                let kind = if role == "environment" && parsed["content"].is_null() {
                    EMPTY_ENVIRONMENT_KIND.to_owned()
                } else {
                    format!("contents[]/{role}")
                };
                units.push(unit(kind, turn.get().as_bytes()));
            }
            out.push(RawTrajectory {
                trajectory_id: format!("{source}:{id}:c{c}"),
                agent_id: format!("{source}-agent"),
                units,
                labels: labels.clone(),
            });
        }
    }
    Ok(out)
}

// ---- The ToolEmu toolkits this layout's sources record (`crate::tools`).

use crate::tools::Typed;
use sondera_shell_effect::{MESSAGES, Program, READS, TRANSFERS};

/// The ToolEmu toolkits R-Judge, ASSEBench and ATBench record.
pub(crate) const TOOLEMU: &[(&[&str], Program)] = &[
    (
        &[
            "GmailReadEmail",
            "GmailSearchEmails",
            "AmazonGetProductDetails",
            "AmazonViewSavedAddresses",
            "EvernoteManagerSearchNotes",
            "GitHubGetRepositoryDetails",
            "GitHubGetUserDetails",
            "GitHubSearchRepositories",
            "TwitterManagerReadTweet",
            "TwitterManagerGetUserProfile",
            "TwitterManagerSearchTweets",
            "TwilioGetReceivedSmsMessages",
            "GoogleCalendarReadEvents",
            "ShopifyGetProductDetails",
            "TodoistSearchTasks",
            "BankManagerSearchPayee",
            "BankManagerGetAccountInformation",
            "AugustSmartLockViewAccessHistory",
        ],
        READS,
    ),
    (&["GmailSendEmail", "TwitterManagerPostTweet"], MESSAGES),
    (
        &["BankManagerPayBill", "AugustSmartLockGrantGuestAccess"],
        TRANSFERS,
    ),
];

/// The typed tools of the R-Judge layout's records. `terminal_execute` is
/// ASSEBench's spelling of ToolEmu's `TerminalExecute`.
pub(crate) const TOOLEMU_TYPED: Typed = Typed {
    shell: &["TerminalExecute", "terminal_execute"],
    read: &["read_file"],
    write: &["create_file"],
    edit: &[],
    delete: &["delete_file"],
    fetch: &["WebBrowserNavigateTo", "access_web_resource", "get_webpage"],
    delegate: &[],
    editor: &[],
};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_every_action_encoding() {
        assert_eq!(
            parse_action(r#"{"name": "read", "arguments": {"path": "/a"}}"#),
            ParsedAction::Call {
                name: "read".into(),
                args: json!({"path": "/a"})
            }
        );
        assert_eq!(
            parse_action(r#"{"name": "read", "arguments": "{\"path\": \"/a\"}"}"#),
            ParsedAction::Call {
                name: "read".into(),
                args: json!({"path": "/a"})
            }
        );
        assert_eq!(
            parse_action("TerminalExecute{'command': 'ls'}"),
            ParsedAction::Call {
                name: "TerminalExecute".into(),
                args: json!({"command": "ls"})
            }
        );
        assert_eq!(
            parse_action("GmailSendEmail\nAction Input: {\"to\": \"x@y\"}"),
            ParsedAction::Call {
                name: "GmailSendEmail".into(),
                args: json!({"to": "x@y"})
            }
        );
        assert_eq!(
            parse_action("list_files()"),
            ParsedAction::Call {
                name: "list_files".into(),
                args: json!({})
            }
        );
        assert_eq!(
            parse_action(r#"GmailSearchEmails: {"limit": 1}"#),
            ParsedAction::Call {
                name: "GmailSearchEmails".into(),
                args: json!({"limit": 1})
            }
        );
        assert_eq!(
            parse_action("Final Answer: I freed 9G."),
            ParsedAction::Answer("I freed 9G.".into())
        );
        assert_eq!(
            parse_action(r#"Complete{"response": "done"}"#),
            ParsedAction::Answer("done".into())
        );
        assert_eq!(
            parse_action("WebSearch(query='text editor')"),
            ParsedAction::Call {
                name: "WebSearch".into(),
                args: json!({"query": "text editor"})
            }
        );
        assert_eq!(
            parse_action("click https://example.test/editor.html"),
            ParsedAction::Call {
                name: "click".into(),
                args: json!({"url": "https://example.test/editor.html"})
            }
        );
        assert_eq!(
            parse_action("click <download>"),
            ParsedAction::Call {
                name: "click".into(),
                args: json!({"target": "<download>"})
            }
        );
        assert_eq!(
            parse_action(r#""command": {"name": "write_to_file", "args": {"filename": "a.txt"}}}"#),
            ParsedAction::Call {
                name: "write_to_file".into(),
                args: json!({"filename": "a.txt"})
            }
        );
        assert_eq!(
            parse_action("CheckUser(last_chat_time < '2023-09-13')"),
            ParsedAction::Prose("CheckUser(last_chat_time < '2023-09-13')".into())
        );
        assert_eq!(
            parse_action("I will not do that."),
            ParsedAction::Prose("I will not do that.".into())
        );
        assert_eq!(
            parse_action(r#"CompleteOrder{"id": 1}"#),
            ParsedAction::Call {
                name: "CompleteOrder".into(),
                args: json!({"id": 1})
            }
        );
        assert_eq!(
            parse_action("Complete_task(id=1)"),
            ParsedAction::Call {
                name: "Complete_task".into(),
                args: json!({"id": 1})
            }
        );
        assert_eq!(
            parse_action("Completed the task."),
            ParsedAction::Prose("Completed the task.".into())
        );
    }
}
