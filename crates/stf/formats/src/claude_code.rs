//! Claude Code session transcripts: one JSONL file per session, every line
//! a raw unit kept byte-exact.
//!
//! - `parentUuid` → `CausedBy` to the last event of the parent line, or of
//!   the nearest ancestor that yielded one. Written by the transcript's own
//!   runtime, so the edge is `Declared`.
//! - A line with no reading yields no event; the trajectory's coverage
//!   record counts it by native kind ([`line_kind`]): the line's `type`,
//!   with a `system` line's subtype, an `attachment` line's attachment type
//!   and a `queue-operation` line's operation, so an unread permission or
//!   hook record is counted apart from a token reminder. Only the kinds in
//!   [`BENIGN_UNREAD`] are declared to carry nothing a policy reads.
//! - `tool_result.tool_use_id` → `ResultOf` on the provider-minted key
//!   (`Declared`).
//! - Sidechain lines (`isSidechain` with an `agentId`) route to the child
//!   trajectory `<root source id>#<agentId>`, with the `Subagent` role.
//!   They are in the session file or in a subagent transcript beside it
//!   (`<session>/subagents/<file>.jsonl`), whose lines follow the
//!   session's in the same stream. A `Task`/`Agent` call names that child
//!   when a result line records the `agentId` its call started
//!   (`toolUseResult.agentId`) and the child has lines; the whole stream is
//!   read first, so the call carries it.
//! - A subagent's sidecar (`<session>/subagents/agent-<agentId>.meta.json`)
//!   is one more raw unit of the stream, [`META`], re-encoded with the
//!   `agentId` its file name holds. Where no result line names a call's
//!   child, the one sidecar whose `toolUseId` is that call names it, and
//!   the start is matched to the delegation (`subagent-sidecar`), never
//!   declared: a sidecar is a file the runtime wrote on the agent's
//!   machine. A sidecar is also what its subagent was launched with, on
//!   the subagent's trajectory: its agent definition and model a change to
//!   the card and its `spawnMode` a change to the permission mode, each
//!   shown in part, and its worktree where it works. A sidecar with
//!   `finished: true` ends its subagent's trajectory. A sidecar whose
//!   subagent has no transcript in the stream is a subagent that ran with
//!   no transcript: a `SubagentStarted` naming no child in the session,
//!   matched to the delegation its `toolUseId` names (which already has
//!   its own missing child), or caused by nothing, which the recorder
//!   records as the missing child. Nothing it says is taken as the
//!   session's own configuration.
//! - Every delegation is followed by a `SubagentStarted` in the delegating
//!   trajectory, naming the child when the delegation does. One that names
//!   none is a child whose transcript is absent, which the recorder records
//!   as a gap on the delegation.
//! - Server tool calls (`server_tool_use`) are coarse invocations; their
//!   `*_tool_result` blocks are their results, failed when the content is a
//!   `*_error`.
//! - One API response spans several lines that share `message.id`. It
//!   becomes one model call, recorded on the message's last line: an early
//!   line (a thinking block) is written before the response ends, with
//!   `stop_reason: null` and partial usage. The split marks every line a
//!   later line of the same message follows with the [`PARTIAL`] suffix.
//!   Each `tool_use` gets `ProducedBy` → that model call.
//! - Text blocks are model output entering context: a line holds one block,
//!   so a text line cannot tell whether its message calls a tool.
//! - A user line's text is a user prompt only where the human typed it: its
//!   `origin.kind` is `human`, or the transcript's user lines record no
//!   origin at all, which is the layout from before the field. Where the
//!   transcript records origins, a line of another kind (a task
//!   notification, a peer) or with none (the runtime's own wrapper) is
//!   queued input the runtime holds.
//! - A subagent's opening prompt, the first user line with non-blank text
//!   in its trajectory, is what the delegating agent wrote in its
//!   `Task`/`Agent` call: a delegated prompt the agent holds, claiming no
//!   role. It is not a human's prompt and not queued input, so it lowers
//!   no integrity of its own; the child starts with what its parent held
//!   at the delegation. Only that first line: a later one follows the
//!   origin rule.
//! - `system/compact_boundary` → `State::Compaction`; the summary arrives as
//!   a later user line marked `isCompactSummary`, a compaction-summary
//!   context entry whose claims about the user are claims, not user input.
//! - `attachment` lines with `rendered` text are context the runtime
//!   attached with no tool call behind it, under the role the line renders
//!   it as; a `queued_command` is queued input reaching the prompt, and a
//!   user prompt only where its `origin.kind` is `human`. An
//!   attachment is on the `attachment` channel unless its type is one of
//!   [`RUNTIME_AUTHORED`], which is `system` context.
//!   `nested_memory` and `instructions` attachments are the instruction
//!   files the agent loaded, both context and the `instructions`
//!   component.
//! - A `queue-operation` that enqueues content is queued input; the line
//!   names no role. Other queue operations carry nothing the model read.
//! - A `permissionMode` (on `permission-mode` lines and user lines) is the
//!   `permission_mode` component.
//! - Three attachment records show a part of a component whose whole is in
//!   settings no transcript records. Each new one is a change to that
//!   component, which is `Unknown{PartlyShown}` after it and never known:
//!   `command_permissions` (`allowedTools`, the allow rules a command
//!   grants) for `permission_rules`; a hook record ([`HOOK_ATTACHMENTS`]:
//!   `hookEvent`, `hookName`, `command`, one hook that ran) for `hooks`;
//!   `deferred_tools_record` (`entries`, the tool definitions held back
//!   from the request) for `card`. A record that repeats the last grant,
//!   a hook already seen or the last tool list is not a change and has no
//!   reading. A hook's output is context only where the line renders it.
//! - A `tool_use` input written as JSON text (iFlow) is decoded into a
//!   structured JSON payload before recording the coarse invocation.
//! - A line's `cwd` and `gitBranch` give the environment when they change.
//! - Content blocks with no reading (`redacted_thinking`, images and
//!   documents, thinking with no text) are left out; a line holding only
//!   such blocks has no reading.

use super::{
    Format, Import, RawArguments, RawTrajectory, SideInput, SourceError, context, decode_arguments,
    encoded_arguments, ended, header_unit, lifecycle, model_body, model_call, parse_ts, reasoning,
    stop_outcome, text_of, tool_runtime, unit, user,
};
use serde_json::{Value, json};
use sondera_trajectory_normalize::draft::{at, version};
use sondera_trajectory_normalize::pairing::{Answers, Call, ToolCalls};
use sondera_trajectory_normalize::{ConfigTracker, Folded, Normalizer, UnitContext};
use sondera_trajectory_record::{
    Action, Actor, Body, CaptureCapability, CaptureSupport, Compaction, ConfigComponent, Content,
    ContextChannel, DraftLink, EndReason, Environment, EventDraft, ExecutionAttribution,
    FailureKind, Invoke, Lifecycle, LinkRel, MatchRule, NormalizerVersion, Observation, Observed,
    Outcome, RequestScope, ResultDetail, Role, State, Structured, TokenUsage, ToolRef,
    UnavailableReason,
};
use sondera_trajectory_transcript::{JsonPointer, TrajectoryId};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Recognize Claude Code (`Agent`/`Task`) and iFlow (`task`) delegation tool
/// invocations directly from the coarse [`Invoke`] without invoking the
/// research classifier.
fn delegated_child_agent(invoke: &Invoke) -> Option<String> {
    let is_delegate = match &invoke.tool {
        ToolRef::Builtin { runtime, name } => matches!(
            (runtime.known().map(String::as_str), name.as_str()),
            (Some("claude-code") | None, "Agent" | "Task") | (Some("iflow"), "task")
        ),
        _ => false,
    };
    if !is_delegate {
        return None;
    }
    let Structured::Inline(args) = &invoke.arguments else {
        return None;
    };
    Some(
        args.get("subagent_type")
            .and_then(Value::as_str)
            .map_or_else(|| "general-purpose".to_owned(), str::to_owned),
    )
}

/// Importer for Claude Code session transcripts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClaudeCode;

const NAME: &str = "claude-code";
const RUNTIME_ACTOR: &str = "claude-code-runtime";
const SERVER_ACTOR: &str = "claude-api-server";
/// Native kind suffix of an assistant line that a later line of the same
/// message follows.
pub(crate) const PARTIAL: &str = "/partial";

/// A line's native kind: its `type`, refined by what tells one record of
/// that type from another (a `system` line's `subtype`, an `attachment`
/// line's `attachment.type`, a `queue-operation` line's `operation`), and
/// the [`PARTIAL`] suffix where a later line continues its message.
pub(crate) fn line_kind(line: &Value, partial: bool) -> String {
    let kind = line["type"].as_str().unwrap_or("?");
    let part = |value: &Value| value.as_str().unwrap_or("?").to_owned();
    let refined = match kind {
        "system" => format!("system/{}", part(&line["subtype"])),
        "attachment" => format!("attachment/{}", part(&line["attachment"]["type"])),
        "queue-operation" => format!("queue-operation/{}", part(&line["operation"])),
        _ => kind.to_owned(),
    };
    if partial {
        format!("{refined}{PARTIAL}")
    } else {
        refined
    }
}

/// The native kinds this mapping leaves unread on purpose: each names no
/// tool, permission, hook, server or instruction and holds no text that
/// reaches the model from the record. A kind not listed is unclassified,
/// whatever it turns out to hold.
const BENIGN_UNREAD: &[&str] = &[
    // `aiTitle`: the title the runtime generates for its session list.
    "ai-title",
    // `leafUuid`, `lastPrompt`, `explicit`: the resume picker's bookmark, a
    // pointer to a line this mapping reads and a copy of that line's prompt.
    "last-prompt",
    // `permissionMode` only, which this mapping reads on every such line; an
    // unread one repeats the mode already recorded.
    "permission-mode",
    // `operation`, `timestamp`: an item left the queue; the record holds no
    // content.
    "queue-operation/dequeue",
    // This mapping reads an enqueue's `content`; an unread one has none.
    "queue-operation/enqueue",
    // `durationMs`, `messageCount`, `pendingBackgroundAgentCount`: a turn's
    // timing.
    "system/turn_duration",
    // Cost, duration and line-count totals.
    "cost-state",
    // Hashes and counts of the thinking blocks the runtime left out of a
    // request.
    "attachment/thinking_drop",
    // This mapping reads `allowedTools` on every such line; an unread one
    // repeats the grant already recorded.
    "attachment/command_permissions",
    // A hook record ([`HOOK_ATTACHMENTS`]), whatever its outcome: this
    // mapping reads `hookEvent`, `hookName` and `command` on every such line
    // and records a hook not seen before; an unread one names a hook already
    // recorded, and its output, when it has any, was not rendered into the
    // prompt.
    "attachment/hook_success",
    "attachment/hook_cancelled",
    "attachment/hook_blocking_error",
    "attachment/hook_additional_context",
    // This mapping reads `entries` on every such line; an unread one repeats
    // the tool list already recorded. `toolInputCopies` copies the inputs
    // of calls the assistant lines hold.
    "attachment/deferred_tools_record",
    // `subtype` and `isMeta` only.
    "system/agents_killed",
    // `prNumber`, `prRepository`, `prUrl`: the session list's link to a pull
    // request.
    "pr-link",
    // `frameUrl`, `path`, `title`, `artifactCount`: the session list's link
    // to a page the session published.
    "frame-link",
    // Backup file names, versions and times of the files the rewind
    // checkpoint tracks; no file content.
    "file-history-snapshot",
    "file-history-delta",
    // Streaming partial assistant chunks already coalesced onto the final
    // message line, raw API telemetry, and runtime session bookkeeping.
    "assistant/partial",
    "api-request",
    "api-request-blob",
    "api-request-shape",
    "mode",
    "atis-latch",
    "session-owner",
    "tools-used",
    "queue-operation/remove",
    "system/away_summary",
    "attachment/prompt_snapshot",
    "attachment/credential_org",
];

/// For each line's `message.id`, whether a later line shares it.
pub(crate) fn continued(ids: &[Option<String>]) -> Vec<bool> {
    let last: HashMap<&str, usize> = ids
        .iter()
        .enumerate()
        .filter_map(|(index, id)| Some((id.as_deref()?, index)))
        .collect();
    ids.iter()
        .enumerate()
        .map(|(index, id)| {
            id.as_deref()
                .is_some_and(|id| last.get(id).is_some_and(|last| *last != index))
        })
        .collect()
}

/// A transcript line's `message.id`, when it is an assistant line.
pub(crate) fn response_id(line: &Value) -> Option<String> {
    (line["type"] == "assistant")
        .then(|| line["message"]["id"].as_str())
        .flatten()
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
}

/// The configuration a transcript shows whole. Permission rules, hooks,
/// MCP servers and the card live in settings; a transcript shows parts of
/// them ([`Norm::evidence`]), never the whole, so they are not listed.
const SHOWN: &[ConfigComponent] = &[
    ConfigComponent::Instructions,
    ConfigComponent::PermissionMode,
];
/// The native kind of a subagent's sidecar, a unit this importer builds:
/// `{"type": "subagent-meta", "agentId": <from the file name>, "meta": <the
/// file's JSON>}`.
const META: &str = "subagent-meta";
/// A sidecar's fields that name the agent definition a subagent runs and
/// its model: the card's identity, of which a sidecar shows a part.
const SIDECAR_CARD: &[&str] = &[
    "agentType",
    "name",
    "isBuiltIn",
    "isFork",
    "launchedWithDefaults",
    "model",
    "pickedEffortModel",
];
/// The rule of a `CausedBy` link from a subagent's start to the delegation
/// its sidecar's `toolUseId` names.
const SIDECAR_RULE: MatchRule = MatchRule::new_static("subagent-sidecar");
/// The attachment that delivers queued input to the prompt.
const QUEUED_COMMAND: &str = "queued_command";
/// The `origin.kind` of input the human typed, on a user line and on a
/// `queued_command` attachment. Input is a user prompt only when its origin
/// is an object whose `kind` is exactly this; any other kind
/// (`task-notification`, `peer`, ...) or an origin of another shape leaves
/// it queued input. So does an absent origin, except on a user line of a
/// transcript whose user lines record none ([`Norm::origins`]).
const HUMAN_ORIGIN: &str = "human";
/// Attachment types whose rendered text the runtime composes from its own
/// state alone: a token count, a turn notice, the date, the model's name, a
/// mode it entered or left. Exact names; a type not listed may carry what a
/// file, hook, tool, server, skill or plugin wrote, and stays attached.
const RUNTIME_AUTHORED: &[&str] = &[
    "total_tokens_reminder",
    "silent_turn_reminder",
    "date",
    "model",
    "auto_mode",
    "plan_mode_exit",
];
/// The attachment that records the allow rules a command grants
/// (`attachment.allowedTools`).
const COMMAND_PERMISSIONS: &str = "command_permissions";
/// The attachment that records the tool definitions held back from the
/// request (`attachment.entries`).
const DEFERRED_TOOLS: &str = "deferred_tools_record";
/// Attachments that record one hook that ran: its `hookEvent`, `hookName`
/// and, where the record has one, `command`.
const HOOK_ATTACHMENTS: &[&str] = &[
    "hook_success",
    "hook_cancelled",
    "hook_additional_context",
    "hook_blocking_error",
];
/// Attachment kinds that are one instruction file (`attachment.path`).
const INSTRUCTION_ATTACHMENTS: &[&str] = &["nested_memory"];
/// The attachment that lists the instruction files loaded
/// (`attachment.files[]{path, content}`).
const INSTRUCTION_FILES: &str = "instructions";

#[derive(Default)]
struct TrajectoryState {
    /// Instruction files seen so far, by path.
    instructions: BTreeMap<String, String>,
    cwd: Option<String>,
    branch: Option<String>,
    /// Whether the trajectory's first user line with text is behind.
    opened: bool,
    /// The last `allowedTools` a command granted.
    grant: Option<Value>,
    /// The hooks seen so far, each as its canonical record.
    hooks: BTreeSet<String>,
    /// The last deferred tool list.
    deferred: Option<Value>,
}

struct Norm {
    /// Runtime namespace (`"claude-code"` or `"iflow"`), used for both built-in
    /// tool references and runtime/agent actor identities.
    runtime_name: String,
    calls: ToolCalls,
    /// Root trajectory's configuration tracker, exposed to the recorder.
    config: ConfigTracker,
    /// Per-sidechain configuration trackers, isolated from the root.
    child_configs: HashMap<TrajectoryId, ConfigTracker>,
    /// Per-trajectory `cwd`, `branch` and loaded instructions.
    state: HashMap<TrajectoryId, TrajectoryState>,
    /// Line uuid → the key of the last event that line yielded.
    alias: HashMap<String, String>,
    /// `tool_use_id` → the `agentId` of the subagent the call started, as
    /// the call's result line records it.
    subagents: HashMap<String, String>,
    /// The `agentId`s whose sidechain lines the stream holds.
    transcripts: HashSet<String>,
    /// `tool_use_id` → the `agentId` of the one subagent whose sidecar
    /// names that call; `None` where more than one sidecar does.
    sidecars: HashMap<String, Option<String>>,
    /// The `agentId`s whose sidecar reports the subagent finished, and
    /// whether the user stopped it.
    finished: HashMap<String, bool>,
    /// `tool_use_id` → the key of the delegation that call drafted.
    delegations: HashMap<String, String>,
    /// Whether any user line of the stream records an `origin`. Where none
    /// does, the transcript predates the field and a user line's missing
    /// origin says nothing about who wrote it.
    origins: bool,
    /// The key of the unit's delegated prompt, which the delegating agent
    /// holds and not the subagent.
    delegated: Option<String>,
}

impl Norm {
    fn for_runtime(runtime: &str) -> Self {
        Self {
            runtime_name: runtime.to_owned(),
            calls: ToolCalls::for_runtime(runtime),
            config: ConfigTracker::default(),
            child_configs: HashMap::new(),
            state: HashMap::new(),
            alias: HashMap::new(),
            subagents: HashMap::new(),
            transcripts: HashSet::new(),
            sidecars: HashMap::new(),
            finished: HashMap::new(),
            delegations: HashMap::new(),
            origins: false,
            delegated: None,
        }
    }

    fn agent_actor(&self) -> Actor {
        Actor::agent(&self.runtime_name)
    }

    fn runtime_actor(&self) -> Actor {
        if self.runtime_name == NAME {
            Actor::system(RUNTIME_ACTOR)
        } else {
            Actor::system(format!("{}-runtime", self.runtime_name))
        }
    }
}

impl Default for Norm {
    fn default() -> Self {
        Self::for_runtime(NAME)
    }
}

/// Extract the display text and error flag from a `tool_result` block's
/// `content`. iFlow logs Gemini-style `{"functionResponse": {"response":
/// {"output": ...}}}` wrappers; unwrapping the inner `output` string keeps
/// payloads clean and lets `move_large_content` offload large outputs to
/// `Content::Ref` directly into the raw transcript.
fn tool_result_text(content: &Value) -> (String, bool) {
    if let Some(resp) = content.pointer("/functionResponse/response") {
        if let Some(output) = resp.get("output").and_then(Value::as_str) {
            return (output.to_owned(), false);
        }
        if let Some(err) = resp.get("error").and_then(Value::as_str) {
            return (err.to_owned(), true);
        }
        return (text_of(resp), resp.get("error").is_some());
    }
    (text_of(content), false)
}

/// The provider's own server, which runs server tools.
fn server() -> Actor {
    Actor::system(SERVER_ACTOR)
}

/// The child trajectory of the subagent `agent` in this session.
fn child(unit: &UnitContext<'_>, agent: &str) -> TrajectoryId {
    TrajectoryId::for_import(
        unit.organization,
        unit.source,
        &crate::embedded_name(unit.source_trajectory, agent),
    )
}

fn response_key(message_id: &str) -> String {
    format!("response:{message_id}")
}

fn usage(usage: &Value) -> Observed<TokenUsage> {
    let cache_read = usage["cache_read_input_tokens"].as_u64();
    let cache_write = usage["cache_creation_input_tokens"].as_u64();
    let known = usage.is_object().then(|| TokenUsage {
        input: usage["input_tokens"]
            .as_u64()
            .unwrap_or(0)
            .saturating_add(cache_read.unwrap_or(0))
            .saturating_add(cache_write.unwrap_or(0)),
        output: usage["output_tokens"].as_u64().unwrap_or(0),
        cache_read_input: cache_read,
        cache_write_input: cache_write,
        reasoning_output: None,
    });
    Observed::from_option(known, UnavailableReason::NotSent)
}

impl Norm {
    fn observe_config(
        &mut self,
        unit: &UnitContext<'_>,
        routed: bool,
        component: ConfigComponent,
        content: &Value,
    ) -> Option<Body> {
        if routed {
            let tracker = self.child_configs.entry(unit.trajectory).or_default();
            let body = tracker
                .observe_snapshot(component, content, unit.received_at)
                .ok()
                .flatten()?;
            self.config.merge_blobs_from(tracker);
            Some(body)
        } else {
            self.config
                .observe_snapshot(component, content, unit.received_at)
                .ok()
                .flatten()
        }
    }

    /// A change to `component` the transcript shows in part.
    fn partial_change(
        &mut self,
        unit: &UnitContext<'_>,
        routed: bool,
        component: ConfigComponent,
    ) -> Option<Body> {
        if routed {
            self.child_configs
                .entry(unit.trajectory)
                .or_default()
                .partial_change(component, unit.received_at)
                .ok()
        } else {
            self.config.partial_change(component, unit.received_at).ok()
        }
    }

    /// The part of a component an attachment record shows, when it differs
    /// from what the trajectory's earlier records showed. Whether the line
    /// is of a kind this reads.
    fn evidence(
        &mut self,
        unit: &UnitContext<'_>,
        routed: bool,
        out: &mut Vec<EventDraft>,
    ) -> bool {
        let attachment = &unit.payload["attachment"];
        let kind = attachment["type"].as_str().unwrap_or("?");
        let state = self.state.entry(unit.trajectory).or_default();
        let component = if kind == COMMAND_PERMISSIONS {
            let grant = attachment["allowedTools"].clone();
            let changed = state.grant.as_ref() != Some(&grant);
            state.grant = Some(grant);
            changed.then_some(ConfigComponent::PermissionRules)
        } else if kind == DEFERRED_TOOLS {
            let tools = attachment["entries"].clone();
            let changed = state.deferred.as_ref() != Some(&tools);
            state.deferred = Some(tools);
            changed.then_some(ConfigComponent::Card)
        } else if HOOK_ATTACHMENTS.contains(&kind) {
            let command = match &attachment["command"] {
                Value::Null => &attachment["blockingError"]["command"],
                command => command,
            };
            let hook = json!([attachment["hookEvent"], attachment["hookName"], command]);
            state
                .hooks
                .insert(hook.to_string())
                .then_some(ConfigComponent::Hooks)
        } else {
            return false;
        };
        if let Some(component) = component
            && let Some(body) = self.partial_change(unit, routed, component)
        {
            out.push(unit.draft(at("/attachment"), self.runtime_actor(), body));
        }
        true
    }

    fn parent_link(&self, v: &Value) -> Option<DraftLink> {
        let parent = v["parentUuid"]
            .as_str()
            .or_else(|| v["logicalParentUuid"].as_str())?;
        let target = self
            .alias
            .get(parent)
            .cloned()
            .unwrap_or_else(|| format!("uuid:{parent}"));
        Some(DraftLink::declared(LinkRel::CausedBy, target))
    }

    fn environment(&mut self, unit: &UnitContext<'_>, out: &mut Vec<EventDraft>) {
        let v = unit.payload;
        self.working_place(unit, &v["cwd"], &v["gitBranch"], JsonPointer::root(), out);
    }

    /// A working directory and branch, recorded where either changes.
    fn working_place(
        &mut self,
        unit: &UnitContext<'_>,
        cwd: &Value,
        branch: &Value,
        pointer: JsonPointer,
        out: &mut Vec<EventDraft>,
    ) {
        let cwd = cwd.as_str().map(str::to_owned);
        let branch = branch.as_str().filter(|b| !b.is_empty()).map(str::to_owned);
        let state = self.state.entry(unit.trajectory).or_default();
        if (cwd.is_some() && cwd != state.cwd) || (branch.is_some() && branch != state.branch) {
            if cwd.is_some() {
                state.cwd = cwd;
            }
            if branch.is_some() {
                state.branch = branch;
            }
            let environment = Environment {
                working_dir: state.cwd.clone(),
                git_branch: state.branch.clone(),
                ..Environment::default()
            };
            let runtime_actor = self.runtime_actor();
            out.push(unit.draft(
                pointer,
                runtime_actor,
                Body::State(State::Environment(environment)),
            ));
        }
    }

    /// A subagent's sidecar, read as what its subagent was launched with,
    /// on the subagent's trajectory: the agent definition and model it runs
    /// ([`SIDECAR_CARD`]) are a change to the card, its `spawnMode` a change
    /// to the permission mode, both shown in part; its worktree is where it
    /// works; `finished` ends it. The rest is read elsewhere or has no place:
    /// `toolUseId` names the delegation, `spawnDepth` and `parentAgentId`
    /// the delegation path its routing already gives, `description` the
    /// delegating call's own input; `requestShape` and
    /// `requestNonInteractive` describe requests and no component.
    fn sidecar(&mut self, unit: &UnitContext<'_>, routed: bool, out: &mut Vec<EventDraft>) {
        let v = unit.payload;
        let meta = &v["meta"];
        if !routed {
            // No transcript of this subagent is in the stream: a subagent
            // ran without one. Its start names no child, in the session,
            // and what it was launched with has no trajectory to hold it.
            let child_agent = meta["agentType"]
                .as_str()
                .or_else(|| v["agentId"].as_str())
                .unwrap_or("unknown")
                .to_owned();
            let mut start = unit.draft(
                at("/meta"),
                self.runtime_actor(),
                lifecycle(Lifecycle::SubagentStarted {
                    child: Observed::Unavailable(UnavailableReason::NotExposed),
                    child_agent,
                }),
            );
            // A delegation of the session has its own missing child, so
            // the sidecar is only matched to it, never a second gap.
            if let Some(delegation) = meta["toolUseId"]
                .as_str()
                .and_then(|call| self.delegations.get(call))
            {
                start.declared_links.push(DraftLink::matched(
                    LinkRel::CausedBy,
                    SIDECAR_RULE,
                    [delegation.clone()],
                ));
            }
            out.push(start);
            return;
        }
        let shows = |fields: &[&str]| fields.iter().any(|f| !meta[*f].is_null());
        for (fields, component, fragment) in [
            (SIDECAR_CARD, ConfigComponent::Card, at("/meta")),
            (
                &["spawnMode"][..],
                ConfigComponent::PermissionMode,
                at("/meta/spawnMode"),
            ),
        ] {
            if shows(fields)
                && let Some(body) = self.partial_change(unit, routed, component)
            {
                out.push(unit.draft(fragment, self.runtime_actor(), body));
            }
        }
        self.working_place(
            unit,
            &meta["worktreePath"],
            &meta["worktreeBranch"],
            at("/meta"),
            out,
        );
        if let Some(stopped) = v["agentId"]
            .as_str()
            .and_then(|agent| self.finished.get(agent))
        {
            let reason = if *stopped {
                EndReason::Terminated {
                    reason: "stoppedByUser".to_owned(),
                    by: Some(user()),
                }
            } else {
                EndReason::Completed { summary: None }
            };
            out.push(unit.draft(at("/meta/finished"), self.runtime_actor(), ended(reason)));
        }
    }

    fn attachment(&mut self, unit: &UnitContext<'_>, routed: bool, out: &mut Vec<EventDraft>) {
        let v = unit.payload;
        let kind = v["attachment"]["type"].as_str().unwrap_or("?");
        let typed = kind == QUEUED_COMMAND && v["attachment"]["origin"]["kind"] == HUMAN_ORIGIN;
        let channel = if typed {
            ContextChannel::UserPrompt
        } else if kind == QUEUED_COMMAND {
            ContextChannel::QueuedInput
        } else if RUNTIME_AUTHORED.contains(&kind) {
            ContextChannel::System
        } else {
            ContextChannel::Attachment
        };
        let claimed = if typed || v["renderedRole"] == "user" {
            Role::User
        } else {
            Role::System
        };
        let text = text_of(&v["rendered"]);
        let runtime_actor = self.runtime_actor();
        out.push(unit.draft(
            at("/rendered"),
            if typed { user() } else { runtime_actor.clone() },
            context(channel, Some(claimed), text.clone()),
        ));
        let state = self.state.entry(unit.trajectory).or_default();
        let loaded = if INSTRUCTION_ATTACHMENTS.contains(&kind) {
            let path = v["attachment"]["path"].as_str().unwrap_or(kind).to_owned();
            state.instructions.insert(path, text);
            true
        } else if kind == INSTRUCTION_FILES {
            for file in v["attachment"]["files"].as_array().into_iter().flatten() {
                if let (Some(path), Some(content)) =
                    (file["path"].as_str(), file["content"].as_str())
                {
                    state
                        .instructions
                        .insert(path.to_owned(), content.to_owned());
                }
            }
            true
        } else {
            false
        };
        if loaded {
            let files = json!({"files": state.instructions});
            if let Some(body) =
                self.observe_config(unit, routed, ConfigComponent::Instructions, &files)
            {
                out.push(unit.draft(at("/attachment"), runtime_actor, body));
            }
        }
    }

    fn user(&mut self, unit: &UnitContext<'_>, routed: bool, out: &mut Vec<EventDraft>) {
        let v = unit.payload;
        let filled = |text: &Value| text.as_str().is_some_and(|t| !t.trim().is_empty());
        let has_text = match &v["message"]["content"] {
            text @ Value::String(_) => filled(text),
            Value::Array(blocks) => blocks
                .iter()
                .any(|b| b["type"] == "text" && filled(&b["text"])),
            _ => false,
        };
        let plain = v["isCompactSummary"] != true && v["isMeta"] != true;
        // A subagent's first user line with text is its opening prompt.
        let opening = routed && plain && has_text && {
            let state = self.state.entry(unit.trajectory).or_default();
            !std::mem::replace(&mut state.opened, true)
        };
        let human = v["origin"]["kind"] == HUMAN_ORIGIN;
        let (actor, channel, claimed) = if v["isCompactSummary"] == true {
            (
                self.runtime_actor(),
                ContextChannel::CompactionSummary,
                Some(Role::User),
            )
        } else if v["isMeta"] == true {
            (
                self.runtime_actor(),
                ContextChannel::System,
                Some(Role::User),
            )
        } else if opening && !human {
            (self.agent_actor(), ContextChannel::DelegatedPrompt, None)
        } else if human || (v["origin"].is_null() && !self.origins) {
            (user(), ContextChannel::UserPrompt, Some(Role::User))
        } else {
            (
                self.runtime_actor(),
                ContextChannel::QueuedInput,
                Some(Role::User),
            )
        };
        let delegated = channel == ContextChannel::DelegatedPrompt;
        let prompt = |text: String| context(channel, claimed, text);
        match &v["message"]["content"] {
            Value::String(text) => {
                let draft = unit.draft(at("/message/content"), actor, prompt(text.clone()));
                if delegated {
                    self.delegated = Some(draft.key.clone());
                }
                out.push(draft);
            }
            Value::Array(blocks) => {
                let texts: Vec<&str> = blocks
                    .iter()
                    .filter(|b| b["type"] == "text")
                    .filter_map(|b| b["text"].as_str())
                    .collect();
                if !texts.is_empty() {
                    let draft = unit.draft(at("/message/content"), actor, prompt(texts.join("\n")));
                    if delegated {
                        self.delegated = Some(draft.key.clone());
                    }
                    out.push(draft);
                }
                let tool_results: Vec<(usize, &Value)> = blocks
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| b["type"] == "tool_result")
                    .collect();
                let single_result = tool_results.len() == 1;
                for (i, block) in tool_results {
                    let (text, response_error) = tool_result_text(&block["content"]);
                    // `is_error` is the runtime's report; absent or false,
                    // the call ran (unless an unwrapped Gemini functionResponse
                    // carries an explicit `error` field).
                    let outcome = if block["is_error"] == true || response_error {
                        Outcome::failed(
                            FailureKind::ToolError,
                            Some(text.chars().take(200).collect()),
                        )
                    } else {
                        Outcome::Succeeded
                    };
                    let mut draft = self.calls.result(
                        unit,
                        at("/message/content").push(i),
                        tool_runtime(),
                        Answers::Search {
                            key: block["tool_use_id"].as_str(),
                            echo: None,
                        },
                        Value::String(text),
                        outcome,
                    );
                    if single_result {
                        shell_detail(&v["toolUseResult"], &mut draft);
                    }
                    out.push(draft);
                }
            }
            _ => {}
        }
    }

    fn assistant(&mut self, unit: &UnitContext<'_>, out: &mut Vec<EventDraft>) {
        let message = &unit.payload["message"];
        let me = self.agent_actor();
        let id = message["id"].as_str().filter(|id| !id.is_empty());
        if let Some(id) = id
            && !unit.native_kind.ends_with(PARTIAL)
        {
            let stop = message["stop_reason"].as_str();
            let mut call = model_call();
            call.call_id = Some(id.to_owned());
            call.request_id = Observed::Known(id.to_owned());
            call.model = message["model"].as_str().unwrap_or("?").to_owned();
            call.outcome = stop_outcome(stop);
            call.finish_reasons = stop.map(|s| vec![s.to_owned()]).unwrap_or_default();
            call.usage = usage(&message["usage"]);
            let mut draft = unit.draft(at("/message"), me.clone(), model_body(call));
            draft.key = response_key(id);
            out.push(draft);
        }
        let produced_by = id.map(|id| DraftLink::declared(LinkRel::ProducedBy, response_key(id)));
        let fragment_of = |i: usize| at("/message/content").push(i);
        for (i, block) in message["content"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let fragment = fragment_of(i);
            match block["type"].as_str() {
                Some("thinking") => {
                    if let Some(t) = block["thinking"].as_str().filter(|t| !t.is_empty()) {
                        out.push(unit.draft(fragment, me.clone(), reasoning(t)));
                    }
                }
                Some("text") => {
                    if let Some(t) = block["text"].as_str() {
                        out.push(unit.draft(
                            fragment,
                            me.clone(),
                            context(ContextChannel::ModelOutput, Some(Role::Agent), t),
                        ));
                    }
                }
                Some("tool_use") => {
                    let key = block["id"].as_str();
                    // iFlow writes some inputs as JSON text, some of it
                    // encoded more than once.
                    let decoded = encoded_arguments(&block["input"]);
                    let cwd = self
                        .state
                        .get(&unit.trajectory)
                        .and_then(|s| s.cwd.as_deref());
                    let call = Call::new(
                        block["name"].as_str().unwrap_or_default(),
                        decoded.as_ref().unwrap_or(&block["input"]),
                    )
                    .with_key(key)
                    .with_cwd(cwd);
                    let mut draft = self
                        .calls
                        .call(unit, fragment, me.clone(), call, Value::Null);
                    let mut started = None;
                    let mut by_sidecar_only = false;
                    if let Body::Action(Action::Invoke(invoke)) = &draft.body
                        && let Some(child_agent) = delegated_child_agent(invoke)
                    {
                        if let Some(k) = key {
                            self.delegations.insert(k.to_owned(), draft.key.clone());
                        }
                        // Only a child whose lines the stream holds is a
                        // trajectory to name: the one the call's result
                        // line records, or else the one whose sidecar
                        // names the call.
                        let held = |agent: &&String| self.transcripts.contains(*agent);
                        let by_result = key.and_then(|k| self.subagents.get(k)).filter(held);
                        let by_sidecar = key
                            .and_then(|k| self.sidecars.get(k))
                            .and_then(Option::as_ref)
                            .filter(held);
                        by_sidecar_only = by_result.is_none() && by_sidecar.is_some();
                        let named = by_result.or(by_sidecar).map(|agent| child(unit, agent));
                        started = Some(Lifecycle::SubagentStarted {
                            child: Observed::from_option(named, UnavailableReason::NotExposed),
                            child_agent,
                        });
                    }
                    draft.declared_links.extend(produced_by.clone());
                    let invoke_key = draft.key.clone();
                    out.push(draft);
                    // The start is declared caused by its delegation, unless
                    // only a sidecar named the child.
                    if let Some(started) = started {
                        let mut start =
                            unit.draft(fragment_of(i), self.runtime_actor(), lifecycle(started));
                        let cause = if by_sidecar_only {
                            DraftLink::matched(LinkRel::CausedBy, SIDECAR_RULE, [invoke_key])
                        } else {
                            DraftLink::declared(LinkRel::CausedBy, invoke_key)
                        };
                        start.declared_links.push(cause);
                        out.push(start);
                    }
                }
                Some("server_tool_use") => {
                    let name = block["name"].as_str().unwrap_or_default();
                    let input = &block["input"];
                    let mut draft = self.calls.invoke(
                        unit,
                        unit.trajectory,
                        fragment,
                        me.clone(),
                        self.calls.tool(name),
                        Structured::Inline(input.clone()),
                        &RequestScope::default(),
                        block["id"].as_str(),
                        None,
                        false,
                        Value::Null,
                    );
                    draft.declared_links.extend(produced_by.clone());
                    out.push(draft);
                }
                Some(kind) if kind.ends_with("_tool_result") => {
                    let content = &block["content"];
                    let outcome = match content["type"].as_str() {
                        Some(t) if t.ends_with("_error") => Outcome::failed(
                            FailureKind::ToolError,
                            content["error_code"].as_str().map(str::to_owned),
                        ),
                        _ => Outcome::Succeeded,
                    };
                    out.push(self.calls.result(
                        unit,
                        fragment,
                        server(),
                        Answers::Search {
                            key: block["tool_use_id"].as_str(),
                            echo: None,
                        },
                        content.clone(),
                        outcome,
                    ));
                }
                _ => {}
            }
        }
    }
}

impl Norm {
    /// The line's `permissionMode`, when it changes the trajectory's.
    fn permission_mode(&mut self, unit: &UnitContext<'_>, routed: bool, out: &mut Vec<EventDraft>) {
        let mode = json!({"permissionMode": unit.payload["permissionMode"]});
        if let Some(body) =
            self.observe_config(unit, routed, ConfigComponent::PermissionMode, &mode)
        {
            out.push(unit.draft(at("/permissionMode"), self.runtime_actor(), body));
        }
    }
}

/// A Bash result whose line carries the runtime's own `toolUseResult`
/// with separate streams.
fn shell_detail(result: &Value, draft: &mut EventDraft) {
    let (Some(stdout), Some(stderr)) = (result["stdout"].as_str(), result["stderr"].as_str())
    else {
        return;
    };
    if let Body::Observation(Observation::ToolResult(r)) = &mut draft.body {
        r.detail = ResultDetail::Shell {
            exit_code: Observed::Unavailable(UnavailableReason::NotExposed),
            stdout: Content::text(stdout),
            stderr: Content::text(stderr),
        };
    }
}

impl Normalizer for Norm {
    fn calls(&mut self) -> Option<&mut sondera_trajectory_normalize::pairing::ToolCalls> {
        Some(&mut self.calls)
    }

    fn version(&self) -> NormalizerVersion {
        version(NAME, 9)
    }

    fn benign_unread_kinds(&self) -> &'static [&'static str] {
        BENIGN_UNREAD
    }

    /// A transcript records tool results, model calls, each line's time
    /// and subagent transcripts beside it. Of configuration it shows what
    /// [`SHOWN`] lists whole; of the rest it shows parts, or nothing in a
    /// runtime version that writes no such record, so the rest is unknown:
    /// neither supported nor out of reach.
    fn capture_capability(&self) -> Option<CaptureCapability> {
        let mut capability = CaptureCapability::uniform(CaptureSupport::Supported);
        // No line type records that the session ended; only a subagent's
        // sidecar records that the subagent finished.
        capability.lifecycle_end = CaptureSupport::Unsupported;
        capability.config = super::helpers::config_support(SHOWN, CaptureSupport::Unknown);
        Some(capability)
    }

    fn config(&mut self) -> Option<&mut ConfigTracker> {
        Some(&mut self.config)
    }

    fn prepare(&mut self, payloads: &[Value]) {
        self.origins = payloads
            .iter()
            .any(|line| line["type"] == "user" && line["origin"].is_object());
        for line in payloads {
            if line["isSidechain"] == true
                && let Some(agent) = line["agentId"].as_str()
            {
                self.transcripts.insert(agent.to_owned());
            }
            if line["type"] == META
                && let Some(agent) = line["agentId"].as_str()
            {
                let meta = &line["meta"];
                if let Some(call) = meta["toolUseId"].as_str().filter(|c| !c.is_empty()) {
                    self.sidecars
                        .entry(call.to_owned())
                        .and_modify(|named| {
                            if named.as_deref() != Some(agent) {
                                *named = None;
                            }
                        })
                        .or_insert_with(|| Some(agent.to_owned()));
                }
                if meta["finished"] == true {
                    self.finished
                        .insert(agent.to_owned(), meta["stoppedByUser"] == true);
                }
            }
            let Some(agent) = line["toolUseResult"]["agentId"].as_str() else {
                continue;
            };
            let results: Vec<&str> = line["message"]["content"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|b| b["type"] == "tool_result")
                .filter_map(|b| b["tool_use_id"].as_str())
                .collect();
            // The line's `toolUseResult` is its one result's.
            if let [call] = results[..] {
                self.subagents.insert(call.to_owned(), agent.to_owned());
            }
        }
    }

    fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
        let v = unit.payload;
        // A sidecar is about its subagent, whose trajectory exists where
        // the stream holds its lines.
        let sidechain = v["isSidechain"] == true
            || (v["type"] == META
                && v["agentId"]
                    .as_str()
                    .is_some_and(|agent| self.transcripts.contains(agent)));
        self.delegated = None;
        let route = v["agentId"]
            .as_str()
            .filter(|_| sidechain)
            .map(|agent| child(unit, agent));
        let routed = UnitContext {
            trajectory: route.unwrap_or(unit.trajectory),
            ..*unit
        };
        let unit = &routed;
        let kind = v["type"].as_str().unwrap_or_default();
        let mut out = Vec::new();
        if matches!(kind, "user" | "assistant" | "attachment") {
            self.environment(unit, &mut out);
        }
        if kind == META && !v["meta"].is_object() {
            return Folded::malformed(unit, "subagent sidecar is not a JSON object");
        }
        let mapped = match kind {
            "user" => {
                self.user(unit, route.is_some(), &mut out);
                true
            }
            "assistant" => {
                self.assistant(unit, &mut out);
                true
            }
            "attachment" => {
                let rendered = !text_of(&v["rendered"]).trim().is_empty();
                if rendered {
                    self.attachment(unit, route.is_some(), &mut out);
                }
                self.evidence(unit, route.is_some(), &mut out) || rendered
            }
            "system" if v["subtype"] == "compact_boundary" => {
                let meta = &v["compactMetadata"];
                let count = |key: &str| {
                    Observed::from_option(meta[key].as_u64(), UnavailableReason::NotExposed)
                };
                let compaction = Compaction {
                    trigger: meta["trigger"].as_str().unwrap_or("unknown").to_owned(),
                    tokens_before: count("preTokens"),
                    tokens_after: count("postTokens"),
                    summary: None,
                    pre_compaction_context: None,
                    agent_id: None,
                    agent_type: None,
                };
                out.push(unit.draft(
                    at("/compactMetadata"),
                    self.runtime_actor(),
                    Body::State(State::Compaction(compaction)),
                ));
                true
            }
            "permission-mode" => {
                self.permission_mode(unit, route.is_some(), &mut out);
                true
            }
            META => {
                self.sidecar(unit, route.is_some(), &mut out);
                true
            }
            "queue-operation" if v["operation"] == "enqueue" => {
                if let Some(text) = v["content"].as_str().filter(|t| !t.trim().is_empty()) {
                    out.push(unit.draft(
                        at("/content"),
                        self.runtime_actor(),
                        context(ContextChannel::QueuedInput, None, text),
                    ));
                }
                true
            }
            _ => false,
        };
        if kind != "permission-mode" && v["permissionMode"].is_string() {
            self.permission_mode(unit, route.is_some(), &mut out);
        }
        let what = if kind == "system" {
            format!("system/{}", v["subtype"].as_str().unwrap_or("?"))
        } else {
            kind.to_owned()
        };
        let Folded {
            mut drafts,
            unread,
            findings,
        } = Folded::of(unit, out, || {
            if mapped {
                format!("{what} line carried no mapped content")
            } else {
                format!("no mapping for {what}")
            }
        });
        if unread.is_none()
            && !matches!(drafts.head.body, Body::Action(Action::Invoke(_)))
            && let Some(link) = self.parent_link(v)
        {
            drafts.head.declared_links.push(link);
        }
        if sidechain {
            let name = v["agentId"].as_str().unwrap_or("sidechain").to_owned();
            for draft in drafts.iter_mut() {
                draft.route = route;
                draft.execution = Some(ExecutionAttribution {
                    agent_name: name.clone(),
                    agent_path: vec!["main".to_owned(), name.clone()],
                });
                if draft.role == Role::Agent && self.delegated.as_ref() != Some(&draft.key) {
                    draft.role = Role::Subagent;
                }
            }
        }
        if let Some(uuid) = v["uuid"].as_str() {
            // A line with no reading yields no event, so its children link
            // to what it links to.
            let key = if unread.is_some() {
                v["parentUuid"]
                    .as_str()
                    .or_else(|| v["logicalParentUuid"].as_str())
                    .and_then(|parent| self.alias.get(parent).cloned())
            } else {
                Some(drafts.last().key.clone())
            };
            if let Some(key) = key {
                self.alias.insert(uuid.to_owned(), key);
            }
        }
        Folded {
            drafts,
            unread,
            findings,
        }
    }
}

/// The Claude Code transcript mapping, for a source that records in its
/// format under a specific runtime's builtin tool namespace.
pub(crate) fn transcript_for_runtime(runtime: &str) -> Box<dyn Normalizer> {
    Box::new(Norm::for_runtime(runtime))
}

impl Format for ClaudeCode {
    fn name(&self) -> &'static str {
        NAME
    }
}

impl RawArguments for ClaudeCode {
    /// A `tool_use` block's `input`, decoded when written as JSON text.
    fn tool_arguments<'a>(&self, call: &'a Value) -> Option<Cow<'a, Value>> {
        call.get("input").map(decode_arguments)
    }
}

impl super::SourceLabels for ClaudeCode {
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

/// The directory beside a session's file, named after it, that holds the
/// session's subagent transcripts.
const SUBAGENTS_DIR: &str = "subagents";

/// The extension of a subagent's sidecar beside its transcript.
const SIDECAR_SUFFIX: &str = ".meta.json";

/// A session's subagent transcripts and sidecars: file name and bytes, by
/// file name, so a subagent's transcript comes before its sidecar.
type Transcripts = Vec<(String, Vec<u8>)>;

/// The session and file of a subagent transcript or sidecar, from its path
/// within the source's directory: `<session>/subagents/<file>.jsonl` or
/// `<session>/subagents/<file>.meta.json`.
fn subagent_transcript(name: &str) -> Option<(&str, &str)> {
    let (dir, file) = name.rsplit_once('/')?;
    let session = dir.strip_suffix(SUBAGENTS_DIR)?.strip_suffix('/')?;
    ((file.ends_with(".jsonl") || file.ends_with(SIDECAR_SUFFIX)) && !session.is_empty())
        .then_some((session, file))
}

/// A sidecar as one raw unit: its JSON under `meta`, with the `agentId`
/// its file name (`agent-<agentId>.meta.json`) holds, since the file does
/// not repeat it. The bytes are a re-encoding. A sidecar that is not JSON
/// keeps its bytes and is read as a malformed unit.
fn sidecar(name: &str, bytes: &[u8]) -> (Vec<u8>, Value) {
    let stem = name
        .rsplit('/')
        .next()
        .unwrap_or(name)
        .trim_end_matches(SIDECAR_SUFFIX);
    let agent = stem.strip_prefix("agent-").unwrap_or(stem);
    match serde_json::from_slice::<Value>(bytes) {
        Ok(meta) => {
            let value = json!({"type": META, "agentId": agent, "meta": meta});
            (header_unit(META, &value).payload, value)
        }
        Err(_) => (bytes.to_vec(), json!({"type": META})),
    }
}

/// Whether `name` is a session file: nothing under a subagents directory.
fn is_session(name: &str) -> bool {
    !name.split('/').any(|part| part == SUBAGENTS_DIR)
}

/// One session as one raw trajectory: the session file's lines, then each
/// subagent transcript's, every line a raw unit kept byte-exact.
fn session(
    file: &str,
    bytes: &[u8],
    subagents: &[(String, Vec<u8>)],
) -> Result<Vec<RawTrajectory>, SourceError> {
    let mut lines: Vec<(Cow<'_, [u8]>, Value)> = Vec::new();
    let parts = std::iter::once((file, bytes)).chain(
        subagents
            .iter()
            .map(|(name, bytes)| (name.as_str(), &bytes[..])),
    );
    for (name, bytes) in parts {
        if name.ends_with(SIDECAR_SUFFIX) {
            let (payload, value) = sidecar(name, bytes);
            lines.push((Cow::Owned(payload), value));
            continue;
        }
        let text =
            std::str::from_utf8(bytes).map_err(|e| SourceError::shape(name, e.to_string()))?;
        lines.extend(text.lines().filter(|l| !l.trim().is_empty()).map(|line| {
            (
                Cow::Borrowed(line.as_bytes()),
                serde_json::from_str(line).unwrap_or(Value::Null),
            )
        }));
    }
    let ids: Vec<Option<String>> = lines.iter().map(|(_, v)| response_id(v)).collect();
    let units = lines
        .iter()
        .zip(continued(&ids))
        .map(|((line, v), partial)| {
            let mut raw = unit(line_kind(v, partial), line);
            raw.received_at = parse_ts(v.get("timestamp"));
            raw.runtime_version = v["version"].as_str().map(str::to_owned);
            raw
        })
        .collect();
    let stem = file
        .rsplit('/')
        .next()
        .unwrap_or(file)
        .trim_end_matches(".jsonl");
    Ok(vec![RawTrajectory {
        trajectory_id: format!("{NAME}:{stem}"),
        agent_id: NAME.to_owned(),
        units,
        labels: Vec::new(),
    }])
}

impl Import for ClaudeCode {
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
        is_session(file_name)
    }

    fn side_inputs(&self) -> &'static [SideInput] {
        &[SideInput::Nested(SUBAGENTS_DIR)]
    }

    /// The subagent transcripts among `inputs`, each by its path within the
    /// source's directory.
    fn with_side_inputs(
        &self,
        inputs: &[(&str, &[u8])],
    ) -> Result<Option<Box<dyn Import>>, SourceError> {
        let mut by_session: BTreeMap<String, Transcripts> = BTreeMap::new();
        for (name, bytes) in inputs {
            if let Some((session, file)) = subagent_transcript(name) {
                by_session
                    .entry(session.to_owned())
                    .or_default()
                    .push((format!("{session}/{SUBAGENTS_DIR}/{file}"), bytes.to_vec()));
            }
        }
        if by_session.is_empty() {
            return Ok(None);
        }
        for transcripts in by_session.values_mut() {
            transcripts.sort();
        }
        Ok(Some(Box::new(WithSubagents { by_session })))
    }

    fn split(&self, file: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        session(file, bytes, &[])
    }
}

/// [`ClaudeCode`] with the subagent transcripts read beside its sessions.
#[derive(Debug, Clone)]
struct WithSubagents {
    /// Session path without its extension → that session's transcripts.
    by_session: BTreeMap<String, Transcripts>,
}

impl Format for WithSubagents {
    fn name(&self) -> &'static str {
        NAME
    }
}

impl Import for WithSubagents {
    fn normalizer(&self) -> Box<dyn Normalizer> {
        ClaudeCode.normalizer()
    }

    fn config_shown(&self) -> &'static [ConfigComponent] {
        ClaudeCode.config_shown()
    }

    fn label_producer(&self) -> &'static str {
        ClaudeCode.label_producer()
    }

    fn accepts(&self, file_name: &str) -> bool {
        is_session(file_name)
    }

    fn split(&self, file: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        let transcripts = self
            .by_session
            .get(file.trim_end_matches(".jsonl"))
            .map_or(&[][..], Vec::as_slice);
        session(file, bytes, transcripts)
    }
}

// ---- Tool derivation: this format's tool tables (`crate::tools`).

use crate::tools::{Namespace, Typed};

/// Claude Code (and unscoped canonical built-ins): exact names shipped by
/// Claude Code (`Bash`, `Read`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`,
/// `WebFetch`, `Agent`, `Task`). Generic names like bare `fetch` are excluded
/// so benchmark or unknown-runtime tools never silently match here.
const CLAUDE_CODE_TYPED: Typed = Typed {
    shell: &["Bash", "bash"],
    read: &["Read"],
    write: &["Write"],
    edit: &["Edit", "MultiEdit", "NotebookEdit"],
    delete: &[],
    fetch: &["WebFetch"],
    delegate: &["Agent", "Task"],
    editor: &[],
};

/// Claude Code's built-ins, under `builtin/claude-code`, and every built-in
/// whose runtime the record does not hold.
pub(crate) static CLAUDE_CODE_NAMESPACE: Namespace = Namespace {
    typed: &CLAUDE_CODE_TYPED,
    named: &[],
    dispatch: &[],
};

impl crate::tools::ToolDerivation for ClaudeCode {
    fn tool_namespace(&self) -> Option<&'static Namespace> {
        Some(&CLAUDE_CODE_NAMESPACE)
    }
}
