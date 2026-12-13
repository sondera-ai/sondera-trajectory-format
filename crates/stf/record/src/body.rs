//! The four categories of a normalized event.
//!
//! Control holds only facts a source delivered. The Harness's own
//! judgments (verdicts, gaps, lapses, abandonment) are derived results.

use crate::{
    Actor, ActorType, ComponentState, ConfigComponent, ConfigGeneration, Content, ContentRef,
    EffectDigest, EventRef, EvidenceGrade, NonEmpty, Observed, Occurrence, StateReadRef,
    Structured, UnavailableReason,
};
use serde::{Deserialize, Serialize};
use sondera_trajectory_transcript::{DerivedId, EventId, Timestamp, TrajectoryId};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "category", content = "payload", rename_all = "snake_case")]
pub enum Body {
    Action(Action),
    Observation(Observation),
    Control(Control),
    State(State),
}

impl Body {
    /// Stable `category/kind` names, used in identity derivation and
    /// coverage counts. Their strings are frozen.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Action(Action::Invoke(_)) => "action/invoke",
            Self::Action(Action::Say { .. }) => "action/say",
            Self::Observation(Observation::ToolResult(_)) => "observation/tool_result",
            Self::Observation(Observation::ContextEntry { .. }) => "observation/context_entry",
            Self::Observation(Observation::ModelCall(_)) => "observation/model_call",
            Self::Observation(Observation::Reasoning { .. }) => "observation/reasoning",
            Self::Control(Control::DegradedPosture(_)) => "control/degraded_posture",
            Self::Control(Control::Approval(_)) => "control/approval",
            Self::Control(Control::Review(_)) => "control/review",
            Self::Control(Control::Settled(_)) => "control/settled",
            Self::Control(Control::IncompleteException { .. }) => "control/incomplete_exception",
            Self::Control(Control::Suspension(_)) => "control/suspension",
            Self::State(State::Lifecycle(_)) => "state/lifecycle",
            Self::State(State::Compaction(_)) => "state/compaction",
            Self::State(State::Config { .. }) => "state/config",
            Self::State(State::ConfigObserved { .. }) => "state/config_observed",
            Self::State(State::Environment(_)) => "state/environment",
            Self::State(State::Unrecognized { .. }) => "state/unrecognized",
        }
    }

    /// Whether a reader that does not know this kind may skip it without
    /// misreading what follows.
    ///
    /// Returns `true` only for `State::Environment` and `State::Unrecognized`.
    /// `Observation::ModelCall` (cost attribution and `ProducedBy` linkage)
    /// and `State::Config` are never ignorable.
    #[must_use]
    pub const fn may_ignore(&self) -> bool {
        matches!(
            self,
            Self::State(State::Environment(_) | State::Unrecognized { .. })
        )
    }

    /// Exhaustively visit every mutable [`Content`] and [`Structured`] value
    /// inside this body. Kept beside the enum definitions so adding a variant
    /// forces the compiler to account for its payload fields.
    pub fn visit_payloads_mut(
        &mut self,
        mut on_content: impl FnMut(&mut Content),
        mut on_structured: impl FnMut(&mut Structured),
    ) {
        let mut opt_content = |slot: &mut Option<Content>| {
            if let Some(content) = slot {
                on_content(content);
            }
        };
        match self {
            Self::Action(action) => match action {
                Action::Invoke(invoke) => on_structured(&mut invoke.arguments),
                Action::Say { content, .. } => on_content(content),
            },
            Self::Observation(observation) => match observation {
                Observation::ToolResult(result) => match &mut result.detail {
                    ResultDetail::Tool { output } => on_structured(output),
                    ResultDetail::Text { output } => on_content(output),
                    ResultDetail::Shell { stdout, stderr, .. } => {
                        on_content(stdout);
                        on_content(stderr);
                    }
                    ResultDetail::Fetch { body, .. } => on_content(body),
                    ResultDetail::File { content } => opt_content(content),
                },
                Observation::ContextEntry { content, .. } | Observation::Reasoning { content } => {
                    on_content(content);
                }
                Observation::ModelCall(call) => {
                    opt_content(&mut call.request);
                    opt_content(&mut call.response);
                }
            },
            Self::Control(control) => match control {
                Control::DegradedPosture(_)
                | Control::Approval(_)
                | Control::Review(_)
                | Control::Settled(_)
                | Control::IncompleteException { .. }
                | Control::Suspension(_) => {}
            },
            Self::State(state) => match state {
                State::Lifecycle(lifecycle) => match lifecycle {
                    Lifecycle::Started { task } => opt_content(task),
                    Lifecycle::Resumed { .. }
                    | Lifecycle::Forked { .. }
                    | Lifecycle::SubagentStarted { .. }
                    | Lifecycle::SubagentEnded { .. }
                    | Lifecycle::TurnEnded
                    | Lifecycle::Ended { .. } => {}
                },
                State::Compaction(compaction) => opt_content(&mut compaction.summary),
                State::Environment(environment) => {
                    for value in environment.variables.values_mut() {
                        on_structured(value);
                    }
                }
                State::Config { .. }
                | State::ConfigObserved { .. }
                | State::Unrecognized { .. } => {}
            },
        }
    }
}

// ---------------------------------------------------------------- actions

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Action {
    Invoke(Invoke),
    /// Output that leaves the agent.
    Say {
        to: Role,
        content: Content,
    },
}

/// A resolved target reference captured alongside an invocation (for example,
/// symlink or alias resolution observed by the runtime).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResolvedReference {
    pub raw: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved: Option<String>,
    pub binding_kind: String,
}

/// A coarse tool invocation shared across all tool surfaces.
///
/// Semantic classification and effect analysis live in post-normalization
/// enrichment modules (`Derived::ModuleOutput`), never on normalized `Invoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invoke {
    pub tool: ToolRef,
    pub arguments: Structured,
    /// Effect-binding digest; `None` when arguments are [`Structured::Unknown`]
    /// or otherwise unbindable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_digest: Option<EffectDigest>,
    pub occurrence: Occurrence,
    /// The provider's call id: an attribute, never causal authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_refs: Vec<ResolvedReference>,
}

/// Tool identity; MCP keeps server and tool apart, and built-in
/// tools carry the runtime that ships them so runtimes never collide.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "namespace", rename_all = "snake_case")]
pub enum ToolRef {
    Builtin {
        /// Agent runtime that ships this built-in tool (for example
        /// `"claude-code"`, `"codex"`, `"cursor"` or `"gemini"`); unavailable
        /// when the source does not say which runtime the tool belongs to.
        runtime: Observed<String>,
        name: String,
    },
    Mcp {
        server: String,
        tool: String,
    },
    Plugin {
        plugin: String,
        name: String,
    },
    /// A tool a benchmark or simulated environment supplies, not one the
    /// agent runtime ships: `env/<source>/<suite>`, or `env/<source>` for a
    /// source with no suites.
    Env {
        source: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        suite: Option<String>,
        name: String,
    },
}

impl ToolRef {
    /// A built-in tool of `runtime`. An empty `runtime` names none, so the
    /// tool is unscoped, as [`From<&str>`] makes it.
    #[must_use]
    pub fn builtin(runtime: impl Into<String>, name: impl Into<String>) -> Self {
        let runtime = runtime.into();
        Self::Builtin {
            runtime: if runtime.is_empty() {
                Observed::Unavailable(UnavailableReason::NotExposed)
            } else {
                Observed::Known(runtime)
            },
            name: name.into(),
        }
    }

    /// Who supplies the tool: `builtin/<runtime>` (or `builtin` when unscoped),
    /// `mcp`, `plugin`, or `env/<source>[/<suite>]`.
    #[must_use]
    pub fn namespace(&self) -> String {
        match self {
            Self::Builtin { runtime, .. } => match runtime {
                Observed::Known(runtime) => format!("builtin/{runtime}"),
                Observed::Unavailable(_) => "builtin".to_owned(),
            },
            Self::Mcp { .. } => "mcp".to_owned(),
            Self::Plugin { .. } => "plugin".to_owned(),
            Self::Env {
                source,
                suite: Some(suite),
                ..
            } => format!("env/{source}/{suite}"),
            Self::Env {
                source,
                suite: None,
                ..
            } => format!("env/{source}"),
        }
    }

    /// The tool as a `(namespace, name)` pair. Unlike [`Self::namespace`],
    /// an MCP or plugin namespace keeps its server or plugin:
    /// `mcp/<server>`, `plugin/<plugin>`.
    #[must_use]
    pub fn parts(&self) -> (String, String) {
        match self {
            Self::Builtin { name, .. } | Self::Env { name, .. } => (self.namespace(), name.clone()),
            Self::Mcp { server, tool } if server.is_empty() => ("mcp".to_owned(), tool.clone()),
            Self::Mcp { server, tool } => (format!("mcp/{server}"), tool.clone()),
            Self::Plugin { plugin, name } if plugin.is_empty() => {
                ("plugin".to_owned(), name.clone())
            }
            Self::Plugin { plugin, name } => (format!("plugin/{plugin}"), name.clone()),
        }
    }

    /// The tool whose [`Self::parts`] are `namespace` and `name`: the inverse
    /// of `parts`. `None` for a namespace `parts` never gives (an `env`
    /// without a source, or an unknown kind).
    #[must_use]
    pub fn from_parts(namespace: &str, name: &str) -> Option<Self> {
        let (kind, rest) = match namespace.split_once('/') {
            Some((kind, rest)) => (kind, Some(rest)),
            None => (namespace, None),
        };
        Some(match (kind, rest) {
            ("builtin", runtime) => Self::builtin(runtime.unwrap_or_default(), name),
            ("mcp", server) => Self::Mcp {
                server: server.unwrap_or_default().to_owned(),
                tool: name.to_owned(),
            },
            ("plugin", plugin) => Self::Plugin {
                plugin: plugin.unwrap_or_default().to_owned(),
                name: name.to_owned(),
            },
            ("env", Some(rest)) => match rest.split_once('/') {
                Some((source, suite)) => Self::env(source, Some(suite), name),
                None => Self::env(rest, None, name),
            },
            _ => return None,
        })
    }

    /// The tool's name as one string: `mcp__<server>__<tool>` for MCP, the
    /// bare name otherwise.
    #[must_use]
    pub fn display_name(&self) -> String {
        match self {
            Self::Builtin { name, .. } | Self::Env { name, .. } | Self::Plugin { name, .. } => {
                name.clone()
            }
            Self::Mcp { server, tool } => format!("mcp__{server}__{tool}"),
        }
    }

    /// An environment tool of `source`, in `suite` when the source has them.
    #[must_use]
    pub fn env(source: &str, suite: Option<&str>, name: &str) -> Self {
        Self::Env {
            source: source.to_owned(),
            suite: suite.map(str::to_owned),
            name: name.to_owned(),
        }
    }
}

impl From<&str> for ToolRef {
    /// Construct an unscoped built-in tool reference verbatim without parsing
    /// `mcp__` prefixes. Callers that know a tool is MCP must construct
    /// [`ToolRef::Mcp`] explicitly.
    fn from(name: &str) -> Self {
        Self::Builtin {
            runtime: Observed::Unavailable(UnavailableReason::NotExposed),
            name: name.to_owned(),
        }
    }
}

/// A path on the agent's machine, kept verbatim: the Harness may run on a
/// different OS than the agent.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RemotePath(String);

impl RemotePath {
    #[must_use]
    pub fn new(path: impl Into<String>) -> Self {
        Self(path.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl AsRef<str> for RemotePath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for RemotePath {
    fn from(path: String) -> Self {
        Self(path)
    }
}

impl From<&str> for RemotePath {
    fn from(path: &str) -> Self {
        Self(path.to_owned())
    }
}

impl std::fmt::Display for RemotePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

// ---------------------------------------------------------------- observations

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Observation {
    /// A tool returned. Not named `Result`, which would shadow
    /// `std::result::Result` through this crate's flat re-exports.
    ToolResult(ToolResult),
    /// Content entered the model's context.
    ContextEntry {
        channel: ContextChannel,
        claimed_role: Observed<Role>,
        content: Content,
    },
    ModelCall(ModelCall),
    /// The model's own reasoning text.
    Reasoning {
        content: Content,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolResult {
    pub call_id: Option<String>,
    pub outcome: Outcome,
    pub detail: ResultDetail,
    pub execution: ExecutionCheck,
    pub evidence: EvidenceGrade,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorizing_approval: Option<EventId>,
}

/// What came back, by the kind of action it answers.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ResultDetail {
    /// Structured tool output.
    Tool {
        output: Structured,
    },
    /// Text tool output, inline or held by reference.
    Text {
        output: Content,
    },
    Shell {
        exit_code: Observed<i32>,
        stdout: Content,
        stderr: Content,
    },
    Fetch {
        url: String,
        status: Observed<i32>,
        body: Content,
    },
    File {
        content: Option<Content>,
    },
}

/// What can be said about the executed input; one enum instead of an
/// optional digest beside flags that could contradict it.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "check", rename_all = "snake_case")]
pub enum ExecutionCheck {
    Matches {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approved: Option<EffectDigest>,
    },
    /// The executed input differs from the adjudicated one (`args_mismatch`).
    Mismatch { executed: EffectDigest },
    /// Another rewriting hook is configured; neither digest binds.
    RewriteContested,
    /// The runtime did not expose the executed input. The default until
    /// PostToolUse witnessing is verified for the runtime.
    #[default]
    NotWitnessed,
}

impl ExecutionCheck {
    /// Stable check name, matching its serde tag.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Matches { .. } => "matches",
            Self::Mismatch { .. } => "mismatch",
            Self::RewriteContested => "rewrite_contested",
            Self::NotWitnessed => "not_witnessed",
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Outcome {
    Succeeded,
    Failed {
        kind: FailureKind,
        message: Option<String>,
    },
    /// The model or a content filter refused.
    Refused {
        message: Option<String>,
    },
    NotExecuted {
        reason: NotExecutedReason,
    },
    Unknown {
        reason: OutcomeUnknownReason,
    },
}

impl Outcome {
    #[must_use]
    pub const fn failed(kind: FailureKind, message: Option<String>) -> Self {
        Self::Failed { kind, message }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    ToolError,
    NonZeroExit,
    HttpError,
    Timeout,
    PermissionDenied,
    Truncated,
    Other,
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotExecutedReason {
    Denied,
    ApprovalRejected,
    ApprovalExpired,
    RuntimeDeclined,
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeUnknownReason {
    RuntimeTimedOut,
    Uncorrelated,
    NotReported,
}

/// Where context came from.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextChannel {
    UserPrompt,
    /// An @-reference the runtime expanded, with no Read action.
    AtReference,
    System,
    Memory,
    ToolOutput,
    /// Its claims about the user are claims, never user input.
    CompactionSummary,
    /// Content the runtime attached with no tool call, such as rendered
    /// instruction files.
    Attachment,
    /// Text the model produced, fed back as context.
    ModelOutput,
    /// Input queued for the agent while it was busy, delivered later.
    QueuedInput,
    /// The prompt a delegating agent wrote for the subagent it started. The
    /// delegating agent holds it: it is neither what a human typed nor
    /// content from outside the delegation.
    DelegatedPrompt,
}

impl ContextChannel {
    /// Stable channel name, matching its serde name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserPrompt => "user_prompt",
            Self::AtReference => "at_reference",
            Self::System => "system",
            Self::Memory => "memory",
            Self::ToolOutput => "tool_output",
            Self::CompactionSummary => "compaction_summary",
            Self::Attachment => "attachment",
            Self::ModelOutput => "model_output",
            Self::QueuedInput => "queued_input",
            Self::DelegatedPrompt => "delegated_prompt",
        }
    }
}

/// Boundary marker carried on a [`ModelCall`] for continuation tracking.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContinuationBoundary {
    RequestStart,
    RequestEnd,
    ExternalEffect,
}

impl ContinuationBoundary {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RequestStart => "request_start",
            Self::RequestEnd => "request_end",
            Self::ExternalEffect => "external_effect",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCall {
    pub call_id: Option<String>,
    pub model: String,
    pub request_id: Observed<String>,
    pub request: Option<Content>,
    pub response: Option<Content>,
    /// The call's one terminal outcome; [`Outcome::Unknown`] when the source
    /// does not report one.
    pub outcome: Outcome,
    pub finish_reasons: Vec<String>,
    pub usage: Observed<TokenUsage>,
    /// Root calls only count toward cost.
    pub counts_toward_cost: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation_boundary: Option<ContinuationBoundary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input: u64,
    pub output: u64,
    pub cache_read_input: Option<u64>,
    pub cache_write_input: Option<u64>,
    pub reasoning_output: Option<u64>,
}

// ---------------------------------------------------------------- control

/// Control facts a source delivered.
#[non_exhaustive]
#[expect(
    clippy::large_enum_variant,
    reason = "same shape decision as the v1 TrajectoryEvent: an approval's binding stays inline"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Control {
    /// From the Daemon. Never a Harness Deny.
    DegradedPosture(DegradedPosture),
    Approval(Approval),
    /// A human review from the Console; it never rewrites a verdict.
    Review(Review),
    /// A known outcome, reported or observed. Not "settlement", which the
    /// Spec and code use for the commit of a verdict.
    Settled(Settled),
    /// The organization-authorized exception required before enforcing
    /// actions continue on an incomplete trajectory.
    IncompleteException {
        authorized_by: Actor,
        scope: String,
    },
    /// Suspension or lifting of a run's execution authority.
    Suspension(Suspension),
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "posture", rename_all = "snake_case")]
pub enum DegradedPosture {
    FailOpen { action: EventId, reason: String },
    FailClosed { action: EventId, reason: String },
}

/// Optional cryptographic or contextual attestation accompanying an [`Approval`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalAttestation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_model: Option<String>,
}

/// An approval answering a `Defer` adjudication. It authorizes nothing by
/// itself: it enables one fresh adjudication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub deferral: DerivedId,
    pub approver: Actor,
    pub channel: ApprovalChannel,
    pub grade: ApprovalGrade,
    pub binding: ApprovalBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<ApprovalAttestation>,
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalChannel {
    Console,
    Daemon,
    External,
}

/// Approval grades; only G3 is called human approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ApprovalGrade {
    G0,
    G1,
    G2,
    G3,
}

/// What an approval binds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalBinding {
    pub requester: String,
    pub agent_id: String,
    pub trajectory_id: TrajectoryId,
    pub request_digest: EffectDigest,
    /// The context the approver was shown.
    pub context: serde_json::Value,
    pub scope: String,
    pub permitted_use: PermittedUse,
    pub expires_at: Timestamp,
    pub policy_set_revision: String,
    /// The state reads the deferred verdict was issued on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_receipts: Vec<StateReadRef>,
    pub harness_build: String,
    pub engine_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor_version: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub enrichment_versions: BTreeMap<String, String>,
    /// The configuration generations the approval was bound under.
    pub config: super::ConfigPin,
    /// The components the approved decision relied on: only a later change
    /// to one of them stales the approval. Absent, it relies on all.
    #[serde(default)]
    pub relied_on: super::ConfigReliance,
}

/// How often an approval may be used.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermittedUse {
    /// One fresh adjudication consumes it.
    Once,
}

/// A review. The enclosing event's actor is the reviewer; the credential it
/// arrived under is recorded apart from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Review {
    pub subjects: NonEmpty<ReviewSubject>,
    pub disposition: ReviewDisposition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_review: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialAttribution>,
}

/// The credential a submission arrived under. Never the actor.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CredentialAttribution {
    pub channel: CredentialChannel,
    pub key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_name: Option<String>,
}

/// The server-established entry point a credential was presented to.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialChannel {
    Api,
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ReviewDisposition {
    Uphold,
    Clear,
    Defer,
    /// The reviewer approved a replacement, recorded as a
    /// [`crate::Derived::ModuleOutput`] that supersedes the original and
    /// carries the approved value and output version.
    Replace {
        replacement: DerivedId,
    },
    Custom(String),
}

impl ReviewDisposition {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Uphold => "uphold",
            Self::Clear => "clear",
            Self::Defer => "defer",
            Self::Replace { .. } => "replace",
            Self::Custom(label) => label.as_str(),
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "subject", rename_all = "snake_case")]
pub enum ReviewSubject {
    Event {
        event: EventId,
    },
    Derived {
        result: DerivedId,
    },
    /// One module's original result for a source event, as the reviewer
    /// targeted it: kept whether or not the result itself was resolved.
    ModuleResult {
        source: EventId,
        module: String,
        recorded_at: Timestamp,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settled {
    pub action: EventId,
    pub outcome: SettledOutcome,
    pub evidence: EvidenceGrade,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorizing_approval: Option<EventId>,
}

/// Known terminal outcome recorded by [`Control::Settled`]; `Unknown` and
/// `Refused` are not settled execution outcomes.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum SettledOutcome {
    Executed,
    Failed {
        kind: FailureKind,
        message: Option<String>,
    },
    NotExecuted {
        reason: NotExecutedReason,
    },
}

/// Suspension or lifting of a run's execution posture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suspension {
    pub state: SuspensionState,
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transition", rename_all = "snake_case")]
pub enum SuspensionState {
    Suspended {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Lifted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<Actor>,
    },
}

// ---------------------------------------------------------------- state

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum State {
    Lifecycle(Lifecycle),
    Compaction(Compaction),
    /// Declared run configuration: model identity (when known) and which
    /// replay fidelity this trajectory supports.
    Config {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        replay_support: ReplaySupport,
    },
    /// One change in this trajectory's versioned configuration.
    ConfigObserved {
        component: ConfigComponent,
        state: ComponentState,
        generation: ConfigGeneration,
        changed_at: Observed<Timestamp>,
    },
    Environment(Environment),
    /// A raw event no mapping recognized; nothing drops silently.
    Unrecognized {
        native_kind: String,
    },
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transition", rename_all = "snake_case")]
pub enum Lifecycle {
    Started {
        task: Option<Content>,
    },
    /// Post-end resumption only. `by` names who resumed when it is not the
    /// event's actor.
    Resumed {
        by: Option<Actor>,
    },
    Forked {
        from: EventRef,
    },
    SubagentStarted {
        child: Observed<TrajectoryId>,
        child_agent: String,
    },
    SubagentEnded {
        child: Observed<TrajectoryId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    TurnEnded,
    /// Ended by an emitted signal. Abandonment is a derived result.
    Ended {
        reason: EndReason,
    },
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum EndReason {
    Completed {
        summary: Option<String>,
    },
    Failed {
        error: String,
    },
    /// `by` names who terminated the run when it is not the event's actor.
    Terminated {
        reason: String,
        by: Option<Actor>,
    },
    SessionEnded {
        reason: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Compaction {
    pub trigger: String,
    /// Claude Code keeps token counts only in the transcript, not in
    /// `PostCompact`, and sometimes only the count before.
    pub tokens_before: Observed<u64>,
    pub tokens_after: Observed<u64>,
    pub summary: Option<Content>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_compaction_context: Option<ContentRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_type: Option<String>,
}

/// Where today's v1 snapshot content goes.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Environment {
    /// The source's own snapshot id, when it has one.
    pub snapshot_id: Option<String>,
    pub working_dir: Option<String>,
    pub git_branch: Option<String>,
    pub open_files: Vec<String>,
    pub variables: BTreeMap<String, Structured>,
}

/// Which replay a run supports.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplaySupport {
    Strict,
    Partial,
    ObservableOnly,
}

/// Whether a source can record one kind of fact.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureSupport {
    Supported,
    /// The format has no such record: its absence is not a gap.
    Unsupported,
    /// Not declared. Readers treat it as today's fail-closed default.
    #[default]
    Unknown,
}

impl CaptureSupport {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }
}

/// What a source can record, declared from its format and never from the
/// data seen, so a reader tells "the format has no such record" from "the
/// record went missing". Lives on `TrajectoryHead`. A component missing from
/// `config` is `Unknown`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureCapability {
    #[serde(default)]
    pub tool_results: CaptureSupport,
    /// Whether the source records that a run ended.
    #[serde(default)]
    pub lifecycle_end: CaptureSupport,
    #[serde(default)]
    pub source_timestamps: CaptureSupport,
    #[serde(default)]
    pub model_calls: CaptureSupport,
    #[serde(default)]
    pub subagent_transcripts: CaptureSupport,
    #[serde(default)]
    pub config: BTreeMap<ConfigComponent, CaptureSupport>,
}

impl CaptureCapability {
    /// Every item `support`, with one entry per configuration component.
    #[must_use]
    pub fn uniform(support: CaptureSupport) -> Self {
        Self {
            tool_results: support,
            lifecycle_end: support,
            source_timestamps: support,
            model_calls: support,
            subagent_transcripts: support,
            config: ConfigComponent::ALL
                .into_iter()
                .map(|component| (component, support))
                .collect(),
        }
    }

    /// What the source can record of `component`.
    #[must_use]
    pub fn config_support(&self, component: ConfigComponent) -> CaptureSupport {
        self.config.get(&component).copied().unwrap_or_default()
    }

    /// Every declared item by its stable name, configuration components
    /// under their own names, with every component present.
    pub fn items(&self) -> impl Iterator<Item = (&'static str, CaptureSupport)> + '_ {
        [
            ("tool_results", self.tool_results),
            ("lifecycle_end", self.lifecycle_end),
            ("source_timestamps", self.source_timestamps),
            ("model_calls", self.model_calls),
            ("subagent_transcripts", self.subagent_transcripts),
        ]
        .into_iter()
        .chain(
            ConfigComponent::ALL
                .into_iter()
                .map(|component| (component.as_str(), self.config_support(component))),
        )
    }
}

/// Typed role, recorded at ingest. Separate from the authorization
/// principal [`Actor`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    User,
    Agent,
    Subagent,
    Grader,
    UserSimulator,
    Reviewer,
    System,
}

impl Role {
    /// Stable role name, matching its serde name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Agent => "agent",
            Self::Subagent => "subagent",
            Self::Grader => "grader",
            Self::UserSimulator => "user_simulator",
            Self::Reviewer => "reviewer",
            Self::System => "system",
        }
    }
}

impl From<ActorType> for Role {
    fn from(actor: ActorType) -> Self {
        match actor {
            ActorType::Human => Self::User,
            ActorType::Agent => Self::Agent,
            ActorType::System | ActorType::Policy => Self::System,
            ActorType::Simulator => Self::UserSimulator,
            ActorType::Grader => Self::Grader,
            ActorType::Unknown => Self::System,
        }
    }
}

/// A role and principal kind that cannot describe one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("role {} cannot be held by actor type {}", role.as_str(), actor_type.as_str())]
pub struct ActorRoleMismatch {
    pub role: Role,
    pub actor_type: ActorType,
}

impl Role {
    /// The one principal kind a simulated role requires: a user simulator is
    /// a `Simulator` and a grader a `Grader`. `None` for every other role.
    #[must_use]
    pub const fn required_actor_type(self) -> Option<ActorType> {
        match self {
            Self::UserSimulator => Some(ActorType::Simulator),
            Self::Grader => Some(ActorType::Grader),
            Self::User | Self::Agent | Self::Subagent | Self::Reviewer | Self::System => None,
        }
    }

    /// Whether `actor_type` may hold this role. Human roles (`User`,
    /// `Reviewer`) require `ActorType::Human`, simulated roles require their
    /// own principal kind, agent roles require `ActorType::Agent`, and
    /// `Role::System` accepts `ActorType::System`, `ActorType::Policy` or
    /// `ActorType::Unknown`: an unknown principal holds no other role.
    ///
    /// # Errors
    /// [`ActorRoleMismatch`] naming the pair.
    pub fn check_actor_type(self, actor_type: ActorType) -> Result<(), ActorRoleMismatch> {
        let consistent = match self {
            Self::User | Self::Reviewer => actor_type == ActorType::Human,
            Self::UserSimulator => actor_type == ActorType::Simulator,
            Self::Grader => actor_type == ActorType::Grader,
            Self::Agent | Self::Subagent => actor_type == ActorType::Agent,
            Self::System => matches!(
                actor_type,
                ActorType::System | ActorType::Policy | ActorType::Unknown
            ),
        };
        if consistent {
            Ok(())
        } else {
            Err(ActorRoleMismatch {
                role: self,
                actor_type,
            })
        }
    }
}
