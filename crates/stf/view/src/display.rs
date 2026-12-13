//! What the viewer shows for one normalized event, in the shape the viewer UI's
//! trajectory components take. All text here is untrusted source content.

use sondera_trajectory_formats::tools::{Operation, operation_of_structured};
use sondera_trajectory_record::{
    Action, ActorType, Body, Content, ContextChannel, Control, EndReason, Event, Lifecycle,
    LinkRel, Observation, OpaqueEvent, ResultDetail, Role, State, StoredEvent, Structured, ToolRef,
};
use sondera_trajectory_transcript::EventId;

/// The longest summary line, in characters.
pub const SUMMARY_MAX: usize = 140;
/// The longest content block, in characters; the stored record holds the rest.
pub const CONTENT_MAX: usize = 8000;

/// The four event categories the viewer UI groups by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    Action,
    Observation,
    Control,
    State,
}

/// Who a turn reads as in the viewer UI's transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisplayActor {
    User,
    Assistant,
    Tool,
    System,
}

impl DisplayActor {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::Tool => "tool",
            Self::System => "system",
        }
    }
}

/// The event variants this viewer can name. The strings are the viewer UI's
/// own (`EventVariant`), so its components render them unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Variant {
    ToolCall,
    ShellCommand,
    WebFetch,
    FileOperation,
    ToolOutput,
    ShellCommandOutput,
    WebFetchOutput,
    FileOperationResult,
    Prompt,
    Thought,
    Started,
    Completed,
    Failed,
    Suspended,
    Resumed,
    Snapshot,
}

impl Variant {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ToolCall => "toolCall",
            Self::ShellCommand => "shellCommand",
            Self::WebFetch => "webFetch",
            Self::FileOperation => "fileOperation",
            Self::ToolOutput => "toolOutput",
            Self::ShellCommandOutput => "shellCommandOutput",
            Self::WebFetchOutput => "webFetchOutput",
            Self::FileOperationResult => "fileOperationResult",
            Self::Prompt => "prompt",
            Self::Thought => "thought",
            Self::Started => "started",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Suspended => "suspended",
            Self::Resumed => "resumed",
            Self::Snapshot => "snapshot",
        }
    }
}

/// How a file operation changes its file. A read changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileChange {
    Write,
    Edit,
    Delete,
}

impl FileChange {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Edit => "edit",
            Self::Delete => "delete",
        }
    }
}

/// One event as the viewer shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventDisplay {
    pub category: Category,
    pub variant: Option<Variant>,
    pub actor: DisplayActor,
    pub call_id: Option<String>,
    /// How a tool call changes the file it names, read from the tool table.
    pub file_change: Option<FileChange>,
    /// The event this one answers: a tool result's call.
    pub causation: Option<EventId>,
    pub summary: String,
    pub content: Option<String>,
    /// The run's closing lifecycle event.
    pub closing: bool,
    /// Some content is held by reference: only its preview is here.
    pub content_by_reference: bool,
    /// A newer schema minor this build cannot read.
    pub opaque: bool,
}

/// The display of a stored event, typed or opaque.
#[must_use]
pub fn display(event: &StoredEvent) -> EventDisplay {
    match event {
        StoredEvent::Typed(event) => typed(event),
        StoredEvent::Opaque(event) => opaque(event),
    }
}

fn opaque(event: &OpaqueEvent) -> EventDisplay {
    let category = match event.kind().split('/').next() {
        Some("action") => Category::Action,
        Some("control") => Category::Control,
        Some("state") => Category::State,
        _ => Category::Observation,
    };
    EventDisplay {
        category,
        variant: None,
        actor: DisplayActor::System,
        call_id: None,
        file_change: None,
        causation: None,
        summary: clip(event.kind(), SUMMARY_MAX),
        content: None,
        closing: false,
        content_by_reference: false,
        opaque: true,
    }
}

/// Collects text and notes whether any of it was held by reference.
#[derive(Default)]
struct Text {
    by_reference: bool,
}

impl Text {
    fn content(&mut self, content: &Content) -> String {
        if content.as_inline().is_none() {
            self.by_reference = true;
        }
        content.as_text().to_owned()
    }

    fn structured(&mut self, value: &Structured) -> String {
        match value {
            Structured::Inline(value) => pretty(value),
            Structured::Ref(reference) => {
                self.by_reference = true;
                reference.preview().unwrap_or_default().to_owned()
            }
            Structured::Unknown { reason } => format!("arguments not representable: {reason}"),
            _ => String::new(),
        }
    }
}

fn typed(event: &Event) -> EventDisplay {
    let mut text = Text::default();
    let causation = event
        .links()
        .iter()
        .find(|link| matches!(link.rel(), LinkRel::ResultOf))
        .or_else(|| {
            event
                .links()
                .iter()
                .find(|link| matches!(link.rel(), LinkRel::CausedBy))
        })
        .and_then(|link| link.target())
        .map(|target| target.event);
    let role_actor = actor_of(event);
    let mut file_change = None;
    let (category, variant, actor, call_id, summary, content, closing) = match event.body() {
        Body::Action(Action::Invoke(invoke)) => {
            let tool = tool_name(&invoke.tool);
            let (variant, change) = invoke_variant(&invoke.tool, &invoke.arguments);
            file_change = change;
            let args = text.structured(&invoke.arguments);
            let summary = if args.is_empty() || args == "null" {
                tool.clone()
            } else {
                format!("{tool} · {}", one_line(&args))
            };
            (
                Category::Action,
                Some(variant),
                DisplayActor::Assistant,
                invoke.call_id.clone(),
                summary,
                Some(format!("{tool}(\n{args}\n)")),
                false,
            )
        }
        Body::Action(Action::Say { content, .. }) => {
            let body = text.content(content);
            (
                Category::Observation,
                Some(Variant::Prompt),
                DisplayActor::Assistant,
                None,
                one_line(&body),
                Some(body),
                false,
            )
        }
        Body::Observation(Observation::ToolResult(result)) => {
            let (variant, body) = match &result.detail {
                ResultDetail::Tool { output } => (Variant::ToolOutput, text.structured(output)),
                ResultDetail::Text { output } => (Variant::ToolOutput, text.content(output)),
                ResultDetail::Shell {
                    exit_code,
                    stdout,
                    stderr,
                } => {
                    let stdout = text.content(stdout);
                    let stderr = text.content(stderr);
                    let code = exit_code.known().map_or_else(
                        || "exit code not recorded".to_owned(),
                        |c| format!("exit {c}"),
                    );
                    (
                        Variant::ShellCommandOutput,
                        [code, stdout, stderr]
                            .into_iter()
                            .filter(|part| !part.is_empty())
                            .collect::<Vec<_>>()
                            .join("\n"),
                    )
                }
                ResultDetail::Fetch { url, status, body } => {
                    let status = status
                        .known()
                        .map_or_else(|| "status not recorded".to_owned(), ToString::to_string);
                    (
                        Variant::WebFetchOutput,
                        format!("{status} {url}\n{}", text.content(body)),
                    )
                }
                ResultDetail::File { content } => (
                    Variant::FileOperationResult,
                    content
                        .as_ref()
                        .map_or_else(String::new, |content| text.content(content)),
                ),
                _ => (Variant::ToolOutput, String::new()),
            };
            (
                Category::Observation,
                Some(variant),
                DisplayActor::Tool,
                result.call_id.clone(),
                one_line(&body),
                Some(body),
                false,
            )
        }
        Body::Observation(Observation::ContextEntry {
            channel, content, ..
        }) => {
            let body = text.content(content);
            // An entry the runtime wrote never reads as a person's, whatever
            // role it was given.
            let actor = match channel {
                ContextChannel::ToolOutput => DisplayActor::Tool,
                _ if event.actor().actor_type == ActorType::System => DisplayActor::System,
                ContextChannel::UserPrompt | ContextChannel::QueuedInput => DisplayActor::User,
                ContextChannel::ModelOutput => DisplayActor::Assistant,
                _ => role_actor,
            };
            (
                Category::Observation,
                Some(Variant::Prompt),
                actor,
                None,
                one_line(&body),
                Some(body),
                false,
            )
        }
        Body::Observation(Observation::ModelCall(call)) => {
            let body = call
                .response
                .as_ref()
                .map(|content| text.content(content))
                .unwrap_or_default();
            let summary = if body.is_empty() {
                format!("model call · {}", call.model)
            } else {
                one_line(&body)
            };
            (
                Category::Observation,
                Some(Variant::Prompt),
                DisplayActor::Assistant,
                call.call_id.clone(),
                summary,
                (!body.is_empty()).then_some(body),
                false,
            )
        }
        Body::Observation(Observation::Reasoning { content }) => {
            let body = text.content(content);
            (
                Category::Observation,
                Some(Variant::Thought),
                DisplayActor::Assistant,
                None,
                one_line(&body),
                Some(body),
                false,
            )
        }
        Body::Action(_) | Body::Observation(_) => (
            if matches!(event.body(), Body::Action(_)) {
                Category::Action
            } else {
                Category::Observation
            },
            None,
            role_actor,
            None,
            event.body().kind().to_owned(),
            None,
            false,
        ),
        Body::Control(control) => {
            let variant = match control {
                Control::Suspension(_) => Some(Variant::Suspended),
                _ => None,
            };
            (
                Category::Control,
                variant,
                DisplayActor::System,
                None,
                event.body().kind().to_owned(),
                None,
                false,
            )
        }
        Body::State(State::Lifecycle(lifecycle)) => {
            let (variant, closing, content) = match lifecycle {
                Lifecycle::Started { task } => (
                    Some(Variant::Started),
                    false,
                    task.as_ref().map(|task| text.content(task)),
                ),
                Lifecycle::Resumed { .. } => (Some(Variant::Resumed), false, None),
                Lifecycle::Ended { reason } => (Some(ended_variant(reason)), true, None),
                _ => (None, false, None),
            };
            let summary = content
                .as_deref()
                .map_or_else(|| event.body().kind().to_owned(), one_line);
            (
                Category::Control,
                variant,
                DisplayActor::System,
                None,
                summary,
                content,
                closing,
            )
        }
        Body::State(state) => {
            let content = match state {
                State::Compaction(compaction) => compaction
                    .summary
                    .as_ref()
                    .map(|summary| text.content(summary)),
                _ => None,
            };
            let variant = match state {
                State::Config { .. } | State::ConfigObserved { .. } | State::Environment(_) => {
                    Some(Variant::Snapshot)
                }
                _ => None,
            };
            // A record the reader has no mapping for reads by its own kind.
            let summary = match state {
                State::Unrecognized { native_kind } => format!("Runtime record: {native_kind}"),
                _ => event.body().kind().to_owned(),
            };
            (
                Category::State,
                variant,
                DisplayActor::System,
                None,
                summary,
                content,
                false,
            )
        }
    };
    EventDisplay {
        category,
        variant,
        actor,
        call_id,
        file_change,
        causation,
        summary: clip(&summary, SUMMARY_MAX),
        content: content.map(|content| clip(&content, CONTENT_MAX)),
        closing,
        content_by_reference: text.by_reference,
        opaque: false,
    }
}

/// The variant of a tool call, by the operation the tool table reads from
/// it, and how it changes the file it names. A tool the table does not type
/// stays a plain tool call.
fn invoke_variant(tool: &ToolRef, arguments: &Structured) -> (Variant, Option<FileChange>) {
    match operation_of_structured(tool, arguments, None) {
        Operation::Shell { .. } => (Variant::ShellCommand, None),
        Operation::Fetch { .. } => (Variant::WebFetch, None),
        Operation::FileRead { .. } => (Variant::FileOperation, None),
        Operation::FileWrite { .. } => (Variant::FileOperation, Some(FileChange::Write)),
        Operation::FileEdit { .. } => (Variant::FileOperation, Some(FileChange::Edit)),
        Operation::FileDelete { .. } => (Variant::FileOperation, Some(FileChange::Delete)),
        _ => (Variant::ToolCall, None),
    }
}

/// `failed` when the run ended on a failure, otherwise `completed`.
fn ended_variant(reason: &EndReason) -> Variant {
    match reason {
        EndReason::Failed { .. } => Variant::Failed,
        _ => Variant::Completed,
    }
}

fn actor_of(event: &Event) -> DisplayActor {
    match (event.role(), event.actor().actor_type) {
        (Role::User | Role::UserSimulator, _) | (_, ActorType::Human) => DisplayActor::User,
        (Role::Agent | Role::Subagent, _) => DisplayActor::Assistant,
        _ => DisplayActor::System,
    }
}

/// The tool's own name, qualified by its server, plugin or environment.
#[must_use]
pub fn tool_name(tool: &ToolRef) -> String {
    match tool {
        ToolRef::Builtin { name, .. } => name.clone(),
        ToolRef::Mcp { server, tool } => format!("{server}/{tool}"),
        ToolRef::Plugin { plugin, name } => format!("{plugin}/{name}"),
        ToolRef::Env { name, .. } => name.clone(),
        _ => tool.namespace(),
    }
}

fn pretty(value: &serde_json::Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// At most `max` characters, with an ellipsis when cut.
#[must_use]
pub fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push('…');
    out
}
