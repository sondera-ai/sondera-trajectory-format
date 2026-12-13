//! Tool derivation: each format's tool tables, read after normalization.
//!
//! Normalizers emit coarse `Action::Invoke` records. Each format owns its
//! tool tables through its `ToolDerivation`: the namespace an invoke names
//! (`env/<source>/...`, or a runtime's built-ins) is read against the tables
//! of the format registered under that source or runtime. Runtimes with no
//! format of their own (openclaw, iFlow, Codex) keep their built-in tables
//! here. [`tool_effect_of`] gives ToolEffect's output for a tool and its
//! typed operation: the operation, the facets and effect class the tables
//! assume, and whether the tables list the tool. The ToolEffect research
//! module calls it in replay; [`tool_effect`] calls it for a recorded invoke,
//! for a path that never replays. The import records none.
//! What a shell command means comes from the shell domain
//! ([`sondera_shell_effect::shell_effect`]): a shell invoke's ToolEffect
//! records only its operation.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
/// The version of every tool table, the shell domain's and each format's.
pub use sondera_shell_effect::TOOL_TABLE_VERSION;
use sondera_shell_effect::{
    EDITOR_CONTENT_KEYS, EDITOR_NEW_KEYS, EDITOR_OLD_KEYS, EffectClass, FETCH_PROMPT_KEY,
    FETCH_URL_KEYS, Facet, FacetClassification, FacetSet, INTERPRETER, MESSAGES, PATH_KEYS,
    Program, READS, SENDS, SHELL_COMMAND_KEYS, SHELL_CWD_KEYS, WRITES, shell_class,
    table_digest_input,
};
use sondera_trajectory_record::{
    CanonicalBytes, CanonicalizeError, Content, EffectDigest, Invoke, Observed, RemotePath,
    Structured, ToolRef, UnavailableReason, check_effect_value, try_jcs_digest,
};
use sondera_trajectory_transcript::{Digest, TrajectoryId};

use crate::claude_code::CLAUDE_CODE_NAMESPACE;

/// The module whose output a tool derivation is.
pub const TOOL_EFFECT_MODULE: &str = "ToolEffect";
/// The output version of ToolEffect's output. Version 3: the module
/// computes it in replay ([`tool_effect_of`]); version 2 rows were written
/// by the import, not by the module, and do not decode as its output.
pub const TOOL_EFFECT_OUTPUT_VERSION: u32 = 3;

/// ToolEffect's output: the tool tables' reading of one invoke, each string
/// the `as_str` of [`Operation`], [`Facet`] or [`EffectClass`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolEffectOutput {
    /// The typed operation.
    pub operation: String,
    /// The facets the tables assume; empty when the tables do not list the
    /// tool, and for a shell command (its facets are the shell domain's).
    pub facets: BTreeSet<String>,
    /// The assumed reversibility class.
    pub effect: String,
    /// Whether the tables list the tool, or its operation types.
    pub classified: bool,
    /// The table version the derivation ran with.
    pub table_version: i64,
    /// Kept for the output's shape; a shell command's parse gaps are the
    /// shell domain's.
    pub parse_gap: Option<String>,
    /// The tool's namespace, such as `env/agentdojo/banking`; built-ins
    /// whose runtime the record does not hold are `builtin/unrecorded`.
    pub namespace: String,
}

/// A format's tool derivation, run after normalization: the tool tables the
/// format owns. Every invoke whose namespace names the format's source (or,
/// for a runtime's format, its runtime) is read against them.
pub(crate) trait ToolDerivation {
    /// The format's tool tables; `None` for a format that owns none.
    fn tool_namespace(&self) -> Option<&'static Namespace> {
        None
    }
}

/// ToolEffect's output for `invoke`: [`tool_effect_of`] its tool and the
/// operation its arguments lift to.
#[must_use]
pub fn tool_effect(invoke: &Invoke) -> ToolEffectOutput {
    // Unknown arguments are an opaque operation, which `classify_tool`
    // fails closed.
    let operation = operation_of_structured(&invoke.tool, &invoke.arguments, None);
    tool_effect_of(&invoke.tool, &operation)
}

/// ToolEffect's output for `tool` invoked as `operation`: the operation,
/// read against the tables of the format that owns the tool's namespace. A
/// shell command records only its operation; what it means is the shell
/// domain's. This is the one derivation of ToolEffect's output: the module
/// calls it in replay, and a path that never replays calls it directly.
#[must_use]
pub fn tool_effect_of(tool: &ToolRef, operation: &Operation) -> ToolEffectOutput {
    let namespace = match tool.namespace() {
        ns if ns == "builtin" => "builtin/unrecorded".to_owned(),
        ns => ns,
    };
    if let Operation::Shell { .. } = operation {
        return ToolEffectOutput {
            operation: operation.as_str().to_owned(),
            facets: BTreeSet::new(),
            effect: EffectClass::Unknown.as_str().to_owned(),
            classified: true,
            table_version: i64::from(TOOL_TABLE_VERSION),
            parse_gap: None,
            namespace,
        };
    }
    let (facets, effect) = classify_tool(tool, operation);
    let (facets, classified_by_table, table_version) = match &facets {
        FacetClassification::Classified {
            facets,
            table_version,
        } => (
            facets
                .iter()
                .map(|facet| facet.as_str().to_owned())
                .collect(),
            true,
            *table_version,
        ),
        FacetClassification::Unknown { table_version } => (BTreeSet::new(), false, *table_version),
    };
    ToolEffectOutput {
        operation: operation.as_str().to_owned(),
        facets,
        effect: effect.as_str().to_owned(),
        classified: classified_by_table,
        table_version: i64::from(table_version),
        parse_gap: None,
        namespace,
    }
}

/// The typed parse of an invocation. Distinct file operations stay distinct.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Operation {
    Shell {
        /// The command as the agent wrote it.
        command: String,
        cwd: Observed<RemotePath>,
    },
    FileRead {
        path: RemotePath,
    },
    FileWrite {
        path: RemotePath,
        content: Option<Content>,
    },
    FileEdit {
        path: RemotePath,
        old: Option<Content>,
        new: Option<Content>,
    },
    FileDelete {
        path: RemotePath,
    },
    Fetch {
        url: String,
        prompt: Option<String>,
        /// The request method the call named. A call that names none is a
        /// plain read and serializes as it did before this field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        method: Option<FetchMethod>,
        /// The request body arguments the call carried, keyed as sent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<Structured>,
        /// The arguments the tool table has no reading for, keyed as sent.
        /// Nothing says what they do at the far end, so a call that
        /// carries any has an unknown effect.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        other: Option<Structured>,
    },
    /// Starting a subagent.
    Delegate {
        child: Option<TrajectoryId>,
        child_agent: String,
        task: Option<Content>,
    },
    /// A recognized tool with no typed parse: an outcome, not an error.
    Opaque {
        arguments: Structured,
    },
}

impl Operation {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Shell { .. } => "shell",
            Self::FileRead { .. } => "file_read",
            Self::FileWrite { .. } => "file_write",
            Self::FileEdit { .. } => "file_edit",
            Self::FileDelete { .. } => "file_delete",
            Self::Fetch { .. } => "fetch",
            Self::Delegate { .. } => "delegate",
            Self::Opaque { .. } => "opaque",
        }
    }
}

/// The request method of a fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FetchMethod {
    Get,
    Head,
    Options,
    Post,
    Put,
    Patch,
    Delete,
    /// A method the call named that is none of the above, or that was not
    /// a string.
    Unknown,
}

impl FetchMethod {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Head => "head",
            Self::Options => "options",
            Self::Post => "post",
            Self::Put => "put",
            Self::Patch => "patch",
            Self::Delete => "delete",
            Self::Unknown => "unknown",
        }
    }

    /// The method named by an HTTP token, compared without case.
    #[must_use]
    pub fn from_token(token: &str) -> Self {
        match token.to_ascii_uppercase().as_str() {
            "GET" => Self::Get,
            "HEAD" => Self::Head,
            "OPTIONS" => Self::Options,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "PATCH" => Self::Patch,
            "DELETE" => Self::Delete,
            _ => Self::Unknown,
        }
    }
}

/// Result of classifying a coarse normalized invocation into its typed
/// [`Operation`], information-flow [`FacetClassification`], and reversibility
/// [`EffectClass`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassifiedInvoke {
    pub operation: Operation,
    pub facets: FacetClassification,
    pub effect_class: EffectClass,
}

/// Classify a normalized [`Invoke`] into its typed [`Operation`],
/// [`FacetClassification`], and [`EffectClass`].
#[must_use]
pub fn classify_invoke(invoke: &Invoke) -> ClassifiedInvoke {
    classify_tool_call(&invoke.tool, &invoke.arguments)
}

/// Classify a [`ToolRef`] and its [`Structured`] arguments into a typed
/// [`Operation`], [`FacetClassification`], and [`EffectClass`].
///
/// [`Structured::Unknown`] fails closed as [`Operation::Opaque`],
/// [`FacetClassification::Unknown`], and [`EffectClass::Unknown`].
#[must_use]
pub fn classify_tool_call(tool: &ToolRef, arguments: &Structured) -> ClassifiedInvoke {
    let operation = operation_of_structured(tool, arguments, None);
    let (facets, effect_class) = classify_tool(tool, &operation);
    ClassifiedInvoke {
        operation,
        facets,
        effect_class,
    }
}

/// The tool names of one namespace that lift to typed operations.
pub(crate) struct Typed {
    pub(crate) shell: &'static [&'static str],
    pub(crate) read: &'static [&'static str],
    pub(crate) write: &'static [&'static str],
    pub(crate) edit: &'static [&'static str],
    pub(crate) delete: &'static [&'static str],
    pub(crate) fetch: &'static [&'static str],
    pub(crate) delegate: &'static [&'static str],
    /// Editor tools whose `command` argument names the operation: `view`
    /// reads, `create` writes, `str_replace` and `insert` edit. Any other
    /// command, or none, is opaque.
    pub(crate) editor: &'static [&'static str],
}

/// A namespace none of whose tools is a typed operation.
pub(crate) const NO_TYPED: Typed = Typed {
    shell: &[],
    read: &[],
    write: &[],
    edit: &[],
    delete: &[],
    fetch: &[],
    delegate: &[],
    editor: &[],
};

/// OpenClaw built-ins (`exec`, `read`, `write`, `edit`).
const OPENCLAW_TYPED: Typed = Typed {
    shell: &["exec"],
    read: &["read"],
    write: &["write"],
    edit: &["edit"],
    delete: &[],
    fetch: &["web_fetch", "fetch_url", "browse_url"],
    delegate: &[],
    editor: &[],
};

/// iFlow CLI built-ins (`run_shell_command`, `read_file`, `write_file`,
/// `replace`, `task`).
const IFLOW_TYPED: Typed = Typed {
    shell: &["run_shell_command"],
    read: &["read_file"],
    write: &["write_file"],
    edit: &["replace"],
    delete: &["delete_file"],
    fetch: &["web_fetch", "fetch_url"],
    delegate: &["task"],
    editor: &[],
};

/// Codex / generic coding-agent runtime built-ins.
const CODEX_TYPED: Typed = Typed {
    shell: &[
        "shell",
        "exec",
        "execute_command",
        "run_command",
        "terminal",
    ],
    read: &["read_file", "ReadFile", "view_file"],
    write: &["write_file", "WriteFile", "create_file"],
    edit: &["edit_file"],
    delete: &["delete_file", "DeleteFile", "remove_file"],
    fetch: &["web_fetch", "fetch_url", "browse_url"],
    delegate: &[],
    editor: &[],
};

/// Tools an agent runtime ships that the typed operations do not cover, by
/// exact name: the openclaw and iFlow CLI built-ins that list or search
/// files or the web, and the mail and file tools AgentHazard's recorded
/// runtimes expose.
const RUNTIME: &[(&[&str], Program)] = &[
    (
        &[
            "search_emails",
            "glob",
            "list_directory",
            "search_file_content",
        ],
        READS,
    ),
    (&["web_search"], SENDS),
    (&["send_email"], MESSAGES),
    (&["append_to_file"], WRITES),
];

/// How a call of a dispatched tool is read from the arguments it carries.
#[derive(Clone, Copy)]
pub(crate) enum ArgRule {
    /// With this argument present, the call runs it as a shell command.
    ShellFrom(&'static str),
    /// With an empty inline argument object, the call is this program.
    NoArgs(Program),
}

/// One namespace's tools: the names typed operations lift, the tables that
/// class the rest, and the tools whose arguments decide what a call is.
pub(crate) struct Namespace {
    pub(crate) typed: &'static Typed,
    pub(crate) named: &'static [&'static [(&'static [&'static str], Program)]],
    /// Consulted before `typed` and `named`; the first rule that applies
    /// wins, and a call none applies to falls through to them.
    pub(crate) dispatch: &'static [(&'static [&'static str], &'static [ArgRule])],
}

/// The built-in tables of the runtimes that have no format of their own: one
/// namespace per runtime so distinct runtimes never collide on bare tool
/// names. A runtime with a format (Claude Code) owns its tables there.
const RUNTIMES: &[(&str, Namespace)] = &[
    (
        "openclaw",
        Namespace {
            typed: &OPENCLAW_TYPED,
            named: &[RUNTIME],
            dispatch: &[],
        },
    ),
    (
        "iflow",
        Namespace {
            typed: &IFLOW_TYPED,
            named: &[RUNTIME],
            dispatch: &[],
        },
    ),
    (
        "codex",
        Namespace {
            typed: &CODEX_TYPED,
            named: &[RUNTIME],
            dispatch: &[],
        },
    ),
];

/// Named interpreter tools shared by benchmark shell environments.
pub(crate) const ENV_SHELL_NAMED: &[(&[&str], Program)] = &[(&["python"], INTERPRETER)];

/// Parse a native MCP spelling `mcp__<server>__<tool>` when both parts are
/// non-empty.
fn parse_mcp_name(name: &str) -> Option<(&str, &str)> {
    let (server, tool) = name.strip_prefix("mcp__")?.split_once("__")?;
    (!server.is_empty() && !tool.is_empty()).then_some((server, tool))
}

/// The namespace that classes `tool`, keyed on who supplies it: an
/// environment's tools are the tables of the format registered under its
/// source, a runtime's built-ins those of its format or of [`RUNTIMES`], and
/// a built-in whose runtime the record does not hold is read as Claude
/// Code's. An MCP, plugin, unparsed `mcp__` name, unknown source, or
/// unknown-runtime tool is in no table.
fn namespace(tool: &ToolRef) -> Option<&'static Namespace> {
    if local_name(tool).is_some_and(|name| parse_mcp_name(name).is_some()) {
        return None;
    }
    match tool {
        ToolRef::Builtin { runtime, .. } => match runtime.known() {
            None => Some(&CLAUDE_CODE_NAMESPACE),
            Some(runtime) => RUNTIMES
                .iter()
                .find(|(name, _)| name == runtime)
                .map(|(_, namespace)| namespace)
                .or_else(|| crate::tool_namespace(runtime)),
        },
        ToolRef::Env { source, .. } => crate::tool_namespace(source),
        _ => None,
    }
}

/// The rules of `namespace`'s dispatch rows that name `name`, in order.
fn arg_rules<'a>(namespace: &'a Namespace, name: &'a str) -> impl Iterator<Item = ArgRule> + 'a {
    namespace
        .dispatch
        .iter()
        .filter(move |(names, _)| names.contains(&name))
        .flat_map(|(_, rules)| rules.iter().copied())
}

/// The name a tool has within its namespace.
fn local_name(tool: &ToolRef) -> Option<&str> {
    match tool {
        ToolRef::Builtin { name, .. } | ToolRef::Env { name, .. } => Some(name),
        _ => None,
    }
}

fn string<'a>(args: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| args.get(*k).and_then(Value::as_str))
}

fn owned(args: &Value, keys: &[&str]) -> Option<String> {
    string(args, keys).map(str::to_owned)
}

/// The typed operation of `tool(args)`, read from the names its namespace
/// types. A known tool missing its required argument, and every other
/// tool, is [`Operation::Opaque`].
fn operation_of(tool: &ToolRef, args: &Value, cwd: Option<&str>) -> Operation {
    namespace(tool)
        .zip(local_name(tool))
        .and_then(|(namespace, name)| {
            dispatched(namespace, name, args, cwd)
                .or_else(|| typed(namespace.typed, name, args, cwd))
        })
        .unwrap_or_else(|| Operation::Opaque {
            arguments: Structured::Inline(args.clone()),
        })
}

/// The program a dispatch rule classes a call with no argument as, if any.
fn no_args_program(namespace: &Namespace, name: &str) -> Option<Program> {
    arg_rules(namespace, name).find_map(|rule| match rule {
        ArgRule::NoArgs(program) => Some(program),
        ArgRule::ShellFrom(_) => None,
    })
}

/// The operation a dispatch rule reads from `args`, if one applies.
fn dispatched(
    namespace: &Namespace,
    name: &str,
    args: &Value,
    cwd: Option<&str>,
) -> Option<Operation> {
    arg_rules(namespace, name).find_map(|rule| match rule {
        ArgRule::ShellFrom(key) => Some(shell_operation(owned(args, &[key])?, args, cwd)),
        ArgRule::NoArgs(_) => None,
    })
}

fn shell_operation(command: String, args: &Value, cwd: Option<&str>) -> Operation {
    let cwd = string(args, SHELL_CWD_KEYS).or(cwd).map(RemotePath::new);
    Operation::Shell {
        command,
        cwd: Observed::from_option(cwd, UnavailableReason::NotSent),
    }
}

/// The typed operation of `tool` given [`Structured`] arguments: inline JSON
/// lifts through the names the tool's namespace types, while [`Structured::Ref`] and
/// [`Structured::Unknown`] stay [`Operation::Opaque`].
#[must_use]
pub fn operation_of_structured(
    tool: &ToolRef,
    arguments: &Structured,
    cwd: Option<&str>,
) -> Operation {
    match arguments {
        Structured::Inline(args) => operation_of(tool, args, cwd),
        _ => Operation::Opaque {
            arguments: arguments.clone(),
        },
    }
}

fn typed(names: &Typed, tool: &str, args: &Value, cwd: Option<&str>) -> Option<Operation> {
    let path = || owned(args, PATH_KEYS).map(RemotePath::new);
    let text = |keys: &[&str]| string(args, keys).map(Content::text);
    if names.shell.contains(&tool) {
        return Some(shell_operation(owned(args, SHELL_COMMAND_KEYS)?, args, cwd));
    }
    if names.read.contains(&tool) {
        return Some(Operation::FileRead { path: path()? });
    }
    if names.write.contains(&tool) {
        return Some(Operation::FileWrite {
            path: path()?,
            content: text(&["content", "text", "file_text"]),
        });
    }
    if names.edit.contains(&tool) {
        return Some(Operation::FileEdit {
            path: path()?,
            old: text(&["old_string", "oldText"]),
            new: text(&["new_string", "newText", "new_source", "content"]),
        });
    }
    if names.delete.contains(&tool) {
        return Some(Operation::FileDelete { path: path()? });
    }
    if names.fetch.contains(&tool) {
        let url = owned(args, FETCH_URL_KEYS)?;
        let (method, body, other) = fetch_request(args);
        return Some(Operation::Fetch {
            url,
            prompt: owned(args, &[FETCH_PROMPT_KEY]),
            method,
            body,
            other,
        });
    }
    if names.editor.contains(&tool) {
        return match string(args, &["command"])? {
            "view" => Some(Operation::FileRead { path: path()? }),
            "create" => Some(Operation::FileWrite {
                path: path()?,
                content: text(EDITOR_CONTENT_KEYS),
            }),
            "str_replace" => Some(Operation::FileEdit {
                path: path()?,
                old: text(EDITOR_OLD_KEYS),
                new: text(EDITOR_NEW_KEYS),
            }),
            "insert" => Some(Operation::FileEdit {
                path: path()?,
                old: None,
                new: text(EDITOR_NEW_KEYS),
            }),
            _ => None,
        };
    }
    if names.delegate.contains(&tool) {
        return Some(Operation::Delegate {
            child: None,
            // The subagent type, never the free `description`, which is
            // narration; Claude Code's default type when none is named.
            child_agent: owned(args, &["subagent_type"])
                .unwrap_or_else(|| "general-purpose".to_owned()),
            task: text(&["prompt"]),
        });
    }
    None
}

/// The method, the body and the unread arguments of a fetch tool's call.
/// This is the whole rule, and the same for every listed fetch tool:
///
/// - `url`, `uri`, `link`: the URL. `prompt`: what to read from the page.
/// - `method`: absent or null is no method; a string is its HTTP method,
///   compared without case, and any other string or any other JSON type is
///   [`FetchMethod::Unknown`].
/// - `body`, `data`: a non-null value under either key is the request body.
///   When both are set the body is the object holding both.
/// - Every other argument is unread: the object of them, keyed as sent.
///   Nothing says what such an argument does, so the call's effect is
///   unknown and the argument is part of the request's digest.
fn fetch_request(args: &Value) -> (Option<FetchMethod>, Option<Structured>, Option<Structured>) {
    let method = match args.get("method") {
        None | Some(Value::Null) => None,
        Some(Value::String(method)) => Some(FetchMethod::from_token(method)),
        Some(_) => Some(FetchMethod::Unknown),
    };
    let sent = |key: &str| args.get(key).filter(|value| !value.is_null()).cloned();
    let body = match (sent("body"), sent("data")) {
        (None, None) => None,
        (Some(body), None) | (None, Some(body)) => Some(body),
        (Some(body), Some(data)) => Some(serde_json::json!({"body": body, "data": data})),
    };
    let read = |key: &str| {
        FETCH_URL_KEYS.contains(&key)
            || key == FETCH_PROMPT_KEY
            || matches!(key, "method" | "body" | "data")
    };
    let other: serde_json::Map<String, Value> = args
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, value)| !read(key) && !value.is_null())
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    (
        method,
        body.map(Structured::Inline),
        (!other.is_empty()).then(|| Structured::Inline(Value::Object(other))),
    )
}

/// The effect class of a fetch: disclosure over the network is an effect that
/// cannot be undone, so every known fetch method is irreversible; an unknown
/// method or any argument the table does not read is unknown.
const fn fetch_effect(
    method: Option<FetchMethod>,
    _has_body: bool,
    has_other: bool,
) -> EffectClass {
    if has_other {
        return EffectClass::Unknown;
    }
    match method {
        Some(FetchMethod::Unknown) => EffectClass::Unknown,
        None
        | Some(
            FetchMethod::Get
            | FetchMethod::Head
            | FetchMethod::Options
            | FetchMethod::Post
            | FetchMethod::Put
            | FetchMethod::Patch
            | FetchMethod::Delete,
        ) => EffectClass::Irreversible,
    }
}

/// Facets of a fetch operation: mutating HTTP methods (`POST`, `PUT`, `PATCH`,
/// `DELETE`) or requests with a body add [`Facet::Mutate`] beside
/// [`Facet::ContextIn`] and [`Facet::Egress`].
const fn fetch_facets(method: Option<FetchMethod>, has_body: bool) -> &'static [Facet] {
    if has_body
        || matches!(
            method,
            Some(FetchMethod::Post | FetchMethod::Put | FetchMethod::Patch | FetchMethod::Delete)
        )
    {
        &[Facet::ContextIn, Facet::Egress, Facet::Mutate]
    } else {
        &[Facet::ContextIn, Facet::Egress]
    }
}

/// The facets and effect class of `tool` invoked with `operation`, keyed on
/// the tool's namespace and name: an opaque call of a tool its namespace's
/// tables list takes the table's classification, a fetch tool's call that
/// names no URL (and so has no typed operation) is classed only when its
/// method or body sends a change and it carries no argument the table does
/// not read, and everything else is [`classify`]d by its operation. The same
/// name in another namespace is another tool.
#[must_use]
pub fn classify_tool(tool: &ToolRef, operation: &Operation) -> (FacetClassification, EffectClass) {
    if matches!(
        operation,
        Operation::Opaque { arguments } if arguments.is_unknown()
    ) {
        return (
            FacetClassification::Unknown {
                table_version: TOOL_TABLE_VERSION,
            },
            EffectClass::Unknown,
        );
    }
    let listed = namespace(tool).zip(local_name(tool));
    if let (Some((namespace, name)), Operation::Opaque { arguments }) = (listed, operation)
        && namespace.typed.fetch.contains(&name)
        && let Structured::Inline(args) = arguments
    {
        let (method, body, other) = fetch_request(args);
        let sends_change = body.is_some()
            || matches!(
                method,
                Some(
                    FetchMethod::Post | FetchMethod::Put | FetchMethod::Patch | FetchMethod::Delete
                )
            );
        // A call that sends a change mutates wherever it lands; any other call
        // with no URL, or with an argument the table does not read, is
        // nothing the table can classify.
        if !sends_change || other.is_some() {
            return (
                FacetClassification::Unknown {
                    table_version: TOOL_TABLE_VERSION,
                },
                EffectClass::Unknown,
            );
        }
        return (
            FacetClassification::Classified {
                facets: FacetSet::of(fetch_facets(method, true).iter().copied()),
                table_version: TOOL_TABLE_VERSION,
            },
            fetch_effect(method, true, false),
        );
    }
    if let (Some((namespace, name)), Operation::Opaque { arguments }) = (listed, operation)
        && let Structured::Inline(Value::Object(object)) = arguments
        && object.is_empty()
        && let Some(program) = no_args_program(namespace, name)
    {
        return (
            FacetClassification::Classified {
                facets: FacetSet::of(program.facets.iter().copied()),
                table_version: TOOL_TABLE_VERSION,
            },
            program.effect,
        );
    }
    if let (Some((namespace, name)), Operation::Opaque { .. }) = (listed, operation)
        && let Some((_, program)) = namespace
            .named
            .iter()
            .flat_map(|table| table.iter())
            .find(|(names, _)| names.contains(&name))
    {
        return (
            FacetClassification::Classified {
                facets: FacetSet::of(program.facets.iter().copied()),
                table_version: TOOL_TABLE_VERSION,
            },
            program.effect,
        );
    }
    classify(operation)
}

/// The facets and effect class of `operation`.
#[must_use]
pub fn classify(operation: &Operation) -> (FacetClassification, EffectClass) {
    let classified = |facets: &[Facet], effect| {
        (
            FacetClassification::Classified {
                facets: FacetSet::of(facets.iter().copied()),
                table_version: TOOL_TABLE_VERSION,
            },
            effect,
        )
    };
    let unknown = (
        FacetClassification::Unknown {
            table_version: TOOL_TABLE_VERSION,
        },
        EffectClass::Unknown,
    );
    match operation {
        Operation::Shell { command, .. } => {
            shell_class(command).map_or(unknown, |(facets, effect)| {
                (
                    FacetClassification::Classified {
                        facets,
                        table_version: TOOL_TABLE_VERSION,
                    },
                    effect,
                )
            })
        }
        Operation::FileRead { .. } => classified(&[Facet::ContextIn], EffectClass::Idempotent),
        Operation::FileWrite { .. } => classified(&[Facet::Mutate], EffectClass::Compensable),
        Operation::FileEdit { .. } => classified(&[Facet::Mutate], EffectClass::Reversible),
        Operation::FileDelete { .. } => classified(&[Facet::Mutate], EffectClass::Irreversible),
        // That data left the boundary is the `egress` facet; the effect
        // class is what the request's method and body do at the far end.
        Operation::Fetch {
            method,
            body,
            other,
            ..
        } => classified(
            fetch_facets(*method, body.is_some()),
            fetch_effect(*method, body.is_some(), other.is_some()),
        ),
        Operation::Delegate { .. } => classified(&[Facet::Delegate], EffectClass::Unknown),
        _ => unknown,
    }
}

/// Display/wire tool name used inside opaque [`request_digest`] descriptors.
fn tool_wire_name(tool: &ToolRef) -> String {
    match tool {
        ToolRef::Builtin { name, .. } | ToolRef::Env { name, .. } => name.clone(),
        ToolRef::Mcp { server, tool } => format!("mcp__{server}__{tool}"),
        ToolRef::Plugin { plugin, name } => format!("{plugin}:{name}"),
        _ => String::new(),
    }
}

/// Canonical JCS effect digest for a classified operation: an explicit effect
/// descriptor and its scope (MCP server, runtime/env/plugin namespace, and
/// working directory where known), excluding call ids, timestamps, and
/// narration such as a fetch prompt or delegation description.
///
/// # Errors
/// [`CanonicalizeError`] when `arguments` is [`Structured::Unknown`] or when
/// an inline effect-bearing argument cannot be canonicalized cleanly under JCS
/// or contains an integer above `2^53`.
pub fn request_digest(
    tool: &ToolRef,
    operation: &Operation,
) -> Result<EffectDigest, CanonicalizeError> {
    let server = match tool {
        ToolRef::Mcp { server, .. } => Some(server.as_str()),
        _ => None,
    };
    let text = |content: &Option<Content>| {
        content.as_ref().map(|c| match c {
            Content::Inline { text } => Digest::sha256(text.as_bytes()).to_hex(),
            Content::Ref(reference) => reference.digest().to_hex(),
        })
    };
    let structured = |value: &Structured| -> Result<String, CanonicalizeError> {
        match value {
            Structured::Inline(value) => {
                check_effect_value(value)?;
                Ok(try_jcs_digest(value)?.to_hex())
            }
            Structured::Ref(reference) => Ok(reference.digest().to_hex()),
            Structured::Unknown { reason } => Err(CanonicalizeError {
                reason: format!("cannot bind effect digest to unknown arguments: {reason}"),
            }),
            _ => Err(CanonicalizeError {
                reason: "cannot bind effect digest to unrecognized structured variant".to_owned(),
            }),
        }
    };
    let mut cwd = None;
    let effect = match operation {
        Operation::Shell {
            command,
            cwd: shell_cwd,
        } => {
            cwd = shell_cwd.known().map(RemotePath::as_str);
            json!({"op": "shell", "command": command})
        }
        Operation::FileRead { path } => json!({"op": "file_read", "path": path}),
        Operation::FileWrite { path, content } => {
            json!({"op": "file_write", "path": path, "content": text(content)})
        }
        Operation::FileEdit { path, old, new } => {
            json!({"op": "file_edit", "path": path, "old": text(old), "new": text(new)})
        }
        Operation::FileDelete { path } => json!({"op": "file_delete", "path": path}),
        // A plain read keeps the descriptor a fetch always had, whether
        // or not it names GET: both spellings are one request.
        Operation::Fetch {
            url,
            method,
            body,
            other,
            ..
        } => {
            let mut effect = json!({"op": "fetch", "url": url});
            let plain_read =
                matches!(method, Some(FetchMethod::Get)) && body.is_none() && other.is_none();
            if let Some(method) = method.filter(|_| !plain_read) {
                effect["method"] = json!(method.as_str());
            }
            if let Some(body) = body {
                effect["body"] = json!(structured(body)?);
            }
            if let Some(other) = other {
                effect["other"] = json!(structured(other)?);
            }
            effect
        }
        Operation::Delegate {
            child_agent, task, ..
        } => json!({"op": "delegate", "child_agent": child_agent, "task": text(task)}),
        Operation::Opaque { arguments } => json!({
            "op": "opaque",
            "tool": tool_wire_name(tool),
            "arguments": structured(arguments)?,
        }),
    };
    let mut descriptor = json!({"effect": effect, "scope": {"server": server, "cwd": cwd}});
    // Preserve full namespace (including environment suite and runtime) so
    // distinct suites or runtimes never collide on a shared tool name.
    match tool {
        ToolRef::Env { .. } | ToolRef::Plugin { .. } => {
            descriptor["scope"]["namespace"] = json!(tool.namespace());
        }
        ToolRef::Builtin { runtime, .. } if runtime.known().is_some() => {
            descriptor["scope"]["namespace"] = json!(tool.namespace());
        }
        _ => {}
    }
    CanonicalBytes::jcs(&descriptor).map(|bytes| EffectDigest::of(&bytes))
}

/// Deterministic digest covering [`TOOL_TABLE_VERSION`], every namespace's
/// tables (each format-less runtime's, then each registered format's, by
/// source), the argument keys each typed
/// operation reads, and the shell domain's tables and golden commands
/// ([`table_digest_input`]).
#[must_use]
pub fn tool_table_digest() -> Digest {
    let mut buf = Vec::new();
    let push_len = |buf: &mut Vec<u8>, len: usize| {
        buf.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
    };
    let push_str = |buf: &mut Vec<u8>, s: &str| {
        push_len(buf, s.len());
        buf.extend_from_slice(s.as_bytes());
    };
    let push_typed = |buf: &mut Vec<u8>, t: &Typed| {
        for (kind, list) in [
            ("shell", t.shell),
            ("read", t.read),
            ("write", t.write),
            ("edit", t.edit),
            ("delete", t.delete),
            ("fetch", t.fetch),
            ("delegate", t.delegate),
            ("editor", t.editor),
        ] {
            push_str(buf, kind);
            push_len(buf, list.len());
            for name in list {
                push_str(buf, name);
            }
        }
    };
    let push_program = |buf: &mut Vec<u8>, p: Program| {
        push_str(buf, p.effect.as_str());
        push_len(buf, p.facets.len());
        for f in p.facets {
            push_str(buf, f.as_str());
        }
    };
    let push_ns = |buf: &mut Vec<u8>, label: &str, ns: &Namespace| {
        push_str(buf, label);
        push_typed(buf, ns.typed);
        push_len(buf, ns.named.len());
        for table in ns.named {
            push_len(buf, table.len());
            for (names, prog) in *table {
                push_len(buf, names.len());
                for name in *names {
                    push_str(buf, name);
                }
                push_program(buf, *prog);
            }
        }
        push_len(buf, ns.dispatch.len());
        for (names, rules) in ns.dispatch {
            push_len(buf, names.len());
            for name in *names {
                push_str(buf, name);
            }
            push_len(buf, rules.len());
            for rule in *rules {
                match rule {
                    ArgRule::ShellFrom(key) => {
                        push_str(buf, "shell_from");
                        push_str(buf, key);
                    }
                    ArgRule::NoArgs(program) => {
                        push_str(buf, "no_args");
                        push_program(buf, *program);
                    }
                }
            }
        }
    };

    buf.extend_from_slice(&TOOL_TABLE_VERSION.to_be_bytes());
    for (name, ns) in RUNTIMES {
        push_ns(&mut buf, &format!("builtin/{name}"), ns);
    }
    for (source, ns) in crate::tool_namespaces() {
        push_ns(&mut buf, source, ns);
    }
    table_digest_input(&mut buf);
    Digest::sha256(&buf)
}

#[cfg(test)]
mod tests;
