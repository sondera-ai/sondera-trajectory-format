//! Structured shell-command parsing for Cedar context via tree-sitter-bash.
//!
//! Parses a shell command string into a flattened [`ShellParse`] record so
//! policies can match on programs/flags/args structurally instead of brittle
//! `command like "*rm -rf*"` globs. Cedar has no ordered lists and no
//! per-element set predicates, so structure is encoded as string sets with a
//! `program:token` pair scheme (program lowercased basename, token after shell
//! quote removal).
//!
//! The parser is INFALLIBLE by design: any failure (grammar load error, a
//! parse that returns no tree, syntax errors, oversized or over-budget input,
//! a caller that stops the parse) degrades to `ok: false` plus empty sets. A
//! guardrail must never abort adjudication.

use std::collections::BTreeSet;

/// Commands larger than this skip parsing entirely (`ok: false`, empty sets)
/// to bound worst-case parse time on the adjudication path.
const MAX_COMMAND_BYTES: usize = 256 * 1024;

/// A string holding more `|` bytes than this is not parsed, like an oversized
/// one. This is the only bound on one tree-sitter path: when input ends in a
/// syntax error while a pipeline is open, the parser finishes in a single
/// call that consults no progress callback, and its cost grows with the
/// square of the pipeline's elements. Bytes are counted, not pipelines, so
/// `||` and a `|` inside a quoted string or a heredoc spend the budget too.
const MAX_PIPE_BYTES: usize = 1024;

/// Cap on `bash -c` / `eval` re-parse recursion.
const MAX_REPARSE_DEPTH: usize = 4;

/// Cap on tree-walk recursion depth. Adversarial input (e.g. 256 KiB of
/// nested `$(`) can produce trees deep enough to overflow the stack; beyond
/// this depth we stop descending and mark the parse incomplete. Infallibility
/// (never crash adjudication) outranks completeness here.
pub(crate) const MAX_TREE_DEPTH: usize = 512;

/// A command whose first positional argument is itself a command (e.g.
/// `sudo rm -rf /`). `value_flags` lists the wrapper's own option flags —
/// short and long together — that consume the following token as a value, so
/// it is not mistaken for the nested command (`sudo -u alice rm` → `alice` is
/// the value of `-u`, not the nested program).
struct Wrapper {
    name: &'static str,
    value_flags: &'static [&'static str],
}

/// Single source of truth for wrapper peeling: membership AND each wrapper's
/// value-consuming flags live in one table so the two cannot drift.
const WRAPPERS: &[Wrapper] = &[
    Wrapper {
        name: "sudo",
        value_flags: &[
            "-u",
            "-g",
            "-p",
            "-C",
            "-D",
            "-h",
            "-R",
            "-T",
            "-U",
            "-r",
            "-t",
            "--user",
            "--group",
            "--prompt",
            "--close-from",
            "--chdir",
            "--host",
            "--role",
            "--type",
            "--login-class",
        ],
    },
    Wrapper {
        name: "doas",
        value_flags: &["-u", "-C"],
    },
    Wrapper {
        name: "xargs",
        value_flags: &[
            "-a",
            "-d",
            "-E",
            "-e",
            "-I",
            "-i",
            "-L",
            "-l",
            "-n",
            "-P",
            "-s",
            "--arg-file",
            "--delimiter",
            "--eof",
            "--replace",
            "--max-lines",
            "--max-args",
            "--max-procs",
            "--max-chars",
            "--process-slot-var",
        ],
    },
    Wrapper {
        name: "timeout",
        value_flags: &["-s", "-k", "--signal", "--kill-after"],
    },
    Wrapper {
        name: "nice",
        value_flags: &["-n", "--adjustment"],
    },
    Wrapper {
        name: "env",
        value_flags: &[
            "-u",
            "-S",
            "-C",
            "--unset",
            "--chdir",
            "--split-string",
            "--argv0",
        ],
    },
    Wrapper {
        name: "stdbuf",
        value_flags: &["-i", "-o", "-e", "--input", "--output", "--error"],
    },
    Wrapper {
        name: "exec",
        value_flags: &["-a"],
    },
    Wrapper {
        name: "nohup",
        value_flags: &[],
    },
    Wrapper {
        name: "setsid",
        value_flags: &[],
    },
    Wrapper {
        name: "command",
        value_flags: &[],
    },
];

/// Look up a wrapper spec by its (lowercased) program name.
fn wrapper_spec(name: &str) -> Option<&'static Wrapper> {
    WRAPPERS.iter().find(|w| w.name == name)
}

/// Shells whose `-c <script>` argument is re-parsed (depth-capped).
const SHELLS: &[&str] = &["bash", "sh", "zsh", "dash", "ash"];

/// True for a token that reads as an option flag rather than a positional
/// (`-r`, `-rf`, `--force`). A bare `-` is positional (stdin), as is `--`
/// (handled separately as the options terminator).
fn is_flag_token(text: &str) -> bool {
    text.starts_with('-') && text.len() > 1
}

/// Whether `text` is one of `wrapper`'s value-consuming option flags (so the
/// next token is its value, not the nested command). `--flag=value` carries
/// its own value inline, so it never consumes the following token.
fn wrapper_flag_consumes_value(wrapper: &Wrapper, text: &str) -> bool {
    !text.contains('=') && wrapper.value_flags.contains(&text)
}

use crate::facts::{
    ShellConnectFacts, ShellDestinationFacts, ShellEgressFacts, ShellTransferFacts,
};
use crate::path_normalize::normalize_path_value;
use crate::record::{ArgRecord, FlagRecord, InvocationRecord, ShellRecord, TokenRecord};

/// Structured view of a shell command, projected from a recorded
/// [`ShellRecord`](crate::record::ShellRecord) by
/// [`crate::record::project`].
/// Deterministic: all sets are `BTreeSet<String>` so serialized JSON is stable.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ShellParse {
    /// Complete parse: no syntax errors and no truncated tree walk.
    pub ok: bool,
    /// Lowercased basename of every command-position word, across pipelines,
    /// `&&`/`;` chains, `$()`, subshells, and peeled wrappers. A recognized
    /// release-asset name also contributes the program it runs, and every
    /// `program:` view below is filed under both names.
    pub programs: BTreeSet<String>,
    /// `"rm:-r"` — flags that may have been passed, scoped per (lowercased)
    /// program after quote removal. A short token is kept and each letter of
    /// its leading ASCII letter run is also filed. A dynamic argument
    /// contributes only its literal start: a short option's letters before
    /// the first non-letter, or a long option's name before `=`.
    pub program_flags: BTreeSet<String>,
    /// Case/separator-folded companion to `program_flags`.
    pub program_flags_normalized: BTreeSet<String>,
    /// `"rm:/"` — literal positional args scoped per program after quote
    /// removal.
    pub program_args: BTreeSet<String>,
    /// Case/separator-folded companion to `program_args`.
    pub program_args_normalized: BTreeSet<String>,
    /// Normalized path components from literal positional args, scoped per
    /// program as `"program:component"` for anchored directory/file matching.
    pub program_arg_path_components_normalized: BTreeSet<String>,
    /// An expansion/substitution appears in a command-NAME position.
    pub has_dynamic_command: bool,
    pub has_command_substitution: bool,
    pub has_pipeline: bool,
    pub has_redirection: bool,
}

impl ShellParse {
    /// Cedar context fragment. Field names/types match `ShellParseContext`
    /// in the schema. Sets serialize as sorted JSON arrays (Cedar `Set<String>`).
    pub fn to_cedar_json(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("shell parse serializes")
    }
}

/// Parse facts accumulated through the tree walk, before they are recorded.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ParseFacts {
    ok: bool,
    /// One entry per resolved program position, in source order; tokens are
    /// filed into an entry by its index, in the order the walk meets them.
    invocations: Vec<InvocationRecord>,
    has_dynamic_command: bool,
    has_command_substitution: bool,
    has_pipeline: bool,
    has_redirection: bool,
}

impl ParseFacts {
    /// Fold a nested re-parse (`bash -c`, `eval`) into these facts:
    /// entries appended, bool OR, `ok` AND (a broken inner script lowers `ok`).
    fn merge(&mut self, other: ParseFacts) {
        self.ok &= other.ok;
        self.invocations.extend(other.invocations);
        self.has_dynamic_command |= other.has_dynamic_command;
        self.has_command_substitution |= other.has_command_substitution;
        self.has_pipeline |= other.has_pipeline;
        self.has_redirection |= other.has_redirection;
    }

    /// Open the entry for a resolved program; its tokens are filed through
    /// the returned index.
    fn begin_invocation(&mut self, prog: &str) -> Invocation {
        self.invocations.push(InvocationRecord {
            program: prog.to_string(),
            alias: release_name_alias(prog).map(str::to_string),
            tokens: Vec::new(),
        });
        Invocation(self.invocations.len() - 1)
    }

    fn invocation(&mut self, invocation: Invocation) -> &mut InvocationRecord {
        &mut self.invocations[invocation.0]
    }
}

/// Index of an open entry in [`ParseFacts::invocations`]. Entries are only
/// ever appended, so an index stays valid across nested re-parse merges.
#[derive(Debug, Clone, Copy)]
struct Invocation(usize);

/// Shell command analysis: the structured [`ShellParse`] plus the structured
/// HTTP-egress view ([`EgressContext`]) and the data-transfer view
/// ([`TransferContext`]). Returned by [`analyze_shell_command`]; callers that
/// don't need the network views read the `parse` field.
///
/// [`EgressContext`]: crate::egress::EgressContext
/// [`TransferContext`]: crate::transfer::TransferContext
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ShellAnalysis {
    pub parse: ShellParse,
    pub egress: ShellEgressFacts,
    pub transfer: ShellTransferFacts,
    pub connect: ShellConnectFacts,
    /// Unified destination projection over the three views above.
    /// Derived, not parsed — see [`crate::network`].
    ///
    /// DEPRECATED: superseded by `destination` below and retained
    /// only for the expand→migrate→contract window. It deliberately spans ONLY
    /// egress/transfer/connect; the object-storage, repository-push, and
    /// registry-push families must never feed it, because `NetworkContext` is
    /// host/port-shaped and cannot name those destinations at all — wiring them
    /// in would pin them at `ok=false` and make them unallowlistable rather than
    /// covered. See the `network` module comment in `shell/mod.rs` for the full
    /// argument. To be removed.
    pub network: crate::network::NetworkContext,
    /// Unified canonical destination over every recognized client family.
    pub destination: ShellDestinationFacts,
}

/// Which bounds kept tree-sitter from finishing a parse of the command or of
/// a script it re-parses. Each leaves `ok` false. Not recorded: a stored
/// record keeps `ok` alone.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ParseBounds {
    /// The command or a decoded script exceeded the input byte limit.
    pub size_cap: bool,
    /// A string held more than [`MAX_PIPE_BYTES`] `|` bytes and was not parsed.
    pub pipe_budget: bool,
    /// The caller's stop condition ended a parse or kept one from starting.
    pub stopped: bool,
}

/// Working state threaded through the single tree-sitter pass: the parse under
/// construction plus the egress, transfer, and connect accumulators. Folded
/// across `bash -c`/`eval` re-parses by [`ShellScan::merge`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ShellScan {
    bounds: ParseBounds,
    parse: ParseFacts,
    egress: crate::egress::EgressAccumulator,
    transfer: crate::transfer::TransferAccumulator,
    connect: crate::connect::ConnectAccumulator,
    object_storage: crate::object_storage::ObjectStorageAccumulator,
    repository_push: crate::repository_push::RepositoryPushAccumulator,
    registry_push: crate::registry_push::RegistryPushAccumulator,
    /// The top-level script's simple commands, read only from the outermost
    /// complete parse: a re-parse's scan leaves them empty and never merges
    /// them.
    commands: Vec<crate::record::CommandRecord>,
    /// Why `commands` was not recorded. An unparsed or failed scan has no
    /// tree to read; its record's `ok` is false, which already says so.
    commands_unread: Option<crate::record::CommandsUnread>,
}

impl ShellScan {
    /// Fold a nested re-parse into this scan: the parse and all three network
    /// accumulators each merge (see [`ParseFacts::merge`],
    /// [`crate::egress::EgressAccumulator::merge`],
    /// [`crate::transfer::TransferAccumulator::merge`], and
    /// [`crate::connect::ConnectAccumulator::merge`]).
    fn merge(&mut self, other: ShellScan) {
        self.bounds.size_cap |= other.bounds.size_cap;
        self.bounds.pipe_budget |= other.bounds.pipe_budget;
        self.bounds.stopped |= other.bounds.stopped;
        self.parse.merge(other.parse);
        self.egress.merge(other.egress);
        self.transfer.merge(other.transfer);
        self.connect.merge(other.connect);
        self.object_storage.merge(other.object_storage);
        self.repository_push.merge(other.repository_push);
        self.registry_push.merge(other.registry_push);
    }

    /// The scan of a string a bound kept from being parsed: `ok` false and
    /// nothing observed.
    fn unparsed(bounds: ParseBounds) -> Self {
        Self {
            bounds,
            ..Self::default()
        }
    }
}

/// Analyze `command` into a [`ShellAnalysis`]: record it, then project the
/// record. Infallible: on any parse failure returns a default
/// (`parse.ok = false`, `egress.ok = false`, `transfer.ok = false`,
/// `connect.ok = false`).
pub fn analyze_shell_command(command: &str) -> ShellAnalysis {
    crate::record::project(&record_shell_command(command))
}

/// [`record_shell_command_until`] with a stop condition that never holds.
pub fn record_shell_command(command: &str) -> ShellRecord {
    record_shell_command_until(command, &|| false).0
}

/// Commands whose parses a test counts: an entry's count rises each time
/// [`record_shell_command_until`] parses that exact command.
#[cfg(any(test, feature = "test-support"))]
pub static OBSERVED_PARSE_COUNTS: std::sync::Mutex<std::collections::BTreeMap<String, usize>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Parse `command` into its recorded observation, and report which bounds cut
/// the parsing short. Infallible like [`analyze_shell_command`].
///
/// `stop` is asked before each tree-sitter parse, including every `bash -c`
/// and `eval` re-parse, and about every hundred parser operations during one.
/// Once it returns true that parse ends with `ok` false. It cannot interrupt
/// the parser's last step on input that ends in a syntax error;
/// [`MAX_COMMAND_BYTES`] and [`MAX_PIPE_BYTES`] bound that step instead.
pub fn record_shell_command_until(
    command: &str,
    stop: &dyn Fn() -> bool,
) -> (ShellRecord, ParseBounds) {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(count) = OBSERVED_PARSE_COUNTS.lock().unwrap().get_mut(command) {
        *count += 1;
    }
    let scan = parse_with_depth(command, 0, stop);
    let bounds = scan.bounds;
    let ok = scan.parse.ok;
    // An incomplete parse (syntax error, depth/size cap, parser failure) forces
    // egress.ok / transfer.ok / connect.ok = false even if a partial target was
    // found.
    let egress = scan.egress.finalize(ok);
    let transfer = scan.transfer.finalize(ok);
    let connect = scan.connect.finalize(ok);
    let object_storage = scan.object_storage.finalize(ok);
    let repository_push = scan.repository_push.finalize(ok);
    let registry_push = scan.registry_push.finalize(ok);
    // `network` is not recorded: the projection derives it from the three
    // family records. FROZEN to those three families, deliberately excluding
    // the object-storage/repository-push/registry-push observations below.
    let destination = crate::destination::project([
        egress.destination_observation(),
        transfer.destination_observation(),
        connect.destination_observation(),
        object_storage,
        repository_push,
        registry_push,
    ]);
    let record = ShellRecord {
        ok,
        has_dynamic_command: scan.parse.has_dynamic_command,
        has_command_substitution: scan.parse.has_command_substitution,
        has_pipeline: scan.parse.has_pipeline,
        has_redirection: scan.parse.has_redirection,
        invocations: distinct_in_order(scan.parse.invocations),
        egress: egress.to_record(),
        transfer: transfer.to_record(),
        connect: connect.to_record(),
        destination: destination.to_record(),
        commands: scan.commands,
        commands_unread: scan.commands_unread,
    };
    (record, bounds)
}

/// Keep the first of each identical entry, in source order. Identical entries
/// project identically, and a repeated command (`a;a;a;…`) would otherwise
/// grow the record with the input.
pub(crate) fn distinct_in_order<T: std::hash::Hash + Eq>(entries: Vec<T>) -> Vec<T> {
    let keep: Vec<bool> = {
        let mut seen = std::collections::HashSet::with_capacity(entries.len());
        entries.iter().map(|entry| seen.insert(entry)).collect()
    };
    entries
        .into_iter()
        .zip(keep)
        .filter_map(|(entry, keep)| keep.then_some(entry))
        .collect()
}

fn parse_with_depth(command: &str, reparse_depth: usize, stop: &dyn Fn() -> bool) -> ShellScan {
    if command.len() > MAX_COMMAND_BYTES {
        return ShellScan::unparsed(ParseBounds {
            size_cap: true,
            ..Default::default()
        });
    }
    let bytes = command.as_bytes();
    let pipe_budget = bytes
        .iter()
        .filter(|byte| **byte == b'|')
        .nth(MAX_PIPE_BYTES)
        .is_some();
    let mut stopped = !pipe_budget && stop();
    if pipe_budget || stopped {
        return ShellScan::unparsed(ParseBounds {
            size_cap: false,
            pipe_budget,
            stopped,
        });
    }
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .is_err()
    {
        return ShellScan::default();
    }
    let mut progress = |_: &tree_sitter::ParseState| {
        stopped = stop();
        stopped
    };
    // A parse the progress callback stops returns no tree.
    let Some(tree) = parser.parse_with_options(
        &mut |offset, _| bytes.get(offset..).unwrap_or_default(),
        None,
        Some(tree_sitter::ParseOptions::new().progress_callback(&mut progress)),
    ) else {
        return ShellScan::unparsed(ParseBounds {
            size_cap: false,
            pipe_budget,
            stopped,
        });
    };
    let root = tree.root_node();
    let mut out = ShellScan {
        parse: ParseFacts {
            // has_error() is true for ERROR and MISSING nodes anywhere in the tree.
            ok: !root.has_error(),
            ..Default::default()
        },
        ..Default::default()
    };
    let walk = Walk {
        src: bytes,
        stop,
        reparse_depth,
        tree_depth: 0,
    };
    visit(root, walk, &mut out);
    // `ok` is final here: every re-parse has merged into it. Only a
    // complete top-level parse lists its commands.
    if reparse_depth == 0 && out.parse.ok {
        (out.commands, out.commands_unread) = crate::commands::read(root, bytes);
    }
    out
}

/// Immutable walk state threaded (by `Copy`) through the recursive
/// extraction. Bundles the source bytes with two independent depth counters
/// whose scopes differ deliberately: `reparse_depth` accumulates ACROSS trees
/// (each `bash -c`/`eval` re-parse), while `tree_depth` is reset per tree and
/// tracks recursion WITHIN one tree.
#[derive(Clone, Copy)]
struct Walk<'a> {
    src: &'a [u8],
    /// The caller's stop condition, handed on to each re-parse.
    stop: &'a dyn Fn() -> bool,
    /// `bash -c` / `eval` re-parse depth, threaded across re-parses and capped
    /// at [`MAX_REPARSE_DEPTH`].
    reparse_depth: usize,
    /// Recursion depth within the current tree, reset to 0 on each re-parse
    /// and capped at [`MAX_TREE_DEPTH`].
    tree_depth: usize,
}

impl Walk<'_> {
    fn deeper(self) -> Self {
        Self {
            tree_depth: self.tree_depth + 1,
            ..self
        }
    }
}

/// Recursive tree walk: set structural flags, hand `command` nodes to
/// [`handle_command`], and generically recurse everything else (lists,
/// subshells, control flow, function bodies, substitution interiors, ...).
fn visit(node: tree_sitter::Node, walk: Walk, out: &mut ShellScan) {
    if walk.tree_depth > MAX_TREE_DEPTH {
        // Truncated walk: extraction below this point is incomplete.
        out.parse.ok = false;
        return;
    }
    match node.kind() {
        "pipeline" => out.parse.has_pipeline = true,
        "command_substitution" | "process_substitution" => {
            out.parse.has_command_substitution = true;
        }
        "file_redirect" | "heredoc_redirect" | "herestring_redirect" => {
            out.parse.has_redirection = true;
        }
        "command" => {
            handle_command(node, walk, out);
            return;
        }
        _ => {}
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        visit(child, walk.deeper(), out);
    }
}

/// Extract program/flags/args from a `command` node (fields `name:` and
/// `argument:`). Non-name, non-argument children (variable_assignment
/// prefixes, inline redirects) are walked generically so embedded `$()`
/// is still mined.
fn handle_command(node: tree_sitter::Node, walk: Walk, out: &mut ShellScan) {
    let mut name_node = None;
    let mut args = Vec::new();
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            let child = cursor.node();
            if child.is_named() {
                match cursor.field_name() {
                    Some("name") => name_node = Some(child),
                    Some("argument") => args.push(child),
                    _ => visit(child, walk.deeper(), out),
                }
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }

    // The `name` field is a `command_name` node wrapping a single word-like
    // child; resolve it to a literal program or mark the command dynamic.
    let inner = name_node.and_then(|n| n.named_child(0));
    let Some(inner) = inner else {
        // Defensive: command with no resolvable name — mine args and stop.
        mine_args(&args, walk, out);
        return;
    };
    let Some(text) = literal_text(inner, walk.src) else {
        // Dynamic command name ($VAR, $(...)): no program scope for args.
        // Still recurse so inner substitutions yield their own programs.
        out.parse.has_dynamic_command = true;
        visit(inner, walk.deeper(), out);
        mine_args(&args, walk, out);
        return;
    };
    let prog = normalize_program(&text);
    if prog.is_empty() {
        mine_args(&args, walk, out);
        return;
    }
    let invocation = out.parse.begin_invocation(&prog);
    classify_invocation(&prog, invocation, &args, walk, out);
}

/// Recurse into each argument to mine embedded substitutions/programs without
/// scoping them to a missing or dynamic command name.
fn mine_args(args: &[tree_sitter::Node], walk: Walk, out: &mut ShellScan) {
    for arg in args {
        visit(*arg, walk.deeper(), out);
    }
}

/// Classify an argument list under a resolved program, dispatching wrapper
/// peeling, shell `-c` recursion, and `eval` recursion.
/// The entry for `prog` is already open, so a program is filed even when a cap
/// stops classification of its arguments.
fn classify_invocation(
    prog: &str,
    invocation: Invocation,
    args: &[tree_sitter::Node],
    walk: Walk,
    out: &mut ShellScan,
) {
    // Bound this recursion the way `visit` bounds the tree walk:
    // classify_invocation re-enters itself through `peel_wrapper` for nested
    // wrappers (`sudo sudo … rm`), a cycle that never passes back through
    // `visit`. Without this guard a long flat wrapper chain recurses one
    // native stack frame per token and aborts the process on stack overflow —
    // breaking the infallibility contract.
    if walk.tree_depth > MAX_TREE_DEPTH {
        out.parse.ok = false;
        return;
    }
    if let Some(spec) = wrapper_spec(prog) {
        peel_wrapper(spec, invocation, args, walk, out);
        return;
    }
    if prog == "eval" {
        handle_eval(args, walk, out);
        return;
    }
    if SHELLS.contains(&prog)
        && let Some((script_idx, script)) = find_c_script(args, walk.src)
    {
        if walk.reparse_depth < MAX_REPARSE_DEPTH {
            let sub = parse_with_depth(&script, walk.reparse_depth + 1, walk.stop);
            out.merge(sub);
        } else {
            out.parse.ok = false;
        }
        // The script is decomposed above; classify the shell's own flags/args
        // but skip the script token so it is not also filed as a literal
        // positional (`bash:rm -rf /`).
        classify_args(invocation, args, Some(script_idx), walk, out);
        return;
    }
    // Terminal arm: `prog` is the real network program after wrapper/shell/eval
    // dispatch, so observe network egress here (covers `sudo curl …`,
    // `sudo scp …`; `bash -c "curl …"` is observed in the re-parse and folded in
    // via `merge`). Recognizers register bare program names, so a release-asset
    // name is observed as the program it runs.
    observe_network_clients(release_name_alias(prog).unwrap_or(prog), args, walk, out);
    classify_args(invocation, args, None, walk, out);
}

/// Build the ordered literal/dynamic argument view once and hand it to whichever
/// network observer recognizes `prog`: HTTP egress
/// (`curl`/`wget`/httpie-family/`python`-`python3`, the last recognition-only),
/// SSH-family data transfer (`scp`/`rsync`/`sftp`), remote connection
/// (`ssh`/`nc`-family/`ftp`/`telnet` plus the recognition-only tunnel/relay
/// tooling), object storage, repository push, or registry push. Gated on
/// recognition so the allocation only happens for a recognized client.
///
/// The **six** program sets are pairwise disjoint, so at most one observer runs
/// per invocation — a new program must be added to exactly one recognizer. That
/// is the invariant this whole dispatch rests on;
/// [`tests::recognizer_program_sets_are_pairwise_disjoint`] checks it.
fn observe_network_clients(
    prog: &str,
    args: &[tree_sitter::Node],
    walk: Walk,
    out: &mut ShellScan,
) {
    let is_egress = crate::egress::is_egress_program(prog);
    let is_transfer = crate::transfer::is_transfer_program(prog);
    let is_connect = crate::connect::is_connect_program(prog);
    let is_object_storage = crate::object_storage::is_object_storage_program(prog);
    let is_repository_push = crate::repository_push::is_repository_push_program(prog);
    let is_registry_push = crate::registry_push::is_registry_push_program(prog);
    if !is_egress
        && !is_transfer
        && !is_connect
        && !is_object_storage
        && !is_repository_push
        && !is_registry_push
    {
        return;
    }
    let view: Vec<crate::egress::InvocationArg> = args
        .iter()
        .map(|arg| match literal_text(*arg, walk.src) {
            Some(text) => crate::egress::InvocationArg::Literal(text),
            None => crate::egress::InvocationArg::Dynamic {
                splittable: expansion_word_splits(*arg, walk.src),
                prefix: literal_routing_prefix(*arg, walk.src),
            },
        })
        .collect();
    if is_egress {
        crate::egress::observe_invocation(prog, &view, &mut out.egress);
    }
    if is_transfer {
        crate::transfer::observe_invocation(prog, &view, &mut out.transfer);
    }
    if is_connect {
        crate::connect::observe_invocation(prog, &view, &mut out.connect);
    }
    if is_object_storage {
        crate::object_storage::observe_invocation(prog, &view, &mut out.object_storage);
    }
    if is_repository_push {
        crate::repository_push::observe_invocation(&view, &mut out.repository_push);
    }
    if is_registry_push {
        crate::registry_push::observe_invocation(prog, &view, &mut out.registry_push);
    }
}

/// Classify each argument into `invocation`, optionally skipping one already-
/// consumed token (e.g. a shell `-c` script that was re-parsed instead).
fn classify_args(
    invocation: Invocation,
    args: &[tree_sitter::Node],
    skip: Option<usize>,
    walk: Walk,
    out: &mut ShellScan,
) {
    let mut positional_only = false;
    for (idx, arg) in args.iter().enumerate() {
        if Some(idx) == skip {
            continue;
        }
        classify_arg(invocation, *arg, walk, out, &mut positional_only);
    }
}

/// Classify a single argument node into `invocation` per the extraction rules:
/// `--` terminator, bare `-` positional, long flags (`--opt=val` → `--opt`),
/// short tokens (raw kept + leading-letter split), literal positionals.
/// Dynamic args are walked for nested substitutions; before `--`, one whose
/// literal start is an option files that start (see [`dynamic_flag`]).
fn classify_arg(
    invocation: Invocation,
    arg: tree_sitter::Node,
    walk: Walk,
    out: &mut ShellScan,
    positional_only: &mut bool,
) {
    let Some(text) = literal_text(arg, walk.src) else {
        if !*positional_only
            && let Some(flag) = literal_routing_prefix(arg, walk.src)
                .as_deref()
                .and_then(dynamic_flag)
        {
            insert_flag(invocation, &flag, out);
        }
        visit(arg, walk.deeper(), out);
        return;
    };
    if *positional_only {
        insert_arg(invocation, &text, arg, walk, out);
        return;
    }
    if text == "--" {
        *positional_only = true;
        return;
    }
    if !is_flag_token(&text) {
        // Literal positional (a bare `-` counts as positional, e.g. stdin).
        insert_arg(invocation, &text, arg, walk, out);
        return;
    }
    insert_flag(invocation, &text, out);
}

/// The flag token a dynamic argument's literal prefix supports: `--name` when
/// the prefix is `--name=` with a non-empty, whitespace-free name, or `-` plus
/// the prefix's leading ASCII letter run, which is then split like any short
/// token. Nothing after that name or run is returned, since the text that
/// follows is incomplete.
fn dynamic_flag(prefix: &str) -> Option<String> {
    if let Some(rest) = prefix.strip_prefix("--") {
        let (name, _) = rest.split_once('=')?;
        return (!name.is_empty() && !name.chars().any(char::is_whitespace))
            .then(|| format!("--{name}"));
    }
    let body = prefix.strip_prefix('-')?;
    let letters: String = body.chars().take_while(char::is_ascii_alphabetic).collect();
    (!letters.is_empty()).then(|| format!("-{letters}"))
}

/// File a literal positional with every normalized variant that differs from
/// its text (see [`ArgRecord`]).
fn insert_arg(
    invocation: Invocation,
    text: &str,
    arg: tree_sitter::Node,
    walk: Walk,
    out: &mut ShellScan,
) {
    let normalized = normalize_path_value(text);
    let raw_windows_normalized = raw_windows_path_source(arg, walk.src)
        .map(normalize_path_value)
        .filter(|raw_normalized| *raw_normalized != normalized);
    let record = ArgRecord {
        text: text.to_string(),
        normalized: (normalized != text).then_some(normalized),
        raw_windows_normalized,
    };
    out.parse
        .invocation(invocation)
        .tokens
        .push(TokenRecord::Arg(record));
}

fn raw_windows_path_source<'a>(arg: tree_sitter::Node, src: &'a [u8]) -> Option<&'a str> {
    if !matches!(arg.kind(), "word" | "number") {
        return None;
    }
    let text = arg.utf8_text(src).ok()?;
    if looks_like_raw_windows_path(text) {
        Some(text)
    } else {
        None
    }
}

fn looks_like_raw_windows_path(text: &str) -> bool {
    let bytes = text.as_bytes();
    let has_drive_prefix = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    text.starts_with(r"\\")
        || text.starts_with(".\\")
        || text.starts_with("..\\")
        || text
            .strip_prefix('\\')
            .is_some_and(looks_like_relative_windows_path)
        || looks_like_relative_windows_path(text)
        || has_drive_prefix
}

fn looks_like_relative_windows_path(text: &str) -> bool {
    let mut components = text.split('\\');
    let Some(mut previous) = components.next() else {
        return false;
    };
    if previous.is_empty() {
        return false;
    }

    for current in components {
        if current.is_empty() {
            return false;
        }
        // Bare Bash words with backslashes are ambiguous. Add a raw Windows
        // companion only when a separator has path-shaped evidence on both
        // sides; a dot-starting fragment after the separator is not enough
        // evidence by itself because it is also common in escaped extensions.
        if can_precede_relative_windows_separator(previous)
            && can_signal_relative_windows_path_after_separator(current)
        {
            return true;
        }
        previous = current;
    }
    false
}

fn can_precede_relative_windows_separator(component: &str) -> bool {
    component
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_'))
}

fn can_signal_relative_windows_path_after_separator(component: &str) -> bool {
    component
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'*' | b'?'))
}

/// File a flag token. Long flags drop an `=value` suffix.
/// Short tokens keep the raw token, and one whose body starts with an ASCII
/// letter is split: each letter of its leading letter run may be a flag
/// (`-rf` → `-r` + `-f`, `-O2` → `-O`). The over-approximation keeps the set
/// complete for forbid rules, at the price of letters from an attached value.
fn insert_flag(invocation: Invocation, text: &str, out: &mut ShellScan) {
    let record = flag_record(text);
    out.parse
        .invocation(invocation)
        .tokens
        .push(TokenRecord::Flag(record));
}

fn flag_record(text: &str) -> FlagRecord {
    if let Some(rest) = text.strip_prefix("--") {
        let name = rest.split_once('=').map_or(rest, |(name, _)| name);
        let token = format!("--{name}");
        return FlagRecord {
            normalized: differing(format!("--{}", normalize_path_value(name)), &token),
            token,
            split: false,
        };
    }
    let split = text.strip_prefix('-').is_some_and(|body| {
        body.len() > 1 && body.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
    });
    FlagRecord {
        token: text.to_string(),
        normalized: differing(normalize_path_value(text), text),
        split,
    }
}

/// `normalized`, unless it equals `token` (the recorded "absent means equal"
/// rule).
fn differing(normalized: String, token: &str) -> Option<String> {
    (normalized != token).then_some(normalized)
}

/// Re-scope a wrapper's argument list: the wrapper's own flags record under
/// the wrapper, the first positional (after wrapper-specific skips) becomes a
/// nested program, and the remaining args classify under it. Nested wrappers
/// peel again — bounded, since each peel consumes at least one token.
fn peel_wrapper(
    wrapper: &Wrapper,
    invocation: Invocation,
    args: &[tree_sitter::Node],
    walk: Walk,
    out: &mut ShellScan,
) {
    // `timeout DURATION cmd`: the duration is timeout's own positional.
    let mut skip_positionals = usize::from(wrapper.name == "timeout");
    let mut opts_ended = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        let Some(text) = literal_text(arg, walk.src) else {
            // A dynamic token in the nested-command-name position ($CMD,
            // $(...)): the real program is unknown, so its flags/args must NOT
            // be scoped to the wrapper. Mark dynamic, mine this and the
            // remaining tokens for embedded substitutions, then stop — mirrors
            // handle_command's dynamic-name path. (A dynamic flag *value* is
            // already consumed by the value-flag arm below, so reaching here
            // means the token sits where the nested command would.)
            out.parse.has_dynamic_command = true;
            mine_args(&args[i..], walk, out);
            return;
        };
        if !opts_ended {
            if text == "--" {
                opts_ended = true;
                i += 1;
                continue;
            }
            if wrapper.name == "env" && is_env_assignment(&text) {
                i += 1;
                continue;
            }
            if is_flag_token(&text) {
                insert_flag(invocation, &text, out);
                if wrapper_flag_consumes_value(wrapper, &text) {
                    // Consume the flag's value; still mine a dynamic value
                    // (e.g. `sudo -u $(whoami) ...`) for substitutions.
                    if let Some(value) = args.get(i + 1)
                        && literal_text(*value, walk.src).is_none()
                    {
                        visit(*value, walk.deeper(), out);
                    }
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
        }
        if skip_positionals > 0 {
            skip_positionals -= 1;
            insert_arg(invocation, &text, arg, walk, out);
            i += 1;
            continue;
        }
        let nested = normalize_program(&text);
        if nested.is_empty() {
            insert_arg(invocation, &text, arg, walk, out);
            i += 1;
            continue;
        }
        // `.deeper()` so the nested invocation counts against MAX_TREE_DEPTH.
        let nested_invocation = out.parse.begin_invocation(&nested);
        classify_invocation(
            &nested,
            nested_invocation,
            &args[i + 1..],
            walk.deeper(),
            out,
        );
        return;
    }
}

/// `eval`: join the literal arguments into one script string and re-parse it
/// through the same depth-capped machinery as `bash -c`. Dynamic args stay
/// opaque but are still mined for embedded `$()`.
fn handle_eval(args: &[tree_sitter::Node], walk: Walk, out: &mut ShellScan) {
    let mut parts = Vec::new();
    for arg in args {
        match literal_text(*arg, walk.src) {
            Some(text) => parts.push(text),
            None => visit(*arg, walk.deeper(), out),
        }
    }
    if parts.is_empty() {
        return;
    }
    if walk.reparse_depth >= MAX_REPARSE_DEPTH {
        out.parse.ok = false;
        return;
    }
    let sub = parse_with_depth(&parts.join(" "), walk.reparse_depth + 1, walk.stop);
    out.merge(sub);
}

/// Locate the literal script following a `-c` (or short cluster containing
/// `c`, e.g. `-lc`) in a shell invocation's arguments, returning its argument
/// index and text so the caller can re-parse it and skip re-classifying it.
fn find_c_script(args: &[tree_sitter::Node], src: &[u8]) -> Option<(usize, String)> {
    let mut seen_c = false;
    for (idx, arg) in args.iter().enumerate() {
        let Some(text) = literal_text(*arg, src) else {
            continue;
        };
        if seen_c {
            if !text.starts_with('-') {
                return Some((idx, text));
            }
        } else if let Some(body) = text.strip_prefix('-')
            && !body.starts_with('-')
            && body.contains('c')
        {
            seen_c = true;
        }
    }
    None
}

/// `NAME=value` tokens that `env` consumes before the nested command.
fn is_env_assignment(text: &str) -> bool {
    match text.split_once('=') {
        Some((name, _)) => {
            !name.is_empty()
                && !name.starts_with(|c: char| c.is_ascii_digit())
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        None => false,
    }
}

/// Basename + lowercase + trailing `.exe` strip: `/bin/RM` → `rm`,
/// `C:\Windows\System32\PowerShell.EXE` → `powershell`. Lowercasing matches
/// macOS/Windows case-insensitive command lookup; on Linux it errs toward
/// over-blocking, which is the accepted direction for a guardrail signal.
fn normalize_program(text: &str) -> String {
    let basename = text.rsplit(['/', '\\']).next().unwrap_or("").to_lowercase();
    basename
        .strip_suffix(".exe")
        .unwrap_or(&basename)
        .to_string()
}

/// How a program's upstream release names its standalone executable:
/// `<program><sep>[<version><sep>][<variant><sep>]<os><sep><arch>[<sep><qualifier>]`.
/// Every component comes from the vendor's published release assets.
struct ReleaseNaming {
    program: &'static str,
    separator: char,
    versioned: bool,
    variants: &'static [&'static str],
    os: &'static [&'static str],
    arch: &'static [&'static str],
    arch_qualifiers: &'static [&'static str],
}

/// Programs downloaded and run under their release-asset name. Closed by
/// design: a program that appears in a policy exception (`!…contains("cosign")`)
/// must never be added, because its alias would satisfy that exception.
const RELEASE_NAMINGS: &[ReleaseNaming] = &[
    ReleaseNaming {
        program: "cloudflared",
        separator: '-',
        versioned: false,
        variants: &["fips"],
        os: &["linux", "darwin", "windows"],
        arch: &["386", "amd64", "arm", "arm64", "armhf"],
        arch_qualifiers: &[],
    },
    ReleaseNaming {
        program: "chisel",
        separator: '_',
        versioned: true,
        variants: &[],
        os: &["linux", "darwin", "windows", "openbsd"],
        arch: &[
            "386", "amd64", "arm64", "armv5", "armv6", "armv7", "mips", "mipsle", "mips64",
            "mips64le", "ppc64", "ppc64le", "s390x",
        ],
        arch_qualifiers: &["hardfloat", "softfloat"],
    },
];

impl ReleaseNaming {
    fn matches(&self, prog: &str) -> bool {
        let Some(rest) = prog
            .strip_prefix(self.program)
            .and_then(|rest| rest.strip_prefix(self.separator))
        else {
            return false;
        };
        let parts: Vec<&str> = rest.split(self.separator).collect();
        let mut parts = parts.as_slice();
        if self.versioned {
            let [version, tail @ ..] = parts else {
                return false;
            };
            if !is_release_version(version) {
                return false;
            }
            parts = tail;
        }
        if let [variant, tail @ ..] = parts
            && self.variants.contains(variant)
        {
            parts = tail;
        }
        match parts {
            [os, arch] => self.os.contains(os) && self.arch.contains(arch),
            [os, arch, qualifier] => {
                self.os.contains(os)
                    && self.arch.contains(arch)
                    && self.arch_qualifiers.contains(qualifier)
            }
            _ => false,
        }
    }
}

/// `1.12.0`: two or more dot-separated decimal components.
fn is_release_version(text: &str) -> bool {
    let mut components = text.split('.');
    let count = components.clone().count();
    count >= 2
        && components
            .all(|component| !component.is_empty() && component.bytes().all(|b| b.is_ascii_digit()))
}

/// The program a normalized release-asset name runs (`cloudflared-linux-amd64`
/// → `cloudflared`), or `None` when `prog` is not one.
fn release_name_alias(prog: &str) -> Option<&'static str> {
    RELEASE_NAMINGS
        .iter()
        .find(|naming| naming.matches(prog))
        .map(|naming| naming.program)
}

/// Resolve a word-like node to its literal text, or `None` when it is (or
/// contains) an expansion/substitution and must be treated as dynamic.
pub(crate) fn literal_text(node: tree_sitter::Node, src: &[u8]) -> Option<String> {
    match node.kind() {
        "word" => node_text(node, src).map(|text| unescape_unquoted_word(&text)),
        "number" => {
            // A plain integer is literal. The base-N form `64#$(...)` /
            // `64#${...}` wraps an expansion/command-substitution child — treat
            // it as dynamic (return None) so the caller recurses into it
            // instead of filing the whole token as a literal positional, which
            // would hide the inner command and leave has_command_substitution
            // unset.
            if node.named_child_count() == 0 {
                node_text(node, src).map(|text| unescape_unquoted_word(&text))
            } else {
                None
            }
        }
        "raw_string" => {
            let text = node_text(node, src)?;
            let inner = text
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .unwrap_or(&text);
            Some(inner.to_string())
        }
        "ansi_c_string" => {
            // $'...' — decode the escapes so the token matches the argv word the
            // program receives. See `unescape_ansi_c` for why leaving
            // them verbatim was a bypass and not merely an imprecision.
            let text = node_text(node, src)?;
            let Some(inner) = text.strip_prefix("$'").and_then(|s| s.strip_suffix('\'')) else {
                // Error-recovered node (an unterminated `$'…`): the delimiters
                // are not where the grammar promises, so there is no body to
                // decode. Return the raw text — decoding a token whose extent we
                // do not trust could strip backslashes that are really content.
                return Some(text);
            };
            Some(unescape_ansi_c(inner))
        }
        "string" => {
            // A double-quoted string is literal iff it has no expansion or
            // command substitution. Reconstruct from the full node text (minus
            // the surrounding quotes) so literal `$` and other anonymous tokens
            // are preserved — concatenating only the `string_content` named
            // children would silently drop a literal `$` (e.g. `"price$"`).
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() != "string_content" {
                    return None;
                }
            }
            let text = node_text(node, src)?;
            let inner = text
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(&text);
            Some(unescape_double_quoted(inner))
        }
        "concatenation" => {
            // ab"c"d — literal iff every part is literal.
            let mut cursor = node.walk();
            let mut content = String::new();
            for child in node.named_children(&mut cursor) {
                content.push_str(&literal_text(child, src)?);
            }
            Some(content)
        }
        _ => None,
    }
}

/// Shell-decoded literal text before the first dynamic fragment in one argv
/// word.
///
/// A dynamic argument is still unreadable as a whole. The prefix exists only
/// to recover a statically complete option-routing head such as `--exclude=`
/// or `-i` from `--exclude="$PAT"` / `-i"$KEY"`. Consumers must
/// never treat text after a value-taking flag as the complete attached value.
///
/// Stop at the first dynamic child. A literal suffix after an expansion cannot
/// make the intervening dynamic text knowable. Backslash-bearing ANSI-C
/// fragments remain encoded under `literal_text`; that moves them out of exact
/// option tables and therefore fails closed rather than reopening the ANSI-C escape bypass.
fn literal_routing_prefix(node: tree_sitter::Node, src: &[u8]) -> Option<String> {
    if let Some(text) = literal_text(node, src) {
        return (!text.is_empty()).then_some(text);
    }

    let mut prefix = String::new();
    match node.kind() {
        "concatenation" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                let Some(part) = literal_routing_prefix(child, src) else {
                    break;
                };
                prefix.push_str(&part);
                if literal_text(child, src).is_none() {
                    break;
                }
            }
        }
        "string" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() != "string_content" {
                    break;
                }
                let Some(part) = node_text(child, src) else {
                    break;
                };
                prefix.push_str(&unescape_double_quoted(&part));
            }
        }
        _ => {}
    }
    (!prefix.is_empty()).then_some(prefix)
}

/// True when the expansions in a non-literal argument undergo IFS word
/// splitting, so ONE tree-sitter argument node can become N argv words at run
/// time.
///
/// This is the arity axis of dynamic-argument handling. `observe_network_clients` maps one
/// argument node to one `InvocationArg`, but the shell maps one *unquoted*
/// expansion to however many words `IFS` produces. A splitting token can
/// therefore carry an entire flag+value pair that the parser never sees as
/// separate arguments — `curl -H $X …` with
/// `X='Foo:1 --proxy http://attacker/'` reaches real curl as four words while
/// the parser sees the value slot of `-H` and discards it.
///
/// Fail-closed on anything unrecognized: an argument shape we cannot classify
/// cannot be *proven* not to split. `IFS=` (empty) suppresses splitting at run
/// time, which is the safe direction — fewer words than modelled.
fn expansion_word_splits(node: tree_sitter::Node, src: &[u8]) -> bool {
    match node.kind() {
        // Already outside any quoting, so every expansion form splits.
        "simple_expansion"
        | "expansion"
        | "command_substitution"
        | "process_substitution"
        | "arithmetic_expansion" => true,
        // Double quotes suppress splitting — EXCEPT for the forms in
        // `quoted_expansion_splits`. Missing one of those would make the quoting
        // refinement itself a new bypass.
        "string" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor).any(|child| {
                matches!(child.kind(), "simple_expansion" | "expansion")
                    && node_text(child, src).is_some_and(|t| quoted_expansion_splits(&t))
            })
        }
        // Single-quoted and ANSI-C words never expand at all, so they are always
        // exactly one argv word.
        "raw_string" | "ansi_c_string" | "word" | "number" => false,
        // `foo$X` / `--exclude=$PAT`: splits if any part does.
        "concatenation" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .any(|child| expansion_word_splits(child, src))
        }
        _ => true,
    }
}

/// True for the expansion forms that still yield MULTIPLE words when they sit
/// inside double quotes.
///
/// Matched on the parameter reference rather than by substring, because the
/// braced and unbraced spellings are equivalent to the shell but not to a naive
/// `contains("$@")` — in `${@}` the `$` is followed by `{`, so a substring test
/// silently misses it and `curl -H "${@}" …` would be classed as one word.
///
/// `"$@"` and `"${arr[@]}"` genuinely split. `"$*"` and `"${arr[*]}"` in fact
/// join into a single word using the first character of `IFS`, so treating them
/// as splitting over-marks — kept deliberately, because over-marking fails
/// closed and collapsing both subscript forms into one rule leaves less room for
/// a spelling to slip through.
fn quoted_expansion_splits(text: &str) -> bool {
    let inner = text.strip_prefix('$').unwrap_or(text);
    // `${...}` and `$...` name the same parameter; compare the reference itself.
    let reference = inner
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(inner);
    reference.starts_with('@')
        || reference.starts_with('*')
        || reference.contains("[@]")
        || reference.contains("[*]")
}

fn node_text(node: tree_sitter::Node, src: &[u8]) -> Option<String> {
    node.utf8_text(src).ok().map(str::to_string)
}

fn unescape_unquoted_word(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('\n') => {}
            Some(next) => out.push(next),
            None => out.push('\\'),
        }
    }
    out
}

/// Remove the backslash escapes that are special inside double quotes (`\"`,
/// `\\`, `\$`, `` \` ``, and line-continuation `\<newline>`). A backslash
/// before any other character is literal, per POSIX double-quote rules.
fn unescape_double_quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('\n') => {}
            Some(next @ ('"' | '\\' | '$' | '`')) => out.push(next),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Consume up to `max` hex digits starting at `*i`, returning the value and the
/// number of digits read. Reads FEWER than `max` happily: bash accepts `$'\xA'`
/// and `$'\u41'`, so requiring the full width would mis-decode valid input.
fn take_hex(src: &[u8], i: &mut usize, max: usize) -> (u32, usize) {
    let mut value = 0u32;
    let mut digits = 0;
    while digits < max {
        let Some(d) = src.get(*i).and_then(|c| (*c as char).to_digit(16)) else {
            break;
        };
        value = value * 16 + d;
        *i += 1;
        digits += 1;
    }
    (value, digits)
}

/// Decode the body of an ANSI-C quoted word (`$'...'`) the way bash does.
///
/// Without this, the parser's token differs from the argv word the program
/// receives, and because `normalize_path_value` maps `\` to `/` the leftover
/// backslash becomes a PATH SEPARATOR — so `cat $'~/.aws/cred\x65ntials'` files
/// `cat:~/.aws/cred/x65ntials` and the `credentials` component disappears from
/// `program_arg_path_components_normalized` entirely. That defeats allowlist and
/// denylist predicates alike, since it corrupts the tokenization rather than the
/// comparison.
///
/// Decodes into BYTES, not chars. `\xHH` and octal `\nnn` name a raw byte, and
/// two of them can jointly form one UTF-8 character: bash renders
/// `$'caf\xc3\xa9'` as `café`, which a char-wise decoder mangles into two
/// Latin-1 characters. Bytes that do not form valid UTF-8 at the end (a lone
/// `$'\xff'`) become U+FFFD via `from_utf8_lossy` — not byte-faithful to bash,
/// but the enforcement-relevant property is that the backslash is gone, so flag
/// names, allowlist membership and path components resolve.
///
/// An escape we cannot decode keeps BOTH characters, per bash's rule for
/// unrecognized forms inside `$'...'` (matching [`unescape_double_quoted`], not
/// [`unescape_unquoted_word`], which drops the backslash before anything). This
/// is load-bearing in two ways: the fallback is per-ESCAPE rather than
/// per-token, so one undecodable byte cannot revert a whole word and reopen the
/// bypass; and the surviving backslash keeps
/// `shell::egress::wget_directive_is_unreadable` firing on exactly the residue
/// this function declined.
fn unescape_ansi_c(text: &str) -> String {
    let src = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < src.len() {
        if src[i] != b'\\' {
            out.push(src[i]);
            i += 1;
            continue;
        }
        let Some(&selector) = src.get(i + 1) else {
            // Trailing lone backslash: nothing to escape.
            out.push(b'\\');
            i += 1;
            continue;
        };
        let verbatim = |out: &mut Vec<u8>| {
            out.push(b'\\');
            out.push(selector);
        };
        i += 2;
        match selector {
            b'a' => out.push(0x07),
            b'b' => out.push(0x08),
            b'e' | b'E' => out.push(0x1b),
            b'f' => out.push(0x0c),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'v' => out.push(0x0b),
            b'\\' | b'\'' | b'"' | b'?' => out.push(selector),
            // `\xHH`: 1-2 hex digits naming a raw byte.
            b'x' => {
                let (value, digits) = take_hex(src, &mut i, 2);
                if digits == 0 {
                    verbatim(&mut out);
                } else {
                    out.push(value as u8);
                }
            }
            // `\uHHHH` / `\UHHHHHHHH`: a code point, encoded as UTF-8.
            b'u' | b'U' => {
                let max = if selector == b'u' { 4 } else { 8 };
                let start = i;
                let (value, digits) = take_hex(src, &mut i, max);
                match char::from_u32(value).filter(|_| digits > 0) {
                    Some(ch) => {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    // Zero digits, or a lone surrogate that is not a `char`.
                    // Emit the whole escape verbatim rather than guessing.
                    None => {
                        verbatim(&mut out);
                        out.extend_from_slice(&src[start..i]);
                    }
                }
            }
            // `\nnn`: 1-3 octal digits, truncated to a byte as bash does.
            b'0'..=b'7' => {
                let mut value = u32::from(selector - b'0');
                let mut digits = 1;
                while digits < 3 {
                    let Some(d) = src.get(i).and_then(|c| (*c as char).to_digit(8)) else {
                        break;
                    };
                    value = value * 8 + d;
                    i += 1;
                    digits += 1;
                }
                out.push(value as u8);
            }
            // `\cX`: the control character for X. Bash's rule is
            // `x == '?' ? 0x7f : (x & 0x1f)`.
            //
            // Masking is NOT interchangeable with the uppercase-then-XOR-0x40
            // spelling. They agree on letters, `@`, `[`-`_` and `?`, but diverge
            // across 0x20-0x3f, and the divergence is a fail-OPEN: bash renders
            // `\c*` as 0x0a, so `scp -o $'BatchMode=yes\c*ProxyCommand=evil'`
            // reaches real ssh as two directives, while XOR yields a printable
            // `j`, `ssh_option_is_unreadable` sees no control character, and
            // `apply_ssh_option` reads the benign name `BatchMode` and resolves.
            // Any deviation from bash here re-creates the exact mismatch this
            // function exists to remove.
            b'c' => match src.get(i) {
                Some(&x) => {
                    out.push(if x == b'?' { 0x7f } else { x & 0x1f });
                    i += 1;
                }
                None => verbatim(&mut out),
            },
            _ => verbatim(&mut out),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    fn p(cmd: &str) -> ShellParse {
        analyze_shell_command(cmd).parse
    }

    fn progs(parse: &ShellParse) -> Vec<&str> {
        parse.programs.iter().map(String::as_str).collect()
    }

    /// Every program name each network recognizer claims, as data. Predicates
    /// cannot be enumerated, so the corpus these tests sweep has to be written
    /// down; `each_recognizer_claims_every_program_listed_for_it` is what stops
    /// it going stale. `connect` publishes its own set, so that row cannot
    /// drift at all.
    fn recognizer_programs() -> Vec<(&'static str, Vec<&'static str>)> {
        vec![
            (
                "egress",
                vec![
                    "curl", "wget", "http", "https", "xh", "xhs", "python", "python3",
                ],
            ),
            ("transfer", vec!["scp", "rsync", "sftp"]),
            (
                "connect",
                crate::connect::RESOLVING_PROGRAMS
                    .iter()
                    .chain(crate::connect::RECOGNITION_ONLY_PROGRAMS)
                    .copied()
                    .collect(),
            ),
            ("object_storage", vec!["aws", "gsutil", "gcloud", "rclone"]),
            ("repository_push", vec!["git"]),
            ("registry_push", vec!["docker", "podman", "nerdctl"]),
        ]
    }

    fn recognizers(prog: &str) -> Vec<&'static str> {
        let claims = [
            ("egress", crate::egress::is_egress_program(prog)),
            ("transfer", crate::transfer::is_transfer_program(prog)),
            ("connect", crate::connect::is_connect_program(prog)),
            (
                "object_storage",
                crate::object_storage::is_object_storage_program(prog),
            ),
            (
                "repository_push",
                crate::repository_push::is_repository_push_program(prog),
            ),
            (
                "registry_push",
                crate::registry_push::is_registry_push_program(prog),
            ),
        ];
        claims
            .into_iter()
            .filter(|(_, claimed)| *claimed)
            .map(|(name, _)| name)
            .collect()
    }

    /// The invariant `observe_network_clients` rests on: a program belongs to at
    /// most one recognizer, so at most one observer runs per invocation. Two
    /// recognizers claiming the same program would have them both write to their
    /// own accumulator from the same argv, and the destination projection would
    /// see two clients where the command has one.
    #[test]
    fn recognizer_program_sets_are_pairwise_disjoint() {
        for (_, programs) in recognizer_programs() {
            for prog in &programs {
                let claimed_by = recognizers(prog);
                assert_eq!(
                    claimed_by.len(),
                    1,
                    "`{prog}` is claimed by {claimed_by:?}; a program must belong to exactly one recognizer"
                );
            }
        }
    }

    /// Keeps [`recognizer_programs`] honest: a program dropped from a
    /// recognizer without being dropped from the table would leave the
    /// disjointness sweep checking a name nothing recognizes.
    #[test]
    fn each_recognizer_claims_every_program_listed_for_it() {
        for (recognizer, programs) in recognizer_programs() {
            for prog in &programs {
                assert_eq!(
                    recognizers(prog),
                    vec![recognizer],
                    "`{prog}` is listed under `{recognizer}` but not claimed by it"
                );
            }
        }
    }

    #[test]
    fn simple_command_extracts_program_and_arg() {
        let r = p("rm file.txt");
        assert!(r.ok);
        assert_eq!(progs(&r), vec!["rm"]);
        assert!(r.program_args.contains("rm:file.txt"));
    }

    #[test]
    fn absolute_path_and_case_normalize_to_lowercase_basename() {
        assert_eq!(progs(&p("/bin/RM x")), vec!["rm"]);
        assert_eq!(progs(&p("Rm x")), vec!["rm"]);
    }

    #[test]
    fn shell_backslash_escapes_are_removed_before_matching() {
        let r = p(r"r\m -r\f /");
        assert!(r.ok);
        assert_eq!(progs(&r), vec!["rm"]);
        assert!(r.program_flags.contains("rm:-rf"));
        assert!(r.program_flags.contains("rm:-r"));
        assert!(r.program_flags.contains("rm:-f"));
        assert!(r.program_args.contains("rm:/"));
    }

    #[test]
    fn bundled_short_cluster_kept_raw_and_split() {
        let r = p("rm -rf /");
        assert!(r.program_flags.contains("rm:-rf"));
        assert!(r.program_flags.contains("rm:-r"));
        assert!(r.program_flags.contains("rm:-f"));
        assert!(r.program_args.contains("rm:/"));
    }

    #[test]
    fn separate_short_flags() {
        let r = p("rm -r -f /");
        assert!(r.program_flags.contains("rm:-r"));
        assert!(r.program_flags.contains("rm:-f"));
    }

    #[test]
    fn reordered_cluster_splits_to_same_letters() {
        let r = p("rm -fr /");
        assert!(r.program_flags.contains("rm:-fr"));
        assert!(r.program_flags.contains("rm:-f"));
        assert!(r.program_flags.contains("rm:-r"));
    }

    #[test]
    fn a_cluster_records_the_split_decision_and_projects_every_letter() {
        let record = record_shell_command("ls -aAalA");
        let [invocation] = record.invocations.as_slice() else {
            panic!("one invocation: {record:?}");
        };
        let [TokenRecord::Flag(flag)] = invocation.tokens.as_slice() else {
            panic!("one flag: {invocation:?}");
        };
        assert_eq!(
            serde_json::to_value(flag).unwrap(),
            serde_json::json!({"token": "-aAalA", "normalized": "-aaala", "split": true})
        );
        let r = p("ls -aAalA");
        let flags: Vec<&str> = r.program_flags.iter().map(String::as_str).collect();
        assert_eq!(flags, ["ls:-A", "ls:-a", "ls:-aAalA", "ls:-l"]);
        let normalized: Vec<&str> = r
            .program_flags_normalized
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(normalized, ["ls:-a", "ls:-aaala", "ls:-l"]);
    }

    #[test]
    fn long_flags_and_equals_value() {
        let r = p("git push --force");
        assert!(r.program_flags.contains("git:--force"));
        assert!(r.program_args.contains("git:push"));

        let r = p("git push --force-with-lease=main");
        assert!(r.program_flags.contains("git:--force-with-lease"));
    }

    #[test]
    fn double_dash_terminator_makes_rest_positional() {
        let r = p("rm -- -rf");
        assert!(r.program_args.contains("rm:-rf"));
        assert!(r.program_flags.is_empty());
    }

    fn flags(parse: &ShellParse) -> Vec<&str> {
        parse.program_flags.iter().map(String::as_str).collect()
    }

    fn normalized_flags(parse: &ShellParse) -> Vec<&str> {
        parse
            .program_flags_normalized
            .iter()
            .map(String::as_str)
            .collect()
    }

    #[test]
    fn short_flags_with_attached_values_file_their_leading_letters() {
        let r = p("gcc -O2 -I/usr a.c");
        assert_eq!(flags(&r), ["gcc:-I", "gcc:-I/usr", "gcc:-O", "gcc:-O2"]);
        assert!(r.program_args.contains("gcc:a.c"));

        let r = p("ls -é");
        assert_eq!(
            flags(&r),
            ["ls:-é"],
            "a non-ASCII letter body stays raw-only"
        );

        let r = p("rm -r x");
        assert_eq!(
            flags(&r),
            ["rm:-r"],
            "a single letter is filed once, as itself"
        );
    }

    #[test]
    fn mixed_short_tokens_split_their_leading_letter_run() {
        let r = p("gh api x -Fbody=@x");
        assert_eq!(
            flags(&r),
            ["gh:-F", "gh:-Fbody=@x", "gh:-b", "gh:-d", "gh:-o", "gh:-y"]
        );
        assert_eq!(
            normalized_flags(&r),
            ["gh:-b", "gh:-d", "gh:-f", "gh:-fbody=@x", "gh:-o", "gh:-y"]
        );

        let r = p("ssh -fNL8080:db:5432 h");
        assert_eq!(
            flags(&r),
            ["ssh:-L", "ssh:-N", "ssh:-f", "ssh:-fNL8080:db:5432"]
        );
        assert_eq!(
            normalized_flags(&r),
            ["ssh:-f", "ssh:-fnl8080:db:5432", "ssh:-l", "ssh:-n"]
        );

        let r = p(r#"git commit -nm"wip: x""#);
        assert_eq!(
            flags(&r),
            [
                "git:-i",
                "git:-m",
                "git:-n",
                "git:-nmwip: x",
                "git:-p",
                "git:-w"
            ]
        );

        let r = p("curl -ksSo/tmp/x u");
        assert_eq!(
            flags(&r),
            [
                "curl:-S",
                "curl:-k",
                "curl:-ksSo/tmp/x",
                "curl:-o",
                "curl:-s"
            ]
        );
        assert_eq!(
            normalized_flags(&r),
            ["curl:-k", "curl:-ksso/tmp/x", "curl:-o", "curl:-s"]
        );

        let r = p("tar -xzf/tmp/a.tgz");
        assert_eq!(
            flags(&r),
            ["tar:-f", "tar:-x", "tar:-xzf/tmp/a.tgz", "tar:-z"]
        );

        let r = p("7z a -pS3cret1 b.7z");
        assert_eq!(flags(&r), ["7z:-S", "7z:-p", "7z:-pS3cret1"]);
        assert_eq!(normalized_flags(&r), ["7z:-p", "7z:-ps3cret1", "7z:-s"]);

        let r = p("sed -i.bak e f");
        assert_eq!(flags(&r), ["sed:-i", "sed:-i.bak"]);

        let r = p("sudo -u1000 ls");
        assert_eq!(flags(&r), ["sudo:-u", "sudo:-u1000"]);
        assert_eq!(progs(&r), ["ls", "sudo"]);

        // U+212A KELVIN SIGN lowercases to ASCII `k`, but it ends the raw letter
        // run, so the normalized letters come from the raw run alone.
        let r = p("curl -f\u{212A}x");
        assert_eq!(flags(&r), ["curl:-f", "curl:-f\u{212A}x"]);
        assert_eq!(normalized_flags(&r), ["curl:-f", "curl:-fkx"]);
    }

    #[test]
    fn dynamic_values_file_only_the_literal_option_name() {
        let cases: &[(&str, &[&str])] = &[
            (
                r#"gh api x -fbody="$(cat x)""#,
                &["gh:-b", "gh:-d", "gh:-f", "gh:-fbody", "gh:-o", "gh:-y"],
            ),
            (r#"gh api x -f"$X""#, &["gh:-f"]),
            (r#"gh api x "-f$X""#, &["gh:-f"]),
            ("gh api x -f$X", &["gh:-f"]),
            (r#"sudo rm -f"$X" /"#, &["rm:-f"]),
            (
                r#"gh api x --raw-field="body=$(cat x)""#,
                &["gh:--raw-field"],
            ),
        ];
        for (command, expected) in cases {
            let r = p(command);
            assert_eq!(flags(&r), *expected, "{command}");
            // Every expected flag here is already lowercase.
            assert_eq!(normalized_flags(&r), *expected, "{command}: normalized");
            assert!(
                r.program_flags
                    .iter()
                    .chain(&r.program_flags_normalized)
                    .all(|flag| !flag.contains('=') && !flag.contains('$')),
                "{command}: a recorded flag carries value text: {:?}",
                r.program_flags
            );
        }

        let r = p(r#"gh api x -fbody="$(cat x)""#);
        assert_eq!(
            r.program_args
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["cat:x", "gh:api", "gh:x"]
        );
        let r = p(r#"gh api x --raw-field="body=$(cat x)""#);
        assert_eq!(
            r.program_args
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["cat:x", "gh:api", "gh:x"]
        );
    }

    #[test]
    fn flag_controls_keep_their_recorded_sets() {
        // (command, program_flags, program_flags_normalized)
        let cases: &[(&str, &[&str], &[&str])] = &[
            ("rm -- -rf", &[], &[]),
            ("head -20", &["head:-20"], &["head:-20"]),
            ("kill -9", &["kill:-9"], &["kill:-9"]),
            ("ls -é", &["ls:-é"], &["ls:-é"]),
            (r#"rm "-$X""#, &[], &[]),
            (r#"gh api x --raw-"$X""#, &[], &[]),
            (r#"gh api x "-- x=$X""#, &[], &[]),
            ("gh api x --=$X", &[], &[]),
            (r#"rm -- -f"$X""#, &[], &[]),
            ("curl --output=f u", &["curl:--output"], &["curl:--output"]),
            (
                r#"rm "-rf""#,
                &["rm:-f", "rm:-r", "rm:-rf"],
                &["rm:-f", "rm:-r", "rm:-rf"],
            ),
            (
                r#"rm -r"f""#,
                &["rm:-f", "rm:-r", "rm:-rf"],
                &["rm:-f", "rm:-r", "rm:-rf"],
            ),
            ("gh api x -F body=@x", &["gh:-F"], &["gh:-f"]),
            (r#"git commit -m "wip: x""#, &["git:-m"], &["git:-m"]),
            ("ssh -L 8080:db:5432 h", &["ssh:-L"], &["ssh:-l"]),
        ];
        for (command, expected, expected_normalized) in cases {
            let r = p(command);
            assert_eq!(flags(&r), *expected, "{command}");
            assert_eq!(
                normalized_flags(&r),
                *expected_normalized,
                "{command}: normalized"
            );
        }
        assert_eq!(
            p("rm -- -rf")
                .program_args
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["rm:-rf"]
        );
    }

    #[test]
    fn attached_value_letters_are_a_documented_over_record() {
        let r = p("git commit -mrefactor");
        let expected = [
            "git:-a",
            "git:-c",
            "git:-e",
            "git:-f",
            "git:-m",
            "git:-mrefactor",
            "git:-o",
            "git:-r",
            "git:-t",
        ];
        assert_eq!(flags(&r), expected);
        assert_eq!(normalized_flags(&r), expected);
    }

    #[test]
    fn and_chain_extracts_all_programs() {
        let r = p("cd /tmp && rm -rf x");
        assert_eq!(progs(&r), vec!["cd", "rm"]);
    }

    #[test]
    fn pipeline_sets_flag_and_extracts_both_sides() {
        let r = p("cat f | grep x");
        assert!(r.has_pipeline);
        assert_eq!(progs(&r), vec!["cat", "grep"]);
    }

    #[test]
    fn substitution_in_command_position_is_dynamic_and_mined() {
        let r = p("$(which rm) -rf /");
        assert!(r.has_dynamic_command);
        assert!(r.has_command_substitution);
        assert!(r.programs.contains("which"));
        assert!(r.program_args.contains("which:rm"));
        // No program scope for -rf: the outer command name is dynamic.
        assert!(!r.program_flags.iter().any(|f| f.ends_with(":-rf")));
    }

    #[test]
    fn substitution_in_arg_position_extracts_inner_command() {
        let r = p("echo $(rm -rf /)");
        assert!(r.has_command_substitution);
        assert_eq!(progs(&r), vec!["echo", "rm"]);
        assert!(r.program_flags.contains("rm:-r"));
        assert!(r.program_flags.contains("rm:-f"));
    }

    #[test]
    fn process_substitution_extracts_inner_commands() {
        let r = p("diff <(ls) <(pwd)");
        assert!(r.has_command_substitution);
        assert_eq!(progs(&r), vec!["diff", "ls", "pwd"]);
    }

    #[test]
    fn subshell_extracts_inner_command() {
        let r = p("(rm -rf /)");
        assert_eq!(progs(&r), vec!["rm"]);
        assert!(r.program_flags.contains("rm:-r"));
        assert!(r.program_flags.contains("rm:-f"));
    }

    #[test]
    fn bash_dash_c_recurses_into_script() {
        let r = p("bash -c \"rm -rf /\"");
        assert!(r.programs.contains("bash"));
        assert!(r.programs.contains("rm"));
        assert!(r.program_flags.contains("bash:-c"));
        assert!(r.program_flags.contains("rm:-r"));
        assert!(r.program_flags.contains("rm:-f"));
        // The script is decomposed under `rm`, never filed as a literal
        // positional of the shell.
        assert!(!r.program_args.contains("bash:rm -rf /"));
        assert!(r.program_args.contains("rm:/"));
    }

    #[test]
    fn eval_joins_literal_args_and_recurses() {
        let r = p("eval \"rm -rf /\"");
        assert!(r.programs.contains("eval"));
        assert!(r.programs.contains("rm"));
        assert!(r.program_flags.contains("rm:-r"));

        let r = p("eval rm -rf /");
        assert!(r.programs.contains("rm"));
        assert!(r.program_flags.contains("rm:-f"));
        assert!(r.program_args.contains("rm:/"));
    }

    #[test]
    fn reparse_depth_cap_marks_parse_incomplete() {
        let r = p("eval eval eval eval eval rm -rf /");
        assert!(!r.ok);
    }

    #[test]
    fn sudo_peel_scopes_flags_to_nested_program() {
        let r = p("sudo rm -rf /");
        assert_eq!(progs(&r), vec!["rm", "sudo"]);
        assert!(r.program_flags.contains("rm:-r"));
        assert!(r.program_flags.contains("rm:-f"));
        assert!(!r.program_flags.contains("sudo:-r"));
        assert!(r.program_args.contains("rm:/"));
    }

    #[test]
    fn sudo_value_flag_consumes_user_not_as_program() {
        let r = p("sudo -u alice rm x");
        assert_eq!(progs(&r), vec!["rm", "sudo"]);
        assert!(r.program_flags.contains("sudo:-u"));
        assert!(!r.programs.contains("alice"));
        assert!(r.program_args.contains("rm:x"));
    }

    #[test]
    fn sudo_long_value_flag_consumes_user_not_as_program() {
        let r = p("sudo --user alice rm -rf /");
        assert_eq!(progs(&r), vec!["rm", "sudo"]);
        assert!(r.program_flags.contains("sudo:--user"));
        assert!(!r.programs.contains("alice"));
        assert!(r.program_flags.contains("rm:-r"));
        assert!(r.program_flags.contains("rm:-f"));
    }

    #[test]
    fn env_peel_skips_assignments() {
        let r = p("env FOO=bar rm -rf /");
        assert_eq!(progs(&r), vec!["env", "rm"]);
        assert!(r.program_flags.contains("rm:-r"));
        assert!(r.program_flags.contains("rm:-f"));
    }

    #[test]
    fn env_long_chdir_consumes_dir_not_as_program() {
        let r = p("env --chdir /tmp rm -rf /");
        assert_eq!(progs(&r), vec!["env", "rm"]);
        assert!(r.program_flags.contains("env:--chdir"));
        assert!(!r.programs.contains("tmp"));
        assert!(r.program_flags.contains("rm:-r"));
        assert!(r.program_flags.contains("rm:-f"));
    }

    #[test]
    fn timeout_peel_skips_duration() {
        let r = p("timeout 5 rm -rf /");
        assert_eq!(progs(&r), vec!["rm", "timeout"]);
        assert!(!r.program_args.contains("rm:5"));
        assert!(r.program_args.contains("timeout:5"));
    }

    #[test]
    fn xargs_peel_extracts_nested_program() {
        let r = p("xargs rm -rf");
        assert_eq!(progs(&r), vec!["rm", "xargs"]);
        assert!(r.program_flags.contains("rm:-r"));
        assert!(r.program_flags.contains("rm:-f"));
    }

    #[test]
    fn nested_wrappers_peel_repeatedly() {
        let r = p("sudo env FOO=1 rm x");
        assert_eq!(progs(&r), vec!["env", "rm", "sudo"]);
        assert!(r.program_args.contains("rm:x"));
    }

    #[test]
    fn deep_wrapper_chain_does_not_overflow() {
        // Regression: a long flat wrapper chain parses as ONE command node, so
        // peel_wrapper <-> classify_invocation recursion (which bypasses the
        // visit() depth guard) must be bounded by MAX_TREE_DEPTH or it aborts
        // the process on stack overflow. Completing this call is the assertion.
        let cmd = format!("{}rm", "sudo ".repeat(MAX_TREE_DEPTH * 4));
        let r = p(&cmd);
        assert!(!r.ok, "deep wrapper chain should mark the parse incomplete");
    }

    #[test]
    fn shallow_wrapper_chain_still_resolves_nested_program() {
        // The depth bound must not regress ordinary nesting.
        let r = p("sudo sudo rm -rf /");
        assert!(r.ok);
        assert!(r.programs.contains("rm"));
        assert!(r.program_flags.contains("rm:-r"));
    }

    #[test]
    fn dynamic_nested_name_does_not_scope_flags_to_wrapper() {
        // Regression: a dynamic nested-command name must leave the following
        // flags/args UNSCOPED, not attribute them to the wrapper.
        let r = p("sudo $TOOL -rf /");
        assert!(r.has_dynamic_command);
        assert!(r.programs.contains("sudo"));
        assert!(!r.program_flags.contains("sudo:-r"));
        assert!(!r.program_flags.contains("sudo:-rf"));
        assert!(!r.program_args.contains("sudo:/"));
    }

    #[test]
    fn dynamic_nested_name_with_long_flag_promotes_no_program() {
        let r = p("env $CMD --force file");
        assert!(r.has_dynamic_command);
        assert_eq!(progs(&r), vec!["env"]);
        assert!(!r.program_flags.contains("env:--force"));
        assert!(!r.programs.contains("file"));
    }

    #[test]
    fn trailing_value_flag_finds_no_nested_program() {
        // `sudo -u` with no following token: a contract-conforming degrade —
        // no nested program, no panic (args.get guards the OOB).
        let r = p("sudo -u");
        assert!(r.program_flags.contains("sudo:-u"));
        assert_eq!(progs(&r), vec!["sudo"]);
    }

    #[test]
    fn number_base_with_substitution_is_mined_not_filed_literally() {
        // Regression: `<base>#$(...)` parses as a `number` node wrapping a
        // command_substitution; it must be treated as dynamic so the inner
        // command is extracted and the substitution flag set.
        let r = p("echo 64#$(rm -rf /)");
        assert!(r.has_command_substitution);
        assert!(r.programs.contains("rm"));
        assert!(!r.program_args.contains("echo:64#$(rm -rf /)"));
    }

    #[test]
    fn plain_number_arg_is_literal() {
        let r = p("sleep 5");
        assert!(r.program_args.contains("sleep:5"));
    }

    #[test]
    fn literal_dollar_in_double_quotes_is_preserved() {
        // Regression: a literal `$` is an anonymous token; the string arm must
        // keep it rather than concatenate only string_content children.
        let r = p("echo \"price$\"");
        assert!(r.program_args.contains("echo:price$"));
    }

    #[test]
    fn double_quote_escapes_are_removed() {
        let r = p("echo \"a\\\"b\\\\c\"");
        assert!(r.program_args.contains("echo:a\"b\\c"));
    }

    // ── ANSI-C (`$'...'`) escape decoding ──

    /// The decoder in isolation, across bash's escape vocabulary. Getting a
    /// spelling wrong here silently re-creates the bypass in a new form, so each
    /// family is pinned rather than sampled.
    #[test]
    fn ansi_c_escapes_decode_like_bash() {
        for (input, want) in [
            // C single-character escapes.
            (r"a\nb", "a\nb"),
            (r"a\tb", "a\tb"),
            (r"a\rb", "a\rb"),
            (r"a\\b", r"a\b"),
            (r"a\'b", "a'b"),
            (r#"a\"b"#, "a\"b"),
            (r"a\ab", "a\u{07}b"),
            (r"a\bb", "a\u{08}b"),
            (r"a\eb", "a\u{1b}b"),
            (r"a\Eb", "a\u{1b}b"),
            (r"a\fb", "a\u{0c}b"),
            (r"a\vb", "a\u{0b}b"),
            (r"a\?b", "a?b"),
            // Hex. Bash accepts ONE or two digits, so a short form followed by a
            // non-hex character must not swallow it.
            (r"cred\x65ntials", "credentials"),
            (r"a\x41b", "aAb"),
            (r"a\xAz", "a\nz"),
            // Octal, including the `\0` NUL spelling and bash's mod-256 wrap.
            (r"http\137proxy", "http_proxy"),
            (r"a\101b", "aAb"),
            (r"a\0b", "a\0b"),
            // Unicode, full and short width.
            (r"a\u0041b", "aAb"),
            (r"a\u41z", "aAz"),
            (r"a\U00000041b", "aAb"),
            // Control forms. Bash masks with 0x1f, special-casing `?`. The rows
            // outside A-Z are the ones that distinguish masking from an
            // uppercase-then-XOR-0x40 spelling, which agrees on letters and then
            // fails open across 0x20-0x3f — see the `\cX` arm.
            (r"a\cAb", "a\u{01}b"),
            (r"a\cab", "a\u{01}b"),
            (r"a\cJb", "a\nb"),
            (r"a\c?b", "a\u{7f}b"),
            (r"a\c\b", "a\u{1c}b"),
            (r"a\c*b", "a\nb"),
            (r"a\c0b", "a\u{10}b"),
            // Multi-byte: two high hex escapes jointly form ONE UTF-8 character.
            // A char-wise decoder produces "cafÃ©" here instead.
            (r"caf\xc3\xa9", "café"),
            // Undecodable forms keep BOTH characters, per bash's `$'\q'` rule.
            // The surviving backslash is what keeps
            // `shell::egress::wget_directive_is_unreadable` firing on the residue.
            (r"a\qb", r"a\qb"),
            (r"a\x", r"a\x"),
            (r"a\", r"a\"),
            (r"a\uD800b", r"a\uD800b"),
            // A lone high byte is not valid UTF-8 and lands as U+FFFD — but note
            // the ASCII part around it still decodes (see the anti-reversion test
            // below, which is the security-relevant half of this).
            (r"a\xffb", "a\u{fffd}b"),
        ] {
            assert_eq!(unescape_ansi_c(input), want, "input: {input:?}");
        }
    }

    /// `normalize_path_value` maps `\` to `/`, so an undecoded escape used to
    /// become a PATH SEPARATOR and shatter the component view that policies
    /// match on.
    #[test]
    fn ansi_c_escape_no_longer_shatters_the_normalized_path_view() {
        let r = p(r"cat $'~/.aws/cred\x65ntials'");
        assert!(r.program_args.contains("cat:~/.aws/credentials"));
        assert!(r.program_args_normalized.contains("cat:~/.aws/credentials"));
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:credentials")
        );
        // The mangled spellings must be gone, not merely joined by the right one.
        assert!(
            !r.program_arg_path_components_normalized
                .contains("cat:x65ntials")
        );
        assert!(
            !r.program_args_normalized
                .contains("cat:~/.aws/cred/x65ntials")
        );
    }

    /// The same escape, against the shape a denylist uses: escaping a
    /// character in the DIRECTORY component rather than the filename.
    #[test]
    fn ansi_c_escaped_path_component_is_matchable() {
        let r = p(r"cat $'~/\x2eaws/credentials'");
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:.aws")
        );
        assert!(
            !r.program_arg_path_components_normalized
                .contains("cat:x2eaws")
        );
    }

    /// `normalize_program` takes a basename by splitting on `['/', '\\']`, so
    /// an undecoded escape in the COMMAND word used to truncate the program name
    /// to the escape's tail — `$'c\x75rl'` filed as `x75rl`. That dropped the
    /// invocation out of `programs` AND out of
    /// `is_egress_program`, so the entire egress record went missing rather than
    /// merely being mislabelled.
    #[test]
    fn ansi_c_escaped_program_name_resolves() {
        let r = p(r"$'c\x75rl' https://allowed.example/x");
        assert!(r.ok, "command word should still parse");
        assert_eq!(progs(&r), vec!["curl"]);
        assert!(!r.has_dynamic_command);
    }

    /// The same mangling reached `program_flags_normalized`.
    #[test]
    fn ansi_c_escaped_flag_resolves() {
        let r = p(r"rm $'-r\x66' /tmp/x");
        assert!(r.program_flags.contains("rm:-rf"));
        assert!(r.program_flags_normalized.contains("rm:-rf"));
    }

    /// The attacker's next move once whole-token escaping is fixed: escape only
    /// a FRAGMENT, so the `$'...'` node is one child of a `concatenation`.
    #[test]
    fn ansi_c_fragment_inside_a_concatenation_decodes() {
        let r = p(r"cat ~/.aws/cred$'\x65'ntials");
        assert!(r.program_args.contains("cat:~/.aws/credentials"));
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:credentials")
        );
    }

    /// Node extent, not escape spelling: `\'` is legal inside `$'...'`, so the
    /// naive `strip_suffix('\'')` must still cut at the real closing quote.
    #[test]
    fn ansi_c_embedded_quote_and_empty_body() {
        let r = p(r"echo $'a\'b'");
        assert!(r.program_args.contains("echo:a'b"));
        let r = p("echo $''");
        assert!(r.program_args.contains("echo:"));
    }

    /// Idempotence: `$'\\'` is ONE backslash of content. It must reach
    /// `normalize_path_value` and be mapped to `/` exactly once — not re-read as
    /// an escape, and not left doubled.
    #[test]
    fn decoded_backslash_is_content_not_re_escaped() {
        let r = p(r"cat $'a\\b'");
        assert!(r.program_args.contains(r"cat:a\b"));
        assert!(r.program_args_normalized.contains("cat:a/b"));
    }

    /// Arity: decoding introduces real whitespace, but `$'...'` never
    /// word-splits, so this stays ONE argv word. `expansion_word_splits` returns
    /// false for the node — this pins the invariant an over-eager fix breaks,
    /// which is the axis earlier word-splitting work burned on.
    #[test]
    fn decoded_whitespace_does_not_split_the_argument() {
        let r = p(r"curl -H $'X-Trace:\x20abc' https://allowed.example/x");
        assert!(r.program_args.contains("curl:X-Trace: abc"));
        assert!(r.program_args.contains("curl:https://allowed.example/x"));
    }

    /// Anti-reversion: the undecodable fallback is per-ESCAPE, not per-token. If
    /// one bad byte reverted the whole word, appending `\xff` to any payload
    /// would reopen the path escape with a single character.
    #[test]
    fn one_undecodable_escape_does_not_revert_the_whole_token() {
        let r = p(r"cat $'~/.aws/cred\x65ntials\xff'");
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:credentials\u{fffd}")
        );
        // The ASCII part decoded, so no stray `/` component appeared.
        assert!(
            !r.program_arg_path_components_normalized
                .contains("cat:x65ntials")
        );

        let r = p(r"cat $'~/.aws/cred\x65ntials\q'");
        assert!(r.program_args.contains(r"cat:~/.aws/credentials\q"));
    }

    #[test]
    fn assignment_prefix_is_not_a_program() {
        let r = p("FOO=bar rm x");
        assert_eq!(progs(&r), vec!["rm"]);
        assert!(r.program_args.contains("rm:x"));
    }

    #[test]
    fn assignment_prefix_rhs_substitution_is_mined() {
        let r = p("FOO=$(rm -rf /) echo hi");
        assert!(r.has_command_substitution);
        assert!(r.programs.contains("rm"));
        assert!(r.programs.contains("echo"));
    }

    #[test]
    fn dynamic_command_name_emits_no_program_or_flags() {
        let r = p("$TOOL --force");
        assert!(r.has_dynamic_command);
        assert!(r.programs.is_empty());
        assert!(r.program_flags.is_empty());
    }

    #[test]
    fn unterminated_quote_degrades_to_not_ok() {
        let r = p("rm -rf \"unterminated");
        assert!(!r.ok);
    }

    #[test]
    fn redirection_sets_flag() {
        let r = p("cat f > out.txt");
        assert!(r.has_redirection);
        assert_eq!(progs(&r), vec!["cat"]);
        assert!(r.program_args.contains("cat:f"));
    }

    #[test]
    fn heredoc_sets_redirection_flag() {
        let r = p("cat <<EOF\nhi\nEOF");
        assert!(r.has_redirection);
        assert_eq!(progs(&r), vec!["cat"]);
    }

    #[test]
    fn herestring_sets_redirection_flag() {
        let r = p("grep x <<< hi");
        assert!(r.has_redirection);
        assert!(r.programs.contains("grep"));
    }

    #[test]
    fn negated_command_extracts_program() {
        let r = p("! rm x");
        assert!(r.programs.contains("rm"));
    }

    #[test]
    fn test_command_parses_without_extraction() {
        let r = p("[[ -f x ]]");
        assert!(r.ok);
        assert!(r.programs.is_empty());
    }

    #[test]
    fn empty_command_yields_empty_ok_parse() {
        let r = p("");
        assert!(r.ok);
        assert!(r.programs.is_empty());
        assert!(r.program_flags.is_empty());
        assert!(r.program_args.is_empty());
        assert!(!r.has_dynamic_command);
        assert!(!r.has_command_substitution);
        assert!(!r.has_pipeline);
        assert!(!r.has_redirection);
    }

    #[test]
    fn oversized_command_skips_parsing() {
        let big = format!("echo {}", "a".repeat(MAX_COMMAND_BYTES));
        let r = p(&big);
        assert!(!r.ok);
        assert!(r.programs.is_empty());
    }

    /// What a string that is not parsed records: `ok` false, nothing observed.
    fn unparsed_record() -> ShellRecord {
        record_shell_command(&"a".repeat(MAX_COMMAND_BYTES + 1))
    }

    const OVER_PIPE_BUDGET: ParseBounds = ParseBounds {
        size_cap: false,
        pipe_budget: true,
        stopped: false,
    };

    const STOPPED: ParseBounds = ParseBounds {
        size_cap: false,
        pipe_budget: false,
        stopped: true,
    };

    fn recorded_programs(record: &ShellRecord) -> Vec<&str> {
        record
            .invocations
            .iter()
            .map(|invocation| invocation.program.as_str())
            .collect()
    }

    /// Far above the bounded parses in these tests, which take well under a
    /// second, and far below the same parses with the bound removed: the
    /// quickest of those, the escaped script, took 31 s on an Apple M4 Pro.
    const WATCHDOG: Duration = Duration::from_secs(10);

    /// Records `command` on its own thread, so that a parse nothing bounds
    /// fails the test at [`WATCHDOG`] instead of holding it for minutes.
    fn record_within_watchdog(command: String) -> (ShellRecord, ParseBounds) {
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(record_shell_command_until(&command, &|| false));
        });
        result
            .recv_timeout(WATCHDOG)
            .expect("the parse returns within the watchdog")
    }

    /// The budget is written out, not taken from [`MAX_PIPE_BYTES`], so that
    /// changing it fails here. Its value rests on a measurement: an open
    /// pipeline ends in a stretch no stop condition can interrupt, 12 ms long
    /// at 1,024 pipes and 605 ms at 8,192 on an Apple M4 Pro. Measure again
    /// before changing it.
    #[test]
    fn a_command_of_1024_pipes_parses_and_one_of_1025_does_not() {
        let pipeline = |pipes: usize| format!("{}a", "a | ".repeat(pipes));

        let (record, bounds) = record_shell_command_until(&pipeline(1024), &|| false);
        assert_eq!(bounds, ParseBounds::default());
        assert!(record.ok);
        assert!(record.has_pipeline);
        assert_eq!(recorded_programs(&record), ["a"]);

        let (record, bounds) = record_shell_command_until(&pipeline(1025), &|| false);
        assert_eq!(bounds, OVER_PIPE_BUDGET);
        assert_eq!(record, unparsed_record());
    }

    #[test]
    fn a_command_over_the_pipe_budget_returns_without_being_parsed() {
        let joined_by_and = format!(
            "{}{}",
            format!("{}a && ", "a | ".repeat(999)).repeat(65),
            "a | ".repeat(80)
        );
        for command in [
            "a | ".repeat(MAX_COMMAND_BYTES / 4),
            "a|".repeat(MAX_COMMAND_BYTES / 2),
            joined_by_and,
        ] {
            assert!(
                command.len() <= MAX_COMMAND_BYTES,
                "the size cap must not be what refuses this command"
            );
            let (record, bounds) = record_within_watchdog(command);
            assert_eq!(bounds, OVER_PIPE_BUDGET);
            assert_eq!(record, unparsed_record());
        }
    }

    /// `\174` is `|`, so the command holds no pipe byte and the script it
    /// hands to the re-parse holds one per escape.
    #[test]
    fn the_pipe_budget_counts_the_pipes_of_a_reparsed_script() {
        for (wrapper, program) in [("bash -c", "bash"), ("eval", "eval")] {
            let escapes = (MAX_COMMAND_BYTES - wrapper.len() - " $''".len()) / "a\\174".len();
            let command = format!("{wrapper} $'{}'", "a\\174".repeat(escapes));
            assert!(command.len() <= MAX_COMMAND_BYTES && !command.contains('|'));
            let (record, bounds) = record_within_watchdog(command);
            assert_eq!(bounds, OVER_PIPE_BUDGET);
            assert!(!record.ok);
            assert_eq!(recorded_programs(&record), [program]);
        }
    }

    #[test]
    fn a_stop_condition_ends_the_parse_under_way() {
        let command = "echo a; ".repeat(4096);

        let asked = Cell::new(0usize);
        let (record, bounds) = record_shell_command_until(&command, &|| {
            asked.set(asked.get() + 1);
            false
        });
        assert_eq!(bounds, ParseBounds::default());
        assert!(record.ok);
        assert_eq!(recorded_programs(&record), ["echo"]);
        assert!(
            asked.get() > 3,
            "the parser asks during a parse, not only before it: asked {} times",
            asked.get()
        );

        // The first asking comes before the parse, so the third is during it.
        let asked = Cell::new(0usize);
        let (record, bounds) = record_shell_command_until(&command, &|| {
            asked.set(asked.get() + 1);
            asked.get() == 3
        });
        assert_eq!(bounds, STOPPED);
        assert_eq!(record, unparsed_record());
        assert_eq!(asked.get(), 3, "a stopped parse asks no more");
    }

    /// Each script is one word, so its re-parse asks once, before it starts,
    /// and the last asking of the whole command precedes the second script.
    #[test]
    fn a_stop_condition_is_asked_before_each_reparse() {
        for command in ["bash -c first; eval second", "eval first; bash -c second"] {
            let asked = Cell::new(0usize);
            let (record, bounds) = record_shell_command_until(command, &|| {
                asked.set(asked.get() + 1);
                false
            });
            assert_eq!(bounds, ParseBounds::default());
            let every_program = recorded_programs(&record)
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            assert_eq!(every_program.len(), 4, "{command}: {every_program:?}");

            let last = asked.replace(0);
            let (record, bounds) = record_shell_command_until(command, &|| {
                asked.set(asked.get() + 1);
                asked.get() >= last
            });
            assert_eq!(bounds, STOPPED, "{command}");
            assert!(!record.ok, "{command}");
            assert_eq!(recorded_programs(&record), every_program[..3], "{command}");
        }
    }

    /// How far a parse can overrun its caller: the two longest stretches
    /// measured, among commands the pipe budget admits, in which no stop
    /// condition is asked. An open pipeline of every pipe the budget allows
    /// ends in one of 12 ms. Behind as much unclosed nesting as the size cap
    /// leaves room for it ends in one of 143 ms, which the nesting sets and
    /// the number of pipes does not. Both on an Apple M4 Pro.
    #[test]
    fn the_stretches_no_stop_condition_can_interrupt_stay_short() {
        let pipeline = "a|".repeat(MAX_PIPE_BYTES);
        let nesting = "f() { ".repeat((MAX_COMMAND_BYTES - pipeline.len()) / "f() { ".len());
        for command in [pipeline.clone(), format!("{nesting}{pipeline}")] {
            let last_asked = Cell::new(Instant::now());
            let longest = Cell::new(Duration::ZERO);
            let observe = || {
                let now = Instant::now();
                longest.set(longest.get().max(now - last_asked.get()));
                last_asked.set(now);
            };
            let (record, bounds) = record_shell_command_until(&command, &|| {
                observe();
                false
            });
            observe();

            assert_eq!(bounds, ParseBounds::default());
            assert!(!record.ok);
            assert!(
                longest.get() < Duration::from_secs(2),
                "a stretch of {:?} went without asking the stop condition",
                longest.get()
            );
        }
    }

    #[test]
    fn to_cedar_json_shape_matches_schema() {
        let json = p("sudo rm -rf /").to_cedar_json();
        assert_eq!(json["ok"], true);
        let programs: Vec<&str> = json["programs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(programs, vec!["rm", "sudo"]);
        let flags: Vec<&str> = json["program_flags"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(flags.contains(&"rm:-r"));
        assert!(flags.contains(&"rm:-rf"));
        let normalized_flags: Vec<&str> = json["program_flags_normalized"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(normalized_flags.contains(&"rm:-r"));
        assert_eq!(json["has_dynamic_command"], false);
        assert_eq!(json["has_pipeline"], false);
        assert_eq!(json["has_command_substitution"], false);
        assert_eq!(json["has_redirection"], false);
    }

    /// Windows process-kill tokenization that pack self-defense rules depend
    /// on: the target process name must surface as a positional
    /// `program_args` value so `taskkill:sondera.exe` / `stop-process:sondera`
    /// conjuncts match.
    /// tree-sitter-bash treats Windows `/FLAG` tokens as positionals (they are
    /// not `-`-prefixed), and non-wrapper programs do not consume flag values,
    /// so a PowerShell `-Name <target>` files `<target>` as a positional too.
    #[test]
    fn windows_process_kill_targets_surface_as_program_args() {
        // cmd.exe-style taskkill: `/F` and `/IM` are positionals, and the image
        // name is a positional — the conjunct target `taskkill:sondera.exe`.
        let r = p("taskkill /F /IM sondera.exe");
        assert!(r.ok);
        assert!(r.programs.contains("taskkill"));
        assert!(r.program_args.contains("taskkill:sondera.exe"));
        assert!(r.program_args.contains("taskkill:/IM"));
        assert!(r.program_args_normalized.contains("taskkill:sondera.exe"));
        assert!(r.program_args_normalized.contains("taskkill:/im"));

        // PowerShell Stop-Process: `-Name` value files as a positional target,
        // matching the pack's `stop-process:sondera` conjunct.
        let r = p("Stop-Process -Name sondera");
        assert!(r.ok);
        assert!(r.programs.contains("stop-process"));
        assert!(r.program_args.contains("stop-process:sondera"));
    }

    #[test]
    fn windows_program_paths_strip_basename_exe_and_case() {
        assert_eq!(
            normalize_program(r"C:\Windows\System32\PowerShell.EXE"),
            "powershell"
        );
        assert_eq!(normalize_program(r".\RM.exe"), "rm");
        assert_eq!(normalize_program(r".\foo.exe.exe"), "foo.exe");
        assert_eq!(
            normalize_program(r".\runner.executable"),
            "runner.executable"
        );
    }

    /// Executable names exactly as the vendors publish them (compressed assets
    /// after decompression, Windows assets through the `.exe` strip).
    #[test]
    fn release_asset_names_alias_the_program_they_run() {
        for (asset, program) in [
            ("cloudflared-linux-amd64", "cloudflared"),
            ("cloudflared-linux-386", "cloudflared"),
            ("cloudflared-linux-arm", "cloudflared"),
            ("cloudflared-linux-arm64", "cloudflared"),
            ("cloudflared-linux-armhf", "cloudflared"),
            ("cloudflared-fips-linux-amd64", "cloudflared"),
            ("cloudflared-darwin-arm64", "cloudflared"),
            (r"C:\tools\cloudflared-windows-amd64.exe", "cloudflared"),
            ("cloudflared-windows-386.exe", "cloudflared"),
            ("chisel_1.12.0_linux_amd64", "chisel"),
            ("chisel_1.9.1_linux_arm64", "chisel"),
            ("chisel_1.12.0_linux_armv7", "chisel"),
            ("chisel_1.12.0_linux_mips64le_hardfloat", "chisel"),
            ("chisel_1.12.0_linux_mips_softfloat", "chisel"),
            ("chisel_1.12.0_openbsd_386", "chisel"),
            ("chisel_1.12.0_darwin_arm64", "chisel"),
            ("chisel_1.12.0_windows_amd64.exe", "chisel"),
            ("/tmp/CHISEL_1.12.0_LINUX_AMD64", "chisel"),
        ] {
            assert_eq!(
                release_name_alias(&normalize_program(asset)),
                Some(program),
                "{asset}"
            );
        }
    }

    /// Prefix lookalikes, incomplete or reordered asset names, the bare
    /// programs themselves, and release names of programs outside the table.
    #[test]
    fn lookalikes_and_unlisted_release_names_have_no_alias() {
        for name in [
            "cloudflared",
            "chisel",
            "chiseled",
            "chisel-ui",
            "cloudflared-config",
            "cloudflared-linux",
            "cloudflared-linux-amd64-backup",
            "cloudflared-amd64-linux",
            "cloudflared_linux_amd64",
            "cloudflared-beta-linux-amd64",
            "chisel_linux_amd64",
            "chisel_1_linux_amd64",
            "chisel_v1.12.0_linux_amd64",
            "chisel_1.12.0_linux",
            "chisel_1.12.0_linux_amd64_extra",
            "chisel_1.12.0_plan9_amd64",
            "chisel-1.12.0-linux-amd64",
            "cosign-linux-amd64",
            "ngrok-v3-stable-linux-amd64",
            "python3",
        ] {
            assert_eq!(release_name_alias(name), None, "{name}");
        }
    }

    #[test]
    fn release_asset_name_files_every_program_view_under_both_names() {
        let r = p("./cloudflared-linux-amd64 tunnel --url http://localhost:3000 -Q");
        assert!(r.ok);
        assert_eq!(progs(&r), vec!["cloudflared", "cloudflared-linux-amd64"]);
        for name in ["cloudflared", "cloudflared-linux-amd64"] {
            assert!(r.program_args.contains(&format!("{name}:tunnel")), "{name}");
            assert!(
                r.program_args_normalized
                    .contains(&format!("{name}:http:/localhost:3000")),
                "{name}"
            );
            assert!(
                r.program_arg_path_components_normalized
                    .contains(&format!("{name}:localhost:3000")),
                "{name}"
            );
            assert!(r.program_flags.contains(&format!("{name}:--url")), "{name}");
            assert!(
                r.program_flags_normalized.contains(&format!("{name}:-q")),
                "{name}"
            );
        }
    }

    #[test]
    fn wrapped_release_asset_name_aliases_the_nested_program() {
        let r = p("sudo ./chisel_1.12.0_linux_amd64 client relay.example:8080 R:socks");
        assert!(r.ok);
        assert_eq!(
            progs(&r),
            vec!["chisel", "chisel_1.12.0_linux_amd64", "sudo"]
        );
        assert!(r.program_args.contains("chisel:client"));
        assert!(r.program_args.contains("chisel_1.12.0_linux_amd64:client"));
        assert!(!r.program_args.iter().any(|arg| arg.starts_with("sudo:")));
    }

    /// A release-asset invocation reaches the network recognizers as the program
    /// it runs: every derived network fact matches the bare-name invocation,
    /// including the non-dialing forms that must stay unseen.
    #[test]
    fn release_asset_name_derives_the_same_network_facts_as_the_bare_name() {
        for (asset_cmd, bare_cmd) in [
            (
                "./cloudflared-linux-amd64 tunnel --url http://localhost:3000",
                "cloudflared tunnel --url http://localhost:3000",
            ),
            (
                r"'C:\tools\cloudflared-windows-amd64.exe' access ssh --hostname bastion.example",
                "cloudflared access ssh --hostname bastion.example",
            ),
            (
                "./chisel_1.12.0_linux_amd64 client relay.example:8080 R:socks",
                "chisel client relay.example:8080 R:socks",
            ),
            (
                "env -i ./chisel_1.9.1_linux_arm64 client relay.example:8080 R:socks",
                "env -i chisel client relay.example:8080 R:socks",
            ),
            (
                "docker push registry.example/app:1 && ./cloudflared-linux-amd64 tunnel run",
                "docker push registry.example/app:1 && cloudflared tunnel run",
            ),
            (
                "./cloudflared-linux-amd64 --version",
                "cloudflared --version",
            ),
            (
                "./chisel_1.12.0_linux_amd64 server -p 8080 --reverse",
                "chisel server -p 8080 --reverse",
            ),
        ] {
            let asset = analyze_shell_command(asset_cmd);
            let bare = analyze_shell_command(bare_cmd);
            assert_eq!(
                asset.connect.to_cedar_json(),
                bare.connect.to_cedar_json(),
                "connect: {asset_cmd}"
            );
            assert_eq!(
                asset.destination, bare.destination,
                "destination: {asset_cmd}"
            );
            assert_eq!(asset.network, bare.network, "network: {asset_cmd}");
        }
        let dial = analyze_shell_command("./cloudflared-linux-amd64 tunnel run");
        assert_eq!(dial.connect.to_cedar_json()["connect_client_seen"], true);
    }

    #[test]
    fn normalized_arg_companions_fold_case_separators_and_components() {
        let r = p(r#"cat 'C:\Users\Alice\.AWS\Credentials' backup.aws.json .awsome-config"#);
        assert!(r.ok);
        assert!(
            r.program_args
                .contains(r"cat:C:\Users\Alice\.AWS\Credentials")
        );
        assert!(
            r.program_args_normalized
                .contains("cat:c:/users/alice/.aws/credentials")
        );
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:.aws")
        );
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:backup.aws.json")
        );
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:.awsome-config")
        );
        assert!(
            !r.program_arg_path_components_normalized
                .contains("cat:awsome-config")
        );

        let r = p(r"cat C:\Users\Alice\.AWS\Credentials");
        assert!(r.ok);
        assert!(
            r.program_args_normalized
                .contains("cat:c:/users/alice/.aws/credentials")
        );
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:.aws")
        );

        let r = p(r"cat aws\file");
        assert!(r.ok);
        assert!(r.program_arg_path_components_normalized.contains("cat:aws"));
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:file")
        );

        let r = p(r"cat x\aws\file");
        assert!(r.ok);
        assert!(r.program_arg_path_components_normalized.contains("cat:x"));
        assert!(r.program_arg_path_components_normalized.contains("cat:aws"));
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:file")
        );

        let r = p(r"cat .aws\credentials");
        assert!(r.ok);
        assert!(
            r.program_args_normalized.contains("cat:.aws/credentials"),
            "raw relative Windows fallback should preserve the separator before Bash unescaping"
        );
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:.aws")
        );
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:credentials")
        );

        let r = p(r"cat .ssh\id_rsa");
        assert!(r.ok);
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:.ssh")
        );
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:id_rsa")
        );

        let r = p(r"cat x\.aws\credentials");
        assert!(r.ok);
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:.aws")
        );
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:credentials")
        );

        let r = p(r"cat _workspace\file");
        assert!(r.ok);
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:_workspace")
        );
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:file")
        );

        let r = p(r"cat \users\alice");
        assert!(r.ok);
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:users")
        );
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:alice")
        );

        let r = p(r"cat \.aws\*");
        assert!(r.ok);
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:.aws")
        );
        assert!(r.program_arg_path_components_normalized.contains("cat:*"));

        let r = p(r"cat \aws\*");
        assert!(r.ok);
        assert!(r.program_arg_path_components_normalized.contains("cat:aws"));
        assert!(r.program_arg_path_components_normalized.contains("cat:*"));

        let r = p(r"cat foo\*");
        assert!(r.ok);
        assert!(r.program_args_normalized.contains("cat:foo/*"));
        assert!(r.program_arg_path_components_normalized.contains("cat:foo"));
        assert!(r.program_arg_path_components_normalized.contains("cat:*"));

        let r = p(r"cat foo\*.json");
        assert!(r.ok);
        assert!(r.program_args_normalized.contains("cat:foo/*.json"));
        assert!(r.program_arg_path_components_normalized.contains("cat:foo"));
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:*.json")
        );

        let r = p(r"cat foo\?.json");
        assert!(r.ok);
        assert!(r.program_args_normalized.contains("cat:foo/?.json"));
        assert!(r.program_arg_path_components_normalized.contains("cat:foo"));
        assert!(
            r.program_arg_path_components_normalized
                .contains("cat:?.json")
        );

        let r = p(r"cat x\aws\*");
        assert!(r.ok);
        assert!(r.program_arg_path_components_normalized.contains("cat:x"));
        assert!(r.program_arg_path_components_normalized.contains("cat:aws"));
        assert!(r.program_arg_path_components_normalized.contains("cat:*"));

        let r = p(r"cat backup\.aws\.json");
        assert!(r.ok);
        assert!(
            r.program_args_normalized.contains("cat:backup.aws.json"),
            "ordinary shell escapes should still use shell-literal normalization"
        );
        assert!(
            !r.program_arg_path_components_normalized
                .contains("cat:.aws"),
            "escaped dots in one filename must not be reinterpreted as Windows path separators"
        );

        let r = p(r"cat foo\ bar");
        assert!(r.ok);
        assert!(r.program_args_normalized.contains("cat:foo bar"));
        assert!(
            !r.program_arg_path_components_normalized.contains("cat:foo"),
            "escaped spaces in one filename must not be reinterpreted as Windows path separators"
        );
    }

    // ── chmod mode tokens the setuid rule's structured arm reads ──
    //
    // `lol-forbid-setuid-manipulation` matches complete mode tokens out of
    // `program_args_normalized` against a generated enumeration (see
    // `setuid_enumeration_tokens` in lotl_command_anchoring_tests.rs). These
    // fixtures pin the parser facts that arm depends on; if one moves, the
    // rule's reach moves with it.

    #[test]
    fn setuid_chmod_numeric_mode_is_a_normalized_arg_token() {
        let r = p("chmod 4755 /tmp/x");
        assert!(r.ok);
        assert!(r.program_args_normalized.contains("chmod:4755"));
    }

    #[test]
    fn setuid_chmod_zero_padded_mode_stays_distinct() {
        // No zero-stripping: `04755` and `4755` are DIFFERENT tokens, which is
        // why the rule's enumeration carries both spellings of every mode.
        let r = p("chmod 04755 f");
        assert!(r.ok);
        assert!(r.program_args_normalized.contains("chmod:04755"));
        assert!(!r.program_args_normalized.contains("chmod:4755"));
    }

    #[test]
    fn setuid_chmod_three_digit_mode_is_a_normalized_arg_token() {
        let r = p("chmod 400 key.pem");
        assert!(r.ok);
        assert!(r.program_args_normalized.contains("chmod:400"));
    }

    #[test]
    fn setuid_chmod_symbolic_mode_is_a_normalized_arg_token() {
        // `u+s` has no leading dash, so it files as a positional arg scoped to
        // chmod (quote removal already stripped any `'u+s'` quoting).
        let r = p("chmod u+s f");
        assert!(r.ok);
        assert!(r.program_args_normalized.contains("chmod:u+s"));
    }

    #[test]
    fn setuid_chmod_clause_list_is_one_opaque_token() {
        // A comma clause list is a single shell word: the parse does NOT split
        // it, so the enumeration cannot see the `u+s` inside. The rule's
        // always-on `"*chmod *+s *"` / `"*chmod *+s,*"` globs cover these.
        let r = p("chmod a=rwx,u+s f");
        assert!(r.ok);
        assert!(r.program_args_normalized.contains("chmod:a=rwx,u+s"));
        assert!(!r.program_args_normalized.contains("chmod:u+s"));
    }

    #[test]
    fn setuid_chmod_recursive_flag_scopes_and_mode_stays_an_arg() {
        let r = p("chmod -R 4755 d");
        assert!(r.ok);
        assert!(r.program_flags.contains("chmod:-R"));
        assert!(r.program_flags_normalized.contains("chmod:-r"));
        assert!(r.program_args_normalized.contains("chmod:4755"));
    }

    #[test]
    fn setuid_sudo_peel_attributes_mode_to_chmod() {
        let r = p("sudo chmod 4755 f");
        assert!(r.ok);
        assert!(r.programs.contains("chmod"));
        assert!(r.program_args_normalized.contains("chmod:4755"));
    }

    #[test]
    fn setuid_eval_chain_degrades_parse() {
        // Five `eval`s exceed MAX_REPARSE_DEPTH (= 4): the parse is marked
        // incomplete. This is the degraded state `setuid_degraded_parse` in
        // lotl_command_anchoring_tests.rs adjudicates through the fallback arm.
        let r = p("eval eval eval eval eval chmod 400 /tmp/x");
        assert!(!r.ok);
    }

    #[test]
    fn setuid_xargs_pipeline_attribution_probe() {
        // Probe, not aspiration: records what the parser ACTUALLY produces for
        // a piped xargs invocation. xargs is in WRAPPERS, so its nested command
        // is peeled and the literal argv tokens scope to chmod — the file list
        // arriving on stdin at runtime is invisible to a static parse, but the
        // MODE token is on the argv, which is all the setuid rule needs.
        let r = p("find . -name x | xargs chmod u+s");
        assert!(r.ok);
        assert!(r.has_pipeline);
        assert!(r.programs.contains("find"));
        assert!(r.programs.contains("xargs"));
        assert!(r.programs.contains("chmod"));
        assert!(r.program_args_normalized.contains("chmod:u+s"));
    }
}
