//! Unified network-destination projection over the per-family parsed views.
//!
//! [`crate::egress`] (HTTP), [`crate::transfer`] (SSH-family data
//! transfer), and [`crate::connect`] (remote connection) each emit a
//! precise record for their own program family. That precision is necessary —
//! `method` only means something for HTTP, `is_upload` only for a transfer,
//! `is_tunnel` only for a connection — but it leaves authors needing one rule
//! per family to express a single intent: "block egress to non-allowlisted
//! hosts."
//!
//! That is a fail-open by omission, and the reason policy packs hand-roll
//! `parse.programs` lists: no single field answered "did this command
//! talk to the network?" `context.network` is that field.
//!
//! # This is a projection, not a fourth parser
//!
//! No new recognition or grammar. [`project`] is a pure function of the three
//! recorded family records, so `network` can never disagree with the family
//! record it came from, and replaying a recorded shell observation re-derives
//! it rather than reading a stored copy.
//!
//! # Why it is strictly fail-closed
//!
//! `ok` requires that exactly one family resolved a destination AND that only
//! one family saw a client at all AND that the resolved family does not carry a
//! *second* destination. The last clause is what keeps the projection safe to
//! lead with: `ssh -L 8080:db.internal:5432 bastion` resolves
//! `connect.host == "bastion"`, but the command also reaches `db.internal`, so
//! it is not "exactly one clear destination" on its own terms. Without that
//! suppression, the recommended one-rule allowlist would authorize an arbitrary
//! pivot through an approved bastion — the projection would reintroduce exactly
//! the hole `ConnectContext::is_tunnel` exists to close. An author who genuinely
//! wants to permit a forwarded endpoint reads `context.connect`.
//!
//! Likewise a resolved egress host alongside an unresolved-but-seen transfer
//! yields `ok: false, client_seen: true` — the command touched two families and
//! one of them is unknowable, so no single host describes it.
//!
//! # Deliberately omitted: `is_upload`
//!
//! Its meaning differs per family — HTTP data-bearing, transfer local→remote,
//! undefined for raw TCP. Folding three meanings into one Bool would reproduce
//! the "unknown ⇒ false" fail-open already rejected for `transfer`, where an upload
//! rule silently never fires. Authors needing upload intent read the family
//! field.

use crate::facts::{ShellConnectFacts, ShellEgressFacts, ShellTransferFacts};

/// Unified destination view for the Cedar request context, serialized as its
/// `NetworkContext` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkContext {
    outcome: NetworkOutcome,
}

/// Internal outcome of the projection. As in the family modules, only the
/// resolved variant carries a destination, so "unresolved ⇒ no host" is a
/// type-level fact.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NetworkOutcome {
    /// Exactly one clear destination across every family, with no second
    /// endpoint hiding behind it.
    Resolved { host: String, port: i64 },
    /// No single clear destination. `client_seen` is true when any family saw a
    /// recognized network client.
    Unresolved { client_seen: bool },
}

impl Default for NetworkContext {
    /// A non-network default. Exists only to satisfy `#[derive(Default)]` on
    /// `ShellAnalysis`; the value that reaches Cedar always comes from
    /// [`project`].
    fn default() -> Self {
        NetworkContext {
            outcome: NetworkOutcome::Unresolved { client_seen: false },
        }
    }
}

impl NetworkContext {
    /// Cedar context fragment. Field names/types match `NetworkContext` in the
    /// schema. `host` is empty and `port` zero whenever `ok == false`, which the
    /// fail-closed authoring recipe depends on.
    pub fn to_cedar_json(&self) -> serde_json::Value {
        match &self.outcome {
            NetworkOutcome::Resolved { host, port } => serde_json::json!({
                "ok": true,
                "host": host,
                "port": port,
                "client_seen": true,
            }),
            NetworkOutcome::Unresolved { client_seen } => serde_json::json!({
                "ok": false,
                "host": "",
                "port": 0,
                "client_seen": client_seen,
            }),
        }
    }
}

/// Project the three recorded family records into one destination view.
///
/// Parse completeness is already folded into each family's `finalize`, so an
/// incomplete parse arrives here with every family unresolved and
/// `client_seen == false`, and the projection inherits that without needing to
/// know about it. A family record names a destination only when `ok`, and its
/// `*_client_seen` is true whenever it does.
pub(crate) fn project(
    egress: &ShellEgressFacts,
    transfer: &ShellTransferFacts,
    connect: &ShellConnectFacts,
) -> NetworkContext {
    let seen_count = [
        egress.egress_client_seen,
        transfer.transfer_client_seen,
        connect.connect_client_seen,
    ]
    .into_iter()
    .filter(|seen| *seen)
    .count();

    let dests: Vec<(&str, i64)> = [
        egress.ok.then_some((egress.host.as_str(), egress.port)),
        transfer
            .ok
            .then_some((transfer.host.as_str(), transfer.port)),
        connect.ok.then_some((connect.host.as_str(), connect.port)),
    ]
    .into_iter()
    .flatten()
    .collect();

    // A tunnel resolves one host but reaches a second, so it is not a single
    // clear destination (module doc). This is the clause that makes the
    // projection safe to lead a fail-closed allowlist with. A record reports
    // `is_tunnel` only when `ok`.
    let single_clear_dest = dests.len() == 1 && seen_count == 1 && !connect.is_tunnel;

    let outcome = match (single_clear_dest, dests.first()) {
        (true, Some((host, port))) => NetworkOutcome::Resolved {
            host: (*host).to_string(),
            port: *port,
        },
        _ => NetworkOutcome::Unresolved {
            client_seen: seen_count > 0,
        },
    };
    NetworkContext { outcome }
}

#[cfg(test)]
mod tests {
    use crate::parse::analyze_shell_command;

    /// The Cedar-visible network facts as a comparable tuple:
    /// `(ok, host, port, client_seen)`.
    type Facts = (bool, String, i64, bool);

    fn tuple(cmd: &str) -> Facts {
        let v = analyze_shell_command(cmd).network.to_cedar_json();
        (
            v["ok"].as_bool().expect("ok is a bool"),
            v["host"].as_str().expect("host is a string").to_string(),
            v["port"].as_i64().expect("port is a number"),
            v["client_seen"].as_bool().expect("client_seen is a bool"),
        )
    }

    fn resolved(host: &str, port: i64) -> Facts {
        (true, host.to_string(), port, true)
    }

    fn unresolved_seen() -> Facts {
        (false, String::new(), 0, true)
    }

    fn absent() -> Facts {
        (false, String::new(), 0, false)
    }

    /// One family, one destination: `network` mirrors that family.
    #[test]
    fn single_family_destinations_project_through() {
        let cases: &[(&str, Facts)] = &[
            // HTTP egress.
            ("curl https://a.example/p", resolved("a.example", 443)),
            ("wget http://b.example/f", resolved("b.example", 80)),
            // SSH-family data transfer.
            ("scp f h.example:/p", resolved("h.example", 22)),
            ("rsync -a src/ h.example:/dst", resolved("h.example", 22)),
            // Remote connection.
            ("ssh h.example", resolved("h.example", 22)),
            ("nc h.example 4444", resolved("h.example", 4444)),
            ("telnet h.example", resolved("h.example", 23)),
        ];
        for (cmd, want) in cases {
            assert_eq!(&tuple(cmd), want, "single-family case: {cmd}");
        }
    }

    /// Two families in one command reach two hosts, so no single host describes
    /// it — but the per-family records keep their own precise facts.
    #[test]
    fn multi_family_commands_are_unresolved_but_seen() {
        let cmd = "curl -O https://a.example/f && scp f h.example:/p";
        assert_eq!(
            tuple(cmd),
            unresolved_seen(),
            "two families ⇒ no single clear destination"
        );
        let analysis = analyze_shell_command(cmd);
        let egress = analysis.egress.to_cedar_json();
        let transfer = analysis.transfer.to_cedar_json();
        assert_eq!(
            egress["host"], "a.example",
            "the per-family egress fact must survive the projection being unresolved"
        );
        assert_eq!(
            transfer["host"], "h.example",
            "the per-family transfer fact must survive too"
        );
    }

    /// A resolved host in one family plus an unknowable client in another cannot
    /// be described by one host, so it fails closed.
    #[test]
    fn resolved_plus_unresolved_family_fails_closed() {
        assert_eq!(
            tuple("curl https://a.example/p && scp $DEST"),
            unresolved_seen(),
            "an unresolvable transfer alongside a resolved egress must suppress ok"
        );
    }

    /// The load-bearing case: a tunnel resolves its ssh host, but the command
    /// also reaches the forwarded endpoint. If `network.ok` were true here, the
    /// recommended one-rule allowlist would authorize an arbitrary pivot through
    /// an approved bastion.
    #[test]
    fn tunnels_suppress_network_ok() {
        let cmd = "ssh -L 8080:db.internal:5432 bastion.example";
        assert_eq!(
            tuple(cmd),
            unresolved_seen(),
            "a tunnel reaches two hosts and must not present as one destination"
        );
        // `connect` still describes it precisely, so a deliberate rule can
        // permit a specific forwarded endpoint.
        let connect = analyze_shell_command(cmd).connect.to_cedar_json();
        assert_eq!(connect["ok"], true);
        assert_eq!(connect["host"], "bastion.example");
        assert_eq!(connect["is_tunnel"], true);
        assert_eq!(connect["forward_host"], "db.internal");
        assert_eq!(connect["forward_port"], 5432);
    }

    /// Remote execution reaches one host, so it does NOT get the tunnel
    /// treatment — `is_remote_exec` is a `context.connect` concern.
    #[test]
    fn remote_exec_still_resolves() {
        assert_eq!(
            tuple("ssh h.example ls -la"),
            resolved("h.example", 22),
            "remote exec is one destination"
        );
    }

    /// Nothing touched the network, or nothing that carries a destination.
    #[test]
    fn non_network_commands_are_absent() {
        let cases: &[&str] = &[
            "ls",
            "echo hi",
            // A purely local copy is not a transfer destination.
            "rsync -a src/ dst/",
            // A listener has no destination.
            "nc -l 4444",
        ];
        for cmd in cases {
            assert_eq!(&tuple(cmd), &absent(), "non-network case: {cmd}");
        }
    }

    /// An unresolvable single family still reports `client_seen`, which is the
    /// state the fail-closed allowlist denies.
    #[test]
    fn unresolvable_single_family_is_seen() {
        let cases: &[&str] = &[
            "curl $URL",
            "scp $DEST",
            "ssh $HOST",
            "nc -z h.example 20-30",
            "ssh -p 0 h.example",
        ];
        for cmd in cases {
            assert_eq!(&tuple(cmd), &unresolved_seen(), "unresolvable case: {cmd}");
        }
    }

    /// An incomplete parse leaves every family unresolved with no client seen,
    /// so the projection inherits it — the dedicated fail-closed-on-parse policy
    /// covers that event instead of every network rule firing at once.
    #[test]
    fn incomplete_parse_suppresses_client_seen() {
        assert_eq!(tuple("curl https://a.example &&&"), absent());
    }

    /// The live record change from the tunnel/relay registration, recorded
    /// because it is the one thing that work alters for a command containing
    /// no newly registered program's *destination*: adding the tunnel/relay clients raises
    /// `seen_count`, so a command that pairs one with a resolvable client is no
    /// longer a single clear destination and `ok` degrades true → false.
    ///
    /// That is the correct answer — the command reaches two peers — and it is
    /// fail-closed, but a before/after replay will diff here.
    #[test]
    fn a_recognition_only_client_degrades_a_resolvable_sibling() {
        assert_eq!(
            tuple("curl https://approved.example/x"),
            resolved("approved.example", 443),
            "control: the curl half resolves on its own"
        );
        assert_eq!(
            tuple("socat TCP4:db.internal:5432 - && curl https://approved.example/x"),
            unresolved_seen(),
            "two peers reached, so there is no single destination for an allowlist to match"
        );
        // The local forms must not degrade anything: this is what would break a
        // fail-closed allowlist for a serial console or a listener.
        for cmd in [
            "socat - /dev/ttyUSB0 && curl https://approved.example/x",
            "socat TCP-LISTEN:8080 - && curl https://approved.example/x",
        ] {
            assert_eq!(
                tuple(cmd),
                resolved("approved.example", 443),
                "`{cmd}` opens no outbound socat connection and must leave the curl \
                 destination resolved"
            );
        }
    }
}
