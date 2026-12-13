//! Shell command parsing: the recorded Shell analysis and the network client
//! records projected from it. What a command means (its facets, effect class
//! and destination classes) is `sondera-shell-effect`'s, read from this
//! crate's record.

mod commands;
mod connect;
mod destination;
mod destination_id;
mod egress;
mod facts;
/// FROZEN. The unified `context.network` projection is retained only
/// for the expand→migrate→contract window and must not gain new inputs. The
/// object-storage, repository-push, and registry-push families deliberately do
/// NOT contribute, so `network.client_seen` stays false for `aws s3 cp` /
/// `git push` / `docker push` while `destination.client_seen` is true.
///
/// The reason is STRUCTURAL, not merely conservative. `NetworkContext` is
/// `{ok, host, port, client_seen}`: it cannot represent `s3://bucket/prefix`, a
/// Git repository path, or `oci://registry/repository:tag`, because none of them
/// has a host or a port. Wiring those families in would therefore not extend
/// coverage — it would pin them at `client_seen=true, ok=false` forever, and
/// under the standard recipe
/// (`has network && network.client_seen && !(network.ok && host in allowlist)`)
/// `ok=false` makes the forbid fire unconditionally with NO way to allowlist
/// anything. That is a blanket, unallowlistable deny on all cloud-CLI, git-push,
/// and registry-push usage for any org carrying a network allowlist. Declining
/// to give the field jurisdiction it cannot exercise is the point.
///
/// Divergence between this projection and `destination` is bounded by
/// `destination::tests::network_never_sees_more_than_destination`. To be removed
/// wholesale.
mod network;
mod object_storage;
mod parse;
mod path_normalize;
mod record;
mod registry_push;
mod repository_push;
mod transfer;

pub use connect::RECOGNITION_ONLY_PROGRAMS;
pub use destination_id::DestinationId;
pub use facts::{ShellConnectFacts, ShellDestinationFacts, ShellEgressFacts, ShellTransferFacts};
pub use network::NetworkContext;
#[cfg(any(test, feature = "test-support"))]
pub use parse::OBSERVED_PARSE_COUNTS;
pub use parse::{
    ParseBounds, ShellAnalysis, ShellParse, analyze_shell_command, record_shell_command,
    record_shell_command_until,
};
pub use path_normalize::normalize_path_value;
pub use record::{
    ArgRecord, CommandRecord, CommandsUnread, FlagRecord, InvocationRecord, RedirectRecord,
    ShellRecord, TokenRecord, project,
};
