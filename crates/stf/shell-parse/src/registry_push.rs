//! Destination extraction for Docker-compatible image pushes.

use crate::destination::{DestinationAccumulator, DestinationId, DestinationObservation};
use crate::egress::InvocationArg;

pub(crate) type RegistryPushAccumulator = DestinationAccumulator;

pub(crate) fn is_registry_push_program(prog: &str) -> bool {
    matches!(prog, "docker" | "podman" | "nerdctl")
}

pub(crate) fn observe_invocation(
    prog: &str,
    args: &[InvocationArg],
    acc: &mut RegistryPushAccumulator,
) {
    let literals: Vec<Option<&str>> = args
        .iter()
        .map(|arg| match arg {
            InvocationArg::Literal(value) => Some(value.as_str()),
            InvocationArg::Dynamic { .. } => None,
        })
        .collect();
    let Some((push_index, unknown_global)) = registry_push_index(&literals) else {
        return;
    };
    if unknown_global || args.iter().any(is_registry_override) {
        acc.observe(DestinationObservation::unresolved(true));
        return;
    }

    let mut index = push_index + 1;
    let mut image = None;
    while index < args.len() {
        match &args[index] {
            InvocationArg::Dynamic { .. } => {
                acc.observe(DestinationObservation::unresolved(true));
                return;
            }
            InvocationArg::Literal(value) if value.starts_with('-') => {
                if registry_flag_takes_value(value) && !value.contains('=') {
                    index += 1;
                    if !matches!(args.get(index), Some(InvocationArg::Literal(_))) {
                        acc.observe(DestinationObservation::unresolved(true));
                        return;
                    }
                } else if !known_registry_flag(value) {
                    acc.observe(DestinationObservation::unresolved(true));
                    return;
                }
            }
            InvocationArg::Literal(value) => {
                image = Some(value.as_str());
                break;
            }
        }
        index += 1;
    }

    let observation = image
        .and_then(|image| canonical_oci_destination(prog, image))
        .map_or_else(
            || DestinationObservation::unresolved(true),
            |destination| DestinationObservation::Resolved {
                destination,
                data_outbound: true,
            },
        );
    acc.observe(observation);
}

fn registry_push_index(args: &[Option<&str>]) -> Option<(usize, bool)> {
    let mut index = 0;
    let mut saw_unknown_global = false;
    while index < args.len() {
        let value = args[index]?;
        if value == "push" {
            return Some((index, saw_unknown_global));
        }
        if value == "image" {
            return (args.get(index + 1) == Some(&Some("push")))
                .then_some((index + 1, saw_unknown_global));
        }
        if !value.starts_with('-') {
            return None;
        }
        let name = value.split_once('=').map_or(value, |(name, _)| name);
        let takes_value = matches!(
            name,
            "--config"
                | "-c"
                | "--context"
                | "-H"
                | "--host"
                | "-l"
                | "--log-level"
                | "--tlscacert"
                | "--tlscert"
                | "--tlskey"
                | "--connection"
        );
        let known_bool = matches!(name, "-D" | "--debug" | "--tls" | "--tlsverify");
        if !takes_value && !known_bool {
            saw_unknown_global = true;
        }
        if takes_value && !value.contains('=') {
            index += 1;
        }
        index += 1;
    }
    None
}

fn is_registry_override(arg: &InvocationArg) -> bool {
    matches!(
        arg,
        InvocationArg::Literal(value)
            if value == "--config"
                || value.starts_with("--config=")
                || value == "-H"
                || value.starts_with("-H=")
                || value == "--host"
                || value.starts_with("--host=")
                || value == "-c"
                || value.starts_with("-c=")
                || value == "--context"
                || value.starts_with("--context=")
                || value == "--connection"
                || value.starts_with("--connection=")
    )
}

fn known_registry_flag(value: &str) -> bool {
    let name = value.split_once('=').map_or(value, |(name, _)| name);
    matches!(
        name,
        "-q" | "--quiet"
            | "--all-tags"
            | "-a"
            | "--disable-content-trust"
            | "--platform"
            | "--authfile"
            | "--cert-dir"
            | "--creds"
            | "--digestfile"
            | "--encryption-key"
            | "--sign-by"
            | "--sign-by-sigstore"
            | "--tls-verify"
    )
}

fn registry_flag_takes_value(value: &str) -> bool {
    let name = value.split_once('=').map_or(value, |(name, _)| name);
    matches!(
        name,
        "--platform"
            | "--authfile"
            | "--cert-dir"
            | "--creds"
            | "--digestfile"
            | "--encryption-key"
            | "--sign-by"
            | "--sign-by-sigstore"
            | "--tls-verify"
    )
}

fn canonical_oci_destination(prog: &str, value: &str) -> Option<DestinationId> {
    if value.contains("://") || value.starts_with('/') || value.contains(char::is_whitespace) {
        return None;
    }
    let (name, digest) = value
        .rsplit_once('@')
        .map_or((value, None), |(name, digest)| (name, Some(digest)));
    if digest.is_some_and(|digest| digest.is_empty() || !digest.contains(':')) {
        return None;
    }
    let segments: Vec<&str> = name.split('/').collect();
    if segments.iter().any(|segment| segment.is_empty()) {
        return None;
    }
    let first = segments[0];
    let explicit_registry = segments.len() > 1
        && (first.contains('.') || first.contains(':') || first.eq_ignore_ascii_case("localhost"));
    // Docker defines Docker Hub as the default registry for short references.
    // Podman and nerdctl can resolve short names through host configuration, so
    // treating those as Docker Hub would invent a destination.
    if !explicit_registry && prog != "docker" {
        return None;
    }
    let (registry, repository_parts) = if explicit_registry {
        // Registry pulls/pushes are HTTPS, so an explicit `:443` names the same
        // destination as no port at all and must canonicalize identically —
        // otherwise `registry.example.com:443/img` and `registry.example.com/img`
        // produce two URIs for one destination, and an allowlist written for one
        // over-blocks the other. Non-default ports (`localhost:5000`) are part of
        // the identity and are kept.
        let lowered = first.to_ascii_lowercase();
        let registry = lowered
            .strip_suffix(":443")
            .filter(|host| !host.is_empty())
            .map_or(lowered.clone(), str::to_owned);
        (registry, &segments[1..])
    } else {
        ("docker.io".to_string(), segments.as_slice())
    };
    if repository_parts.is_empty() {
        return None;
    }
    let mut repository = repository_parts.join("/");
    if repository.chars().any(char::is_uppercase) {
        return None;
    }
    if !explicit_registry && repository_parts.len() == 1 {
        repository = format!("library/{repository}");
    }
    if let Some(digest) = digest {
        repository.push('@');
        repository.push_str(digest);
    }
    Some(DestinationId::canonical(format!(
        "oci://{registry}/{repository}"
    )))
}

#[cfg(test)]
mod tests {
    use super::canonical_oci_destination;
    use crate::parse::analyze_shell_command;

    fn destination(command: &str) -> serde_json::Value {
        analyze_shell_command(command).destination.to_cedar_json()
    }

    /// Reference-grammar boundaries, picked so a shortcut rule cannot also pass.
    /// The decisive row is the bare-digit tag `alpine:3`: both "digits after a
    /// colon mean a port" and "a dot means a tag" misclassify it, while the real
    /// Docker rule — the first component is a registry only when it contains
    /// `.` or `:` or equals `localhost`, and a colon after the last `/` is a tag
    /// — gets every row right.
    #[test]
    fn oci_reference_grammar_boundaries() {
        let expect = |value: &str, want: &str| {
            assert_eq!(
                canonical_oci_destination("docker", value)
                    .unwrap_or_else(|| panic!("{value} should canonicalize"))
                    .as_str(),
                want,
                "{value}"
            );
        };
        // Bare-digit tag on a short reference: a tag, not a port.
        expect("alpine:3", "oci://docker.io/library/alpine:3");
        expect("alpine:3.20", "oci://docker.io/library/alpine:3.20");
        expect("img:latest", "oci://docker.io/library/img:latest");
        // `localhost` is an explicit registry even without a dot.
        expect("localhost:5000/img", "oci://localhost:5000/img");
        // A dotted first component is a registry; the trailing colon is a tag.
        expect(
            "registry.example.com:5000/img:3.20",
            "oci://registry.example.com:5000/img:3.20",
        );
        expect("ghcr.io/o/img", "oci://ghcr.io/o/img");
        // Two-segment short reference keeps both segments (no `library/`).
        expect("example.com/img", "oci://example.com/img");

        // Registries are HTTPS, so an explicit `:443` is the default and must
        // canonicalize to the same URI as no port at all — otherwise one
        // destination has two spellings and an allowlist over-blocks the other.
        assert_eq!(
            canonical_oci_destination("docker", "registry.example.com:443/img"),
            canonical_oci_destination("docker", "registry.example.com/img"),
            "an explicit default :443 must not fork the identity"
        );
        expect(
            "registry.example.com:443/img",
            "oci://registry.example.com/img",
        );
        // A non-default port is part of the identity and is kept.
        assert_ne!(
            canonical_oci_destination("docker", "registry.example.com:5000/img"),
            canonical_oci_destination("docker", "registry.example.com/img"),
        );
    }

    #[test]
    fn registry_pushes_emit_canonical_oci_uris() {
        assert_eq!(
            canonical_oci_destination("docker", "alpine:3.20")
                .expect("Docker short references have a defined default registry")
                .as_str(),
            "oci://docker.io/library/alpine:3.20"
        );
        let cases = [
            (
                "docker push ghcr.io/sondera/agent:v1",
                "oci://ghcr.io/sondera/agent:v1",
            ),
            (
                "podman image push quay.io/org/image@sha256:abcd",
                "oci://quay.io/org/image@sha256:abcd",
            ),
            (
                "docker push alpine:3.20",
                "oci://docker.io/library/alpine:3.20",
            ),
        ];
        for (command, uri) in cases {
            let value = destination(command);
            assert_eq!(value["ok"], true, "{command}: {value}");
            assert_eq!(value["uri"], uri, "{command}");
            assert_eq!(value["data_outbound"], true, "{command}");
        }
    }

    #[test]
    fn dynamic_unknown_and_endpoint_overrides_fail_closed() {
        for command in [
            "docker push $IMAGE",
            "docker --host tcp://other push ghcr.io/org/image:v1",
            "docker -H tcp://other push ghcr.io/org/image:v1",
            "docker --config /tmp/docker push ghcr.io/org/image:v1",
            "podman push --future value quay.io/org/image:v1",
            "podman push alpine:3.20",
            "nerdctl push alpine:3.20",
        ] {
            let value = destination(command);
            assert_eq!(value["ok"], false, "{command}");
            assert_eq!(value["client_seen"], true, "{command}");
            assert_eq!(value["data_outbound"], true, "{command}");
        }
    }

    #[test]
    fn pulls_and_unrelated_commands_are_absent() {
        for command in ["docker pull alpine", "podman images", "nerdctl run alpine"] {
            assert_eq!(destination(command)["client_seen"], false, "{command}");
        }
    }
}
