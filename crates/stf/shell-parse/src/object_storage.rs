//! Destination extraction for cloud object-storage copy clients.

use crate::destination::{DestinationAccumulator, DestinationId, DestinationObservation};
use crate::egress::InvocationArg;

pub(crate) type ObjectStorageAccumulator = DestinationAccumulator;

pub(crate) fn is_object_storage_program(prog: &str) -> bool {
    matches!(prog, "aws" | "gsutil" | "gcloud" | "rclone")
}

pub(crate) fn observe_invocation(
    prog: &str,
    args: &[InvocationArg],
    acc: &mut ObjectStorageAccumulator,
) {
    if prog == "aws"
        && let Some((operation_index, operation)) = s3api_operation(args)
    {
        let outbound = s3api_data_outbound(operation);
        let observation = if has_override_anywhere(prog, args) {
            DestinationObservation::unresolved(outbound)
        } else {
            observe_s3api(operation, &args[operation_index + 1..])
        };
        acc.observe(observation);
        return;
    }
    let Some((verb_index, verb)) = transfer_verb(prog, args) else {
        return;
    };
    let data_outbound_hint = matches!(
        verb,
        "cp" | "copy" | "copyto" | "mv" | "move" | "moveto" | "sync" | "rsync"
    );
    if has_override_anywhere(prog, args) {
        acc.observe(DestinationObservation::unresolved(data_outbound_hint));
        return;
    }
    let operands = collect_operands(prog, &args[verb_index + 1..]);
    let observation = match operands {
        Err(()) => DestinationObservation::unresolved(data_outbound_hint),
        Ok(operands) => classify_operands(&operands),
    };
    acc.observe(observation);
}

fn s3api_operation(args: &[InvocationArg]) -> Option<(usize, &str)> {
    let literals: Vec<Option<&str>> = args.iter().map(literal).collect();
    literals.windows(2).enumerate().find_map(|(index, pair)| {
        let operation = pair[1]?;
        (pair[0] == Some("s3api") && is_s3api_operation(operation))
            .then_some((index + 1, operation))
    })
}

fn is_s3api_operation(operation: &str) -> bool {
    matches!(
        operation,
        "put-object"
            | "upload-part"
            | "copy-object"
            | "get-object"
            | "delete-object"
            | "head-object"
    )
}

fn s3api_data_outbound(operation: &str) -> bool {
    matches!(operation, "put-object" | "upload-part" | "copy-object")
}

fn observe_s3api(operation: &str, args: &[InvocationArg]) -> DestinationObservation {
    let outbound = s3api_data_outbound(operation);
    // Server-side copy names both a source object and a target object. The
    // common record cannot authorize both with one URI, so keep it fail-closed.
    if operation == "copy-object" {
        return DestinationObservation::unresolved(outbound);
    }
    let mut bucket = None;
    let mut key = None;
    let mut index = 0;
    while index < args.len() {
        let Some(token) = literal(&args[index]) else {
            return DestinationObservation::unresolved(outbound);
        };
        let (name, inline) = token
            .split_once('=')
            .map_or((token, None), |(name, value)| (name, Some(value)));
        if matches!(name, "--bucket" | "--key") {
            let value = match inline {
                Some(value) => value,
                None => {
                    index += 1;
                    let Some(value) = args.get(index).and_then(literal) else {
                        return DestinationObservation::unresolved(outbound);
                    };
                    value
                }
            };
            if name == "--bucket" {
                bucket = Some(value);
            } else {
                key = Some(value);
            }
        }
        index += 1;
    }
    let (Some(bucket), Some(key)) = (bucket, key) else {
        return DestinationObservation::unresolved(outbound);
    };
    if bucket.is_empty()
        || key.is_empty()
        || bucket.contains('/')
        || bucket.contains('@')
        || bucket.chars().any(char::is_whitespace)
    {
        return DestinationObservation::unresolved(outbound);
    }
    DestinationObservation::Resolved {
        destination: DestinationId::canonical(family_uri(
            "object+s3",
            &bucket.to_ascii_lowercase(),
            key,
        )),
        data_outbound: outbound,
    }
}

fn has_override_anywhere(prog: &str, args: &[InvocationArg]) -> bool {
    args.iter().any(|arg| {
        literal(arg)
            .filter(|token| token.starts_with('-'))
            .is_some_and(|token| flag_semantics(prog, token).0)
    })
}

fn literal(arg: &InvocationArg) -> Option<&str> {
    match arg {
        InvocationArg::Literal(value) => Some(value),
        InvocationArg::Dynamic { .. } => None,
    }
}

fn transfer_verb<'a>(prog: &str, args: &'a [InvocationArg]) -> Option<(usize, &'a str)> {
    let literals: Vec<Option<&str>> = args.iter().map(literal).collect();
    match prog {
        "aws" => literals.windows(2).enumerate().find_map(|(index, pair)| {
            (pair[0] == Some("s3") && is_transfer_verb(pair[1]?)).then_some((index + 1, pair[1]?))
        }),
        "gcloud" => literals.windows(2).enumerate().find_map(|(index, pair)| {
            (pair[0] == Some("storage") && is_transfer_verb(pair[1]?))
                .then_some((index + 1, pair[1]?))
        }),
        "gsutil" | "rclone" => literals.iter().enumerate().find_map(|(index, value)| {
            let verb = (*value)?;
            is_transfer_verb(verb).then_some((index, verb))
        }),
        _ => None,
    }
}

fn is_transfer_verb(value: &str) -> bool {
    matches!(
        value,
        "cp" | "copy" | "copyto" | "mv" | "move" | "moveto" | "sync" | "rsync"
    )
}

fn collect_operands<'a>(prog: &str, args: &'a [InvocationArg]) -> Result<Vec<&'a str>, ()> {
    let mut operands = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let Some(token) = literal(&args[index]) else {
            return Err(());
        };
        if token == "--" {
            for arg in &args[index + 1..] {
                operands.push(literal(arg).ok_or(())?);
            }
            break;
        }
        if !token.starts_with('-') || token == "-" {
            operands.push(token);
            index += 1;
            continue;
        }
        let (override_flag, takes_value) = flag_semantics(prog, token);
        if override_flag {
            return Err(());
        }
        if takes_value && !token.contains('=') {
            index += 1;
            let _ = args.get(index).and_then(literal).ok_or(())?;
        }
        index += 1;
    }
    Ok(operands)
}

/// `(destination override/config indirection, consumes next argv word)`.
fn flag_semantics(prog: &str, flag: &str) -> (bool, bool) {
    let name = flag.split_once('=').map_or(flag, |(name, _)| name);
    match prog {
        "aws" => (
            matches!(
                name,
                "--profile" | "--endpoint-url" | "--region" | "--ca-bundle"
            ),
            matches!(
                name,
                "--profile"
                    | "--endpoint-url"
                    | "--region"
                    | "--ca-bundle"
                    | "--exclude"
                    | "--include"
                    | "--storage-class"
                    | "--content-type"
            ),
        ),
        "gcloud" => (
            matches!(
                name,
                "--configuration"
                    | "--account"
                    | "--project"
                    | "--billing-project"
                    | "--impersonate-service-account"
                    | "--api-endpoint-overrides"
            ),
            matches!(
                name,
                "--configuration"
                    | "--account"
                    | "--project"
                    | "--billing-project"
                    | "--impersonate-service-account"
                    | "--api-endpoint-overrides"
                    | "--exclude"
                    | "--include"
            ),
        ),
        "gsutil" => (
            matches!(name, "-o" | "-i"),
            matches!(name, "-o" | "-i" | "-h" | "-j"),
        ),
        "rclone" => (
            matches!(
                name,
                "--config"
                    | "--s3-endpoint"
                    | "--s3-provider"
                    | "--azureblob-endpoint"
                    | "--http-url"
            ),
            matches!(
                name,
                "--config"
                    | "--s3-endpoint"
                    | "--s3-provider"
                    | "--azureblob-endpoint"
                    | "--http-url"
                    | "--exclude"
                    | "--include"
                    | "--filter"
                    | "--transfers"
                    | "--checkers"
            ),
        ),
        _ => (true, false),
    }
}

#[derive(Debug)]
enum ObjectOperand {
    Local,
    Remote(DestinationId),
}

fn classify_operands(operands: &[&str]) -> DestinationObservation {
    if operands.len() < 2 {
        return DestinationObservation::unresolved(false);
    }
    let classified: Vec<ObjectOperand> =
        operands.iter().map(|value| object_operand(value)).collect();
    let remote_indices: Vec<usize> = classified
        .iter()
        .enumerate()
        .filter_map(|(index, operand)| matches!(operand, ObjectOperand::Remote(_)).then_some(index))
        .collect();
    if remote_indices.is_empty() {
        return DestinationObservation::Absent;
    }
    if remote_indices.len() != 1 {
        return DestinationObservation::unresolved(true);
    }
    let remote_index = remote_indices[0];
    let data_outbound = remote_index == classified.len() - 1;
    let ObjectOperand::Remote(destination) = &classified[remote_index] else {
        unreachable!("remote index came from a Remote filter");
    };
    DestinationObservation::Resolved {
        destination: destination.clone(),
        data_outbound,
    }
}

fn object_operand(value: &str) -> ObjectOperand {
    if let Some(destination) = cloud_uri(value) {
        return ObjectOperand::Remote(destination);
    }
    if let Some((remote, prefix)) = value.split_once(':')
        && !remote.is_empty()
        && !remote.contains('/')
        && !remote.contains('@')
        && !remote.eq_ignore_ascii_case("http")
        && !remote.eq_ignore_ascii_case("https")
        && !(remote.len() == 1 && remote.as_bytes()[0].is_ascii_alphabetic())
    {
        return ObjectOperand::Remote(DestinationId::canonical(family_uri(
            "object+rclone",
            remote,
            prefix,
        )));
    }
    ObjectOperand::Local
}

fn cloud_uri(value: &str) -> Option<DestinationId> {
    let parsed = url::Url::parse(value).ok()?;
    let scheme = match parsed.scheme() {
        "s3" => "object+s3",
        "gs" => "object+gs",
        _ => return None,
    };
    let bucket = parsed.host_str()?.to_ascii_lowercase();
    if bucket.is_empty() || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    Some(DestinationId::canonical(family_uri(
        scheme,
        &bucket,
        parsed.path().trim_start_matches('/'),
    )))
}

fn family_uri(scheme: &str, authority: &str, prefix: &str) -> String {
    if prefix.is_empty() {
        format!("{scheme}://{authority}")
    } else {
        format!("{scheme}://{authority}/{}", prefix.trim_start_matches('/'))
    }
}

#[cfg(test)]
mod tests {
    use crate::parse::analyze_shell_command;

    fn destination(command: &str) -> serde_json::Value {
        analyze_shell_command(command).destination.to_cedar_json()
    }

    #[test]
    fn cloud_clients_emit_canonical_destinations_and_direction() {
        let cases = [
            (
                "aws s3 cp ./report s3://Reports/quarter/q1.csv",
                "object+s3://reports/quarter/q1.csv",
                true,
            ),
            (
                "gsutil cp gs://source-bucket/in ./local",
                "object+gs://source-bucket/in",
                false,
            ),
            (
                "gcloud storage cp ./a gs://bucket/p",
                "object+gs://bucket/p",
                true,
            ),
            (
                "rclone copy ./a Backup:nightly/a",
                "object+rclone://Backup/nightly/a",
                true,
            ),
        ];
        for (command, uri, outbound) in cases {
            let value = destination(command);
            assert_eq!(value["ok"], true, "{command}");
            assert_eq!(value["uri"], uri, "{command}");
            assert_eq!(value["data_outbound"], outbound, "{command}");
        }
    }

    #[test]
    fn overrides_dynamic_and_remote_to_remote_fail_closed() {
        for command in [
            "aws --profile prod s3 cp ./a s3://bucket/a",
            "aws s3 cp ./a s3://bucket/$KEY",
            "gsutil cp gs://a/x gs://b/y",
            "rclone --config custom.conf copy ./a backup:x",
        ] {
            let value = destination(command);
            assert_eq!(value["ok"], false, "{command}");
            assert_eq!(value["client_seen"], true, "{command}");
            assert_eq!(value["uri"], "", "{command}");
        }
    }

    #[test]
    fn s3api_bucket_key_operations_are_projected_conservatively() {
        let cases = [
            (
                "aws s3api put-object --bucket Reports --key q1/out.csv --body ./out",
                "object+s3://reports/q1/out.csv",
                true,
            ),
            (
                "aws s3api get-object --bucket Reports --key q1/in.csv ./in",
                "object+s3://reports/q1/in.csv",
                false,
            ),
            (
                "aws s3api delete-object --bucket Reports --key old.csv",
                "object+s3://reports/old.csv",
                false,
            ),
        ];
        for (command, uri, outbound) in cases {
            let value = destination(command);
            assert_eq!(value["ok"], true, "{command}");
            assert_eq!(value["uri"], uri, "{command}");
            assert_eq!(value["data_outbound"], outbound, "{command}");
        }
    }

    #[test]
    fn s3api_dynamic_or_missing_destination_is_seen_unresolved() {
        for command in [
            "aws s3api put-object --bucket $BUCKET --key out --body ./out",
            "aws s3api head-object --bucket reports",
            "aws s3api copy-object --bucket reports --key copy.csv --copy-source source/original.csv",
            "aws --endpoint-url https://proxy.test s3api get-object --bucket reports --key in ./in",
        ] {
            let value = destination(command);
            assert_eq!(value["ok"], false, "{command}");
            assert_eq!(value["client_seen"], true, "{command}");
            assert_eq!(value["uri"], "", "{command}");
        }
    }

    #[test]
    fn non_transfer_subcommands_and_local_rclone_are_absent() {
        for command in [
            "aws sts get-caller-identity",
            "aws s3 ls",
            "rclone copy ./a ./b",
        ] {
            let value = destination(command);
            assert_eq!(value["client_seen"], false, "{command}");
        }
    }
}
