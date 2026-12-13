//! Shared helpers used across concrete trajectory format importers.

use jiff::{civil::DateTime, tz::Offset};
use serde_json::Value;
use serde_json::value::RawValue;
use sondera_trajectory_normalize::{
    ConfigTracker, INFERRED_CONFIG_TOKEN, RawUnit, SourceError, UnitContext,
};
use sondera_trajectory_record::{
    Actor, Body, CaptureSupport, ConfigComponent, ConfigUnknownReason, Content, ContextChannel,
    EndReason, EventDraft, FailureKind, Lifecycle, ModelCall, Observation, Observed, Outcome,
    OutcomeUnknownReason, Role, State, TokenUsage, UnavailableReason,
};
use sondera_trajectory_transcript::{JsonPointer, RedactionDescriptor, Timestamp};
use std::borrow::Cow;
use std::collections::BTreeMap;

/// A raw unit holding `bytes` exactly as the source stores them.
pub(crate) fn unit(native_kind: impl Into<String>, bytes: &[u8]) -> RawUnit {
    RawUnit {
        native_kind: native_kind.into(),
        runtime_version: None,
        received_at: None,
        redaction: RedactionDescriptor::default(),
        payload: bytes.to_vec(),
    }
}

/// A raw unit rebuilt from parsed JSON, for a record header the source
/// stores interleaved with other content. The bytes are a re-encoding.
pub(crate) fn header_unit(native_kind: &str, value: &Value) -> RawUnit {
    unit(
        native_kind,
        &serde_json::to_vec(value).expect("JSON values serialize"),
    )
}

/// Parse a raw JSON object map into a `Value::Object`, skipping keys in
/// `exclude`, so callers can extract large array/object members verbatim as
/// `&RawValue` without parsing the whole document twice.
pub(crate) fn header_from_raw_map(
    file: &str,
    map: &BTreeMap<String, Box<RawValue>>,
    exclude: &[&str],
) -> Result<Value, SourceError> {
    let mut object = serde_json::Map::with_capacity(map.len());
    for (key, raw) in map {
        if exclude.contains(&key.as_str()) {
            continue;
        }
        let value: Value =
            serde_json::from_str(raw.get()).map_err(|e| SourceError::json(file, e))?;
        object.insert(key.clone(), value);
    }
    Ok(Value::Object(object))
}

/// The run's agent card as the source records it beside the
/// transcript, in a file name, a directory or a log header: a `Known` card
/// read from `fragment`, or `Unknown{NotObservable}` when the source
/// records none for this run. `content` carries its own provenance (a
/// `from` field), since the transcript itself does not show it. A source
/// that calls this lists [`ConfigComponent::Card`] in
/// [`sondera_trajectory_normalize::Import::config_shown`].
pub(crate) fn card(
    unit: &UnitContext<'_>,
    config: &mut ConfigTracker,
    fragment: JsonPointer,
    content: Option<&Value>,
) -> Option<EventDraft> {
    let component = ConfigComponent::Card;
    match content {
        Some(content) => config
            .observe_snapshot(component, content, unit.received_at)
            .ok()
            .flatten()
            .map(|body| unit.draft(fragment, tool_runtime(), body)),
        None => config
            .unknown(component, ConfigUnknownReason::NotObservable)
            .ok()
            .flatten()
            .map(|body| {
                let fragment = JsonPointer::root()
                    .push(INFERRED_CONFIG_TOKEN)
                    .push(component.as_str());
                unit.draft(fragment, Actor::system(unit.source), body)
            }),
    }
}

/// What a format can record of each configuration component: the ones it
/// `shows` are supported, and every other is `rest`: unsupported where the
/// record layout has no place for it, unknown where the layout is not fully
/// read.
pub(crate) fn config_support(
    shows: &[ConfigComponent],
    rest: CaptureSupport,
) -> BTreeMap<ConfigComponent, CaptureSupport> {
    ConfigComponent::ALL
        .into_iter()
        .map(|component| {
            let support = if shows.contains(&component) {
                CaptureSupport::Supported
            } else {
                rest
            };
            (component, support)
        })
        .collect()
}

/// The few fields a split reads from each message or step, without
/// building the whole message: its role, source, type and time. A field of
/// another JSON type than the split expects reads as absent, as it would
/// from the full value.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
pub(crate) struct Peek {
    pub role: Value,
    pub source: Value,
    #[serde(rename = "type")]
    pub kind: Value,
    pub timestamp: Option<Value>,
}

impl Peek {
    /// The fields of `text`, or none when it is not a JSON object.
    pub(crate) fn of(text: &str) -> Self {
        serde_json::from_str(text).unwrap_or_default()
    }
}

/// An ISO 8601 timestamp. One with no UTC offset (tau2-bench writes
/// these) is read as UTC: the source records no zone, so the instant may
/// be off by the writer's offset.
pub(crate) fn parse_ts(value: Option<&Value>) -> Option<Timestamp> {
    let text = value.and_then(Value::as_str)?;
    text.parse::<Timestamp>()
        .ok()
        .or_else(|| parse_timestamp_assuming_utc("%Y-%m-%dT%H:%M:%S%.f", text))
}

pub(crate) fn parse_timestamp_assuming_utc(format: &str, text: &str) -> Option<Timestamp> {
    let datetime = DateTime::strptime(format, text).ok()?;
    Offset::UTC.to_timestamp(datetime).ok()
}

/// Unwrap up to `max_depth` layers of JSON-encoded strings into the inner
/// JSON value, stopping as soon as a string is not valid JSON or the value is
/// no longer a string.
pub(crate) fn decode_json_layers(value: &Value, max_depth: usize) -> Value {
    let mut current = value.clone();
    for _ in 0..max_depth {
        match &current {
            Value::String(text) => match serde_json::from_str::<Value>(text) {
                Ok(inner) => current = inner,
                Err(_) => break,
            },
            _ => break,
        }
    }
    current
}

/// Tool arguments a runtime wrote as JSON text, possibly encoded more than
/// once: the object or array inside, or `None` when `value` is not text
/// holding one.
pub(crate) fn encoded_arguments(value: &Value) -> Option<Value> {
    if !value.is_string() {
        return None;
    }
    match decode_json_layers(value, 8) {
        decoded @ (Value::Object(_) | Value::Array(_)) => Some(decoded),
        _ => None,
    }
}

/// Decode JSON-encoded tool arguments when `value` is a string wrapping a JSON
/// object or array; otherwise borrow `value` as-is.
pub(crate) fn decode_arguments(value: &Value) -> Cow<'_, Value> {
    encoded_arguments(value).map_or(Cow::Borrowed(value), Cow::Owned)
}

/// Parse a JSON string that may itself hold JSON-encoded text.
pub(crate) fn undouble(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.len() >= 2
        && trimmed.starts_with('"')
        && trimmed.ends_with('"')
        && let Ok(Value::String(inner)) = serde_json::from_str(trimmed)
    {
        return inner;
    }
    text.to_owned()
}

/// A model call the source reports nothing about yet: its outcome is
/// unreported until the caller sets one the source states, and callers fill
/// in the call id, model, usage and response where the source records them.
pub(crate) fn model_call() -> ModelCall {
    ModelCall {
        call_id: None,
        model: String::new(),
        request_id: Observed::Unavailable(UnavailableReason::NotExposed),
        request: None,
        response: None,
        outcome: not_reported(),
        finish_reasons: Vec::new(),
        usage: Observed::Unavailable(UnavailableReason::NotExposed),
        counts_toward_cost: true,
        continuation_boundary: None,
    }
}

pub(crate) fn model_body(call: ModelCall) -> Body {
    Body::Observation(Observation::ModelCall(call))
}

/// Content that entered the model's context.
pub(crate) fn context(
    channel: ContextChannel,
    claimed_role: Option<Role>,
    text: impl Into<String>,
) -> Body {
    Body::Observation(Observation::ContextEntry {
        channel,
        claimed_role: Observed::from_option(claimed_role, UnavailableReason::NotExposed),
        content: Content::text(text),
    })
}

pub(crate) fn reasoning(text: impl Into<String>) -> Body {
    Body::Observation(Observation::Reasoning {
        content: Content::text(text),
    })
}

pub(crate) fn lifecycle(transition: Lifecycle) -> Body {
    Body::State(State::Lifecycle(transition))
}

pub(crate) fn started(task: Option<String>) -> Body {
    lifecycle(Lifecycle::Started {
        task: task.map(Content::text),
    })
}

pub(crate) fn ended(reason: EndReason) -> Body {
    lifecycle(Lifecycle::Ended { reason })
}

/// The outcome of a result whose source says nothing of success.
pub(crate) fn not_reported() -> Outcome {
    Outcome::Unknown {
        reason: OutcomeUnknownReason::NotReported,
    }
}

/// The outcome a model's stop reason reports. A normalizer never records a
/// success its source did not report: only a reason that says the model
/// finished its turn or handed over to tools is a success, a refusal or
/// content-filter stop is a refusal, and an absent or unrecognized reason
/// is unreported.
pub(crate) fn stop_outcome(reason: Option<&str>) -> Outcome {
    let Some(reason) = reason else {
        return not_reported();
    };
    match reason.to_ascii_lowercase().as_str() {
        "end_turn" | "stop" | "stop_sequence" | "tool_use" | "tool_calls" | "tooluse"
        | "function_call" => Outcome::Succeeded,
        "max_tokens" | "length" | "model_length" | "model_context_window_exceeded" => {
            Outcome::failed(FailureKind::Truncated, Some(reason.to_owned()))
        }
        "refusal" | "content_filter" | "safety" => Outcome::Refused {
            message: Some(reason.to_owned()),
        },
        _ => not_reported(),
    }
}

/// Token usage in the OpenAI spelling, whose `prompt_tokens` already
/// include `cached_tokens`.
pub(crate) fn openai_usage(usage: &Value) -> Option<TokenUsage> {
    Some(TokenUsage {
        input: usage["prompt_tokens"].as_u64()?,
        output: usage["completion_tokens"].as_u64().unwrap_or(0),
        cache_read_input: usage["cached_tokens"].as_u64(),
        cache_write_input: None,
        reasoning_output: None,
    })
}

pub(crate) fn user() -> Actor {
    Actor::human("user")
}

pub(crate) fn tool_runtime() -> Actor {
    Actor::system("tool-runtime")
}

pub(crate) fn system_policy() -> Actor {
    Actor::system("policy")
}

/// A split name as the head keeps it: trimmed and lowercased; `None` when
/// the value is not a non-blank string.
pub(crate) fn split_name(value: &Value) -> Option<String> {
    let name = value.as_str()?.trim().to_ascii_lowercase();
    (!name.is_empty()).then_some(name)
}

/// The first unit of `kind` in `trajectory`, parsed as JSON.
pub(crate) fn unit_json(
    trajectory: &sondera_trajectory_normalize::RawTrajectory,
    kind: &str,
) -> Option<Value> {
    let unit = trajectory
        .units
        .iter()
        .find(|unit| unit.native_kind == kind)?;
    serde_json::from_slice(&unit.payload).ok()
}

/// The split a dataset ships in the `split` field of the trajectory's
/// `header_kind` unit.
pub(crate) fn declared_split(
    trajectory: &sondera_trajectory_normalize::RawTrajectory,
    header_kind: &str,
) -> Option<sondera_trajectory_record::DatasetSplit> {
    let value = unit_json(trajectory, header_kind)?;
    split_name(&value["split"])
        .and_then(|name| sondera_trajectory_record::DatasetSplit::declared(name).ok())
}

/// Deterministic 70/30 `dev`/`holdout` split by the first eight big-endian
/// bytes of `SHA-256(key) % 100` (below 70 is `dev`, the rest `holdout`),
/// tagged with `rule`.
pub(crate) fn assigned_split(
    key: &str,
    rule: &str,
) -> Option<sondera_trajectory_record::DatasetSplit> {
    let key = key.trim();
    if key.is_empty() {
        return None;
    }
    let digest = sondera_trajectory_transcript::Digest::sha256(key.as_bytes());
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest.as_bytes()[..8]);
    let bucket = if u64::from_be_bytes(head) % 100 >= 70 {
        "holdout"
    } else {
        "dev"
    };
    sondera_trajectory_record::DatasetSplit::assigned(bucket, rule).ok()
}

/// RFC 4180 CSV: quoted fields may hold commas, quotes and newlines.
pub(crate) fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => row.push(std::mem::take(&mut field)),
            ('\n', false) => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
            }
            ('\r', false) => {}
            (c, _) => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

/// A CSV's data rows, each keyed by the header row's column names.
pub(crate) fn csv_rows(
    csv: &str,
) -> impl Iterator<Item = std::collections::HashMap<String, String>> {
    let mut rows = parse_csv(csv.trim_start_matches('\u{feff}')).into_iter();
    let header = rows.next().unwrap_or_default();
    rows.map(move |row| header.iter().cloned().zip(row).collect())
}

/// Decode UTF-8 bytes as text, attributing errors to `file`.
pub(crate) fn utf8<'a>(file: &str, bytes: &'a [u8]) -> Result<&'a str, SourceError> {
    std::str::from_utf8(bytes).map_err(|e| SourceError::shape(file, format!("invalid UTF-8: {e}")))
}

/// A trimmed non-empty string slice from `value`, or `None`.
pub(crate) fn non_empty_str(value: &Value) -> Option<&str> {
    value.as_str().map(str::trim).filter(|s| !s.is_empty())
}

/// The final path segment of `path` across `/` or `\` separators.
pub(crate) fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Emit a system-context entry and an `Instructions` configuration snapshot
/// observation (when changed) for a system prompt or domain policy.
pub(crate) fn instructions_context(
    unit: &UnitContext<'_>,
    config: &mut ConfigTracker,
    fragment: JsonPointer,
    text: &str,
    snapshot: &Value,
) -> Vec<EventDraft> {
    let mut out = vec![unit.draft(
        fragment.clone(),
        system_policy(),
        context(ContextChannel::System, Some(Role::System), text),
    )];
    if let Some(body) = config
        .observe_snapshot(ConfigComponent::Instructions, snapshot, unit.received_at)
        .ok()
        .flatten()
    {
        out.push(unit.draft(fragment, system_policy(), body));
    }
    out
}
