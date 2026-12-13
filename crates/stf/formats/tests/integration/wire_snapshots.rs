//! Golden wire-format snapshots for every registered importer's smallest
//! accepted fixture. Membership is derived from `registry()`, never listed.

use super::common::{ctx, files, fixtures};
use insta::internals::Content as InstaContent;
use insta::{Settings, assert_json_snapshot, dynamic_redaction};
use serde::Serialize;
use serde_json::Value;
use sondera_trajectory_formats::registry;
use sondera_trajectory_normalize::record;
use sondera_trajectory_record::{
    DERIVED_SCHEMA_MAJOR, DerivedResult, DerivedSeq, Event, SCHEMA_MAJOR, TrajectoryHead,
};
use sondera_trajectory_transcript::{
    DerivedId, Digest, EventId, RawEvent, RawEventId, Timestamp, TrajectoryId,
};

#[derive(Serialize)]
struct WireSnapshot<'a> {
    fixture: String,
    trajectories: Vec<TrajectorySnapshot<'a>>,
}

#[derive(Serialize)]
struct TrajectorySnapshot<'a> {
    head: &'a TrajectoryHead,
    raw: &'a [RawEvent],
    events: &'a [Event],
    derived: Vec<DerivedResult>,
}

/// Re-emit a `serde_json::Value` as plain JSON primitives so `insta` records
/// standard JSON numbers (rather than `serde_json`'s `arbitrary_precision`
/// wrapper) while keeping string-keyed maps from `serde_json::to_value`.
struct CleanJson<'a>(&'a Value);

impl Serialize for CleanJson<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::Null => serializer.serialize_unit(),
            Value::Bool(b) => serializer.serialize_bool(*b),
            Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    serializer.serialize_u64(u)
                } else if let Some(i) = n.as_i64() {
                    serializer.serialize_i64(i)
                } else if let Some(f) = n.as_f64() {
                    serializer.serialize_f64(f)
                } else {
                    n.serialize(serializer)
                }
            }
            Value::String(text) => serializer.serialize_str(text),
            Value::Array(items) => {
                use serde::ser::SerializeSeq as _;
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&Self(item))?;
                }
                seq.end()
            }
            Value::Object(map) => {
                use serde::ser::SerializeMap as _;
                let mut out = serializer.serialize_map(Some(map.len()))?;
                for (key, value) in map {
                    out.serialize_entry(key, &Self(value))?;
                }
                out.end()
            }
        }
    }
}

fn redact_if_present(label: &'static str) -> insta::internals::Redaction {
    dynamic_redaction(move |value: InstaContent, _| {
        if value.is_nil() {
            value
        } else {
            InstaContent::from(label)
        }
    })
}

fn redact_if_timestamp() -> insta::internals::Redaction {
    dynamic_redaction(|value: InstaContent, _| {
        if value
            .as_str()
            .is_some_and(|s| s.parse::<Timestamp>().is_ok())
        {
            InstaContent::from("[timestamp]")
        } else {
            value
        }
    })
}

fn redact_if_typed_id() -> insta::internals::Redaction {
    dynamic_redaction(|value: InstaContent, _| match value.as_str() {
        Some(s) if s.parse::<RawEventId>().is_ok() => InstaContent::from("[raw_event_id]"),
        Some(s) if s.parse::<EventId>().is_ok() => InstaContent::from("[event_id]"),
        Some(s) if s.parse::<DerivedId>().is_ok() => InstaContent::from("[derived_id]"),
        _ => value,
    })
}

fn redact_if_event_id() -> insta::internals::Redaction {
    dynamic_redaction(|value: InstaContent, _| {
        if value.as_str().is_some_and(|s| s.parse::<EventId>().is_ok()) {
            InstaContent::from("[event_id]")
        } else {
            value
        }
    })
}

fn redact_if_raw_id() -> insta::internals::Redaction {
    dynamic_redaction(|value: InstaContent, _| {
        if value
            .as_str()
            .is_some_and(|s| s.parse::<RawEventId>().is_ok())
        {
            InstaContent::from("[raw_event_id]")
        } else {
            value
        }
    })
}

fn redact_if_trajectory_id() -> insta::internals::Redaction {
    dynamic_redaction(|value: InstaContent, _| {
        if value
            .as_str()
            .is_some_and(|s| s.parse::<TrajectoryId>().is_ok())
        {
            InstaContent::from("[trajectory_id]")
        } else {
            value
        }
    })
}

fn redact_if_digest() -> insta::internals::Redaction {
    dynamic_redaction(|value: InstaContent, _| {
        if value.as_str().is_some_and(|s| s.parse::<Digest>().is_ok()) {
            InstaContent::from("[digest]")
        } else {
            value
        }
    })
}

fn wire_snapshot_settings() -> Settings {
    let mut settings = Settings::clone_current();
    settings.set_prepend_module_to_snapshot(false);

    // Trajectory head ids and timestamps.
    settings.add_redaction(".trajectories[].head.trajectory", "[trajectory_id]");
    settings.add_redaction(".trajectories[].head.root_trajectory", "[trajectory_id]");
    settings.add_redaction(
        ".trajectories[].head.parent_trajectory",
        redact_if_present("[trajectory_id]"),
    );
    settings.add_redaction(
        ".trajectories[].head.fork_event",
        redact_if_present("[event_id]"),
    );
    settings.add_redaction(
        ".trajectories[].head.started_at.value",
        redact_if_timestamp(),
    );

    // Raw transcript events.
    settings.add_redaction(".trajectories[].raw[].event_id", "[raw_event_id]");
    settings.add_redaction(".trajectories[].raw[].trajectory", "[trajectory_id]");
    settings.add_redaction(".trajectories[].raw[].stream", "[stream_id]");
    settings.add_redaction(".trajectories[].raw[].content_digest", "[digest]");
    settings.add_redaction(".trajectories[].raw[].ingested_at", "[timestamp]");
    settings.add_redaction(
        ".trajectories[].raw[].received_at",
        redact_if_present("[timestamp]"),
    );
    settings.add_redaction(
        ".trajectories[].raw[].capture.hook_config_digest",
        redact_if_present("[digest]"),
    );
    settings.add_redaction(
        ".trajectories[].raw[].capture.pre_truncation.digest",
        "[digest]",
    );
    settings.add_redaction(".trajectories[].raw[].payload", "[payload]");

    // Normalized trajectory events.
    settings.add_redaction(".trajectories[].events[].event_id", "[event_id]");
    settings.add_redaction(".trajectories[].events[].trajectory", "[trajectory_id]");
    settings.add_redaction(".trajectories[].events[].observed_at", "[timestamp]");
    settings.add_redaction(
        ".trajectories[].events[].occurred_at.value",
        redact_if_timestamp(),
    );
    settings.add_redaction(".trajectories[].events[].origin.raw[]", "[raw_event_id]");
    settings.add_redaction(".trajectories[].events[].content_digest", "[digest]");
    settings.add_redaction(
        ".trajectories[].events[].links[].targets.data.trajectory",
        "[trajectory_id]",
    );
    settings.add_redaction(
        ".trajectories[].events[].links[].targets.data.event",
        "[event_id]",
    );
    settings.add_redaction(
        ".trajectories[].events[].links[].targets.data[].trajectory",
        "[trajectory_id]",
    );
    settings.add_redaction(
        ".trajectories[].events[].links[].targets.data[].event",
        "[event_id]",
    );
    settings.add_redaction(
        ".trajectories[].events[].body.**.request_digest",
        redact_if_present("[digest]"),
    );
    settings.add_redaction(
        ".trajectories[].events[].body.**.occurrence.id",
        "[occurrence_id]",
    );
    settings.add_redaction(
        ".trajectories[].events[].body.**.fingerprint",
        redact_if_digest(),
    );
    settings.add_redaction(".trajectories[].events[].body.**.raw", redact_if_raw_id());
    settings.add_redaction(
        ".trajectories[].events[].body.**.digest",
        redact_if_digest(),
    );
    settings.add_redaction(
        ".trajectories[].events[].body.**.child.value",
        redact_if_trajectory_id(),
    );
    settings.add_redaction(
        ".trajectories[].events[].body.**.changed_at.value",
        redact_if_timestamp(),
    );

    // Derived results.
    settings.add_redaction(".trajectories[].derived[].event_id", "[derived_id]");
    settings.add_redaction(".trajectories[].derived[].trajectory", "[trajectory_id]");
    settings.add_redaction(".trajectories[].derived[].recorded_at", "[timestamp]");
    settings.add_redaction(".trajectories[].derived[].content_digest", "[digest]");
    settings.add_redaction(
        ".trajectories[].derived[].inputs[].trajectory",
        redact_if_trajectory_id(),
    );
    settings.add_redaction(
        ".trajectories[].derived[].inputs[].id",
        redact_if_typed_id(),
    );
    settings.add_redaction(
        ".trajectories[].derived[].inputs[].digest",
        redact_if_digest(),
    );
    settings.add_redaction(
        ".trajectories[].derived[].inputs[].raw_digest",
        redact_if_digest(),
    );
    settings.add_redaction(
        ".trajectories[].derived[].body.**.last_event_at.value",
        redact_if_timestamp(),
    );
    settings.add_redaction(
        ".trajectories[].derived[].body.**.action",
        redact_if_event_id(),
    );
    settings.add_redaction(".trajectories[].derived[].body.**.raw", redact_if_raw_id());
    settings.add_redaction(
        ".trajectories[].derived[].body.**.event",
        redact_if_event_id(),
    );
    settings.add_redaction(
        ".trajectories[].derived[].body.**.trajectory",
        redact_if_trajectory_id(),
    );
    settings.add_redaction(".trajectories[].derived[].body.**.id", redact_if_typed_id());

    settings
}

#[test]
fn wire_snapshots_pin_normalized_output_for_every_registered_source() {
    let settings = wire_snapshot_settings();
    for source in registry() {
        let dir = fixtures(source.name());
        let (fixture, path) = files(&dir)
            .into_iter()
            .filter(|(name, _)| source.accepts(name))
            .min_by(|(name_a, path_a), (name_b, path_b)| {
                let len_a = std::fs::metadata(path_a).unwrap().len();
                let len_b = std::fs::metadata(path_b).unwrap().len();
                (len_a, name_a).cmp(&(len_b, name_b))
            })
            .unwrap_or_else(|| {
                panic!(
                    "{}: no accepted fixture in {}",
                    source.name(),
                    dir.display()
                )
            });

        let bytes = std::fs::read(&path).unwrap();
        let raw_trajectories = source
            .split(&fixture, &bytes)
            .unwrap_or_else(|e| panic!("{}: {fixture}: {e}", source.name()));
        assert!(
            !raw_trajectories.is_empty(),
            "{}: {fixture} yielded no trajectories",
            source.name()
        );

        let recorded: Vec<_> = raw_trajectories
            .iter()
            .map(|raw| record(source.as_ref(), raw, &ctx()))
            .collect();

        let mut trajectories: Vec<TrajectorySnapshot<'_>> = recorded
            .iter()
            .map(|rec| {
                assert!(
                    rec.events.iter().all(|e| e.schema_major() == SCHEMA_MAJOR),
                    "{}: expected normalized events at schema major {SCHEMA_MAJOR}",
                    source.name()
                );
                let derived: Vec<DerivedResult> = rec
                    .derived
                    .iter()
                    .enumerate()
                    .map(|(i, draft)| {
                        let committed = draft
                            .clone()
                            .commit(DerivedSeq::new(i as u64))
                            .expect("recorded derived draft commits");
                        assert_eq!(
                            committed.schema_major(),
                            DERIVED_SCHEMA_MAJOR,
                            "{}: expected derived results at schema major {DERIVED_SCHEMA_MAJOR}",
                            source.name()
                        );
                        committed
                    })
                    .collect();
                TrajectorySnapshot {
                    head: &rec.head,
                    raw: &rec.raw,
                    events: &rec.events,
                    derived,
                }
            })
            .collect();
        trajectories.truncate(1);

        let snapshot = WireSnapshot {
            fixture,
            trajectories,
        };
        let value = serde_json::to_value(&snapshot).expect("wire snapshot serializes to JSON");
        settings.bind(|| {
            assert_json_snapshot!(format!("wire_format__{}", source.name()), CleanJson(&value));
        });
    }
}
