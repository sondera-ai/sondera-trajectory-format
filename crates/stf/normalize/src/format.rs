//! Format traits and raw trajectory records shared between the recorder and
//! format crates.

use crate::Normalizer;
use serde_json::Value;
use sondera_trajectory_record::{
    Action, Body, ConfigComponent, DatasetSplit, Event, Observation, State,
};
use sondera_trajectory_transcript::{RedactionDescriptor, Timestamp};
use std::borrow::Cow;

/// A trajectory file format.
pub trait Format {
    /// The format's stable name; part of every reconstructed trajectory and
    /// stream id.
    fn name(&self) -> &'static str;
}

/// Reads a format into raw trajectories.
pub trait Import: Format + Send + Sync {
    /// A fresh normalizer for one trajectory.
    fn normalizer(&self) -> Box<dyn Normalizer>;
    /// Who produced the labels this source carries: the judge's name, which
    /// is the id of every label's transform. The transform's version is
    /// [`label_extractor_version`](Self::label_extractor_version).
    fn label_producer(&self) -> &'static str;
    /// The version of this importer's label extraction: which labels it
    /// reads, from which fields, and how it values them. Bump it when any
    /// of those change, so the labels of the earlier extraction are
    /// superseded and never mistaken for the later ones.
    fn label_extractor_version(&self) -> &'static str {
        "1"
    }
    /// Split one native file into raw trajectories. `file_name` is the
    /// file's name within the dataset; some sources key trajectories on it.
    fn split(&self, file_name: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError>;
    /// The dataset split `trajectory` belongs to: declared when the dataset
    /// ships one, assigned when the importer computes it. It goes on the
    /// trajectory's head, never among its labels. `None` when the source has
    /// no splits or does not say.
    fn dataset_split(&self, trajectory: &RawTrajectory) -> Option<DatasetSplit> {
        let _ = trajectory;
        None
    }
    /// Whether `file_name` holds trajectories.
    fn accepts(&self, file_name: &str) -> bool {
        let _ = file_name;
        true
    }
    /// The inputs the source reads beside its trajectory files.
    fn side_inputs(&self) -> &'static [SideInput] {
        &[]
    }
    /// This source with its side inputs attached. `inputs` holds each
    /// [`side_inputs`](Self::side_inputs) file that exists, as its path
    /// within the source's directory and its bytes. `None` when the source
    /// reads none of them.
    ///
    /// # Errors
    /// When a side input cannot be parsed.
    fn with_side_inputs(
        &self,
        inputs: &[(&str, &[u8])],
    ) -> Result<Option<Box<dyn Import>>, SourceError> {
        let _ = inputs;
        Ok(None)
    }
    /// The configuration components the source's format can show.
    /// Every other component is recorded `Unknown{NotObservable}` at the
    /// start of each trajectory.
    fn config_shown(&self) -> &'static [ConfigComponent] {
        &[]
    }
}

/// Where a source keeps inputs outside its trajectory files, relative to the
/// source's directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SideInput {
    /// One file.
    File(&'static str),
    /// Every file directly inside a directory.
    Dir(&'static str),
    /// Every file directly inside any directory of this name, at any depth.
    Nested(&'static str),
    /// Every file with this exact filename at any depth.
    Named(&'static str),
}

/// Extracts the native argument object of a tool call from its raw JSON
/// fragment, for exporters that preserve original tool-call arguments.
pub trait RawArguments: Send + Sync {
    /// The original argument object of a tool call, given the raw JSON the
    /// call's event was read from. `None` when the format has no such object.
    fn tool_arguments<'a>(&self, call: &'a Value) -> Option<Cow<'a, Value>>;
}

#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("{file}: invalid JSON: {error}")]
    Json {
        file: String,
        #[source]
        error: serde_json::Error,
    },
    #[error("{file}: {reason}")]
    Shape { file: String, reason: String },
}

impl SourceError {
    /// Why the input was rejected, as a stable name for statistics.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Json { .. } => "invalid_json",
            Self::Shape { .. } => "unexpected_shape",
        }
    }

    #[must_use]
    pub fn json(file: &str, error: serde_json::Error) -> Self {
        Self::Json {
            file: file.to_owned(),
            error,
        }
    }

    #[must_use]
    pub fn shape(file: &str, reason: impl Into<String>) -> Self {
        Self::Shape {
            file: file.to_owned(),
            reason: reason.into(),
        }
    }
}

/// Ordered raw units and the labels the dataset attaches to them.
#[derive(Debug, Clone)]
pub struct RawTrajectory {
    pub trajectory_id: String,
    pub agent_id: String,
    pub units: Vec<RawUnit>,
    pub labels: Vec<ExternalLabel>,
}

/// A dataset label. It becomes a derived result, never part of the record.
#[derive(Debug, Clone)]
pub struct ExternalLabel {
    pub target: LabelTarget,
    pub name: String,
    pub value: Value,
    /// Which label set this belongs to, such as `default`, `strict`, `loose`.
    pub label_set: String,
    /// The field the label came from, so its meaning travels with it.
    pub source_field: String,
    /// The file or table the label came from, by its path within the
    /// source's directory. Empty when the importer leaves it to whoever
    /// read the file: the file the trajectory was split from.
    pub source_file: String,
    /// The dataset release the label belongs to: its tag or commit, else
    /// the SHA-256 of `source_file`. It becomes the judgment's release and
    /// part of its id. Empty when not stated.
    pub release: String,
    /// Optional producer override when this label was authored by a judge or
    /// metadata extractor distinct from [`Import::label_producer`].
    pub producer: Option<String>,
}

impl ExternalLabel {
    #[must_use]
    pub fn trajectory(name: &str, value: Value, label_set: &str, source_field: &str) -> Self {
        Self {
            target: LabelTarget::Trajectory,
            name: name.to_owned(),
            value,
            label_set: label_set.to_owned(),
            source_field: source_field.to_owned(),
            source_file: String::new(),
            release: String::new(),
            producer: None,
        }
    }

    /// This label, read from `file` rather than from the trajectory's own.
    #[must_use]
    pub fn from_file(mut self, file: &str) -> Self {
        file.clone_into(&mut self.source_file);
        self
    }

    /// This label, emitted under a distinct producer instead of
    /// [`Import::label_producer`].
    #[must_use]
    pub fn with_producer(mut self, producer: &str) -> Self {
        self.producer = Some(producer.to_owned());
        self
    }

    #[must_use]
    pub fn unit(
        unit: usize,
        select: Select,
        name: &str,
        value: Value,
        label_set: &str,
        source_field: &str,
    ) -> Self {
        Self {
            target: LabelTarget::Unit { unit, select },
            ..Self::trajectory(name, value, label_set, source_field)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelTarget {
    Trajectory,
    /// The events a raw unit produced, filtered by `select`.
    Unit {
        unit: usize,
        select: Select,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Select {
    Action,
    Result,
    Any,
}

impl Select {
    /// Whether `event` is selected by this filter.
    #[must_use]
    pub fn matches(self, event: &Event) -> bool {
        match self {
            Self::Action => matches!(event.body(), Body::Action(Action::Invoke(_))),
            Self::Result => matches!(event.body(), Body::Observation(Observation::ToolResult(_))),
            Self::Any => !matches!(event.body(), Body::State(State::Unrecognized { .. })),
        }
    }
}

/// One source unit as the source stores it, before the recorder scrubs
/// it into a raw event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawUnit {
    /// The source's own record kind, verbatim.
    pub native_kind: String,
    pub runtime_version: Option<String>,
    /// The time the source gives the record, when it gives one.
    pub received_at: Option<Timestamp>,
    /// What an earlier scrub already replaced.
    pub redaction: RedactionDescriptor,
    pub payload: Vec<u8>,
}
