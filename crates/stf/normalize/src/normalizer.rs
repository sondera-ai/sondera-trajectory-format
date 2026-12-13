use crate::ConfigTracker;
use serde_json::Value;
use sondera_trajectory_record::{
    Actor, Body, CaptureCapability, EventDraft, FindingKind, NonEmpty, NormalizerVersion, Observed,
    Role, State, UnavailableReason,
};
use sondera_trajectory_transcript::{
    JsonPointer, RedactionDescriptor, Timestamp, TrajectoryId, Writer,
};

/// One source's versioned fold from Transcript raw events to Trajectory event
/// drafts.
///
/// `normalize` takes `&mut self`: results pair with their calls as the
/// trajectory goes, so a normalizer holds per-trajectory state and a fresh
/// one is made for each trajectory. It is infallible: every raw event yields
/// at least one draft, and one it cannot read yields
/// [`State::Unrecognized`] with the reason in [`Folded::unread`]. The
/// recorder keeps [`State::Unrecognized`] as a normalized event so no raw
/// event drops silently, and also counts unread raw events in the
/// trajectory's [`Derived::Coverage`](sondera_trajectory_record::Derived::Coverage).
pub trait Normalizer {
    fn version(&self) -> NormalizerVersion;
    fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded;

    /// Read the whole stream's parsed payloads, in order, before the first
    /// [`normalize`](Self::normalize), so a link a later unit records can be
    /// named at the unit it concerns. Still a pure function of the raw events.
    /// An unparsed payload is `Null`.
    fn prepare(&mut self, payloads: &[Value]) {
        let _ = payloads;
    }

    /// The configuration tracker the normalizer records configuration
    /// observations with, so the recorder's unknowns take their generations
    /// from the same version. `None` when the source shows no
    /// configuration.
    fn config(&mut self) -> Option<&mut ConfigTracker> {
        None
    }

    /// The call table the normalizer pairs results with, so the recorder
    /// can retract a call whose draft it refuses and reconcile deferred
    /// out-of-order links. `None` when the source pairs nothing.
    fn calls(&mut self) -> Option<&mut crate::pairing::ToolCalls> {
        None
    }

    /// What the source's format can record, declared from the format and
    /// never from the data seen. The recorder stores this on `TrajectoryHead`
    /// (`capture_capability`) and suppresses missing-result, missing-child, and
    /// `Derived::Abandonment` records for capabilities declared `Unsupported`.
    /// `None` declares nothing.
    fn capture_capability(&self) -> Option<CaptureCapability> {
        None
    }

    /// The native record kinds this version leaves unread on purpose
    /// because they carry nothing a policy reads. Exact kinds, never
    /// patterns. The trajectory's coverage marks an unread kind outside
    /// this list as unclassified; the default declares none.
    fn benign_unread_kinds(&self) -> &'static [&'static str] {
        &[]
    }
}

/// A reconstructed finding emitted by a normalizer for a raw event (for
/// example, a content marker detected inside a transcript message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingDraft {
    /// The JSON pointer of the field the finding was read from.
    pub fragment: JsonPointer,
    /// Stable producer name placed on [`sondera_trajectory_record::Derived::Finding`].
    pub producer: String,
    /// Stable disambiguation key within `producer` for this finding.
    pub key: String,
    /// Classification of the finding.
    pub kind: FindingKind,
    /// Structured payload of the finding.
    pub output: Value,
}

impl FindingDraft {
    /// Build a finding draft with explicit producer, disambiguation key, kind,
    /// and payload.
    #[must_use]
    pub fn new(
        fragment: JsonPointer,
        producer: impl Into<String>,
        key: impl Into<String>,
        kind: FindingKind,
        output: Value,
    ) -> Self {
        Self {
            fragment,
            producer: producer.into(),
            key: key.into(),
            kind,
            output,
        }
    }
}

/// The drafts one raw event yields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folded {
    pub drafts: NonEmpty<EventDraft>,
    /// Why the event, or part of it, had no reading.
    pub unread: Option<Unread>,
    /// Reconstructed findings emitted alongside the event drafts.
    pub findings: Vec<FindingDraft>,
}

/// Why a raw event had no reading.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unread {
    /// Well-formed, but the mapping has no reading for it; counted in
    /// coverage.
    Unmapped(String),
    /// Malformed: the recorder records an unparsed gap.
    Malformed(String),
}

impl Folded {
    /// `drafts`, or an unrecognized event when there are none.
    #[must_use]
    pub fn of(
        unit: &UnitContext<'_>,
        drafts: Vec<EventDraft>,
        unmapped: impl FnOnce() -> String,
    ) -> Self {
        match NonEmpty::from_vec(drafts) {
            Some(drafts) => Self {
                drafts,
                unread: None,
                findings: Vec::new(),
            },
            None => Self::unmapped(unit, unmapped()),
        }
    }

    #[must_use]
    pub fn one(draft: EventDraft) -> Self {
        Self {
            drafts: NonEmpty::one(draft),
            unread: None,
            findings: Vec::new(),
        }
    }

    #[must_use]
    pub fn unmapped(unit: &UnitContext<'_>, reason: impl Into<String>) -> Self {
        Self {
            drafts: NonEmpty::one(unit.unrecognized()),
            unread: Some(Unread::Unmapped(reason.into())),
            findings: Vec::new(),
        }
    }

    #[must_use]
    pub fn malformed(unit: &UnitContext<'_>, reason: impl Into<String>) -> Self {
        Self {
            drafts: NonEmpty::one(unit.unrecognized()),
            unread: Some(Unread::Malformed(reason.into())),
            findings: Vec::new(),
        }
    }

    /// Attach a reconstructed finding emitted while folding this raw event.
    #[must_use]
    pub fn with_finding(mut self, finding: FindingDraft) -> Self {
        self.findings.push(finding);
        self
    }
}

/// What a normalizer knows about the raw event it is reading.
#[derive(Debug, Clone, Copy)]
pub struct UnitContext<'a> {
    pub organization: &'a str,
    /// The root trajectory the raw event belongs to.
    pub trajectory: TrajectoryId,
    /// The source's own name for the trajectory.
    pub source_trajectory: &'a str,
    pub agent_id: &'a str,
    pub source: &'a str,
    /// The raw event's position in its stream.
    pub index: u64,
    /// Who wrote this raw event.
    pub writer: Writer,
    pub native_kind: &'a str,
    pub runtime_version: Option<&'a str>,
    pub received_at: Option<Timestamp>,
    /// Redactions recorded on this raw event's capture.
    pub redaction: &'a RedactionDescriptor,
    /// Optional SDK hint carried beside the raw payload.
    pub sdk_hint: Option<&'a Value>,
    /// The scrubbed payload, parsed once by the recorder.
    pub payload: &'a Value,
}

impl UnitContext<'_> {
    /// A draft read from `fragment`, keyed on this raw event, the fragment
    /// and the kind. Its role follows the actor's type.
    #[must_use]
    pub fn draft(&self, fragment: JsonPointer, actor: Actor, body: Body) -> EventDraft {
        let role = Role::from(actor.actor_type);
        EventDraft {
            key: self.key(&fragment, body.kind()),
            fragment,
            occurred_at: Observed::from_option(self.received_at, UnavailableReason::NotExposed),
            actor,
            role,
            execution: None,
            hook: None,
            declared_links: Vec::new(),
            route: None,
            merged_units: Vec::new(),
            provider_call_id: None,
            body,
        }
    }

    /// The default key of a draft: unique for a unique (fragment, kind).
    #[must_use]
    pub fn key(&self, fragment: &JsonPointer, kind: &str) -> String {
        format!("u{}{}#{kind}", self.index, fragment.as_str())
    }

    /// The draft for a raw event no mapping read.
    #[must_use]
    pub fn unrecognized(&self) -> EventDraft {
        self.draft(
            JsonPointer::root(),
            Actor::system(self.source),
            Body::State(State::Unrecognized {
                native_kind: self.native_kind.to_owned(),
            }),
        )
    }
}

/// A JSON pointer from code, such as `at("/message/content")`.
///
/// # Panics
/// If `pointer` is neither empty nor starts with `/`, a programming error.
#[must_use]
pub fn at(pointer: &str) -> JsonPointer {
    JsonPointer::parse(pointer).expect("pointers in code start with '/'")
}

/// A normalizer version starting at major 3, patch 0.
#[must_use]
pub fn version(name: &str, minor: u16) -> NormalizerVersion {
    NormalizerVersion::new(name, 3, minor, 0)
}

/// A normalizer version starting at major 3 with an explicit patch version.
#[must_use]
pub fn version_patch(name: &str, minor: u16, patch: u16) -> NormalizerVersion {
    NormalizerVersion::new(name, 3, minor, patch)
}
