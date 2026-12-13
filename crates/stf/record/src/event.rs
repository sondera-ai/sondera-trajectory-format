//! Normalized trajectory events: Sondera's account of what the agent did, a
//! pure function of raw events under a versioned normalizer.

use crate::{
    Action, Actor, ActorRoleMismatch, Body, CanonicalBytes, CanonicalizeError, CaptureCapability,
    ConfigComponent, DatasetSplit, DraftLink, EventSeq, ExecutionAttribution, Generation,
    HostAttribution, Link, NonEmpty, Observed, Role, Structured,
    canonical::{StoredDecodeError, drop_omitted_empties, stored_schema_major},
    check_effect_value,
};
use serde::{Deserialize, Serialize};
use sondera_trajectory_transcript::{
    Digest, EventId, JsonPointer, RawEventId, Timestamp, TrajectoryId, Writer,
};
use std::collections::BTreeSet;

/// The normalized schema major this crate implements.
pub const SCHEMA_MAJOR: u32 = 5;

/// The normalized schema minor this crate implements.
pub const SCHEMA_MINOR: u32 = 0;

const NORMALIZED_ID_TAG: &str = "sondera.tem2.event.v1";

/// Failure to satisfy a normalized [`Event`] integrity invariant.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EventIntegrityError {
    #[error("normalized event id mismatch: expected {expected}, got {actual}")]
    EventIdMismatch { expected: EventId, actual: EventId },
    #[error("normalized event content digest mismatch: expected {expected}, got {actual}")]
    ContentDigestMismatch { expected: Digest, actual: Digest },
    #[error(transparent)]
    Canonicalize(#[from] CanonicalizeError),
    #[error(transparent)]
    ActorRole(#[from] ActorRoleMismatch),
    #[error("subagent role requires execution attribution with a non-empty agent_path")]
    MissingSubagentExecution,
    #[error("invoke carries a request_digest for unbindable or unknown arguments")]
    UnbindableInvokeDigest,
    #[error("unsupported normalized schema major {found}, expected {expected}")]
    UnsupportedSchemaMajor { found: u32, expected: u32 },
    #[error("stored kind `{stored}` or its may-ignore flag disagrees with the body, a `{body}`")]
    KindMismatch { stored: String, body: &'static str },
}

/// Stored event fields outside [`Event::content_digest`]. Every other field
/// of a stored event, including one a newer same-major writer added, is
/// semantic content.
const NON_SEMANTIC_FIELDS: [&str; 8] = [
    "event_id",
    "trajectory",
    "generation",
    "seq",
    "observed_at",
    "content_digest",
    "schema_major",
    "schema_minor",
];

/// Semantic envelope fields and body hashed into [`Event::content_digest`],
/// serialized exactly as [`Event`] serializes them so the digest of a typed
/// event equals the digest of its stored semantic fields. `origin` is `None`
/// only while [`EventDraft::check`] canonicalizes a draft that has no origin
/// yet; a digest always covers `Some`.
#[derive(Serialize)]
struct SemanticContent<'a> {
    kind: &'a str,
    may_ignore: bool,
    actor: &'a Actor,
    role: Role,
    occurred_at: &'a Observed<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution: &'a Option<ExecutionAttribution>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hook: &'a Option<HookContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<&'a EventOrigin>,
    #[serde(skip_serializing_if = "<[Link]>::is_empty")]
    links: &'a [Link],
    #[serde(skip_serializing_if = "Option::is_none")]
    provider_call_id: &'a Option<ProviderCallId>,
    body: &'a Body,
}

/// A provider call id the ingress admitted as trusted: one the governed
/// agent cannot write. Distinct from the agent-writable
/// [`crate::Invoke::call_id`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProviderCallId(String);

impl ProviderCallId {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Unverified field bundle for storage rehydration ([`Event::from_stored`])
/// and decomposition ([`Event::into_parts`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventParts {
    pub event_id: EventId,
    pub trajectory: TrajectoryId,
    pub generation: Generation,
    pub seq: EventSeq,
    /// The source's clock.
    pub occurred_at: Observed<Timestamp>,
    /// The recorder's clock, clamped monotone per trajectory.
    pub observed_at: Timestamp,
    /// The body's stable `category/kind` name, stored beside the body so a
    /// reader that cannot type the body still knows what the event is.
    pub kind: String,
    /// Whether a reader that does not know `kind` may skip the event.
    pub may_ignore: bool,
    pub actor: Actor,
    pub role: Role,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecutionAttribution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook: Option<HookContext>,
    pub origin: EventOrigin,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<Link>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_call_id: Option<ProviderCallId>,
    /// SHA-256 of the JCS canonical bytes of every field outside
    /// `NON_SEMANTIC_FIELDS`: the semantic envelope and `body`.
    pub content_digest: Digest,
    pub schema_major: u32,
    #[serde(default)]
    pub schema_minor: u32,
    pub body: Body,
}

/// A committed, integrity-verified normalized event.
///
/// Fields are private so every in-memory `Event` satisfies its actor/role,
/// subagent attribution, invoke-binding, deterministic `event_id`, and
/// `content_digest` invariants. Decoding verifies the digest over the stored
/// semantic fields, not the typed ones, so a reader accepts a same-major
/// event carrying a field it cannot type; it must not re-store that event
/// from its typed form, which drops the field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Event {
    event_id: EventId,
    trajectory: TrajectoryId,
    generation: Generation,
    seq: EventSeq,
    occurred_at: Observed<Timestamp>,
    observed_at: Timestamp,
    kind: String,
    may_ignore: bool,
    actor: Actor,
    role: Role,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    execution: Option<ExecutionAttribution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hook: Option<HookContext>,
    origin: EventOrigin,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    links: Vec<Link>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_call_id: Option<ProviderCallId>,
    content_digest: Digest,
    schema_major: u32,
    #[serde(default)]
    schema_minor: u32,
    body: Body,
}

impl<'de> Deserialize<'de> for Event {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        Self::decode_stored(serde_json::Value::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

impl Event {
    /// Decode and verify a stored event from its stored bytes. A record of
    /// another major has another shape and digest, so its major is refused
    /// first. The digest covers the stored semantic fields, keeping a field
    /// this crate cannot type and dropping an empty one its writer omits.
    pub(crate) fn decode_stored(
        stored: serde_json::Value,
    ) -> Result<Self, StoredDecodeError<EventIntegrityError>> {
        use serde::de::Error as _;
        if let Some(found) = stored_schema_major(&stored)
            && found != SCHEMA_MAJOR
        {
            return Err(StoredDecodeError::Integrity(
                EventIntegrityError::UnsupportedSchemaMajor {
                    found,
                    expected: SCHEMA_MAJOR,
                },
            ));
        }
        let Some(mut semantic) = stored.as_object().cloned() else {
            return Err(StoredDecodeError::Shape(serde_json::Error::custom(
                "a stored normalized event is a JSON object",
            )));
        };
        for field in NON_SEMANTIC_FIELDS {
            semantic.remove(field);
        }
        let event = Event::from_parts(
            serde_json::from_value::<EventParts>(stored).map_err(StoredDecodeError::Shape)?,
        );
        let typed = serde_json::to_value(SemanticContent {
            kind: event.body.kind(),
            may_ignore: event.body.may_ignore(),
            actor: &event.actor,
            role: event.role,
            occurred_at: &event.occurred_at,
            execution: &event.execution,
            hook: &event.hook,
            origin: Some(&event.origin),
            links: &event.links,
            provider_call_id: &event.provider_call_id,
            body: &event.body,
        })
        .map_err(StoredDecodeError::Shape)?;
        let mut semantic = serde_json::Value::Object(semantic);
        drop_omitted_empties(&mut semantic, &typed);
        let stored_digest = CanonicalBytes::jcs(&semantic)
            .map_err(|err| StoredDecodeError::Integrity(err.into()))?
            .digest();
        if event.content_digest != stored_digest {
            return Err(StoredDecodeError::Integrity(
                EventIntegrityError::ContentDigestMismatch {
                    expected: stored_digest,
                    actual: event.content_digest,
                },
            ));
        }
        event
            .verify_structure()
            .map_err(StoredDecodeError::Integrity)?;
        Ok(event)
    }
}

impl Event {
    /// A normalized event's id: its trajectory, the raw event that anchors
    /// it, the JSON pointer of the fragment it was read from, and its kind.
    /// Never an output position, so a minor normalizer keeps ids stable.
    #[must_use]
    pub fn derive_id(
        trajectory: TrajectoryId,
        anchor: RawEventId,
        fragment: &JsonPointer,
        kind: &str,
    ) -> EventId {
        EventId::from_tagged(
            NORMALIZED_ID_TAG,
            &[
                trajectory.as_uuid().as_bytes(),
                anchor.as_uuid().as_bytes(),
                fragment.as_str().as_bytes(),
                kind.as_bytes(),
            ],
        )
    }

    /// Compute the canonical SHA-256 digest of a normalized event's semantic
    /// envelope and body (the body's `kind` and `may_ignore`, `actor`, `role`,
    /// `occurred_at`, `execution`, `hook`, `origin`, `links`, and `body`),
    /// excluding storage-assigned `seq`, `observed_at`, and `generation`.
    ///
    /// # Errors
    /// [`CanonicalizeError`] when any field inside `body` cannot be
    /// canonicalized under JCS.
    #[expect(
        clippy::too_many_arguments,
        reason = "hashes each semantic envelope component explicitly without allocating a wrapper"
    )]
    pub fn semantic_digest(
        actor: &Actor,
        role: Role,
        occurred_at: &Observed<Timestamp>,
        execution: &Option<ExecutionAttribution>,
        hook: &Option<HookContext>,
        origin: &EventOrigin,
        links: &[Link],
        provider_call_id: &Option<ProviderCallId>,
        body: &Body,
    ) -> Result<Digest, CanonicalizeError> {
        CanonicalBytes::jcs(&SemanticContent {
            kind: body.kind(),
            may_ignore: body.may_ignore(),
            actor,
            role,
            occurred_at,
            execution,
            hook,
            origin: Some(origin),
            links,
            provider_call_id,
            body,
        })
        .map(|bytes| bytes.digest())
    }

    /// Rehydrate a normalized event read back from storage after verifying all
    /// integrity invariants.
    ///
    /// # Errors
    /// [`EventIntegrityError`] on any invariant failure.
    pub fn from_stored(parts: EventParts) -> Result<Self, EventIntegrityError> {
        let event = Self::from_parts(parts);
        event.verify()?;
        Ok(event)
    }

    fn from_parts(parts: EventParts) -> Self {
        Self {
            event_id: parts.event_id,
            trajectory: parts.trajectory,
            generation: parts.generation,
            seq: parts.seq,
            occurred_at: parts.occurred_at,
            observed_at: parts.observed_at,
            kind: parts.kind,
            may_ignore: parts.may_ignore,
            actor: parts.actor,
            role: parts.role,
            execution: parts.execution,
            hook: parts.hook,
            origin: parts.origin,
            links: parts.links,
            provider_call_id: parts.provider_call_id,
            content_digest: parts.content_digest,
            schema_major: parts.schema_major,
            schema_minor: parts.schema_minor,
            body: parts.body,
        }
    }

    /// Verify schema major, actor/role consistency, subagent execution
    /// attribution, invoke digest bindability, the stored kind against the
    /// body, deterministic `event_id`, and `content_digest`.
    ///
    /// # Errors
    /// [`EventIntegrityError`] on any invariant mismatch.
    pub fn verify(&self) -> Result<(), EventIntegrityError> {
        self.verify_structure()?;
        let expected_digest = self.compute_content_digest()?;
        if self.content_digest != expected_digest {
            return Err(EventIntegrityError::ContentDigestMismatch {
                expected: expected_digest,
                actual: self.content_digest,
            });
        }
        Ok(())
    }

    /// Every invariant but the content digest.
    fn verify_structure(&self) -> Result<(), EventIntegrityError> {
        if self.schema_major != SCHEMA_MAJOR {
            return Err(EventIntegrityError::UnsupportedSchemaMajor {
                found: self.schema_major,
                expected: SCHEMA_MAJOR,
            });
        }
        validate_event_invariants(&self.actor, self.role, self.execution.as_ref(), &self.body)?;
        if self.kind != self.body.kind() || self.may_ignore != self.body.may_ignore() {
            return Err(EventIntegrityError::KindMismatch {
                stored: self.kind.clone(),
                body: self.body.kind(),
            });
        }
        let expected_id = Self::derive_id(
            self.trajectory,
            *self.origin.raw.first(),
            &self.origin.fragment,
            self.body.kind(),
        );
        if self.event_id != expected_id {
            return Err(EventIntegrityError::EventIdMismatch {
                expected: expected_id,
                actual: self.event_id,
            });
        }
        Ok(())
    }

    /// Recompute [`Self::content_digest`] from this event's current fields.
    ///
    /// # Errors
    /// [`CanonicalizeError`] when any field inside `body` cannot be
    /// canonicalized under JCS.
    pub fn compute_content_digest(&self) -> Result<Digest, CanonicalizeError> {
        Self::semantic_digest(
            &self.actor,
            self.role,
            &self.occurred_at,
            &self.execution,
            &self.hook,
            &self.origin,
            &self.links,
            &self.provider_call_id,
            &self.body,
        )
    }

    /// Consume this event into its owned [`EventParts`].
    #[must_use]
    pub fn into_parts(self) -> EventParts {
        EventParts {
            event_id: self.event_id,
            trajectory: self.trajectory,
            generation: self.generation,
            seq: self.seq,
            occurred_at: self.occurred_at,
            observed_at: self.observed_at,
            kind: self.kind,
            may_ignore: self.may_ignore,
            actor: self.actor,
            role: self.role,
            execution: self.execution,
            hook: self.hook,
            origin: self.origin,
            links: self.links,
            provider_call_id: self.provider_call_id,
            content_digest: self.content_digest,
            schema_major: self.schema_major,
            schema_minor: self.schema_minor,
            body: self.body,
        }
    }

    #[must_use]
    pub const fn event_id(&self) -> EventId {
        self.event_id
    }

    #[must_use]
    pub const fn trajectory(&self) -> TrajectoryId {
        self.trajectory
    }

    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    #[must_use]
    pub const fn seq(&self) -> EventSeq {
        self.seq
    }

    #[must_use]
    pub const fn occurred_at(&self) -> Observed<Timestamp> {
        self.occurred_at
    }

    #[must_use]
    pub const fn observed_at(&self) -> Timestamp {
        self.observed_at
    }

    #[must_use]
    pub const fn actor(&self) -> &Actor {
        &self.actor
    }

    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    #[must_use]
    pub const fn execution(&self) -> Option<&ExecutionAttribution> {
        self.execution.as_ref()
    }

    #[must_use]
    pub const fn hook(&self) -> Option<&HookContext> {
        self.hook.as_ref()
    }

    #[must_use]
    pub const fn origin(&self) -> &EventOrigin {
        &self.origin
    }

    #[must_use]
    pub fn links(&self) -> &[Link] {
        &self.links
    }

    #[must_use]
    pub const fn provider_call_id(&self) -> Option<&ProviderCallId> {
        self.provider_call_id.as_ref()
    }

    #[must_use]
    pub const fn content_digest(&self) -> Digest {
        self.content_digest
    }

    #[must_use]
    pub const fn schema_major(&self) -> u32 {
        self.schema_major
    }

    #[must_use]
    pub const fn schema_minor(&self) -> u32 {
        self.schema_minor
    }

    #[must_use]
    pub const fn body(&self) -> &Body {
        &self.body
    }
}

/// The envelope fields a reader can decode without typing anything a newer
/// minor may extend: none of them holds an enum.
#[derive(Deserialize)]
struct OpaqueEnvelope {
    event_id: EventId,
    trajectory: TrajectoryId,
    generation: Generation,
    seq: EventSeq,
    observed_at: Timestamp,
    kind: String,
    may_ignore: bool,
    origin: EventOrigin,
    content_digest: Digest,
    schema_major: u32,
    #[serde(default)]
    schema_minor: u32,
}

/// A stored normalized event of a newer minor that this reader cannot type,
/// such as one whose body or a link uses a variant added after this reader
/// was built. Its id and content digest are verified over the stored fields,
/// which are kept exactly as stored: it has no typed form to re-store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueEvent {
    event_id: EventId,
    trajectory: TrajectoryId,
    generation: Generation,
    seq: EventSeq,
    observed_at: Timestamp,
    kind: String,
    may_ignore: bool,
    origin: EventOrigin,
    content_digest: Digest,
    schema_minor: u32,
    stored: serde_json::Value,
}

impl OpaqueEvent {
    /// `None` when `stored` is not of a newer minor: a record this reader's
    /// own minor cannot type is malformed, not opaque.
    fn decode_stored(
        stored: serde_json::Value,
    ) -> Result<Option<Self>, StoredDecodeError<EventIntegrityError>> {
        use serde::de::Error as _;
        let Some(mut semantic) = stored.as_object().cloned() else {
            return Err(StoredDecodeError::Shape(serde_json::Error::custom(
                "a stored normalized event is a JSON object",
            )));
        };
        let envelope = serde_json::from_value::<OpaqueEnvelope>(stored.clone())
            .map_err(StoredDecodeError::Shape)?;
        if envelope.schema_major != SCHEMA_MAJOR {
            return Err(StoredDecodeError::Integrity(
                EventIntegrityError::UnsupportedSchemaMajor {
                    found: envelope.schema_major,
                    expected: SCHEMA_MAJOR,
                },
            ));
        }
        if envelope.schema_minor.saturating_sub(SCHEMA_MINOR) == 0 {
            return Ok(None);
        }
        for field in NON_SEMANTIC_FIELDS {
            semantic.remove(field);
        }
        let stored_digest = CanonicalBytes::jcs(&serde_json::Value::Object(semantic))
            .map_err(|err| StoredDecodeError::Integrity(err.into()))?
            .digest();
        if envelope.content_digest != stored_digest {
            return Err(StoredDecodeError::Integrity(
                EventIntegrityError::ContentDigestMismatch {
                    expected: stored_digest,
                    actual: envelope.content_digest,
                },
            ));
        }
        let expected_id = Event::derive_id(
            envelope.trajectory,
            *envelope.origin.raw.first(),
            &envelope.origin.fragment,
            &envelope.kind,
        );
        if envelope.event_id != expected_id {
            return Err(StoredDecodeError::Integrity(
                EventIntegrityError::EventIdMismatch {
                    expected: expected_id,
                    actual: envelope.event_id,
                },
            ));
        }
        Ok(Some(Self {
            event_id: envelope.event_id,
            trajectory: envelope.trajectory,
            generation: envelope.generation,
            seq: envelope.seq,
            observed_at: envelope.observed_at,
            kind: envelope.kind,
            may_ignore: envelope.may_ignore,
            origin: envelope.origin,
            content_digest: envelope.content_digest,
            schema_minor: envelope.schema_minor,
            stored,
        }))
    }

    #[must_use]
    pub const fn event_id(&self) -> EventId {
        self.event_id
    }

    #[must_use]
    pub const fn trajectory(&self) -> TrajectoryId {
        self.trajectory
    }

    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    #[must_use]
    pub const fn seq(&self) -> EventSeq {
        self.seq
    }

    #[must_use]
    pub const fn observed_at(&self) -> Timestamp {
        self.observed_at
    }

    /// The body's `category/kind` name as its writer stored it.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Whether its writer lets a reader that does not know the kind skip it.
    #[must_use]
    pub const fn may_ignore(&self) -> bool {
        self.may_ignore
    }

    #[must_use]
    pub const fn origin(&self) -> &EventOrigin {
        &self.origin
    }

    #[must_use]
    pub const fn content_digest(&self) -> Digest {
        self.content_digest
    }

    #[must_use]
    pub const fn schema_minor(&self) -> u32 {
        self.schema_minor
    }

    /// The event exactly as stored.
    #[must_use]
    pub const fn stored(&self) -> &serde_json::Value {
        &self.stored
    }
}

/// A stored normalized event as a reader of this major sees it: typed, or
/// opaque when a newer minor wrote something this reader cannot type.
///
/// Decode stored events through this type wherever a newer writer may have
/// written them; [`Event`]'s own decode refuses what it cannot type.
#[expect(
    clippy::large_enum_variant,
    reason = "a decode result held briefly; boxing the common typed case buys nothing"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredEvent {
    Typed(Event),
    Opaque(OpaqueEvent),
}

impl StoredEvent {
    #[must_use]
    pub const fn event_id(&self) -> EventId {
        match self {
            Self::Typed(event) => event.event_id(),
            Self::Opaque(event) => event.event_id(),
        }
    }

    /// The body's `category/kind` name.
    #[must_use]
    pub fn kind(&self) -> &str {
        match self {
            Self::Typed(event) => event.body().kind(),
            Self::Opaque(event) => event.kind(),
        }
    }

    /// Whether a reader that does not know the event's kind may skip it.
    #[must_use]
    pub const fn may_ignore(&self) -> bool {
        match self {
            Self::Typed(event) => event.body().may_ignore(),
            Self::Opaque(event) => event.may_ignore(),
        }
    }
}

impl<'de> Deserialize<'de> for StoredEvent {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let stored = serde_json::Value::deserialize(deserializer)?;
        match Event::decode_stored(stored.clone()) {
            Ok(event) => Ok(Self::Typed(event)),
            Err(StoredDecodeError::Shape(shape)) => match OpaqueEvent::decode_stored(stored) {
                Ok(Some(opaque)) => Ok(Self::Opaque(opaque)),
                Ok(None) => Err(D::Error::custom(
                    StoredDecodeError::<EventIntegrityError>::Shape(shape),
                )),
                Err(err) => Err(D::Error::custom(err)),
            },
            Err(err) => Err(D::Error::custom(err)),
        }
    }
}

impl TryFrom<EventParts> for Event {
    type Error = EventIntegrityError;

    fn try_from(parts: EventParts) -> Result<Self, Self::Error> {
        Self::from_stored(parts)
    }
}

fn validate_event_invariants(
    actor: &Actor,
    role: Role,
    execution: Option<&ExecutionAttribution>,
    body: &Body,
) -> Result<(), EventIntegrityError> {
    role.check_actor_type(actor.actor_type)?;
    if role == Role::Subagent && !execution.is_some_and(|e| !e.agent_path.is_empty()) {
        return Err(EventIntegrityError::MissingSubagentExecution);
    }
    if let Body::Action(Action::Invoke(invoke)) = body
        && invoke.request_digest.is_some()
    {
        match &invoke.arguments {
            Structured::Unknown { .. } => {
                return Err(EventIntegrityError::UnbindableInvokeDigest);
            }
            Structured::Inline(value) => {
                if check_effect_value(value).is_err() {
                    return Err(EventIntegrityError::UnbindableInvokeDigest);
                }
            }
            Structured::Ref(_) => {}
        }
    }
    Ok(())
}

/// What a normalizer emits for one raw event, before the recorder assigns
/// its id, position, clock and resolved links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventDraft {
    /// Where in the raw payload the event was read from; anchors its id.
    pub fragment: JsonPointer,
    /// A key other drafts' declared links name this event by. Unique within
    /// a trajectory; normalizers use the source's own record or call key.
    pub key: String,
    pub occurred_at: Observed<Timestamp>,
    pub actor: Actor,
    pub role: Role,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecutionAttribution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook: Option<HookContext>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_links: Vec<DraftLink>,
    /// The trajectory the event routes to, when not the stream's root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<TrajectoryId>,
    /// Other raw units of the stream, by position, whose records describe
    /// the same event (a model call's reply in one record and its usage in
    /// another). The event's origin lists them after the unit it is read
    /// from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merged_units: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_call_id: Option<ProviderCallId>,
    pub body: Body,
}

impl EventDraft {
    /// Whether [`Self::commit`] accepts this draft, by the validation and
    /// canonicalization `commit` itself runs. The origin and links `commit`
    /// adds hold only identifiers and strings, which always canonicalize, so
    /// a draft that passes commits.
    ///
    /// # Errors
    /// [`EventIntegrityError`] if actor/role, subagent execution attribution,
    /// invoke digest bindability, or JCS canonicalization fails.
    pub fn check(&self) -> Result<(), EventIntegrityError> {
        validate_event_invariants(&self.actor, self.role, self.execution.as_ref(), &self.body)?;
        CanonicalBytes::jcs(&SemanticContent {
            kind: self.body.kind(),
            may_ignore: self.body.may_ignore(),
            actor: &self.actor,
            role: self.role,
            occurred_at: &self.occurred_at,
            execution: &self.execution,
            hook: &self.hook,
            origin: None,
            links: &[],
            provider_call_id: &self.provider_call_id,
            body: &self.body,
        })?;
        Ok(())
    }

    /// Validate invariants, derive `event_id` and `content_digest`, and commit
    /// this draft into an immutable [`Event`].
    ///
    /// # Errors
    /// [`EventIntegrityError`] exactly where [`Self::check`] returns it.
    pub fn commit(
        self,
        trajectory: TrajectoryId,
        generation: Generation,
        seq: EventSeq,
        raw: NonEmpty<RawEventId>,
        observed_at: Timestamp,
        links: Vec<Link>,
    ) -> Result<Event, EventIntegrityError> {
        validate_event_invariants(&self.actor, self.role, self.execution.as_ref(), &self.body)?;
        let origin = EventOrigin {
            raw,
            fragment: self.fragment,
        };
        let event_id = Event::derive_id(
            trajectory,
            *origin.raw.first(),
            &origin.fragment,
            self.body.kind(),
        );
        let content_digest = Event::semantic_digest(
            &self.actor,
            self.role,
            &self.occurred_at,
            &self.execution,
            &self.hook,
            &origin,
            &links,
            &self.provider_call_id,
            &self.body,
        )?;
        Ok(Event {
            event_id,
            trajectory,
            generation,
            seq,
            occurred_at: self.occurred_at,
            observed_at,
            kind: self.body.kind().to_owned(),
            may_ignore: self.body.may_ignore(),
            actor: self.actor,
            role: self.role,
            execution: self.execution,
            hook: self.hook,
            origin,
            links,
            provider_call_id: self.provider_call_id,
            content_digest,
            schema_major: SCHEMA_MAJOR,
            schema_minor: SCHEMA_MINOR,
            body: self.body,
        })
    }
}

/// Trajectory-level constants lifted off per-event [`Event`] records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrajectoryHead {
    pub trajectory: TrajectoryId,
    pub root_trajectory: TrajectoryId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_trajectory: Option<TrajectoryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_event: Option<EventId>,
    pub agent: AgentRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostAttribution>,
    pub writer: Writer,
    pub normalizer_major: u16,
    pub active_generation: Generation,
    pub started_at: Observed<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset_split: Option<DatasetSplit>,
    /// Static format/hook capture capability declaration lifted off synthetic
    /// per-trajectory L2 events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_capability: Option<CaptureCapability>,
    /// Configuration components never observed for this trajectory (statically
    /// unsupported by the source format or absent from the run), lifted off
    /// synthetic `ConfigObserved(NotObservable)` L2 events.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub unobservable_config: BTreeSet<ConfigComponent>,
}

/// The raw events and fragment pointer an event came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventOrigin {
    /// The first raw event anchors the id.
    pub raw: NonEmpty<RawEventId>,
    pub fragment: JsonPointer,
}

/// A normalizer's name and semantic version. A minor keeps each event's
/// fragment and kind; changing those is a major.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NormalizerVersion {
    pub name: String,
    pub major: u16,
    pub minor: u16,
    #[serde(default)]
    pub patch: u16,
    /// Edge credential-scrub rules version used during ingest, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrub_version: Option<u32>,
}

impl NormalizerVersion {
    #[must_use]
    pub fn new(name: impl Into<String>, major: u16, minor: u16, patch: u16) -> Self {
        Self {
            name: name.into(),
            major,
            minor,
            patch,
            scrub_version: None,
        }
    }

    #[must_use]
    pub const fn with_scrub_version(mut self, scrub_version: u32) -> Self {
        self.scrub_version = Some(scrub_version);
        self
    }
}

impl std::fmt::Display for NormalizerVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}@{}.{}.{}",
            self.name, self.major, self.minor, self.patch
        )?;
        if let Some(scrub) = self.scrub_version {
            write!(f, "+scrub.v{scrub}")?;
        }
        Ok(())
    }
}

/// The agent a trajectory belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRef {
    pub agent_id: String,
    /// The agent-scope content-addressed card fingerprint (`agent_cards`);
    /// unavailable for most imports, where trajectory-scope run metadata lives
    /// in `ConfigObserved(ConfigComponent::Card)`.
    pub card_id: Observed<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookContext {
    pub native_hook: String,
    pub stage: HookStage,
}

/// The agent loop stages plus the session lifecycle stages.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookStage {
    PreRun,
    PreModel,
    PostModel,
    PreTool,
    PostTool,
    PostRun,
    Permission,
    Notification,
    SessionStart,
    SessionEnd,
    PreCompact,
    PostCompact,
    SubagentStart,
    SubagentStop,
    /// Includes instruction and rules loading.
    ConfigChange,
}

impl HookStage {
    /// Stable stage name, matching its serde tag and derived sub-kinds.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreRun => "pre_run",
            Self::PreModel => "pre_model",
            Self::PostModel => "post_model",
            Self::PreTool => "pre_tool",
            Self::PostTool => "post_tool",
            Self::PostRun => "post_run",
            Self::Permission => "permission",
            Self::Notification => "notification",
            Self::SessionStart => "session_start",
            Self::SessionEnd => "session_end",
            Self::PreCompact => "pre_compact",
            Self::PostCompact => "post_compact",
            Self::SubagentStart => "subagent_start",
            Self::SubagentStop => "subagent_stop",
            Self::ConfigChange => "config_change",
        }
    }
}
