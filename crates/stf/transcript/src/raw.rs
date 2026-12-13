//! Raw source events: what each hook, SDK, gateway, importer or Console
//! reviewer delivered, kept as exact bytes after the edge scrub.

use crate::{Digest, RawEventId, RawSeq, StreamId, Timestamp, TrajectoryId, WriterSeq};
use serde::{Deserialize, Serialize};

/// The raw transcript envelope major version this crate implements.
pub const ENVELOPE_MAJOR: u32 = 2;

/// The raw transcript envelope minor version this crate implements. Minor 1
/// added [`Capture::pre_truncation`].
pub const ENVELOPE_MINOR: u32 = 1;

/// Raw payloads are cut at this many bytes and marked truncated.
pub const RAW_PAYLOAD_CAP: usize = 8 * 1024 * 1024;

/// Failure to satisfy a [`RawEvent`] integrity invariant.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RawEventIntegrityError {
    #[error("raw event id mismatch: expected {expected} for stream and writer_seq, got {actual}")]
    EventIdMismatch {
        expected: RawEventId,
        actual: RawEventId,
    },
    #[error("raw payload digest mismatch: expected {expected}, got {actual}")]
    ContentDigestMismatch { expected: Digest, actual: Digest },
    #[error("raw payload length {len} exceeds cap of {cap} bytes")]
    PayloadTooLarge { len: usize, cap: usize },
    #[error("invalid redaction span [{start}..{end}) for payload of {payload_len} bytes")]
    InvalidRedactionSpan {
        start: usize,
        end: usize,
        payload_len: usize,
    },
    #[error("unsupported raw envelope major version {found} (supported: 1..={max_supported})")]
    UnsupportedEnvelopeMajor { found: u32, max_supported: u32 },
}

fn validate_redaction_spans(
    spans: &[RedactionSpan],
    payload_len: usize,
) -> Result<(), RawEventIntegrityError> {
    let mut prev_end = 0usize;
    for span in spans {
        if span.start > span.end || span.end > payload_len || span.start < prev_end {
            return Err(RawEventIntegrityError::InvalidRedactionSpan {
                start: span.start,
                end: span.end,
                payload_len,
            });
        }
        prev_end = span.end;
    }
    Ok(())
}

fn validate_envelope_major(envelope_major: u32) -> Result<(), RawEventIntegrityError> {
    if envelope_major == 0 || envelope_major > ENVELOPE_MAJOR {
        return Err(RawEventIntegrityError::UnsupportedEnvelopeMajor {
            found: envelope_major,
            max_supported: ENVELOPE_MAJOR,
        });
    }
    Ok(())
}

/// Server-determined subject and peer evidence beside the client's own claim.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_addr: Option<String>,
    #[serde(default)]
    pub attested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// Optional tamper-evidence chain anchor carried alongside a raw event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainAnchor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_hash: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Uncommitted input used to construct a verified [`RawEvent`] via
/// [`RawEvent::commit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEventDraft {
    /// The root trajectory the stream belongs to.
    pub trajectory: TrajectoryId,
    /// Per-trajectory raw order: fold, replay and export order.
    pub seq: RawSeq,
    pub stream: StreamId,
    /// The writer's own counter: capture order and resend dedup.
    pub writer_seq: WriterSeq,
    pub writer: Writer,
    /// Writer clock; a claim. `None` when the source carries no time.
    pub received_at: Option<Timestamp>,
    /// Harness or importer clock.
    pub ingested_at: Timestamp,
    /// A free name: an adapter, or a dataset for an import.
    pub runtime: String,
    pub runtime_version: Option<String>,
    /// The runtime's own hook or record kind, verbatim.
    pub native_kind: String,
    pub capture: Capture,
    /// Server-determined subject and peer evidence beside the client's own
    /// claim. `None` for an import.
    pub peer: Option<PeerEvidence>,
    /// The exact ordered bytes after required redaction.
    pub payload: Vec<u8>,
    /// An SDK's own normalized event, kept as a hint only; the Harness
    /// re-normalizes and its result wins.
    pub sdk_hint: Option<serde_json::Value>,
    /// Optional tamper-evidence anchor for chained ledgers.
    pub chain: Option<ChainAnchor>,
}

/// Unverified field bundle for storage rehydration ([`RawEvent::from_stored`])
/// and decomposition ([`RawEvent::into_parts`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawEventParts {
    /// Engine-minted from the stream and writer sequence.
    pub event_id: RawEventId,
    /// The root trajectory the stream belongs to.
    pub trajectory: TrajectoryId,
    /// Per-trajectory raw order: fold, replay and export order.
    pub seq: RawSeq,
    pub stream: StreamId,
    /// The writer's own counter: capture order and resend dedup.
    pub writer_seq: WriterSeq,
    pub writer: Writer,
    /// Writer clock; a claim. `None` when the source carries no time.
    pub received_at: Option<Timestamp>,
    /// Harness or importer clock.
    pub ingested_at: Timestamp,
    /// A free name: an adapter, or a dataset for an import.
    pub runtime: String,
    pub runtime_version: Option<String>,
    /// The runtime's own hook or record kind, verbatim.
    pub native_kind: String,
    pub capture: Capture,
    /// Server-determined subject and peer evidence beside the client's own
    /// claim. `None` for an import.
    pub peer: Option<PeerEvidence>,
    /// The exact ordered bytes after required redaction.
    pub payload: Vec<u8>,
    /// SHA-256 of `payload`.
    pub content_digest: Digest,
    /// An SDK's own normalized event, kept as a hint only; the Harness
    /// re-normalizes and its result wins.
    pub sdk_hint: Option<serde_json::Value>,
    /// Optional tamper-evidence anchor for chained ledgers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<ChainAnchor>,
}

/// One immutable, integrity-verified raw source event as stored.
///
/// Fields are private so every in-memory `RawEvent` satisfies its invariants:
/// `payload.len() <= RAW_PAYLOAD_CAP`,
/// `event_id == RawEventId::for_raw(stream, writer_seq)`, and
/// `content_digest == Digest::sha256(&payload)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawEventParts")]
pub struct RawEvent {
    event_id: RawEventId,
    trajectory: TrajectoryId,
    seq: RawSeq,
    stream: StreamId,
    writer_seq: WriterSeq,
    writer: Writer,
    received_at: Option<Timestamp>,
    ingested_at: Timestamp,
    runtime: String,
    runtime_version: Option<String>,
    native_kind: String,
    capture: Capture,
    peer: Option<PeerEvidence>,
    payload: Vec<u8>,
    content_digest: Digest,
    sdk_hint: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain: Option<ChainAnchor>,
}

impl RawEvent {
    /// Mint `event_id` and `content_digest` from a [`RawEventDraft`] and
    /// validate payload size and redaction span bounds.
    ///
    /// # Errors
    /// Returns [`RawEventIntegrityError::PayloadTooLarge`] when
    /// `draft.payload.len() > RAW_PAYLOAD_CAP`, or
    /// [`RawEventIntegrityError::InvalidRedactionSpan`] when any redaction span
    /// is inverted or exceeds `draft.payload.len()`.
    pub fn commit(draft: RawEventDraft) -> Result<Self, RawEventIntegrityError> {
        if draft.payload.len() > RAW_PAYLOAD_CAP {
            return Err(RawEventIntegrityError::PayloadTooLarge {
                len: draft.payload.len(),
                cap: RAW_PAYLOAD_CAP,
            });
        }
        validate_envelope_major(draft.capture.envelope_major)?;
        validate_redaction_spans(&draft.capture.redaction.spans, draft.payload.len())?;
        let event_id = RawEventId::for_raw(draft.stream, draft.writer_seq);
        let content_digest = Digest::sha256(&draft.payload);
        Ok(Self {
            event_id,
            trajectory: draft.trajectory,
            seq: draft.seq,
            stream: draft.stream,
            writer_seq: draft.writer_seq,
            writer: draft.writer,
            received_at: draft.received_at,
            ingested_at: draft.ingested_at,
            runtime: draft.runtime,
            runtime_version: draft.runtime_version,
            native_kind: draft.native_kind,
            capture: draft.capture,
            peer: draft.peer,
            payload: draft.payload,
            content_digest,
            sdk_hint: draft.sdk_hint,
            chain: draft.chain,
        })
    }

    /// Rehydrate a raw event read back from storage after verifying all
    /// integrity invariants.
    ///
    /// # Errors
    /// Returns [`RawEventIntegrityError`] if payload length, `event_id`, or
    /// `content_digest` fails verification.
    pub fn from_stored(parts: RawEventParts) -> Result<Self, RawEventIntegrityError> {
        let event = Self {
            event_id: parts.event_id,
            trajectory: parts.trajectory,
            seq: parts.seq,
            stream: parts.stream,
            writer_seq: parts.writer_seq,
            writer: parts.writer,
            received_at: parts.received_at,
            ingested_at: parts.ingested_at,
            runtime: parts.runtime,
            runtime_version: parts.runtime_version,
            native_kind: parts.native_kind,
            capture: parts.capture,
            peer: parts.peer,
            payload: parts.payload,
            content_digest: parts.content_digest,
            sdk_hint: parts.sdk_hint,
            chain: parts.chain,
        };
        event.verify()?;
        Ok(event)
    }

    /// Verify payload size, redaction span bounds, deterministic `event_id`,
    /// and `content_digest`.
    ///
    /// # Errors
    /// Returns [`RawEventIntegrityError`] on any invariant mismatch.
    pub fn verify(&self) -> Result<(), RawEventIntegrityError> {
        if self.payload.len() > RAW_PAYLOAD_CAP {
            return Err(RawEventIntegrityError::PayloadTooLarge {
                len: self.payload.len(),
                cap: RAW_PAYLOAD_CAP,
            });
        }
        validate_envelope_major(self.capture.envelope_major)?;
        validate_redaction_spans(&self.capture.redaction.spans, self.payload.len())?;
        let expected_id = RawEventId::for_raw(self.stream, self.writer_seq);
        if self.event_id != expected_id {
            return Err(RawEventIntegrityError::EventIdMismatch {
                expected: expected_id,
                actual: self.event_id,
            });
        }
        let expected_digest = Digest::sha256(&self.payload);
        if self.content_digest != expected_digest {
            return Err(RawEventIntegrityError::ContentDigestMismatch {
                expected: expected_digest,
                actual: self.content_digest,
            });
        }
        Ok(())
    }

    /// Consume this event into its owned [`RawEventParts`].
    #[must_use]
    pub fn into_parts(self) -> RawEventParts {
        RawEventParts {
            event_id: self.event_id,
            trajectory: self.trajectory,
            seq: self.seq,
            stream: self.stream,
            writer_seq: self.writer_seq,
            writer: self.writer,
            received_at: self.received_at,
            ingested_at: self.ingested_at,
            runtime: self.runtime,
            runtime_version: self.runtime_version,
            native_kind: self.native_kind,
            capture: self.capture,
            peer: self.peer,
            payload: self.payload,
            content_digest: self.content_digest,
            sdk_hint: self.sdk_hint,
            chain: self.chain,
        }
    }

    #[must_use]
    pub const fn event_id(&self) -> RawEventId {
        self.event_id
    }

    #[must_use]
    pub const fn trajectory(&self) -> TrajectoryId {
        self.trajectory
    }

    #[must_use]
    pub const fn seq(&self) -> RawSeq {
        self.seq
    }

    #[must_use]
    pub const fn stream(&self) -> StreamId {
        self.stream
    }

    #[must_use]
    pub const fn writer_seq(&self) -> WriterSeq {
        self.writer_seq
    }

    #[must_use]
    pub const fn writer(&self) -> Writer {
        self.writer
    }

    #[must_use]
    pub const fn received_at(&self) -> Option<Timestamp> {
        self.received_at
    }

    #[must_use]
    pub const fn ingested_at(&self) -> Timestamp {
        self.ingested_at
    }

    #[must_use]
    pub fn runtime(&self) -> &str {
        &self.runtime
    }

    #[must_use]
    pub fn runtime_version(&self) -> Option<&str> {
        self.runtime_version.as_deref()
    }

    #[must_use]
    pub fn native_kind(&self) -> &str {
        &self.native_kind
    }

    #[must_use]
    pub const fn capture(&self) -> &Capture {
        &self.capture
    }

    #[must_use]
    pub const fn peer(&self) -> Option<&PeerEvidence> {
        self.peer.as_ref()
    }

    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    #[must_use]
    pub const fn content_digest(&self) -> Digest {
        self.content_digest
    }

    #[must_use]
    pub const fn sdk_hint(&self) -> Option<&serde_json::Value> {
        self.sdk_hint.as_ref()
    }

    #[must_use]
    pub const fn chain(&self) -> Option<&ChainAnchor> {
        self.chain.as_ref()
    }
}

impl TryFrom<RawEventParts> for RawEvent {
    type Error = RawEventIntegrityError;

    fn try_from(parts: RawEventParts) -> Result<Self, Self::Error> {
        Self::from_stored(parts)
    }
}

/// Closed trust tier of the writer that captured a raw event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriterTier {
    Imported,
    SelfReport,
    Review,
    Gateway,
    Substrate,
}

impl WriterTier {
    /// Stable tier name matching its serde tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Imported => "imported",
            Self::SelfReport => "self_report",
            Self::Review => "review",
            Self::Gateway => "gateway",
            Self::Substrate => "substrate",
        }
    }
}

/// Who wrote a raw stream. The Harness writes no raw events: its own
/// judgments are derived results.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Writer {
    /// Endpoint Daemon hooks.
    Daemon,
    /// A model-traffic gateway.
    Gateway,
    /// An SDK client.
    Sdk,
    /// An imported transcript file or benchmark dataset.
    Import,
    /// A human approver or reviewer in the Console.
    ConsoleReview,
    /// The runtime census: agent-scope configuration only.
    Census,
    /// An OS-level observer.
    OsObserver,
}

impl Writer {
    /// Every writer kind defined in this crate.
    pub const ALL: [Self; 7] = [
        Self::Daemon,
        Self::Gateway,
        Self::Sdk,
        Self::Import,
        Self::ConsoleReview,
        Self::Census,
        Self::OsObserver,
    ];

    /// Stable writer name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Daemon => "daemon",
            Self::Gateway => "gateway",
            Self::Sdk => "sdk",
            Self::Import => "import",
            Self::ConsoleReview => "console_review",
            Self::Census => "census",
            Self::OsObserver => "os_observer",
        }
    }

    /// Trust tier of this writer, exhaustive beside [`Writer`].
    #[must_use]
    pub const fn tier(self) -> WriterTier {
        match self {
            Self::Import => WriterTier::Imported,
            Self::Daemon | Self::Sdk | Self::Census => WriterTier::SelfReport,
            Self::ConsoleReview => WriterTier::Review,
            Self::Gateway => WriterTier::Gateway,
            Self::OsObserver => WriterTier::Substrate,
        }
    }
}

/// What the writer knew about its own capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    pub writer_version: String,
    pub envelope_major: u32,
    #[serde(default)]
    pub envelope_minor: u32,
    /// Digest of the hook configuration in force, when the writer knows it.
    pub hook_config_digest: Option<Digest>,
    pub redaction: RedactionDescriptor,
    /// The writer cut the payload at its size cap.
    pub truncated: bool,
    /// What the payload was before the cut, when the writer recorded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_truncation: Option<PreTruncation>,
}

impl Default for Capture {
    fn default() -> Self {
        Self {
            writer_version: String::new(),
            envelope_major: ENVELOPE_MAJOR,
            envelope_minor: ENVELOPE_MINOR,
            hook_config_digest: None,
            redaction: RedactionDescriptor::default(),
            truncated: false,
            pre_truncation: None,
        }
    }
}

/// A truncated payload's length and digest before the writer cut it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreTruncation {
    pub bytes: u64,
    /// SHA-256 of the uncut bytes, after redaction.
    pub digest: Digest,
}

/// Cut `payload` to at most `cap` bytes, returning its length and digest
/// before the cut when one was made. The cut splits neither a UTF-8 code point
/// nor a redaction span: a span straddling `cap` moves the cut to its start, so
/// no partial marker is kept, and spans past the cut are dropped.
#[must_use]
pub fn truncate_to_cap(
    mut payload: Vec<u8>,
    cap: usize,
    spans: &mut Vec<RedactionSpan>,
) -> (Vec<u8>, Option<PreTruncation>) {
    if payload.len() <= cap {
        return (payload, None);
    }
    let pre = PreTruncation {
        bytes: payload.len() as u64,
        digest: Digest::sha256(&payload),
    };
    let text = std::str::from_utf8(&payload).ok();
    let mut end = cap;
    loop {
        let before = end;
        if let Some(text) = text {
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
        }
        let straddling = spans
            .iter()
            .filter(|span| span.start < end && end < span.end)
            .map(|span| span.start)
            .min();
        if let Some(start) = straddling {
            end = start;
        }
        if end == before {
            break;
        }
    }
    payload.truncate(end);
    spans.retain(|span| span.end <= end);
    (payload, Some(pre))
}

/// Cut `payload` to at most `cap` bytes as [`truncate_to_cap`] does, and keep
/// `redaction.replacements` and `redaction.rules` synchronized with the
/// retained prefix spans whenever `redaction.spans` accounted for every
/// replacement before the cut.
#[must_use]
pub fn truncate_redacted_to_cap(
    payload: Vec<u8>,
    cap: usize,
    redaction: &mut RedactionDescriptor,
) -> (Vec<u8>, Option<PreTruncation>) {
    let spans_complete = (redaction.spans.len() as u64) == u64::from(redaction.replacements);
    let (out, pre) = truncate_to_cap(payload, cap, &mut redaction.spans);
    if pre.is_some() && spans_complete {
        redaction.replacements = u32::try_from(redaction.spans.len()).unwrap_or(u32::MAX);
        redaction.rules.clear();
        for span in &redaction.spans {
            if !redaction.rules.contains(&span.rule) {
                redaction.rules.push(span.rule.clone());
            }
        }
    }
    (out, pre)
}

/// Byte span in a payload replaced by a scrub rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionSpan {
    pub start: usize,
    pub end: usize,
    pub rule: String,
}

/// The scrub rules that fired on a payload and how many values they replaced.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionDescriptor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redactor_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    #[serde(default)]
    pub replacements: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spans: Vec<RedactionSpan>,
}

impl RedactionDescriptor {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.replacements == 0 && self.rules.is_empty() && self.spans.is_empty()
    }

    /// Combine two redaction descriptors (for example, an edge scrub and a
    /// recorder pass), deduplicating rule names, preserving spans, taking the
    /// highest redactor version, and saturating replacement counts.
    #[must_use]
    pub fn merge(mut self, other: Self) -> Self {
        self.redactor_version = match (self.redactor_version, other.redactor_version) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        for rule in other.rules {
            if !self.rules.contains(&rule) {
                self.rules.push(rule);
            }
        }
        self.replacements = self.replacements.saturating_add(other.replacements);
        self.spans.extend(other.spans);
        self
    }
}
