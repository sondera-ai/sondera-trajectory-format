//! Storage-agnostic async export contracts ([`TrajectoryExportSource`] and
//! [`TrajectoryExportSink`]), generic cursor-fenced draining
//! ([`drain_pending_exports`]), and in-memory reference implementations for
//! contract testing.

use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use sondera_trajectory_record::{
    CanonicalBytes, ComponentState, ConfigComponent, ConfigFingerprint, ConfigGeneration,
    ConfigVersion, Derived, DerivedResult, DerivedSeq, Event, EventSeq, Generation,
    NormalizerVersion, Primitive, TrajectoryHead, try_jcs_digest,
};
use sondera_trajectory_transcript::{
    DerivedId, Digest, EventId, RawEvent, RawEventId, RawSeq, Timestamp, TrajectoryId, Writer,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static LEASE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Sentinel nil UUID rejected as an organization identifier.
pub const NIL_ORGANIZATION_ID: &str = "00000000-0000-0000-0000-000000000000";

/// Classification of a [`TrajectoryStoreError`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrajectoryStoreErrorKind {
    Conflict,
    InvalidInput,
    PermissionDenied,
    RateLimited,
    Unavailable,
    /// Failure that no retry clears until an operator changes the dataset,
    /// its configuration or the code (for example, a missing table or a
    /// query over its billing cap).
    Permanent,
    /// One trajectory's erasure lineage closure exceeded the sink's safety
    /// bound. Unlike [`Self::Permanent`], the failure belongs to that
    /// trajectory, so only it is quarantined.
    ErasureClosureExceeded,
}

/// Typed error returned by [`TrajectoryExportSource`], [`TrajectoryExportSink`],
/// and [`drain_pending_exports`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("trajectory store: {message}")]
pub struct TrajectoryStoreError {
    pub kind: TrajectoryStoreErrorKind,
    pub message: String,
}

impl TrajectoryStoreError {
    #[must_use]
    pub fn conflict(message: impl Into<String>) -> Self {
        Self {
            kind: TrajectoryStoreErrorKind::Conflict,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self {
            kind: TrajectoryStoreErrorKind::InvalidInput,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self {
            kind: TrajectoryStoreErrorKind::PermissionDenied,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn rate_limited(message: impl Into<String>) -> Self {
        Self {
            kind: TrajectoryStoreErrorKind::RateLimited,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            kind: TrajectoryStoreErrorKind::Unavailable,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn permanent(message: impl Into<String>) -> Self {
        Self {
            kind: TrajectoryStoreErrorKind::Permanent,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn erasure_closure_exceeded(message: impl Into<String>) -> Self {
        Self {
            kind: TrajectoryStoreErrorKind::ErasureClosureExceeded,
            message: message.into(),
        }
    }
}

/// Boxed async result returned by object-safe trajectory export traits.
pub type TrajectoryStoreFuture<'a, T> =
    futures::future::BoxFuture<'a, Result<T, TrajectoryStoreError>>;

/// Validate that `organization_id` is neither blank nor the nil sentinel UUID.
///
/// # Errors
/// Returns [`TrajectoryStoreErrorKind::InvalidInput`] for an empty,
/// whitespace-only, or nil-UUID organization identifier.
pub fn validate_organization_id(organization_id: &str) -> Result<(), TrajectoryStoreError> {
    if organization_id.trim().is_empty() || organization_id == NIL_ORGANIZATION_ID {
        return Err(TrajectoryStoreError::invalid_input(
            "organization_id must be non-empty and must not be the nil UUID",
        ));
    }
    Ok(())
}

/// The next position to export and the drainer epoch that owns it. Outlives
/// erasure as a sink-dedup tombstone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ExportCursor {
    pub next: u64,
    pub epoch: u64,
}

/// The stable identity of an exported row: its export cursor coordinate.
///
/// Delivery is at-least-once. A drainer that fails or restarts after a sink
/// append but before its cursor advance resends the same rows from the
/// durable cursor, so a sink keeps one row per key. A normalized event id
/// alone is not a key: each generation re-derives the same id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExportRowKey {
    Raw {
        trajectory: TrajectoryId,
        seq: RawSeq,
    },
    Normalized {
        trajectory: TrajectoryId,
        generation: Generation,
        seq: EventSeq,
    },
    Derived {
        trajectory: TrajectoryId,
        seq: DerivedSeq,
    },
}

/// A row a [`TrajectoryExportSink`] receives, with the key it deduplicates on
/// and the digest a redelivery under that key must repeat.
pub trait ExportRow {
    fn export_key(&self) -> ExportRowKey;

    fn export_digest(&self) -> Digest;
}

impl ExportRow for RawEvent {
    fn export_key(&self) -> ExportRowKey {
        ExportRowKey::Raw {
            trajectory: self.trajectory(),
            seq: self.seq(),
        }
    }

    fn export_digest(&self) -> Digest {
        self.content_digest()
    }
}

impl ExportRow for Event {
    fn export_key(&self) -> ExportRowKey {
        ExportRowKey::Normalized {
            trajectory: self.trajectory(),
            generation: self.generation(),
            seq: self.seq(),
        }
    }

    fn export_digest(&self) -> Digest {
        self.content_digest()
    }
}

impl ExportRow for DerivedResult {
    fn export_key(&self) -> ExportRowKey {
        ExportRowKey::Derived {
            trajectory: self.trajectory(),
            seq: self.seq(),
        }
    }

    fn export_digest(&self) -> Digest {
        self.content_digest()
    }
}

/// Authoritative active normalizer generation for one trajectory.
///
/// Every generation records its exact [`NormalizerVersion`] (including patch
/// and scrub version) rather than repeating it on every normalized event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationRecord {
    pub trajectory_id: TrajectoryId,
    pub active_generation: Generation,
    pub normalizer: NormalizerVersion,
    pub updated_at: Timestamp,
}

/// Content-addressed agent configuration component stored once per organization
/// (`config_blobs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigBlobRecord {
    pub fingerprint: ConfigFingerprint,
    pub component: ConfigComponent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_fingerprint: Option<Digest>,
    pub content: serde_json::Value,
    pub first_seen_at: Timestamp,
}

impl ConfigBlobRecord {
    /// Mint a [`ConfigBlobRecord`] by canonicalizing `content` under JCS and
    /// computing its [`ConfigFingerprint`].
    ///
    /// # Errors
    /// Returns [`TrajectoryStoreErrorKind::InvalidInput`] if `content` cannot
    /// be canonicalized under JCS.
    pub fn commit(
        component: ConfigComponent,
        card_fingerprint: Option<Digest>,
        content: serde_json::Value,
        first_seen_at: Timestamp,
    ) -> Result<Self, TrajectoryStoreError> {
        let canonical = CanonicalBytes::jcs(&content).map_err(|e| {
            TrajectoryStoreError::invalid_input(format!(
                "config blob content is not JCS-canonicalizable: {e}"
            ))
        })?;
        let fingerprint = ConfigFingerprint::of(component, &canonical);
        Ok(Self {
            fingerprint,
            component,
            card_fingerprint,
            content,
            first_seen_at,
        })
    }

    /// Verify that `fingerprint` matches the JCS canonical form of `content`.
    ///
    /// # Errors
    /// Returns [`TrajectoryStoreErrorKind::InvalidInput`] on mismatch or
    /// canonicalization failure.
    pub fn verify(&self) -> Result<(), TrajectoryStoreError> {
        let canonical = CanonicalBytes::jcs(&self.content).map_err(|e| {
            TrajectoryStoreError::invalid_input(format!(
                "config blob content is not JCS-canonicalizable: {e}"
            ))
        })?;
        let expected = ConfigFingerprint::of(self.component, &canonical);
        if self.fingerprint != expected {
            return Err(TrajectoryStoreError::invalid_input(format!(
                "config blob fingerprint mismatch: expected {}, got {}",
                expected.digest(),
                self.fingerprint.digest()
            )));
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct AgentConfigDigestContent<'a> {
    agent_id: &'a str,
    generation: ConfigGeneration,
    writer: Writer,
    components: &'a BTreeMap<ConfigComponent, ComponentState>,
}

/// Append-only agent-scope configuration version (`agent_config_versions`),
/// emitted by Console review or runtime census.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfigVersionRecord {
    pub agent_id: String,
    pub generation: ConfigGeneration,
    pub event_id: EventId,
    pub writer: Writer,
    pub components: BTreeMap<ConfigComponent, ComponentState>,
    pub content_digest: Digest,
    pub recorded_at: Timestamp,
}

impl AgentConfigVersionRecord {
    /// Mint a verified [`AgentConfigVersionRecord`], validating `agent_id`,
    /// [`ConfigVersion`] invariants, and computing `content_digest`.
    ///
    /// # Errors
    /// Returns [`TrajectoryStoreErrorKind::InvalidInput`] on empty `agent_id`,
    /// invalid generation-0 components, or canonicalization failure.
    pub fn commit(
        agent_id: impl Into<String>,
        generation: ConfigGeneration,
        event_id: EventId,
        writer: Writer,
        components: BTreeMap<ConfigComponent, ComponentState>,
        recorded_at: Timestamp,
    ) -> Result<Self, TrajectoryStoreError> {
        let agent_id = agent_id.into();
        if agent_id.trim().is_empty() {
            return Err(TrajectoryStoreError::invalid_input(
                "agent_id must not be blank",
            ));
        }
        let _ = ConfigVersion::from_parts(generation, components.clone()).map_err(|e| {
            TrajectoryStoreError::invalid_input(format!("invalid agent config version: {e}"))
        })?;
        let content_digest = try_jcs_digest(&AgentConfigDigestContent {
            agent_id: &agent_id,
            generation,
            writer,
            components: &components,
        })
        .map_err(|e| {
            TrajectoryStoreError::invalid_input(format!(
                "agent config version is not JCS-canonicalizable: {e}"
            ))
        })?;
        Ok(Self {
            agent_id,
            generation,
            event_id,
            writer,
            components,
            content_digest,
            recorded_at,
        })
    }

    /// Verify `agent_id`, [`ConfigVersion`] invariants, and `content_digest`.
    ///
    /// # Errors
    /// Returns [`TrajectoryStoreErrorKind::InvalidInput`] on any mismatch.
    pub fn verify(&self) -> Result<(), TrajectoryStoreError> {
        if self.agent_id.trim().is_empty() {
            return Err(TrajectoryStoreError::invalid_input(
                "agent_id must not be blank",
            ));
        }
        let _ =
            ConfigVersion::from_parts(self.generation, self.components.clone()).map_err(|e| {
                TrajectoryStoreError::invalid_input(format!("invalid agent config version: {e}"))
            })?;
        let expected = try_jcs_digest(&AgentConfigDigestContent {
            agent_id: &self.agent_id,
            generation: self.generation,
            writer: self.writer,
            components: &self.components,
        })
        .map_err(|e| {
            TrajectoryStoreError::invalid_input(format!(
                "agent config version is not JCS-canonicalizable: {e}"
            ))
        })?;
        if self.content_digest != expected {
            return Err(TrajectoryStoreError::invalid_input(format!(
                "agent config version content digest mismatch: expected {expected}, got {}",
                self.content_digest
            )));
        }
        Ok(())
    }
}

/// Outcome of a single sink append call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkWriteOutcome {
    pub rows_written: u64,
    pub rows_quarantined: u64,
    pub batch_id: String,
    pub committed_at: Timestamp,
}

/// Row counts deleted by [`TrajectoryExportSink::erase_trajectories`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ErasureSinkReport {
    pub raw_deleted: u64,
    pub normalized_deleted: u64,
    pub derived_deleted: u64,
    pub quarantined_deleted: u64,
}

impl ErasureSinkReport {
    #[must_use]
    pub const fn new(raw_deleted: u64, normalized_deleted: u64, derived_deleted: u64) -> Self {
        Self {
            raw_deleted,
            normalized_deleted,
            derived_deleted,
            quarantined_deleted: 0,
        }
    }

    #[must_use]
    pub const fn with_quarantined_deleted(mut self, quarantined_deleted: u64) -> Self {
        self.quarantined_deleted = quarantined_deleted;
        self
    }

    #[must_use]
    pub const fn saturating_add(self, other: Self) -> Self {
        Self {
            raw_deleted: self.raw_deleted.saturating_add(other.raw_deleted),
            normalized_deleted: self
                .normalized_deleted
                .saturating_add(other.normalized_deleted),
            derived_deleted: self.derived_deleted.saturating_add(other.derived_deleted),
            quarantined_deleted: self
                .quarantined_deleted
                .saturating_add(other.quarantined_deleted),
        }
    }
}

/// Destination for exported STF primitives, trajectory heads, generation flips,
/// versioned agent configuration, and erasure propagation. Every call scopes
/// strictly to one `organization_id`.
///
/// Appends are at-least-once. A sink either keeps one row per
/// [`ExportRowKey`], treating a redelivered key as written, or stores the
/// duplicates and its readers collapse them on that key. The same key with a
/// different [`ExportRow::export_digest`] is a `Conflict`, never an overwrite.
pub trait TrajectoryExportSink: Send + Sync + fmt::Debug {
    /// Append raw source events (Transcript layer) belonging to `organization_id`.
    fn append_raw<'a>(
        &'a self,
        organization_id: &'a str,
        events: &'a [RawEvent],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome>;

    /// Append normalized events (Trajectory layer) belonging to `organization_id`.
    fn append_normalized<'a>(
        &'a self,
        organization_id: &'a str,
        events: &'a [Event],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome>;

    /// Append derived results (Derivation layer) belonging to `organization_id`.
    fn append_derived<'a>(
        &'a self,
        organization_id: &'a str,
        results: &'a [DerivedResult],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome>;

    /// Record a batch of active normalizer generation pointers for one
    /// organization.
    fn record_generations<'a>(
        &'a self,
        organization_id: &'a str,
        records: &'a [GenerationRecord],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome>;

    /// Record trajectory-level head metadata (`agent`, `host`, `writer`,
    /// fork coordinates) lifted off per-event normalized rows.
    fn record_trajectory_heads<'a>(
        &'a self,
        organization_id: &'a str,
        heads: &'a [TrajectoryHead],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome>;

    /// Append content-addressed agent configuration blobs (`config_blobs`).
    fn append_config_blobs<'a>(
        &'a self,
        organization_id: &'a str,
        blobs: &'a [ConfigBlobRecord],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome>;

    /// Append agent-scope configuration versions (`agent_config_versions`).
    fn append_agent_config_versions<'a>(
        &'a self,
        organization_id: &'a str,
        versions: &'a [AgentConfigVersionRecord],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome>;

    /// Erase a batch of trajectories and their cross-trajectory lineage closure
    /// for one organization. The drainer re-runs an erasure when a row landed
    /// while it completed, so the closure must still reach a row originating
    /// from a raw event of a target trajectory that an earlier run deleted.
    fn erase_trajectories<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory_ids: &'a [TrajectoryId],
    ) -> TrajectoryStoreFuture<'a, ErasureSinkReport>;

    /// Erase content-addressed configuration blobs holding subject data so
    /// readers resolve those fingerprints to `Unknown { reason: Erased }`.
    fn erase_config_blobs<'a>(
        &'a self,
        organization_id: &'a str,
        fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, u64>;
}

/// Authoritative source store drained into a [`TrajectoryExportSink`].
pub trait TrajectoryExportSource: Send + Sync + fmt::Debug {
    /// Pending trajectories and their pending-mark versions, oldest first.
    fn pending_exports<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<(TrajectoryId, u64)>>;

    /// Authoritative active normalizer generation for `trajectory`, or `None`
    /// when the trajectory has no head or has been erased.
    fn active_generation<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<GenerationRecord>>;

    /// Trajectory-level head metadata for `trajectory`, if recorded.
    fn trajectory_head<'a>(
        &'a self,
        organization_id: &'a str,
        _trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<TrajectoryHead>> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(None)
        })
    }

    /// Last active generation pointer already exported to the sink for
    /// `trajectory`, used to avoid appending duplicate unchanged
    /// `trajectory_generations` rows on repeated drain passes.
    fn last_exported_generation<'a>(
        &'a self,
        organization_id: &'a str,
        _trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<Generation>> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(None)
        })
    }

    /// Record that `generation` has been published to the sink for `trajectory`.
    fn mark_generation_exported<'a>(
        &'a self,
        organization_id: &'a str,
        _trajectory: TrajectoryId,
        _generation: Generation,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(())
        })
    }

    /// Digest of the head last exported to the sink for `trajectory`, used to
    /// avoid appending an unchanged `trajectory_heads` row on repeated drain
    /// passes.
    fn last_exported_head<'a>(
        &'a self,
        organization_id: &'a str,
        _trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<Digest>> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(None)
        })
    }

    /// Record that the head with `digest` has been published to the sink for
    /// `trajectory`.
    fn mark_head_exported<'a>(
        &'a self,
        organization_id: &'a str,
        _trajectory: TrajectoryId,
        _digest: Digest,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(())
        })
    }

    /// The trajectory that owns each raw event in `raw_ids`, for every id this
    /// source has ever held. Ownership outlives erasure, like an export
    /// cursor: the drainer resolves a normalized row's raw origin to fence it
    /// against its owner's erasure, and the owner may already be erased. Ids
    /// the source never held are absent from the result.
    fn raw_event_trajectories<'a>(
        &'a self,
        organization_id: &'a str,
        raw_ids: &'a [RawEventId],
    ) -> TrajectoryStoreFuture<'a, BTreeMap<RawEventId, TrajectoryId>>;

    /// Read up to `limit` committed raw events with `seq >= from_seq` in
    /// ascending order. A sequence number allocated to an uncommitted write is
    /// absent, and the drainer stops at that gap.
    fn read_raw_from<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        from_seq: RawSeq,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<RawEvent>>;

    /// Every generation of `trajectory` holding normalized events, active or
    /// not. A derived result can cite an event of a generation that is no
    /// longer active, so the drainer exports each one.
    fn normalized_generations<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, BTreeSet<Generation>>;

    /// Read up to `limit` normalized events in `generation` with
    /// `seq >= from_seq` in ascending order.
    fn read_normalized_from<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        generation: Generation,
        from_seq: EventSeq,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<Event>>;

    /// Read up to `limit` derived results with `seq >= from_seq` in ascending
    /// order.
    fn read_derived_from<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        from_seq: DerivedSeq,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<DerivedResult>>;

    /// Claim export cursors for a wave of `(trajectory, generation)` targets
    /// under one primitive, incrementing each fencing epoch and returning
    /// cursors in the same order as `targets`.
    fn claim_export_cursors<'a>(
        &'a self,
        organization_id: &'a str,
        primitive: Primitive,
        targets: &'a [(TrajectoryId, Generation)],
    ) -> TrajectoryStoreFuture<'a, Vec<ExportCursor>>;

    /// Compare-and-set export cursors for a batch of
    /// `(trajectory, generation, expected, new_next)` updates under one
    /// primitive, each within its claimed epoch, returning updated cursors in
    /// the same order as `updates`.
    fn advance_export_cursors<'a>(
        &'a self,
        organization_id: &'a str,
        primitive: Primitive,
        updates: &'a [(TrajectoryId, Generation, ExportCursor, u64)],
    ) -> TrajectoryStoreFuture<'a, Vec<ExportCursor>>;

    /// Clear each `(trajectory, version)` pending mark only if it is still at
    /// `version`, returning the count of marks cleared.
    fn clear_export_pending_batch<'a>(
        &'a self,
        organization_id: &'a str,
        entries: &'a [(TrajectoryId, u64)],
    ) -> TrajectoryStoreFuture<'a, u64>;

    /// Pending content-addressed configuration blobs not yet exported.
    fn pending_config_blobs<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<ConfigBlobRecord>> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(Vec::new())
        })
    }

    /// Mark configuration blobs as exported to the sink.
    fn mark_config_blobs_exported<'a>(
        &'a self,
        organization_id: &'a str,
        _fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(())
        })
    }

    /// Pending agent-scope configuration versions not yet exported.
    fn pending_agent_config_versions<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<AgentConfigVersionRecord>> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(Vec::new())
        })
    }

    /// Mark agent-scope configuration versions as exported to the sink.
    fn mark_agent_config_versions_exported<'a>(
        &'a self,
        organization_id: &'a str,
        _event_ids: &'a [EventId],
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(())
        })
    }

    /// Erased configuration blob fingerprints awaiting sink propagation.
    fn erased_config_blobs<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<ConfigFingerprint>> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(Vec::new())
        })
    }

    /// Mark configuration blob erasures as propagated to the sink.
    fn mark_config_blob_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        _fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(())
        })
    }

    /// Subset of `fingerprints` that have an erasure tombstone in this source,
    /// whether or not that erasure has already been propagated to the sink.
    fn erased_config_blobs_in<'a>(
        &'a self,
        organization_id: &'a str,
        _fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, BTreeSet<ConfigFingerprint>> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(BTreeSet::new())
        })
    }

    /// Clear config-blob erasure-propagated marks so the next erasure pass
    /// re-runs `sink.erase_config_blobs` when an in-flight append raced erasure.
    fn clear_config_blob_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        _fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(())
        })
    }

    /// Sequence numbers within `(trajectory, primitive, generation)` that were
    /// permanently deleted by cross-trajectory erasure while `trajectory`
    /// remained live, allowing the drainer to advance past intentional erasure
    /// holes without treating them as uncommitted writer gaps.
    fn erased_seqs_in<'a>(
        &'a self,
        organization_id: &'a str,
        _trajectory: TrajectoryId,
        _primitive: Primitive,
        _generation: Generation,
        _from_seq: u64,
        _to_seq_exclusive: u64,
    ) -> TrajectoryStoreFuture<'a, BTreeSet<u64>> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(BTreeSet::new())
        })
    }

    /// Trajectories with unpropagated erasure tombstones to propagate to the sink.
    fn erased_trajectories<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<TrajectoryId>>;

    /// Record that the erasure tombstone for `trajectory` has been propagated
    /// to the export sink, so [`Self::erased_trajectories`] stops returning it.
    fn mark_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, ()>;

    /// The subset of `trajectories` that have an erasure tombstone in this
    /// source, whether or not that erasure has already been propagated to the
    /// sink. An in-flight drainer uses it to skip erased trajectories before
    /// appending and to re-arm propagation when an erasure committed
    /// mid-append, so answering from unpropagated tombstones alone re-exports
    /// erased rows.
    fn erased_in<'a>(
        &'a self,
        organization_id: &'a str,
        trajectories: &'a [TrajectoryId],
    ) -> TrajectoryStoreFuture<'a, BTreeSet<TrajectoryId>>;

    /// Clear a trajectory's erasure-propagated mark so the next erasure pass
    /// re-runs `sink.erase_trajectories`: an in-flight append raced the erasure
    /// and may have re-written rows to the sink.
    fn clear_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, ()>;

    /// Quarantine an erasure that fails for a reason belonging to `trajectory`
    /// alone ([`TrajectoryStoreErrorKind::ErasureClosureExceeded`]) so
    /// subsequent drain passes do not rescan it until an operator remediates
    /// it.
    fn quarantine_erasure<'a>(
        &'a self,
        organization_id: &'a str,
        _trajectory: TrajectoryId,
        _reason: &'a str,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(())
        })
    }

    /// Register or extend an in-flight export lease covering `trajectories`
    /// until `expires_at`. Calling with an existing `lease_id` replaces its
    /// covered trajectory set and expiration, so a wave both covers
    /// cross-trajectory cited trajectories discovered mid-wave and keeps its
    /// lease alive past the first expiration.
    /// If a drainer crashes between sink append and post-append erasure
    /// re-check, [`Self::resweep_expired_leases`] re-arms erasure for any
    /// trajectory erased while the lease was open.
    fn begin_export_lease<'a>(
        &'a self,
        organization_id: &'a str,
        _lease_id: &'a str,
        _trajectories: &'a [TrajectoryId],
        _expires_at: Timestamp,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(())
        })
    }

    /// Release an active export lease after all appends and post-append
    /// erasure checks have finished cleanly.
    fn end_export_lease<'a>(
        &'a self,
        organization_id: &'a str,
        _lease_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(())
        })
    }

    /// Reap expired unclosed export leases at `now`, clearing
    /// `erasure_propagated` for any erased trajectory covered by an expired
    /// lease so the next erasure pass re-sweeps the sink. Returns the
    /// trajectories re-armed for erasure.
    fn resweep_expired_leases<'a>(
        &'a self,
        organization_id: &'a str,
        _now: Timestamp,
    ) -> TrajectoryStoreFuture<'a, Vec<TrajectoryId>> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            Ok(Vec::new())
        })
    }
}

/// Configuration for [`drain_pending_exports`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainOptions {
    /// Maximum rows read per page from the source store.
    pub page_size: usize,
    /// Number of pending trajectories grouped into one cross-trajectory export
    /// wave so rows from many trajectories pack into shared sink append calls.
    pub batch_trajectories: usize,
    /// Target maximum rows accumulated across trajectories before flushing one
    /// sink append call (`append_raw`, `append_normalized`, `append_derived`).
    pub batch_rows: usize,
    /// Maximum number of disjoint trajectory waves drained concurrently.
    pub max_concurrency: usize,
    /// Maximum trajectories combined into one batched sink erasure call.
    pub erasure_batch_size: usize,
    /// Lease duration for in-flight wave exports; expired unclosed leases
    /// trigger a post-crash erasure re-sweep on subsequent drains.
    pub export_lease_ttl: Duration,
}

impl Default for DrainOptions {
    fn default() -> Self {
        Self {
            page_size: 1_000,
            batch_trajectories: 256,
            batch_rows: 5_000,
            max_concurrency: 4,
            erasure_batch_size: 64,
            export_lease_ttl: Duration::from_secs(300),
        }
    }
}

/// Cumulative progress snapshot emitted after each completed wave in
/// [`drain_pending_exports_with_progress`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainProgress {
    pub organization_id: String,
    pub waves_completed: usize,
    pub total_waves: usize,
    pub trajectories_drained: u64,
    pub total_trajectories: u64,
    pub raw_exported: u64,
    pub normalized_exported: u64,
    pub derived_exported: u64,
    pub generations_recorded: u64,
    pub rows_quarantined: u64,
}

/// Which work unit failed during [`drain_pending_exports`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportFailureTarget {
    /// A batch wave of pending trajectories failed to drain.
    Wave { trajectories: Vec<TrajectoryId> },
    /// Propagating an erasure tombstone for one trajectory failed.
    Erasure { trajectory_id: TrajectoryId },
    /// Exporting or erasing versioned agent configuration failed.
    Config,
}

/// One per-target error collected during [`drain_pending_exports`] without
/// aborting unrelated waves or erasures.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportFailure {
    pub target: ExportFailureTarget,
    pub error: TrajectoryStoreError,
}

/// Summary counts from one [`drain_pending_exports`] pass.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DrainReport {
    pub trajectories_drained: u64,
    pub pending_cleared: u64,
    pub raw_exported: u64,
    pub normalized_exported: u64,
    pub derived_exported: u64,
    pub generations_recorded: u64,
    pub heads_recorded: u64,
    pub config_blobs_exported: u64,
    pub agent_config_versions_exported: u64,
    pub rows_quarantined: u64,
    pub trajectories_erased: u64,
    pub raw_deleted: u64,
    pub normalized_deleted: u64,
    pub derived_deleted: u64,
    pub quarantined_deleted: u64,
    pub config_blobs_deleted: u64,
    /// Per-wave and per-erasure failures collected during this drain pass.
    pub failures: Vec<ExportFailure>,
}

impl DrainReport {
    fn add_wave_counts(&mut self, other: &Self) {
        self.trajectories_drained = self
            .trajectories_drained
            .saturating_add(other.trajectories_drained);
        self.pending_cleared = self.pending_cleared.saturating_add(other.pending_cleared);
        self.raw_exported = self.raw_exported.saturating_add(other.raw_exported);
        self.normalized_exported = self
            .normalized_exported
            .saturating_add(other.normalized_exported);
        self.derived_exported = self.derived_exported.saturating_add(other.derived_exported);
        self.generations_recorded = self
            .generations_recorded
            .saturating_add(other.generations_recorded);
        self.heads_recorded = self.heads_recorded.saturating_add(other.heads_recorded);
        self.rows_quarantined = self.rows_quarantined.saturating_add(other.rows_quarantined);
    }
}

fn next_position(current: u64, last_seq: u64) -> Result<u64, TrajectoryStoreError> {
    let new_next = last_seq
        .checked_add(1)
        .ok_or_else(|| TrajectoryStoreError::invalid_input("export sequence overflow"))?;
    if new_next <= current {
        return Err(TrajectoryStoreError::conflict(
            "source returned records that do not advance the export cursor",
        ));
    }
    Ok(new_next)
}

trait DrainableRow: Sized {
    const PRIMITIVE: Primitive;

    fn trajectory_id(&self) -> TrajectoryId;

    fn seq(&self) -> u64;

    /// Every trajectory referenced by this row (primary trajectory plus any
    /// cross-trajectory inputs or seed origin) so erasure fences cover all
    /// cited trajectories.
    fn cited_trajectories(&self) -> Vec<TrajectoryId> {
        vec![self.trajectory_id()]
    }

    /// Raw events this row was derived from, whose owning trajectories the
    /// source resolves into the row's fence.
    fn origin_raw_ids(&self) -> Vec<RawEventId> {
        Vec::new()
    }

    fn verify_integrity(&self) -> Result<(), TrajectoryStoreError>;

    fn read_page<'a>(
        source: &'a dyn TrajectoryExportSource,
        organization_id: &'a str,
        trajectory_id: TrajectoryId,
        generation: Generation,
        next: u64,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<Self>>;

    fn append_page<'a>(
        sink: &'a dyn TrajectoryExportSink,
        organization_id: &'a str,
        page: &'a [Self],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome>;
}

impl DrainableRow for RawEvent {
    const PRIMITIVE: Primitive = Primitive::Raw;

    fn trajectory_id(&self) -> TrajectoryId {
        self.trajectory()
    }

    fn seq(&self) -> u64 {
        self.seq().get()
    }

    fn verify_integrity(&self) -> Result<(), TrajectoryStoreError> {
        self.verify()
            .map_err(|e| TrajectoryStoreError::invalid_input(format!("raw event integrity: {e}")))
    }

    fn read_page<'a>(
        source: &'a dyn TrajectoryExportSource,
        organization_id: &'a str,
        trajectory_id: TrajectoryId,
        _generation: Generation,
        next: u64,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<Self>> {
        source.read_raw_from(organization_id, trajectory_id, RawSeq::new(next), limit)
    }

    fn append_page<'a>(
        sink: &'a dyn TrajectoryExportSink,
        organization_id: &'a str,
        page: &'a [Self],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
        sink.append_raw(organization_id, page)
    }
}

impl DrainableRow for Event {
    const PRIMITIVE: Primitive = Primitive::Normalized;

    fn trajectory_id(&self) -> TrajectoryId {
        self.trajectory()
    }

    fn seq(&self) -> u64 {
        self.seq().get()
    }

    // A row routed to a child trajectory can keep its parent's raw event as
    // origin, and erasing the parent erases the row.
    fn origin_raw_ids(&self) -> Vec<RawEventId> {
        self.origin().raw.iter().copied().collect()
    }

    fn verify_integrity(&self) -> Result<(), TrajectoryStoreError> {
        self.verify().map_err(|e| {
            TrajectoryStoreError::invalid_input(format!("normalized event integrity: {e}"))
        })
    }

    fn read_page<'a>(
        source: &'a dyn TrajectoryExportSource,
        organization_id: &'a str,
        trajectory_id: TrajectoryId,
        generation: Generation,
        next: u64,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<Self>> {
        source.read_normalized_from(
            organization_id,
            trajectory_id,
            generation,
            EventSeq::new(next),
            limit,
        )
    }

    fn append_page<'a>(
        sink: &'a dyn TrajectoryExportSink,
        organization_id: &'a str,
        page: &'a [Self],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
        sink.append_normalized(organization_id, page)
    }
}

impl DrainableRow for DerivedResult {
    const PRIMITIVE: Primitive = Primitive::Derived;

    fn trajectory_id(&self) -> TrajectoryId {
        self.trajectory()
    }

    fn seq(&self) -> u64 {
        self.seq().get()
    }

    fn cited_trajectories(&self) -> Vec<TrajectoryId> {
        let mut tids = self.references().trajectories;
        tids.insert(self.trajectory());
        tids.into_iter().collect()
    }

    fn verify_integrity(&self) -> Result<(), TrajectoryStoreError> {
        self.verify().map_err(|e| {
            TrajectoryStoreError::invalid_input(format!("derived result integrity: {e}"))
        })
    }

    fn read_page<'a>(
        source: &'a dyn TrajectoryExportSource,
        organization_id: &'a str,
        trajectory_id: TrajectoryId,
        _generation: Generation,
        next: u64,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<Self>> {
        source.read_derived_from(organization_id, trajectory_id, DerivedSeq::new(next), limit)
    }

    fn append_page<'a>(
        sink: &'a dyn TrajectoryExportSink,
        organization_id: &'a str,
        page: &'a [Self],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
        sink.append_derived(organization_id, page)
    }
}

struct WaveCursorState {
    trajectory_id: TrajectoryId,
    generation: Generation,
    cursor: ExportCursor,
}

/// The clock a drain reads lease expirations and re-sweep times from.
type DrainClock<'a> = &'a (dyn Fn() -> Timestamp + Send + Sync);

struct WaveLeaseContext<'a> {
    lease_id: &'a str,
    clock: DrainClock<'a>,
    ttl: jiff::SignedDuration,
    expires_at: Timestamp,
    leased_tids: &'a mut BTreeSet<TrajectoryId>,
}

impl WaveLeaseContext<'_> {
    /// Ahead of a sink write, make the lease cover `trajectories` and outlive
    /// the write's start. The expiration is read from the clock here: one
    /// fixed at wave start lets another drainer reap the lease of a wave that
    /// is still appending after one TTL.
    async fn cover(
        &mut self,
        source: &dyn TrajectoryExportSource,
        organization_id: &str,
        trajectories: &[TrajectoryId],
    ) -> Result<(), TrajectoryStoreError> {
        let now = (self.clock)();
        let covered = trajectories
            .iter()
            .all(|tid| self.leased_tids.contains(tid));
        // Renewing at half-life keeps lease writes to about two per TTL.
        if covered && self.expires_at.duration_since(now) > self.ttl / 2 {
            return Ok(());
        }
        self.leased_tids.extend(trajectories.iter().copied());
        let all_leased: Vec<TrajectoryId> = self.leased_tids.iter().copied().collect();
        let expires_at = now + self.ttl;
        source
            .begin_export_lease(organization_id, self.lease_id, &all_leased, expires_at)
            .await?;
        self.expires_at = expires_at;
        Ok(())
    }
}

struct FlushBatchResult {
    written: u64,
    quarantined: u64,
    skipped_indices: BTreeSet<usize>,
}

/// Pre-write half of the erasure fence: drop every item whose trajectory has an
/// erasure tombstone.
async fn retain_unerased<T>(
    source: &dyn TrajectoryExportSource,
    organization_id: &str,
    items: &mut Vec<T>,
    trajectory_of: impl Fn(&T) -> TrajectoryId,
) -> Result<(), TrajectoryStoreError> {
    if items.is_empty() {
        return Ok(());
    }
    let trajectories: Vec<TrajectoryId> = items.iter().map(&trajectory_of).collect();
    let erased = source.erased_in(organization_id, &trajectories).await?;
    items.retain(|item| !erased.contains(&trajectory_of(item)));
    Ok(())
}

/// Post-write half of the erasure fence: an erasure that committed while the
/// write was in flight may already be marked propagated, so re-arm it for the
/// next erasure pass. Returns the erased subset of `trajectories`.
async fn rearm_erased(
    source: &dyn TrajectoryExportSource,
    organization_id: &str,
    trajectories: &[TrajectoryId],
) -> Result<BTreeSet<TrajectoryId>, TrajectoryStoreError> {
    let erased = source.erased_in(organization_id, trajectories).await?;
    for &tid in &erased {
        source
            .clear_erasure_propagated(organization_id, tid)
            .await?;
    }
    Ok(erased)
}

/// Each row's erasure fence: its cited trajectories plus the owners of its raw
/// origin. A raw origin the source cannot resolve fails the batch, since no
/// fence could cover it.
async fn row_fences<T: DrainableRow>(
    source: &dyn TrajectoryExportSource,
    organization_id: &str,
    rows: &[T],
) -> Result<Vec<BTreeSet<TrajectoryId>>, TrajectoryStoreError> {
    let raw_ids: Vec<RawEventId> = rows
        .iter()
        .flat_map(T::origin_raw_ids)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let owners = if raw_ids.is_empty() {
        BTreeMap::new()
    } else {
        source
            .raw_event_trajectories(organization_id, &raw_ids)
            .await?
    };
    rows.iter()
        .map(|row| {
            let mut fence: BTreeSet<TrajectoryId> = row.cited_trajectories().into_iter().collect();
            for raw_id in row.origin_raw_ids() {
                let owner = owners.get(&raw_id).ok_or_else(|| {
                    TrajectoryStoreError::conflict(format!(
                        "row {} of trajectory {} originates from raw event {raw_id}, which the source never held",
                        row.seq(),
                        row.trajectory_id()
                    ))
                })?;
                fence.insert(*owner);
            }
            Ok(fence)
        })
        .collect()
}

fn fenced_trajectories(fences: &[BTreeSet<TrajectoryId>]) -> Vec<TrajectoryId> {
    fences
        .iter()
        .flatten()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

async fn flush_wave_batch<T: DrainableRow>(
    source: &dyn TrajectoryExportSource,
    sink: &dyn TrajectoryExportSink,
    organization_id: &str,
    states: &mut [WaveCursorState],
    rows: &mut Vec<T>,
    pending_advances: &mut BTreeMap<usize, u64>,
    lease: &mut WaveLeaseContext<'_>,
) -> Result<FlushBatchResult, TrajectoryStoreError> {
    if rows.is_empty() {
        return Ok(FlushBatchResult {
            written: 0,
            quarantined: 0,
            skipped_indices: BTreeSet::new(),
        });
    }

    let mut skipped_indices: BTreeSet<usize> = BTreeSet::new();

    // Re-check erasure status across every primary, cited and raw-origin
    // trajectory before sending rows to the sink so an in-flight drainer never
    // appends rows for (or derived from) a trajectory erased after page read.
    let mut fences = row_fences(source, organization_id, rows).await?;
    let mut batch_tids = fenced_trajectories(&fences);
    let erased_before = source.erased_in(organization_id, &batch_tids).await?;
    if !erased_before.is_empty() {
        let affected_primaries: BTreeSet<TrajectoryId> = rows
            .iter()
            .zip(&fences)
            .filter(|(_, fence)| fence.iter().any(|tid| erased_before.contains(tid)))
            .map(|(row, _)| row.trajectory_id())
            .collect();
        // An affected primary keeps its cursor, so none of its rows may land:
        // the ones citing nothing erased would be appended again every pass
        // until the fence lifts.
        let kept: Vec<(T, BTreeSet<TrajectoryId>)> = rows
            .drain(..)
            .zip(fences)
            .filter(|(row, _)| !affected_primaries.contains(&row.trajectory_id()))
            .collect();
        (*rows, fences) = kept.into_iter().unzip();
        for &idx in pending_advances.keys() {
            let tid = states[idx].trajectory_id;
            if erased_before.contains(&tid) || affected_primaries.contains(&tid) {
                skipped_indices.insert(idx);
            }
        }
        pending_advances.retain(|&idx, _| !skipped_indices.contains(&idx));
        if rows.is_empty() {
            return Ok(FlushBatchResult {
                written: 0,
                quarantined: 0,
                skipped_indices,
            });
        }
        batch_tids = fenced_trajectories(&fences);
    }

    // Rows may cite cross-trajectory targets this wave's lease does not cover
    // yet; a crash before the post-append erasure check must still re-arm
    // them when the lease expires.
    lease.cover(source, organization_id, &batch_tids).await?;

    let outcome = T::append_page(sink, organization_id, rows).await?;

    // Runs before the cursor advance, so a trajectory erased mid-append (or
    // citing one) keeps its cursor and the next erasure pass deletes the rows
    // that just landed.
    let erased_after = rearm_erased(source, organization_id, &batch_tids).await?;
    let mut primaries_citing_erased = BTreeSet::new();
    if !erased_after.is_empty() {
        for (row, fence) in rows.iter().zip(&fences) {
            if fence.iter().any(|tid| erased_after.contains(tid)) {
                primaries_citing_erased.insert(row.trajectory_id());
            }
        }
    }

    let mut taken: Vec<(usize, u64)> = Vec::with_capacity(pending_advances.len());
    for (idx, new_next) in std::mem::take(pending_advances) {
        let tid = states[idx].trajectory_id;
        if erased_after.contains(&tid) || primaries_citing_erased.contains(&tid) {
            skipped_indices.insert(idx);
        } else {
            taken.push((idx, new_next));
        }
    }
    if !taken.is_empty() {
        let updates: Vec<(TrajectoryId, Generation, ExportCursor, u64)> = taken
            .iter()
            .map(|&(idx, new_next)| {
                let st = &states[idx];
                (st.trajectory_id, st.generation, st.cursor, new_next)
            })
            .collect();
        let updated_cursors = source
            .advance_export_cursors(organization_id, T::PRIMITIVE, &updates)
            .await?;
        if updated_cursors.len() != taken.len() {
            return Err(TrajectoryStoreError::unavailable(format!(
                "advance_export_cursors returned {} cursors for {} updates",
                updated_cursors.len(),
                taken.len()
            )));
        }
        for ((idx, _), cursor) in taken.into_iter().zip(updated_cursors) {
            states[idx].cursor = cursor;
        }
    }
    rows.clear();
    Ok(FlushBatchResult {
        written: outcome.rows_written,
        quarantined: outcome.rows_quarantined,
        skipped_indices,
    })
}

struct StreamDrainOutput {
    exported: u64,
    quarantined: u64,
    gapped_trajectories: BTreeSet<TrajectoryId>,
    skipped_trajectories: BTreeSet<TrajectoryId>,
}

/// Extract the longest gapless committed prefix starting at `expected_start`,
/// skipping sequence numbers known to be permanently removed by
/// cross-trajectory erasure (`erased_seqs`), returning `(contiguous_rows, hit_gap)`.
///
/// Fails with `Conflict` if any row precedes `expected_start` or has a
/// duplicate/regressing sequence number.
fn take_gapless_prefix<T: DrainableRow>(
    page: Vec<T>,
    expected_start: u64,
    erased_seqs: &BTreeSet<u64>,
) -> Result<(Vec<T>, bool), TrajectoryStoreError> {
    let mut contiguous = Vec::with_capacity(page.len());
    let mut expected = expected_start;
    let mut hit_gap = false;

    for row in page {
        let seq = row.seq();
        if seq < expected {
            return Err(TrajectoryStoreError::conflict(format!(
                "source returned out-of-order or duplicate sequence {seq} (expected >= {expected})"
            )));
        }
        while expected < seq && erased_seqs.contains(&expected) {
            expected = expected
                .checked_add(1)
                .ok_or_else(|| TrajectoryStoreError::invalid_input("export sequence overflow"))?;
        }
        if seq > expected {
            hit_gap = true;
            break;
        }
        row.verify_integrity()?;
        contiguous.push(row);
        expected = seq
            .checked_add(1)
            .ok_or_else(|| TrajectoryStoreError::invalid_input("export sequence overflow"))?;
    }

    Ok((contiguous, hit_gap))
}

async fn drain_wave_stream<T: DrainableRow>(
    source: &dyn TrajectoryExportSource,
    sink: &dyn TrajectoryExportSink,
    organization_id: &str,
    targets: &[(TrajectoryId, Generation)],
    options: DrainOptions,
    lease: &mut WaveLeaseContext<'_>,
) -> Result<StreamDrainOutput, (StreamDrainOutput, TrajectoryStoreError)> {
    let mut output = StreamDrainOutput {
        exported: 0,
        quarantined: 0,
        gapped_trajectories: BTreeSet::new(),
        skipped_trajectories: BTreeSet::new(),
    };
    if targets.is_empty() {
        return Ok(output);
    }

    let claimed = match source
        .claim_export_cursors(organization_id, T::PRIMITIVE, targets)
        .await
    {
        Ok(c) => c,
        Err(err) => return Err((output, err)),
    };
    if claimed.len() != targets.len() {
        return Err((
            output,
            TrajectoryStoreError::unavailable(format!(
                "claim_export_cursors returned {} cursors for {} targets",
                claimed.len(),
                targets.len()
            )),
        ));
    }
    let mut states: Vec<WaveCursorState> = targets
        .iter()
        .zip(claimed)
        .map(|(&(trajectory_id, generation), cursor)| WaveCursorState {
            trajectory_id,
            generation,
            cursor,
        })
        .collect();

    let mut rows: Vec<T> = Vec::new();
    let mut pending_advances: BTreeMap<usize, u64> = BTreeMap::new();

    for idx in 0..states.len() {
        loop {
            let read_from = pending_advances
                .get(&idx)
                .copied()
                .unwrap_or(states[idx].cursor.next);
            let page = match T::read_page(
                source,
                organization_id,
                states[idx].trajectory_id,
                states[idx].generation,
                read_from,
                options.page_size,
            )
            .await
            {
                Ok(p) => p,
                Err(err) => return Err((output, err)),
            };
            if page.is_empty() {
                break;
            }
            let has_apparent_gap = page
                .iter()
                .enumerate()
                .any(|(offset, row)| read_from.checked_add(offset as u64) != Some(row.seq()));
            let erased_seqs = if has_apparent_gap {
                let last_seq = page.last().map_or(read_from, DrainableRow::seq);
                if last_seq > read_from {
                    match source
                        .erased_seqs_in(
                            organization_id,
                            states[idx].trajectory_id,
                            T::PRIMITIVE,
                            states[idx].generation,
                            read_from,
                            last_seq,
                        )
                        .await
                    {
                        Ok(seqs) => seqs,
                        Err(err) => return Err((output, err)),
                    }
                } else {
                    BTreeSet::new()
                }
            } else {
                BTreeSet::new()
            };
            let (contiguous, hit_gap) = match take_gapless_prefix(page, read_from, &erased_seqs) {
                Ok(pair) => pair,
                Err(err) => return Err((output, err)),
            };
            if hit_gap {
                output.gapped_trajectories.insert(states[idx].trajectory_id);
            }
            let Some(last) = contiguous.last() else {
                // Gap right at `read_from`: stop advancing this trajectory.
                break;
            };
            let new_next = match next_position(read_from, last.seq()) {
                Ok(n) => n,
                Err(err) => return Err((output, err)),
            };
            rows.extend(contiguous);
            pending_advances.insert(idx, new_next);

            let mut current_skipped = false;
            if rows.len() >= options.batch_rows {
                match flush_wave_batch(
                    source,
                    sink,
                    organization_id,
                    &mut states,
                    &mut rows,
                    &mut pending_advances,
                    lease,
                )
                .await
                {
                    Ok(flush) => {
                        output.exported = output.exported.saturating_add(flush.written);
                        output.quarantined = output.quarantined.saturating_add(flush.quarantined);
                        current_skipped = flush.skipped_indices.contains(&idx);
                        for skipped_idx in flush.skipped_indices {
                            output
                                .skipped_trajectories
                                .insert(states[skipped_idx].trajectory_id);
                        }
                    }
                    Err(err) => return Err((output, err)),
                }
            }

            if hit_gap || current_skipped {
                break;
            }
        }
    }

    match flush_wave_batch(
        source,
        sink,
        organization_id,
        &mut states,
        &mut rows,
        &mut pending_advances,
        lease,
    )
    .await
    {
        Ok(flush) => {
            output.exported = output.exported.saturating_add(flush.written);
            output.quarantined = output.quarantined.saturating_add(flush.quarantined);
            for skipped_idx in flush.skipped_indices {
                output
                    .skipped_trajectories
                    .insert(states[skipped_idx].trajectory_id);
            }
            Ok(output)
        }
        Err(err) => Err((output, err)),
    }
}

struct WaveOutcome {
    report: DrainReport,
    error: Option<TrajectoryStoreError>,
}

async fn drain_wave(
    source: &dyn TrajectoryExportSource,
    sink: &dyn TrajectoryExportSink,
    organization_id: &str,
    wave: Vec<(TrajectoryId, u64)>,
    options: DrainOptions,
    lease_id: String,
    clock: DrainClock<'_>,
) -> WaveOutcome {
    let mut report = DrainReport::default();
    let wave_tids: Vec<TrajectoryId> = wave.iter().map(|&(tid, _)| tid).collect();
    let mut leased_tids: BTreeSet<TrajectoryId> = wave_tids.iter().copied().collect();

    let lease_ttl = jiff::SignedDuration::try_from(options.export_lease_ttl)
        .unwrap_or_else(|_| jiff::SignedDuration::from_secs(300));
    let expires_at = clock() + lease_ttl;
    if let Err(err) = source
        .begin_export_lease(organization_id, &lease_id, &wave_tids, expires_at)
        .await
    {
        return WaveOutcome {
            report,
            error: Some(err),
        };
    }

    let mut lease = WaveLeaseContext {
        lease_id: &lease_id,
        clock,
        ttl: lease_ttl,
        expires_at,
        leased_tids: &mut leased_tids,
    };

    let res = drain_wave_inner(
        source,
        sink,
        organization_id,
        wave,
        options,
        &mut lease,
        &mut report,
    )
    .await;

    match res {
        Ok(()) => {
            let end_err = source
                .end_export_lease(organization_id, &lease_id)
                .await
                .err();
            WaveOutcome {
                report,
                error: end_err,
            }
        }
        Err(err) => {
            // Re-check erasure status across every leased trajectory (including
            // cross-trajectory cited trajectories) before releasing the lease:
            // if a sink append partially landed before failing, re-arm erasure
            // propagation for any erased trajectory; if cleanup itself fails,
            // leave the lease open so `resweep_expired_leases` re-arms it on expiry.
            let all_leased: Vec<TrajectoryId> = lease.leased_tids.iter().copied().collect();
            if let Ok(erased) = source.erased_in(organization_id, &all_leased).await {
                let mut all_rearmed = true;
                for tid in erased {
                    if source
                        .clear_erasure_propagated(organization_id, tid)
                        .await
                        .is_err()
                    {
                        all_rearmed = false;
                    }
                }
                if all_rearmed {
                    let _ = source.end_export_lease(organization_id, &lease_id).await;
                }
            }
            WaveOutcome {
                report,
                error: Some(err),
            }
        }
    }
}

async fn drain_wave_inner(
    source: &dyn TrajectoryExportSource,
    sink: &dyn TrajectoryExportSink,
    organization_id: &str,
    wave: Vec<(TrajectoryId, u64)>,
    options: DrainOptions,
    lease: &mut WaveLeaseContext<'_>,
    report: &mut DrainReport,
) -> Result<(), TrajectoryStoreError> {
    let mut gapped_trajectories: BTreeSet<TrajectoryId> = BTreeSet::new();
    let mut skipped_trajectories: BTreeSet<TrajectoryId> = BTreeSet::new();

    let raw_targets: Vec<(TrajectoryId, Generation)> = wave
        .iter()
        .map(|&(tid, _)| (tid, Generation::ZERO))
        .collect();
    match drain_wave_stream::<RawEvent>(source, sink, organization_id, &raw_targets, options, lease)
        .await
    {
        Ok(out) => {
            report.raw_exported = out.exported;
            report.rows_quarantined = report.rows_quarantined.saturating_add(out.quarantined);
            gapped_trajectories.extend(out.gapped_trajectories);
            skipped_trajectories.extend(out.skipped_trajectories);
        }
        Err((out, err)) => {
            report.raw_exported = out.exported;
            report.rows_quarantined = report.rows_quarantined.saturating_add(out.quarantined);
            return Err(err);
        }
    }

    // A head is mutable state, so a changed one is appended again; an
    // unchanged one would only add a duplicate row on every pass.
    let mut heads_to_record: Vec<(TrajectoryHead, Digest)> = Vec::new();
    let mut norm_targets: Vec<(TrajectoryId, Generation)> = Vec::new();
    let mut active_pointers: Vec<(TrajectoryId, Generation)> = Vec::new();
    for &(trajectory_id, _) in &wave {
        if let Some(head) = source
            .trajectory_head(organization_id, trajectory_id)
            .await?
        {
            let digest = try_jcs_digest(&head).map_err(|e| {
                TrajectoryStoreError::invalid_input(format!(
                    "trajectory head for {trajectory_id} does not canonicalize: {e}"
                ))
            })?;
            let exported = source
                .last_exported_head(organization_id, trajectory_id)
                .await?;
            if exported != Some(digest) {
                heads_to_record.push((head, digest));
            }
        }
        // Each held generation drains on its own cursor; only the active one
        // is published as the trajectory's pointer.
        let mut generations = source
            .normalized_generations(organization_id, trajectory_id)
            .await?;
        if let Some(gen_record) = source
            .active_generation(organization_id, trajectory_id)
            .await?
        {
            generations.insert(gen_record.active_generation);
            active_pointers.push((trajectory_id, gen_record.active_generation));
        }
        norm_targets.extend(generations.into_iter().map(|g| (trajectory_id, g)));
    }

    retain_unerased(source, organization_id, &mut heads_to_record, |(h, _)| {
        h.trajectory
    })
    .await?;
    if !heads_to_record.is_empty() {
        let (heads, digests): (Vec<TrajectoryHead>, Vec<Digest>) =
            heads_to_record.into_iter().unzip();
        let head_tids: Vec<TrajectoryId> = heads.iter().map(|h| h.trajectory).collect();
        lease.cover(source, organization_id, &head_tids).await?;
        let outcome = sink
            .record_trajectory_heads(organization_id, &heads)
            .await?;
        report.heads_recorded = report.heads_recorded.saturating_add(outcome.rows_written);
        report.rows_quarantined = report
            .rows_quarantined
            .saturating_add(outcome.rows_quarantined);
        let erased_after = rearm_erased(source, organization_id, &head_tids).await?;
        for (&trajectory_id, digest) in head_tids.iter().zip(digests) {
            if !erased_after.contains(&trajectory_id) {
                source
                    .mark_head_exported(organization_id, trajectory_id, digest)
                    .await?;
            }
        }
    }

    if !norm_targets.is_empty() {
        match drain_wave_stream::<Event>(
            source,
            sink,
            organization_id,
            &norm_targets,
            options,
            lease,
        )
        .await
        {
            Ok(out) => {
                report.normalized_exported = out.exported;
                report.rows_quarantined = report.rows_quarantined.saturating_add(out.quarantined);
                gapped_trajectories.extend(out.gapped_trajectories);
                skipped_trajectories.extend(out.skipped_trajectories);
            }
            Err((out, err)) => {
                report.normalized_exported = out.exported;
                report.rows_quarantined = report.rows_quarantined.saturating_add(out.quarantined);
                return Err(err);
            }
        }

        // Re-verify active_generation for every trajectory in the wave before
        // publishing pointers so a stalled drainer cannot overwrite a newer
        // concurrent generation flip. Skip trajectories that hit a gap, had
        // cursor advance suppressed by erasure, or whose active generation was
        // already exported unchanged.
        let mut verified_generations = Vec::with_capacity(active_pointers.len());
        for &(trajectory_id, generation) in &active_pointers {
            if gapped_trajectories.contains(&trajectory_id)
                || skipped_trajectories.contains(&trajectory_id)
            {
                continue;
            }
            let latest = source
                .active_generation(organization_id, trajectory_id)
                .await?;
            match latest {
                Some(current) if current.active_generation == generation => {
                    let already_exported = source
                        .last_exported_generation(organization_id, trajectory_id)
                        .await?;
                    if already_exported != Some(generation) {
                        verified_generations.push(current);
                    }
                }
                // Erased while this wave drained: do not publish a pointer;
                // ensure propagation stays armed.
                None => {
                    rearm_erased(
                        source,
                        organization_id,
                        std::slice::from_ref(&trajectory_id),
                    )
                    .await?;
                }
                Some(_) => {
                    return Err(TrajectoryStoreError::conflict(format!(
                        "active generation for trajectory {trajectory_id} changed while draining generation {generation}"
                    )));
                }
            }
        }

        retain_unerased(source, organization_id, &mut verified_generations, |g| {
            g.trajectory_id
        })
        .await?;
        // `record_generations` is never invoked with an empty slice.
        if !verified_generations.is_empty() {
            let gen_tids: Vec<TrajectoryId> = verified_generations
                .iter()
                .map(|g| g.trajectory_id)
                .collect();
            lease.cover(source, organization_id, &gen_tids).await?;
            let gen_outcome = sink
                .record_generations(organization_id, &verified_generations)
                .await?;
            report.generations_recorded = gen_outcome.rows_written;
            report.rows_quarantined = report
                .rows_quarantined
                .saturating_add(gen_outcome.rows_quarantined);

            let erased_after = rearm_erased(source, organization_id, &gen_tids).await?;
            for record in &verified_generations {
                if !erased_after.contains(&record.trajectory_id) {
                    source
                        .mark_generation_exported(
                            organization_id,
                            record.trajectory_id,
                            record.active_generation,
                        )
                        .await?;
                }
            }
        }
    }

    let derived_targets: Vec<(TrajectoryId, Generation)> = wave
        .iter()
        .map(|&(tid, _)| (tid, Generation::ZERO))
        .collect();
    match drain_wave_stream::<DerivedResult>(
        source,
        sink,
        organization_id,
        &derived_targets,
        options,
        lease,
    )
    .await
    {
        Ok(out) => {
            report.derived_exported = out.exported;
            report.rows_quarantined = report.rows_quarantined.saturating_add(out.quarantined);
            gapped_trajectories.extend(out.gapped_trajectories);
            skipped_trajectories.extend(out.skipped_trajectories);
        }
        Err((out, err)) => {
            report.derived_exported = out.exported;
            report.rows_quarantined = report.rows_quarantined.saturating_add(out.quarantined);
            return Err(err);
        }
    }

    // A gapped or erasure-skipped trajectory keeps its pending mark so the next
    // pass retries it.
    let clearable: Vec<(TrajectoryId, u64)> = wave
        .iter()
        .copied()
        .filter(|(tid, _)| {
            !gapped_trajectories.contains(tid) && !skipped_trajectories.contains(tid)
        })
        .collect();
    if !clearable.is_empty() {
        report.pending_cleared = source
            .clear_export_pending_batch(organization_id, &clearable)
            .await?;
    }
    report.trajectories_drained = u64::try_from(clearable.len()).unwrap_or(u64::MAX);

    Ok(())
}

/// Drain every pending trajectory, configuration update, and erasure for one
/// organization from `source` into `sink`.
///
/// Convenience wrapper around [`drain_pending_exports_with_progress`] with a
/// no-op progress callback.
///
/// # Errors
/// Returns [`TrajectoryStoreError`] when `organization_id` or `options` are
/// invalid, or when top-level source enumeration (`pending_exports`,
/// `erased_trajectories`) fails. Per-wave and per-erasure failures are
/// collected into [`DrainReport::failures`].
pub async fn drain_pending_exports(
    source: &dyn TrajectoryExportSource,
    sink: &dyn TrajectoryExportSink,
    organization_id: &str,
    options: DrainOptions,
) -> Result<DrainReport, TrajectoryStoreError> {
    drain_pending_exports_with_progress(source, sink, organization_id, options, |_| {}).await
}

/// How far a failed sink erasure reaches, which decides what the pass does
/// with the trajectories it has not erased yet.
enum ErasureFailureScope {
    /// One trajectory's own lineage: isolate it and quarantine it.
    Trajectory,
    /// This batch only: leave it pending and go on to the next.
    Batch,
    /// The dataset, the sink or the code: every further call fails the same
    /// way, so leave everything pending for the next drain pass.
    Pass,
}

impl ErasureFailureScope {
    fn of(kind: TrajectoryStoreErrorKind) -> Self {
        match kind {
            TrajectoryStoreErrorKind::ErasureClosureExceeded => Self::Trajectory,
            TrajectoryStoreErrorKind::Conflict => Self::Batch,
            TrajectoryStoreErrorKind::InvalidInput
            | TrajectoryStoreErrorKind::PermissionDenied
            | TrajectoryStoreErrorKind::RateLimited
            | TrajectoryStoreErrorKind::Unavailable
            | TrajectoryStoreErrorKind::Permanent => Self::Pass,
        }
    }
}

fn record_failed_erasures(
    trajectories: &[TrajectoryId],
    error: &TrajectoryStoreError,
    report: &mut DrainReport,
    failed_erasures: &mut BTreeSet<TrajectoryId>,
) {
    for &trajectory_id in trajectories {
        failed_erasures.insert(trajectory_id);
        report.failures.push(ExportFailure {
            target: ExportFailureTarget::Erasure { trajectory_id },
            error: error.clone(),
        });
    }
}

fn add_erasure_counts(report: &mut DrainReport, erased: ErasureSinkReport) {
    report.raw_deleted = report.raw_deleted.saturating_add(erased.raw_deleted);
    report.normalized_deleted = report
        .normalized_deleted
        .saturating_add(erased.normalized_deleted);
    report.derived_deleted = report
        .derived_deleted
        .saturating_add(erased.derived_deleted);
    report.quarantined_deleted = report
        .quarantined_deleted
        .saturating_add(erased.quarantined_deleted);
}

async fn propagate_erasures(
    source: &dyn TrajectoryExportSource,
    sink: &dyn TrajectoryExportSink,
    organization_id: &str,
    batch_size: usize,
    report: &mut DrainReport,
    failed_erasures: &mut BTreeSet<TrajectoryId>,
) -> Result<(), TrajectoryStoreError> {
    let erased: Vec<TrajectoryId> = source
        .erased_trajectories(organization_id)
        .await?
        .into_iter()
        .filter(|tid| !failed_erasures.contains(tid))
        .collect();

    'chunks: for chunk in erased.chunks(batch_size.max(1)) {
        if chunk.len() > 1 {
            match sink.erase_trajectories(organization_id, chunk).await {
                Ok(erased_report) => {
                    let mut all_marked = true;
                    for &trajectory_id in chunk {
                        if let Err(error) = source
                            .mark_erasure_propagated(organization_id, trajectory_id)
                            .await
                        {
                            all_marked = false;
                            failed_erasures.insert(trajectory_id);
                            report.failures.push(ExportFailure {
                                target: ExportFailureTarget::Erasure { trajectory_id },
                                error,
                            });
                        } else {
                            report.trajectories_erased =
                                report.trajectories_erased.saturating_add(1);
                        }
                    }
                    if all_marked || erased_report != ErasureSinkReport::default() {
                        add_erasure_counts(report, erased_report);
                    }
                    continue;
                }
                Err(error) => match ErasureFailureScope::of(error.kind) {
                    // Fall through to one call per trajectory to find it.
                    ErasureFailureScope::Trajectory => {}
                    ErasureFailureScope::Batch => {
                        record_failed_erasures(chunk, &error, report, failed_erasures);
                        continue;
                    }
                    ErasureFailureScope::Pass => {
                        record_failed_erasures(chunk, &error, report, failed_erasures);
                        break;
                    }
                },
            }
        }

        for (position, &trajectory_id) in chunk.iter().enumerate() {
            let propagated: Result<ErasureSinkReport, TrajectoryStoreError> = async {
                let erased_report = sink
                    .erase_trajectories(organization_id, std::slice::from_ref(&trajectory_id))
                    .await?;
                source
                    .mark_erasure_propagated(organization_id, trajectory_id)
                    .await?;
                Ok(erased_report)
            }
            .await;
            match propagated {
                Ok(erased_report) => {
                    report.trajectories_erased = report.trajectories_erased.saturating_add(1);
                    add_erasure_counts(report, erased_report);
                }
                Err(error) => match ErasureFailureScope::of(error.kind) {
                    ErasureFailureScope::Trajectory => {
                        let _ = source
                            .quarantine_erasure(organization_id, trajectory_id, &error.message)
                            .await;
                        record_failed_erasures(&[trajectory_id], &error, report, failed_erasures);
                    }
                    ErasureFailureScope::Batch => {
                        record_failed_erasures(&[trajectory_id], &error, report, failed_erasures);
                    }
                    ErasureFailureScope::Pass => {
                        record_failed_erasures(&chunk[position..], &error, report, failed_erasures);
                        break 'chunks;
                    }
                },
            }
        }
    }

    // Propagate configuration blob erasures independently.
    let erased_blobs = source.erased_config_blobs(organization_id).await?;
    if !erased_blobs.is_empty() {
        match sink
            .erase_config_blobs(organization_id, &erased_blobs)
            .await
        {
            Ok(deleted) => {
                if let Err(error) = source
                    .mark_config_blob_erasure_propagated(organization_id, &erased_blobs)
                    .await
                {
                    report.failures.push(ExportFailure {
                        target: ExportFailureTarget::Config,
                        error,
                    });
                } else {
                    report.config_blobs_deleted =
                        report.config_blobs_deleted.saturating_add(deleted);
                }
            }
            Err(error) => {
                report.failures.push(ExportFailure {
                    target: ExportFailureTarget::Config,
                    error,
                });
            }
        }
    }

    Ok(())
}

async fn drain_pending_configs(
    source: &dyn TrajectoryExportSource,
    sink: &dyn TrajectoryExportSink,
    organization_id: &str,
    report: &mut DrainReport,
) -> Result<(), TrajectoryStoreError> {
    let blobs = source.pending_config_blobs(organization_id).await?;
    if !blobs.is_empty() {
        let mut valid_blobs = Vec::with_capacity(blobs.len());
        for blob in blobs {
            match blob.verify() {
                Ok(()) => valid_blobs.push(blob),
                Err(error) => {
                    report.failures.push(ExportFailure {
                        target: ExportFailureTarget::Config,
                        error,
                    });
                }
            }
        }
        if !valid_blobs.is_empty() {
            let candidate_fps: Vec<ConfigFingerprint> =
                valid_blobs.iter().map(|b| b.fingerprint).collect();
            let erased_before = source
                .erased_config_blobs_in(organization_id, &candidate_fps)
                .await?;
            valid_blobs.retain(|b| !erased_before.contains(&b.fingerprint));
        }
        if !valid_blobs.is_empty() {
            let live_fps: Vec<ConfigFingerprint> =
                valid_blobs.iter().map(|b| b.fingerprint).collect();
            match sink
                .append_config_blobs(organization_id, &valid_blobs)
                .await
            {
                Ok(outcome) => {
                    let erased_after = source
                        .erased_config_blobs_in(organization_id, &live_fps)
                        .await?;
                    if !erased_after.is_empty() {
                        let to_rearm: Vec<ConfigFingerprint> =
                            erased_after.iter().copied().collect();
                        source
                            .clear_config_blob_erasure_propagated(organization_id, &to_rearm)
                            .await?;
                    }
                    let mark_fps: Vec<ConfigFingerprint> = live_fps
                        .into_iter()
                        .filter(|fp| !erased_after.contains(fp))
                        .collect();
                    // Count what was written and stays: a blob erased
                    // mid-append is about to be deleted, and one whose mark
                    // fails is written all the same (and appended again
                    // next pass).
                    let erased_rows = u64::try_from(erased_after.len()).unwrap_or(u64::MAX);
                    report.config_blobs_exported = report
                        .config_blobs_exported
                        .saturating_add(outcome.rows_written.saturating_sub(erased_rows));
                    report.rows_quarantined = report
                        .rows_quarantined
                        .saturating_add(outcome.rows_quarantined);
                    if !mark_fps.is_empty()
                        && let Err(error) = source
                            .mark_config_blobs_exported(organization_id, &mark_fps)
                            .await
                    {
                        report.failures.push(ExportFailure {
                            target: ExportFailureTarget::Config,
                            error,
                        });
                    }
                }
                Err(error) => {
                    if let Ok(erased_after) = source
                        .erased_config_blobs_in(organization_id, &live_fps)
                        .await
                        && !erased_after.is_empty()
                    {
                        let to_rearm: Vec<ConfigFingerprint> =
                            erased_after.iter().copied().collect();
                        let _ = source
                            .clear_config_blob_erasure_propagated(organization_id, &to_rearm)
                            .await;
                    }
                    report.failures.push(ExportFailure {
                        target: ExportFailureTarget::Config,
                        error,
                    });
                }
            }
        }
    }

    let versions = source
        .pending_agent_config_versions(organization_id)
        .await?;
    if !versions.is_empty() {
        let mut valid_versions = Vec::with_capacity(versions.len());
        for version in versions {
            match version.verify() {
                Ok(()) => valid_versions.push(version),
                Err(error) => {
                    report.failures.push(ExportFailure {
                        target: ExportFailureTarget::Config,
                        error,
                    });
                }
            }
        }
        if !valid_versions.is_empty() {
            match sink
                .append_agent_config_versions(organization_id, &valid_versions)
                .await
            {
                Ok(outcome) => {
                    let ids: Vec<EventId> = valid_versions.iter().map(|v| v.event_id).collect();
                    report.agent_config_versions_exported = report
                        .agent_config_versions_exported
                        .saturating_add(outcome.rows_written);
                    report.rows_quarantined = report
                        .rows_quarantined
                        .saturating_add(outcome.rows_quarantined);
                    if let Err(error) = source
                        .mark_agent_config_versions_exported(organization_id, &ids)
                        .await
                    {
                        report.failures.push(ExportFailure {
                            target: ExportFailureTarget::Config,
                            error,
                        });
                    }
                }
                Err(error) => {
                    report.failures.push(ExportFailure {
                        target: ExportFailureTarget::Config,
                        error,
                    });
                }
            }
        }
    }

    Ok(())
}

/// Deduplicate `pending` by `TrajectoryId` while preserving oldest-first
/// ordering and keeping the highest pending-mark version per trajectory.
fn dedup_pending_oldest_first(pending: Vec<(TrajectoryId, u64)>) -> Vec<(TrajectoryId, u64)> {
    let mut index_by_tid: BTreeMap<TrajectoryId, usize> = BTreeMap::new();
    let mut deduped: Vec<(TrajectoryId, u64)> = Vec::with_capacity(pending.len());
    for (tid, version) in pending {
        if let Some(&pos) = index_by_tid.get(&tid) {
            if version > deduped[pos].1 {
                deduped[pos].1 = version;
            }
        } else {
            let pos = deduped.len();
            index_by_tid.insert(tid, pos);
            deduped.push((tid, version));
        }
    }
    deduped
}

/// Drain every pending trajectory, configuration update, and erasure for one
/// organization from `source` into `sink`, invoking `on_progress` after each
/// completed wave.
///
/// Expired in-flight export leases are re-swept before erasures run so a
/// crashed drainer cannot resurrect erased trajectories. Erasures are
/// propagated independently of pending waves: once before waves start and again
/// after all waves finish, so a failing export wave or a failing erasure never
/// starves unrelated erasures. Per-wave and per-erasure failures are collected
/// into [`DrainReport::failures`] rather than aborting the pass on the first
/// error, while preserving counts already committed by failing waves.
///
/// Only an erasure failing with
/// [`TrajectoryStoreErrorKind::ErasureClosureExceeded`] is quarantined. Any
/// other failure leaves its erasures pending and reported, so the next pass
/// retries them once the sink, dataset or configuration is fixed.
///
/// # Errors
/// Returns [`TrajectoryStoreError`] when `organization_id` or `options` are
/// invalid, or when top-level source enumeration (`pending_exports`,
/// `erased_trajectories`) fails.
pub async fn drain_pending_exports_with_progress<F>(
    source: &dyn TrajectoryExportSource,
    sink: &dyn TrajectoryExportSink,
    organization_id: &str,
    options: DrainOptions,
    on_progress: F,
) -> Result<DrainReport, TrajectoryStoreError>
where
    F: FnMut(&DrainProgress),
{
    drain_with_clock(
        source,
        sink,
        organization_id,
        options,
        &Timestamp::now,
        on_progress,
    )
    .await
}

async fn drain_with_clock<F>(
    source: &dyn TrajectoryExportSource,
    sink: &dyn TrajectoryExportSink,
    organization_id: &str,
    options: DrainOptions,
    clock: DrainClock<'_>,
    mut on_progress: F,
) -> Result<DrainReport, TrajectoryStoreError>
where
    F: FnMut(&DrainProgress),
{
    validate_organization_id(organization_id)?;
    if options.page_size == 0 {
        return Err(TrajectoryStoreError::invalid_input(
            "DrainOptions::page_size must be greater than zero",
        ));
    }
    if options.batch_trajectories == 0 {
        return Err(TrajectoryStoreError::invalid_input(
            "DrainOptions::batch_trajectories must be greater than zero",
        ));
    }
    if options.batch_rows == 0 {
        return Err(TrajectoryStoreError::invalid_input(
            "DrainOptions::batch_rows must be greater than zero",
        ));
    }
    if options.max_concurrency == 0 {
        return Err(TrajectoryStoreError::invalid_input(
            "DrainOptions::max_concurrency must be greater than zero",
        ));
    }
    if options.erasure_batch_size == 0 {
        return Err(TrajectoryStoreError::invalid_input(
            "DrainOptions::erasure_batch_size must be greater than zero",
        ));
    }
    if options.export_lease_ttl.is_zero() {
        return Err(TrajectoryStoreError::invalid_input(
            "DrainOptions::export_lease_ttl must be greater than zero",
        ));
    }

    let mut report = DrainReport::default();
    let mut failed_erasures = BTreeSet::new();

    let _ = source
        .resweep_expired_leases(organization_id, clock())
        .await?;

    propagate_erasures(
        source,
        sink,
        organization_id,
        options.erasure_batch_size,
        &mut report,
        &mut failed_erasures,
    )
    .await?;

    drain_pending_configs(source, sink, organization_id, &mut report).await?;

    let pending = dedup_pending_oldest_first(source.pending_exports(organization_id).await?);
    let total_trajectories = u64::try_from(pending.len()).unwrap_or(u64::MAX);

    let waves: Vec<(usize, Vec<(TrajectoryId, u64)>)> = pending
        .chunks(options.batch_trajectories)
        .enumerate()
        .map(|(wave_idx, chunk)| (wave_idx, chunk.to_vec()))
        .collect();
    let total_waves = waves.len();
    let mut waves_completed = 0usize;
    let pass_ts = clock().as_nanosecond();

    let mut wave_stream = stream::iter(waves)
        .map(|(wave_idx, wave)| async move {
            let trajectories: Vec<TrajectoryId> = wave.iter().map(|&(tid, _)| tid).collect();
            let lease_seq = LEASE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let lease_id = format!("drain-{pass_ts}-s{lease_seq}-w{wave_idx}");
            let result = drain_wave(
                source,
                sink,
                organization_id,
                wave,
                options,
                lease_id,
                clock,
            )
            .await;
            (trajectories, result)
        })
        .buffer_unordered(options.max_concurrency);

    while let Some((trajectories, wave_outcome)) = wave_stream.next().await {
        report.add_wave_counts(&wave_outcome.report);
        match wave_outcome.error {
            None => {
                waves_completed += 1;
                on_progress(&DrainProgress {
                    organization_id: organization_id.to_owned(),
                    waves_completed,
                    total_waves,
                    trajectories_drained: report.trajectories_drained,
                    total_trajectories,
                    raw_exported: report.raw_exported,
                    normalized_exported: report.normalized_exported,
                    derived_exported: report.derived_exported,
                    generations_recorded: report.generations_recorded,
                    rows_quarantined: report.rows_quarantined,
                });
            }
            Some(error) => {
                report.failures.push(ExportFailure {
                    target: ExportFailureTarget::Wave { trajectories },
                    error,
                });
            }
        }
    }

    // Picks up erasures that committed or were re-armed while waves drained.
    propagate_erasures(
        source,
        sink,
        organization_id,
        options.erasure_batch_size,
        &mut report,
        &mut failed_erasures,
    )
    .await?;

    Ok(report)
}

// ------------------------------------------------------------ Shared lineage closure helper

/// Compute the full cross-trajectory erasure closure across `raw`, `normalized`,
/// and `derived` records for the target `erased_trajectories`, seeded with
/// `erased_raw_ids`: raw events of those trajectories an earlier pass already
/// deleted, which rows landed since may still originate from.
struct LineageClosure {
    raw_ids: BTreeSet<RawEventId>,
    event_ids: BTreeSet<EventId>,
    derived_ids: BTreeSet<DerivedId>,
}

fn compute_lineage_closure<'a>(
    erased_trajectories: &BTreeSet<TrajectoryId>,
    erased_raw_ids: impl Iterator<Item = RawEventId>,
    raw_iter: impl Iterator<Item = &'a RawEvent>,
    norm_iter: impl Iterator<Item = &'a Event>,
    derived_items: &[&'a DerivedResult],
) -> LineageClosure {
    let mut raw_ids: BTreeSet<RawEventId> = erased_raw_ids.collect();
    let mut event_ids: BTreeSet<EventId> = BTreeSet::new();
    let mut derived_ids: BTreeSet<DerivedId> = BTreeSet::new();
    let mut content_digests: BTreeSet<Digest> = BTreeSet::new();

    for raw in raw_iter {
        if erased_trajectories.contains(&raw.trajectory()) {
            raw_ids.insert(raw.event_id());
            content_digests.insert(raw.content_digest());
        }
    }

    for event in norm_iter {
        if erased_trajectories.contains(&event.trajectory())
            || event.origin().raw.iter().any(|rid| raw_ids.contains(rid))
        {
            event_ids.insert(event.event_id());
            content_digests.insert(event.content_digest());
        }
    }

    loop {
        let before = derived_ids.len();
        for item in derived_items {
            if derived_ids.contains(&item.event_id()) {
                continue;
            }
            let refs = item.references();
            let matched = erased_trajectories.contains(&item.trajectory())
                || refs
                    .trajectories
                    .iter()
                    .any(|tid| erased_trajectories.contains(tid))
                || refs.raw_events.iter().any(|id| raw_ids.contains(id))
                || refs.events.iter().any(|id| event_ids.contains(id))
                || refs.derived.iter().any(|id| derived_ids.contains(id))
                || refs
                    .evidence_digests
                    .iter()
                    .any(|digest| content_digests.contains(digest));
            if matched {
                derived_ids.insert(item.event_id());
                content_digests.insert(item.content_digest());
            }
        }
        if derived_ids.len() == before {
            break;
        }
    }

    LineageClosure {
        raw_ids,
        event_ids,
        derived_ids,
    }
}

// ------------------------------------------------------------ in-memory test doubles

/// Step recorded by [`InMemoryTrajectorySink`] for ordering assertions in tests.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SinkOperation {
    AppendRaw {
        organization_id: String,
        count: usize,
    },
    AppendNormalized {
        organization_id: String,
        count: usize,
    },
    AppendDerived {
        organization_id: String,
        count: usize,
    },
    RecordGeneration {
        organization_id: String,
        trajectory_id: TrajectoryId,
        active_generation: Generation,
    },
    RecordTrajectoryHeads {
        organization_id: String,
        count: usize,
    },
    AppendConfigBlobs {
        organization_id: String,
        count: usize,
    },
    AppendAgentConfigVersions {
        organization_id: String,
        count: usize,
    },
    EraseStep {
        organization_id: String,
        trajectory_id: TrajectoryId,
        table: &'static str,
        deleted: u64,
    },
    EraseConfigBlobs {
        organization_id: String,
        deleted: u64,
    },
}

#[derive(Debug, Default)]
struct InMemorySinkState {
    raw: BTreeMap<String, Vec<RawEvent>>,
    /// Owners of raw events erasure deleted, so a later erasure pass still
    /// finds rows that landed afterwards originating from them.
    erased_raw_owners: BTreeMap<String, BTreeMap<RawEventId, TrajectoryId>>,
    normalized: BTreeMap<String, Vec<Event>>,
    derived: BTreeMap<String, Vec<DerivedResult>>,
    generations: BTreeMap<String, Vec<GenerationRecord>>,
    heads: BTreeMap<String, Vec<TrajectoryHead>>,
    config_blobs: BTreeMap<String, Vec<ConfigBlobRecord>>,
    agent_config_versions: BTreeMap<String, Vec<AgentConfigVersionRecord>>,
    /// Digest first delivered under each row key, per organization.
    delivered: BTreeMap<String, BTreeMap<ExportRowKey, Digest>>,
    operations: Vec<SinkOperation>,
    batch_counter: u64,
}

/// In-memory [`TrajectoryExportSink`] for contract and unit tests.
///
/// Appends verify record integrity and are retained in insertion order
/// (preserving resend duplicates so tests can observe at-least-once delivery),
/// and refuse a redelivered [`ExportRowKey`] whose digest differs.
/// [`Self::erase_trajectories`] runs ordered
/// full-lineage erasure (`derived_results` -> `normalized_events` ->
/// `raw_events` -> `trajectory_generations` -> `trajectory_heads`).
#[derive(Debug, Default)]
pub struct InMemoryTrajectorySink {
    state: Mutex<InMemorySinkState>,
}

impl InMemoryTrajectorySink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_recovered(&self) -> std::sync::MutexGuard<'_, InMemorySinkState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Raw events currently stored for `organization_id`.
    #[must_use]
    pub fn raw_events(&self, organization_id: &str) -> Vec<RawEvent> {
        self.lock_recovered()
            .raw
            .get(organization_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Normalized events currently stored for `organization_id`.
    #[must_use]
    pub fn normalized_events(&self, organization_id: &str) -> Vec<Event> {
        self.lock_recovered()
            .normalized
            .get(organization_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Derived results currently stored for `organization_id`.
    #[must_use]
    pub fn derived_results(&self, organization_id: &str) -> Vec<DerivedResult> {
        self.lock_recovered()
            .derived
            .get(organization_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Generation records currently stored for `organization_id`.
    #[must_use]
    pub fn generations(&self, organization_id: &str) -> Vec<GenerationRecord> {
        self.lock_recovered()
            .generations
            .get(organization_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Trajectory heads currently stored for `organization_id`.
    #[must_use]
    pub fn trajectory_heads(&self, organization_id: &str) -> Vec<TrajectoryHead> {
        self.lock_recovered()
            .heads
            .get(organization_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Configuration blobs currently stored for `organization_id`.
    #[must_use]
    pub fn config_blobs(&self, organization_id: &str) -> Vec<ConfigBlobRecord> {
        self.lock_recovered()
            .config_blobs
            .get(organization_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Agent configuration versions currently stored for `organization_id`.
    #[must_use]
    pub fn agent_config_versions(&self, organization_id: &str) -> Vec<AgentConfigVersionRecord> {
        self.lock_recovered()
            .agent_config_versions
            .get(organization_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Ordered operation log recorded by this sink.
    #[must_use]
    pub fn operations(&self) -> Vec<SinkOperation> {
        self.lock_recovered().operations.clone()
    }

    fn next_outcome(state: &mut InMemorySinkState, rows_written: usize) -> SinkWriteOutcome {
        state.batch_counter = state.batch_counter.saturating_add(1);
        SinkWriteOutcome {
            rows_written: u64::try_from(rows_written).unwrap_or(u64::MAX),
            rows_quarantined: 0,
            batch_id: format!("mem-batch-{}", state.batch_counter),
            committed_at: Timestamp::now(),
        }
    }

    /// Refuse the whole batch if any row reuses a delivered key with another
    /// digest, then record each row's key.
    fn record_delivery<T: ExportRow>(
        state: &mut InMemorySinkState,
        organization_id: &str,
        rows: &[T],
    ) -> Result<(), TrajectoryStoreError> {
        let delivered = state
            .delivered
            .entry(organization_id.to_owned())
            .or_default();
        let mut batch: BTreeMap<ExportRowKey, Digest> = BTreeMap::new();
        for row in rows {
            let key = row.export_key();
            let digest = row.export_digest();
            let prior = delivered.get(&key).or_else(|| batch.get(&key));
            if prior.is_some_and(|prior| *prior != digest) {
                return Err(TrajectoryStoreError::conflict(format!(
                    "{key:?} was delivered with another content digest"
                )));
            }
            batch.insert(key, digest);
        }
        delivered.extend(batch);
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, InMemorySinkState>, TrajectoryStoreError> {
        self.state
            .lock()
            .map_err(|_| TrajectoryStoreError::unavailable("in-memory sink lock poisoned"))
    }

    fn retain_and_log<T>(
        map: &mut BTreeMap<String, Vec<T>>,
        operations: &mut Vec<SinkOperation>,
        org: &str,
        tid: TrajectoryId,
        table: &'static str,
        keep: impl Fn(&T) -> bool,
    ) -> u64 {
        let deleted = if let Some(rows) = map.get_mut(org) {
            let before = rows.len();
            rows.retain(keep);
            u64::try_from(before - rows.len()).unwrap_or(u64::MAX)
        } else {
            0
        };
        operations.push(SinkOperation::EraseStep {
            organization_id: org.to_owned(),
            trajectory_id: tid,
            table,
            deleted,
        });
        deleted
    }

    fn erase_trajectories_sync(
        &self,
        organization_id: &str,
        trajectory_ids: &[TrajectoryId],
    ) -> Result<ErasureSinkReport, TrajectoryStoreError> {
        validate_organization_id(organization_id)?;
        if trajectory_ids.is_empty() {
            return Ok(ErasureSinkReport::default());
        }
        let mut state = self.lock()?;
        let InMemorySinkState {
            raw,
            erased_raw_owners,
            normalized,
            derived,
            generations,
            heads,
            operations,
            ..
        } = &mut *state;

        let target_set: BTreeSet<TrajectoryId> = trajectory_ids.iter().copied().collect();
        let primary_tid = trajectory_ids[0];

        let raw_owners = erased_raw_owners
            .entry(organization_id.to_owned())
            .or_default();
        raw_owners.extend(
            raw.get(organization_id)
                .into_iter()
                .flatten()
                .filter(|r| target_set.contains(&r.trajectory()))
                .map(|r| (r.event_id(), r.trajectory())),
        );
        let derived_refs: Vec<&DerivedResult> =
            derived.get(organization_id).into_iter().flatten().collect();
        let closure = compute_lineage_closure(
            &target_set,
            raw_owners
                .iter()
                .filter(|(_, owner)| target_set.contains(owner))
                .map(|(&id, _)| id),
            raw.get(organization_id).into_iter().flatten(),
            normalized.get(organization_id).into_iter().flatten(),
            &derived_refs,
        );

        let derived_deleted = Self::retain_and_log(
            derived,
            operations,
            organization_id,
            primary_tid,
            "derived_results",
            |d| !closure.derived_ids.contains(&d.event_id()),
        );
        let normalized_deleted = Self::retain_and_log(
            normalized,
            operations,
            organization_id,
            primary_tid,
            "normalized_events",
            |n| !closure.event_ids.contains(&n.event_id()),
        );
        let raw_deleted = Self::retain_and_log(
            raw,
            operations,
            organization_id,
            primary_tid,
            "raw_events",
            |r| !closure.raw_ids.contains(&r.event_id()),
        );
        let _ = Self::retain_and_log(
            generations,
            operations,
            organization_id,
            primary_tid,
            "trajectory_generations",
            |g| !target_set.contains(&g.trajectory_id),
        );
        let _ = Self::retain_and_log(
            heads,
            operations,
            organization_id,
            primary_tid,
            "trajectory_heads",
            |h| !target_set.contains(&h.trajectory),
        );

        Ok(ErasureSinkReport::new(
            raw_deleted,
            normalized_deleted,
            derived_deleted,
        ))
    }
}

impl TrajectoryExportSink for InMemoryTrajectorySink {
    fn append_raw<'a>(
        &'a self,
        organization_id: &'a str,
        events: &'a [RawEvent],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            for event in events {
                event.verify().map_err(|e| {
                    TrajectoryStoreError::invalid_input(format!("raw event integrity: {e}"))
                })?;
            }
            let mut state = self.lock()?;
            Self::record_delivery(&mut state, organization_id, events)?;
            state
                .raw
                .entry(organization_id.to_owned())
                .or_default()
                .extend_from_slice(events);
            state.operations.push(SinkOperation::AppendRaw {
                organization_id: organization_id.to_owned(),
                count: events.len(),
            });
            Ok(Self::next_outcome(&mut state, events.len()))
        })
    }

    fn append_normalized<'a>(
        &'a self,
        organization_id: &'a str,
        events: &'a [Event],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            for event in events {
                event.verify().map_err(|e| {
                    TrajectoryStoreError::invalid_input(format!("normalized event integrity: {e}"))
                })?;
            }
            let mut state = self.lock()?;
            Self::record_delivery(&mut state, organization_id, events)?;
            state
                .normalized
                .entry(organization_id.to_owned())
                .or_default()
                .extend_from_slice(events);
            state.operations.push(SinkOperation::AppendNormalized {
                organization_id: organization_id.to_owned(),
                count: events.len(),
            });
            Ok(Self::next_outcome(&mut state, events.len()))
        })
    }

    fn append_derived<'a>(
        &'a self,
        organization_id: &'a str,
        results: &'a [DerivedResult],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            for result in results {
                result.verify().map_err(|e| {
                    TrajectoryStoreError::invalid_input(format!("derived result integrity: {e}"))
                })?;
                if let Derived::Seed(seed) = result.body()
                    && seed.organization() != organization_id
                {
                    return Err(TrajectoryStoreError::invalid_input(
                        "derived seed belongs to a different organization",
                    ));
                }
            }
            let mut state = self.lock()?;
            Self::record_delivery(&mut state, organization_id, results)?;
            state
                .derived
                .entry(organization_id.to_owned())
                .or_default()
                .extend_from_slice(results);
            state.operations.push(SinkOperation::AppendDerived {
                organization_id: organization_id.to_owned(),
                count: results.len(),
            });
            Ok(Self::next_outcome(&mut state, results.len()))
        })
    }

    fn record_generations<'a>(
        &'a self,
        organization_id: &'a str,
        records: &'a [GenerationRecord],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            let mut state = self.lock()?;
            for record in records {
                state.operations.push(SinkOperation::RecordGeneration {
                    organization_id: organization_id.to_owned(),
                    trajectory_id: record.trajectory_id,
                    active_generation: record.active_generation,
                });
            }
            state
                .generations
                .entry(organization_id.to_owned())
                .or_default()
                .extend_from_slice(records);
            Ok(Self::next_outcome(&mut state, records.len()))
        })
    }

    fn record_trajectory_heads<'a>(
        &'a self,
        organization_id: &'a str,
        heads: &'a [TrajectoryHead],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            let mut state = self.lock()?;
            state
                .heads
                .entry(organization_id.to_owned())
                .or_default()
                .extend_from_slice(heads);
            state.operations.push(SinkOperation::RecordTrajectoryHeads {
                organization_id: organization_id.to_owned(),
                count: heads.len(),
            });
            Ok(Self::next_outcome(&mut state, heads.len()))
        })
    }

    fn append_config_blobs<'a>(
        &'a self,
        organization_id: &'a str,
        blobs: &'a [ConfigBlobRecord],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            for blob in blobs {
                blob.verify()?;
            }
            let mut state = self.lock()?;
            state
                .config_blobs
                .entry(organization_id.to_owned())
                .or_default()
                .extend_from_slice(blobs);
            state.operations.push(SinkOperation::AppendConfigBlobs {
                organization_id: organization_id.to_owned(),
                count: blobs.len(),
            });
            Ok(Self::next_outcome(&mut state, blobs.len()))
        })
    }

    fn append_agent_config_versions<'a>(
        &'a self,
        organization_id: &'a str,
        versions: &'a [AgentConfigVersionRecord],
    ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            for version in versions {
                version.verify()?;
            }
            let mut state = self.lock()?;
            state
                .agent_config_versions
                .entry(organization_id.to_owned())
                .or_default()
                .extend_from_slice(versions);
            state
                .operations
                .push(SinkOperation::AppendAgentConfigVersions {
                    organization_id: organization_id.to_owned(),
                    count: versions.len(),
                });
            Ok(Self::next_outcome(&mut state, versions.len()))
        })
    }

    fn erase_trajectories<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory_ids: &'a [TrajectoryId],
    ) -> TrajectoryStoreFuture<'a, ErasureSinkReport> {
        Box::pin(async move { self.erase_trajectories_sync(organization_id, trajectory_ids) })
    }

    fn erase_config_blobs<'a>(
        &'a self,
        organization_id: &'a str,
        fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, u64> {
        Box::pin(async move {
            validate_organization_id(organization_id)?;
            let mut state = self.lock()?;
            let fp_set: BTreeSet<ConfigFingerprint> = fingerprints.iter().copied().collect();
            let deleted = if let Some(blobs) = state.config_blobs.get_mut(organization_id) {
                let before = blobs.len();
                blobs.retain(|b| !fp_set.contains(&b.fingerprint));
                u64::try_from(before - blobs.len()).unwrap_or(u64::MAX)
            } else {
                0
            };
            state.operations.push(SinkOperation::EraseConfigBlobs {
                organization_id: organization_id.to_owned(),
                deleted,
            });
            Ok(deleted)
        })
    }
}

#[derive(Debug, Clone)]
struct ExportLease {
    trajectories: Vec<TrajectoryId>,
    expires_at: Timestamp,
}

#[derive(Debug, Default)]
struct InMemorySourceState {
    raw: BTreeMap<TrajectoryId, Vec<RawEvent>>,
    /// Owner of every raw event ever pushed; erasure leaves it in place.
    raw_owners: BTreeMap<RawEventId, TrajectoryId>,
    normalized: BTreeMap<(TrajectoryId, Generation), Vec<Event>>,
    derived: BTreeMap<TrajectoryId, Vec<DerivedResult>>,
    erased_raw_seqs: BTreeMap<TrajectoryId, BTreeSet<u64>>,
    erased_norm_seqs: BTreeMap<(TrajectoryId, Generation), BTreeSet<u64>>,
    erased_derived_seqs: BTreeMap<TrajectoryId, BTreeSet<u64>>,
    active_generations: BTreeMap<TrajectoryId, GenerationRecord>,
    exported_generations: BTreeMap<TrajectoryId, Generation>,
    heads: BTreeMap<TrajectoryId, TrajectoryHead>,
    exported_heads: BTreeMap<TrajectoryId, Digest>,
    config_blobs: BTreeMap<ConfigFingerprint, ConfigBlobRecord>,
    exported_config_blobs: BTreeSet<ConfigFingerprint>,
    erased_config_blobs: BTreeSet<ConfigFingerprint>,
    propagated_config_blob_erasures: BTreeSet<ConfigFingerprint>,
    agent_config_versions: Vec<AgentConfigVersionRecord>,
    exported_agent_config_versions: BTreeSet<EventId>,
    /// `(order_seq, version)` so `pending_exports` returns oldest-first.
    pending: BTreeMap<TrajectoryId, (u64, u64)>,
    pending_order_counter: u64,
    cursors: BTreeMap<(TrajectoryId, Primitive, Generation), ExportCursor>,
    erased: BTreeSet<TrajectoryId>,
    propagated_erasures: BTreeSet<TrajectoryId>,
    quarantined_erasures: BTreeMap<TrajectoryId, String>,
    active_leases: BTreeMap<String, ExportLease>,
}

/// Single-organization in-memory [`TrajectoryExportSource`] for contract tests.
#[derive(Debug)]
pub struct InMemoryTrajectorySource {
    organization_id: String,
    state: Mutex<InMemorySourceState>,
}

impl InMemoryTrajectorySource {
    /// Create a new single-org source.
    ///
    /// # Errors
    /// Returns [`TrajectoryStoreErrorKind::InvalidInput`] if `organization_id`
    /// is empty or the nil sentinel UUID.
    pub fn new(organization_id: impl Into<String>) -> Result<Self, TrajectoryStoreError> {
        let organization_id = organization_id.into();
        validate_organization_id(&organization_id)?;
        Ok(Self {
            organization_id,
            state: Mutex::new(InMemorySourceState::default()),
        })
    }

    #[must_use]
    pub fn organization_id(&self) -> &str {
        &self.organization_id
    }

    fn lock_recovered(&self) -> std::sync::MutexGuard<'_, InMemorySourceState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn check_org(&self, organization_id: &str) -> Result<(), TrajectoryStoreError> {
        validate_organization_id(organization_id)?;
        if organization_id != self.organization_id {
            return Err(TrajectoryStoreError::invalid_input(format!(
                "source holds organization '{}' but caller asked for '{organization_id}'",
                self.organization_id
            )));
        }
        Ok(())
    }

    fn mark_pending(state: &mut InMemorySourceState, trajectory: TrajectoryId) {
        if let Some((_, version)) = state.pending.get_mut(&trajectory) {
            *version = version.saturating_add(1);
        } else {
            state.pending_order_counter = state.pending_order_counter.saturating_add(1);
            let order = state.pending_order_counter;
            state.pending.insert(trajectory, (order, 1));
        }
    }

    fn check_not_erased(
        state: &InMemorySourceState,
        trajectory: TrajectoryId,
    ) -> Result<(), TrajectoryStoreError> {
        if state.erased.contains(&trajectory) {
            return Err(TrajectoryStoreError::conflict(format!(
                "trajectory {trajectory} is erased; writes are frozen"
            )));
        }
        Ok(())
    }

    /// Append raw events for `trajectory` and bump its pending export version.
    /// Refuses writes once `trajectory` has been erased or if any record fails
    /// integrity verification.
    ///
    /// # Errors
    /// Returns [`TrajectoryStoreErrorKind::Conflict`] if `trajectory` is erased
    /// or [`TrajectoryStoreErrorKind::InvalidInput`] if verification fails.
    pub fn push_raw(
        &self,
        trajectory: TrajectoryId,
        events: impl IntoIterator<Item = RawEvent>,
    ) -> Result<(), TrajectoryStoreError> {
        let items: Vec<RawEvent> = events.into_iter().collect();
        for event in &items {
            if event.trajectory() != trajectory {
                return Err(TrajectoryStoreError::invalid_input(
                    "raw event trajectory does not match target trajectory",
                ));
            }
            event.verify().map_err(|e| {
                TrajectoryStoreError::invalid_input(format!("raw event integrity: {e}"))
            })?;
        }
        let mut state = self.lock_recovered();
        Self::check_not_erased(&state, trajectory)?;
        state
            .raw_owners
            .extend(items.iter().map(|event| (event.event_id(), trajectory)));
        state.raw.entry(trajectory).or_default().extend(items);
        Self::mark_pending(&mut state, trajectory);
        Ok(())
    }

    /// Append normalized events for `(trajectory, generation)` and bump its
    /// pending export version. Refuses writes once `trajectory` has been erased
    /// or if any record fails integrity verification or trajectory/generation
    /// matching.
    ///
    /// # Errors
    /// Returns [`TrajectoryStoreErrorKind::Conflict`] if `trajectory` is erased
    /// or [`TrajectoryStoreErrorKind::InvalidInput`] if verification or
    /// coordinate validation fails.
    pub fn push_normalized(
        &self,
        trajectory: TrajectoryId,
        generation: Generation,
        events: impl IntoIterator<Item = Event>,
    ) -> Result<(), TrajectoryStoreError> {
        let items: Vec<Event> = events.into_iter().collect();
        for event in &items {
            if event.trajectory() != trajectory {
                return Err(TrajectoryStoreError::invalid_input(
                    "normalized event trajectory does not match target trajectory",
                ));
            }
            if event.generation() != generation {
                return Err(TrajectoryStoreError::invalid_input(
                    "normalized event generation does not match target generation",
                ));
            }
            event.verify().map_err(|e| {
                TrajectoryStoreError::invalid_input(format!("normalized event integrity: {e}"))
            })?;
        }
        let mut state = self.lock_recovered();
        Self::check_not_erased(&state, trajectory)?;
        state
            .normalized
            .entry((trajectory, generation))
            .or_default()
            .extend(items);
        Self::mark_pending(&mut state, trajectory);
        Ok(())
    }

    /// Append derived results for `trajectory` and bump its pending version.
    /// Refuses writes once `trajectory` (or any cited trajectory) has been
    /// erased, if a [`Derived::Seed`] belongs to another organization, or if
    /// any record fails integrity verification or trajectory matching.
    ///
    /// # Errors
    /// Returns [`TrajectoryStoreErrorKind::Conflict`] if `trajectory` or any
    /// cited trajectory is erased, or [`TrajectoryStoreErrorKind::InvalidInput`]
    /// if verification, organization, or coordinate validation fails.
    pub fn push_derived(
        &self,
        trajectory: TrajectoryId,
        results: impl IntoIterator<Item = DerivedResult>,
    ) -> Result<(), TrajectoryStoreError> {
        let items: Vec<DerivedResult> = results.into_iter().collect();
        for result in &items {
            if result.trajectory() != trajectory {
                return Err(TrajectoryStoreError::invalid_input(
                    "derived result trajectory does not match target trajectory",
                ));
            }
            result.verify().map_err(|e| {
                TrajectoryStoreError::invalid_input(format!("derived result integrity: {e}"))
            })?;
            if let Derived::Seed(seed) = result.body()
                && seed.organization() != self.organization_id
            {
                return Err(TrajectoryStoreError::invalid_input(
                    "derived seed belongs to a different organization",
                ));
            }
        }
        let mut state = self.lock_recovered();
        Self::check_not_erased(&state, trajectory)?;
        for result in &items {
            for cited in result.cited_trajectories() {
                Self::check_not_erased(&state, cited)?;
            }
        }
        state.derived.entry(trajectory).or_default().extend(items);
        Self::mark_pending(&mut state, trajectory);
        Ok(())
    }

    /// Set or flip the active generation for `record.trajectory_id` and bump
    /// its pending export version. Refuses writes once the trajectory is erased.
    ///
    /// # Errors
    /// Returns [`TrajectoryStoreErrorKind::Conflict`] if the trajectory is erased.
    pub fn set_active_generation(
        &self,
        record: GenerationRecord,
    ) -> Result<(), TrajectoryStoreError> {
        let mut state = self.lock_recovered();
        let trajectory = record.trajectory_id;
        Self::check_not_erased(&state, trajectory)?;
        state.active_generations.insert(trajectory, record);
        Self::mark_pending(&mut state, trajectory);
        Ok(())
    }

    /// Set trajectory head metadata for `head.trajectory` and bump its pending
    /// export version. Refuses writes once the trajectory is erased.
    ///
    /// # Errors
    /// Returns [`TrajectoryStoreErrorKind::Conflict`] if the trajectory is erased.
    pub fn set_trajectory_head(&self, head: TrajectoryHead) -> Result<(), TrajectoryStoreError> {
        let mut state = self.lock_recovered();
        let trajectory = head.trajectory;
        Self::check_not_erased(&state, trajectory)?;
        state.heads.insert(trajectory, head);
        Self::mark_pending(&mut state, trajectory);
        Ok(())
    }

    /// Store a verified content-addressed configuration blob pending export.
    ///
    /// # Errors
    /// Returns [`TrajectoryStoreErrorKind::InvalidInput`] if verification fails.
    pub fn push_config_blob(&self, blob: ConfigBlobRecord) -> Result<(), TrajectoryStoreError> {
        blob.verify()?;
        let mut state = self.lock_recovered();
        state.erased_config_blobs.remove(&blob.fingerprint);
        state
            .propagated_config_blob_erasures
            .remove(&blob.fingerprint);
        state.config_blobs.entry(blob.fingerprint).or_insert(blob);
        Ok(())
    }

    /// Store a verified agent-scope configuration version pending export.
    ///
    /// # Errors
    /// Returns [`TrajectoryStoreErrorKind::InvalidInput`] if verification fails.
    pub fn push_agent_config_version(
        &self,
        version: AgentConfigVersionRecord,
    ) -> Result<(), TrajectoryStoreError> {
        version.verify()?;
        let mut state = self.lock_recovered();
        state.agent_config_versions.push(version);
        Ok(())
    }

    /// Erase a configuration blob locally and arm propagation to the sink.
    pub fn mark_config_blob_erased(&self, fingerprint: ConfigFingerprint) {
        let mut state = self.lock_recovered();
        state.config_blobs.remove(&fingerprint);
        state.exported_config_blobs.remove(&fingerprint);
        state.propagated_config_blob_erasures.remove(&fingerprint);
        state.erased_config_blobs.insert(fingerprint);
    }

    /// Record an erasure tombstone for `trajectory`, freeze future writes to it,
    /// and remove its full cross-trajectory lineage closure locally (preserving
    /// export cursors as tombstones).
    pub fn mark_erased(&self, trajectory: TrajectoryId) {
        let mut state = self.lock_recovered();
        let target_set = BTreeSet::from([trajectory]);
        let derived_refs: Vec<&DerivedResult> = state.derived.values().flatten().collect();
        let closure = compute_lineage_closure(
            &target_set,
            std::iter::empty(),
            state.raw.values().flatten(),
            state.normalized.values().flatten(),
            &derived_refs,
        );

        let InMemorySourceState {
            raw,
            normalized,
            derived,
            erased_raw_seqs,
            erased_norm_seqs,
            erased_derived_seqs,
            ..
        } = &mut *state;

        for (&tid, rows) in derived.iter_mut() {
            if tid != trajectory {
                let mut removed_seqs = Vec::new();
                rows.retain(|d| {
                    if closure.derived_ids.contains(&d.event_id()) {
                        removed_seqs.push(d.seq().get());
                        false
                    } else {
                        true
                    }
                });
                if !removed_seqs.is_empty() {
                    erased_derived_seqs
                        .entry(tid)
                        .or_default()
                        .extend(removed_seqs);
                }
            } else {
                rows.retain(|d| !closure.derived_ids.contains(&d.event_id()));
            }
        }
        derived.retain(|tid, rows| *tid != trajectory && !rows.is_empty());

        for (&(tid, generation), rows) in normalized.iter_mut() {
            if tid != trajectory {
                let mut removed_seqs = Vec::new();
                rows.retain(|n| {
                    if closure.event_ids.contains(&n.event_id()) {
                        removed_seqs.push(n.seq().get());
                        false
                    } else {
                        true
                    }
                });
                if !removed_seqs.is_empty() {
                    erased_norm_seqs
                        .entry((tid, generation))
                        .or_default()
                        .extend(removed_seqs);
                }
            } else {
                rows.retain(|n| !closure.event_ids.contains(&n.event_id()));
            }
        }
        normalized.retain(|(tid, _), rows| *tid != trajectory && !rows.is_empty());

        for (&tid, rows) in raw.iter_mut() {
            if tid != trajectory {
                let mut removed_seqs = Vec::new();
                rows.retain(|r| {
                    if closure.raw_ids.contains(&r.event_id()) {
                        removed_seqs.push(r.seq().get());
                        false
                    } else {
                        true
                    }
                });
                if !removed_seqs.is_empty() {
                    erased_raw_seqs.entry(tid).or_default().extend(removed_seqs);
                }
            } else {
                rows.retain(|r| !closure.raw_ids.contains(&r.event_id()));
            }
        }
        raw.retain(|tid, rows| *tid != trajectory && !rows.is_empty());

        erased_raw_seqs.remove(&trajectory);
        erased_norm_seqs.retain(|(tid, _), _| *tid != trajectory);
        erased_derived_seqs.remove(&trajectory);

        state.active_generations.remove(&trajectory);
        state.exported_generations.remove(&trajectory);
        state.heads.remove(&trajectory);
        state.exported_heads.remove(&trajectory);
        state.pending.remove(&trajectory);
        state.propagated_erasures.remove(&trajectory);
        state.quarantined_erasures.remove(&trajectory);
        state.erased.insert(trajectory);
    }

    /// Number of currently active (unclosed) export leases on this source.
    #[must_use]
    pub fn active_lease_count(&self) -> usize {
        self.lock_recovered().active_leases.len()
    }

    /// Inspect quarantined permanent erasure failures recorded on this source.
    #[must_use]
    pub fn quarantined_erasures(&self) -> BTreeMap<TrajectoryId, String> {
        self.lock_recovered().quarantined_erasures.clone()
    }

    /// Inspect a stored export cursor.
    #[must_use]
    pub fn cursor(
        &self,
        trajectory: TrajectoryId,
        primitive: Primitive,
        generation: Generation,
    ) -> ExportCursor {
        self.lock_recovered()
            .cursors
            .get(&(trajectory, primitive, generation))
            .copied()
            .unwrap_or_default()
    }

    fn lock_for_org(
        &self,
        organization_id: &str,
    ) -> Result<std::sync::MutexGuard<'_, InMemorySourceState>, TrajectoryStoreError> {
        self.check_org(organization_id)?;
        self.state
            .lock()
            .map_err(|_| TrajectoryStoreError::unavailable("in-memory source lock poisoned"))
    }

    fn page_slice<T: Clone, K: Ord>(
        rows: Option<&Vec<T>>,
        from: K,
        limit: usize,
        key: impl Fn(&T) -> K,
    ) -> Vec<T> {
        let mut out: Vec<T> = rows
            .into_iter()
            .flatten()
            .filter(|row| key(row) >= from)
            .cloned()
            .collect();
        out.sort_by_key(key);
        out.truncate(limit);
        out
    }
}

impl TrajectoryExportSource for InMemoryTrajectorySource {
    fn pending_exports<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<(TrajectoryId, u64)>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            let mut ordered: Vec<(u64, TrajectoryId, u64)> = state
                .pending
                .iter()
                .map(|(&tid, &(order, version))| (order, tid, version))
                .collect();
            ordered.sort_by_key(|&(order, tid, _)| (order, tid));
            Ok(ordered
                .into_iter()
                .map(|(_, tid, version)| (tid, version))
                .collect())
        })
    }

    fn active_generation<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<GenerationRecord>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            Ok(state.active_generations.get(&trajectory).cloned())
        })
    }

    fn trajectory_head<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<TrajectoryHead>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            Ok(state.heads.get(&trajectory).cloned())
        })
    }

    fn last_exported_generation<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<Generation>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            Ok(state.exported_generations.get(&trajectory).copied())
        })
    }

    fn mark_generation_exported<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        generation: Generation,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            if !state.erased.contains(&trajectory) {
                state.exported_generations.insert(trajectory, generation);
            }
            Ok(())
        })
    }

    fn last_exported_head<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<Digest>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            Ok(state.exported_heads.get(&trajectory).copied())
        })
    }

    fn mark_head_exported<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        digest: Digest,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            if !state.erased.contains(&trajectory) {
                state.exported_heads.insert(trajectory, digest);
            }
            Ok(())
        })
    }

    fn claim_export_cursors<'a>(
        &'a self,
        organization_id: &'a str,
        primitive: Primitive,
        targets: &'a [(TrajectoryId, Generation)],
    ) -> TrajectoryStoreFuture<'a, Vec<ExportCursor>> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            let mut cursors = Vec::with_capacity(targets.len());
            for &(trajectory, generation) in targets {
                let entry = state
                    .cursors
                    .entry((trajectory, primitive, generation))
                    .or_default();
                entry.epoch = entry
                    .epoch
                    .checked_add(1)
                    .ok_or_else(|| TrajectoryStoreError::invalid_input("cursor epoch overflow"))?;
                cursors.push(*entry);
            }
            Ok(cursors)
        })
    }

    fn raw_event_trajectories<'a>(
        &'a self,
        organization_id: &'a str,
        raw_ids: &'a [RawEventId],
    ) -> TrajectoryStoreFuture<'a, BTreeMap<RawEventId, TrajectoryId>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            Ok(raw_ids
                .iter()
                .filter_map(|id| state.raw_owners.get(id).map(|&owner| (*id, owner)))
                .collect())
        })
    }

    fn read_raw_from<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        from_seq: RawSeq,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<RawEvent>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            let page = Self::page_slice(state.raw.get(&trajectory), from_seq, limit, |r| r.seq());
            for row in &page {
                row.verify().map_err(|e| {
                    TrajectoryStoreError::unavailable(format!(
                        "stored raw event failed verify: {e}"
                    ))
                })?;
            }
            Ok(page)
        })
    }

    fn normalized_generations<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, BTreeSet<Generation>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            Ok(state
                .normalized
                .range((trajectory, Generation::ZERO)..)
                .take_while(|((tid, _), _)| *tid == trajectory)
                .map(|(&(_, generation), _)| generation)
                .collect())
        })
    }

    fn read_normalized_from<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        generation: Generation,
        from_seq: EventSeq,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<Event>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            let page = Self::page_slice(
                state.normalized.get(&(trajectory, generation)),
                from_seq,
                limit,
                |e| e.seq(),
            );
            for row in &page {
                row.verify().map_err(|e| {
                    TrajectoryStoreError::unavailable(format!(
                        "stored normalized event failed verify: {e}"
                    ))
                })?;
            }
            Ok(page)
        })
    }

    fn read_derived_from<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        from_seq: DerivedSeq,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<DerivedResult>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            let page =
                Self::page_slice(state.derived.get(&trajectory), from_seq, limit, |d| d.seq());
            for row in &page {
                row.verify().map_err(|e| {
                    TrajectoryStoreError::unavailable(format!(
                        "stored derived result failed verify: {e}"
                    ))
                })?;
            }
            Ok(page)
        })
    }

    fn advance_export_cursors<'a>(
        &'a self,
        organization_id: &'a str,
        primitive: Primitive,
        updates: &'a [(TrajectoryId, Generation, ExportCursor, u64)],
    ) -> TrajectoryStoreFuture<'a, Vec<ExportCursor>> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            let mut updated = Vec::with_capacity(updates.len());
            for &(trajectory, generation, expected, new_next) in updates {
                if state.erased.contains(&trajectory) {
                    state.propagated_erasures.remove(&trajectory);
                    return Err(TrajectoryStoreError::conflict(
                        "trajectory was erased before export cursor advance",
                    ));
                }
                let entry = state
                    .cursors
                    .entry((trajectory, primitive, generation))
                    .or_default();
                if *entry != expected {
                    return Err(TrajectoryStoreError::conflict(
                        "export cursor moved or was claimed by another drainer",
                    ));
                }
                if new_next < entry.next {
                    return Err(TrajectoryStoreError::conflict(
                        "export cursor cannot move backwards",
                    ));
                }
                entry.next = new_next;
                updated.push(*entry);
            }
            Ok(updated)
        })
    }

    fn clear_export_pending_batch<'a>(
        &'a self,
        organization_id: &'a str,
        entries: &'a [(TrajectoryId, u64)],
    ) -> TrajectoryStoreFuture<'a, u64> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            let mut cleared = 0u64;
            for &(trajectory, version) in entries {
                if state.pending.get(&trajectory).map(|&(_, v)| v) == Some(version) {
                    state.pending.remove(&trajectory);
                    cleared = cleared.saturating_add(1);
                }
            }
            Ok(cleared)
        })
    }

    fn pending_config_blobs<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<ConfigBlobRecord>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            let blobs: Vec<ConfigBlobRecord> = state
                .config_blobs
                .values()
                .filter(|b| !state.exported_config_blobs.contains(&b.fingerprint))
                .cloned()
                .collect();
            for blob in &blobs {
                blob.verify()?;
            }
            Ok(blobs)
        })
    }

    fn mark_config_blobs_exported<'a>(
        &'a self,
        organization_id: &'a str,
        fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            for &fp in fingerprints {
                if state.config_blobs.contains_key(&fp) {
                    state.exported_config_blobs.insert(fp);
                }
            }
            Ok(())
        })
    }

    fn pending_agent_config_versions<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<AgentConfigVersionRecord>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            let versions: Vec<AgentConfigVersionRecord> = state
                .agent_config_versions
                .iter()
                .filter(|v| !state.exported_agent_config_versions.contains(&v.event_id))
                .cloned()
                .collect();
            for version in &versions {
                version.verify()?;
            }
            Ok(versions)
        })
    }

    fn mark_agent_config_versions_exported<'a>(
        &'a self,
        organization_id: &'a str,
        event_ids: &'a [EventId],
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            state
                .exported_agent_config_versions
                .extend(event_ids.iter().copied());
            Ok(())
        })
    }

    fn erased_config_blobs<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<ConfigFingerprint>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            Ok(state
                .erased_config_blobs
                .difference(&state.propagated_config_blob_erasures)
                .copied()
                .collect())
        })
    }

    fn mark_config_blob_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            state
                .propagated_config_blob_erasures
                .extend(fingerprints.iter().copied());
            Ok(())
        })
    }

    fn erased_config_blobs_in<'a>(
        &'a self,
        organization_id: &'a str,
        fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, BTreeSet<ConfigFingerprint>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            Ok(fingerprints
                .iter()
                .copied()
                .filter(|fp| state.erased_config_blobs.contains(fp))
                .collect())
        })
    }

    fn clear_config_blob_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            for fp in fingerprints {
                state.propagated_config_blob_erasures.remove(fp);
            }
            Ok(())
        })
    }

    fn erased_seqs_in<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        primitive: Primitive,
        generation: Generation,
        from_seq: u64,
        to_seq_exclusive: u64,
    ) -> TrajectoryStoreFuture<'a, BTreeSet<u64>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            if from_seq >= to_seq_exclusive {
                return Ok(BTreeSet::new());
            }
            let set = match primitive {
                Primitive::Raw => state.erased_raw_seqs.get(&trajectory),
                Primitive::Normalized => state.erased_norm_seqs.get(&(trajectory, generation)),
                Primitive::Derived => state.erased_derived_seqs.get(&trajectory),
                _ => None,
            };
            Ok(set
                .map(|s| s.range(from_seq..to_seq_exclusive).copied().collect())
                .unwrap_or_default())
        })
    }

    fn erased_trajectories<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<TrajectoryId>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            Ok(state
                .erased
                .difference(&state.propagated_erasures)
                .filter(|tid| !state.quarantined_erasures.contains_key(tid))
                .copied()
                .collect())
        })
    }

    fn mark_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            state.propagated_erasures.insert(trajectory);
            Ok(())
        })
    }

    fn erased_in<'a>(
        &'a self,
        organization_id: &'a str,
        trajectories: &'a [TrajectoryId],
    ) -> TrajectoryStoreFuture<'a, BTreeSet<TrajectoryId>> {
        Box::pin(async move {
            let state = self.lock_for_org(organization_id)?;
            Ok(trajectories
                .iter()
                .copied()
                .filter(|t| state.erased.contains(t))
                .collect())
        })
    }

    fn clear_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            state.propagated_erasures.remove(&trajectory);
            Ok(())
        })
    }

    fn quarantine_erasure<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        reason: &'a str,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            state
                .quarantined_erasures
                .insert(trajectory, reason.to_owned());
            Ok(())
        })
    }

    fn begin_export_lease<'a>(
        &'a self,
        organization_id: &'a str,
        lease_id: &'a str,
        trajectories: &'a [TrajectoryId],
        expires_at: Timestamp,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            state.active_leases.insert(
                lease_id.to_owned(),
                ExportLease {
                    trajectories: trajectories.to_vec(),
                    expires_at,
                },
            );
            Ok(())
        })
    }

    fn end_export_lease<'a>(
        &'a self,
        organization_id: &'a str,
        lease_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            state.active_leases.remove(lease_id);
            Ok(())
        })
    }

    fn resweep_expired_leases<'a>(
        &'a self,
        organization_id: &'a str,
        now: Timestamp,
    ) -> TrajectoryStoreFuture<'a, Vec<TrajectoryId>> {
        Box::pin(async move {
            let mut state = self.lock_for_org(organization_id)?;
            let expired_keys: Vec<String> = state
                .active_leases
                .iter()
                .filter(|(_, lease)| lease.expires_at <= now)
                .map(|(k, _)| k.clone())
                .collect();
            let mut rearmed = BTreeSet::new();
            for key in expired_keys {
                if let Some(lease) = state.active_leases.remove(&key) {
                    for tid in lease.trajectories {
                        if state.erased.contains(&tid) {
                            state.propagated_erasures.remove(&tid);
                            rearmed.insert(tid);
                        }
                    }
                }
            }
            Ok(rearmed.into_iter().collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sondera_trajectory_record::{
        Action, Actor, Adjudication, AdjudicationManifest, AgentRef, Body, Confidence, Content,
        Decision, DerivedDraft, EvaluationKey, EventDraft, EventRef, EvidenceGrade, FindingKind,
        Gap, InputRef, LapseCause, LinkRel, Mode, ModuleSelection, NonEmpty, Observed, Role,
        RunProfile, Seed, SeedAuthority, SeedEffect, TransformRef, UnavailableReason, Visibility,
    };
    use sondera_trajectory_transcript::{
        Capture, ENVELOPE_MAJOR, ENVELOPE_MINOR, JsonPointer, RawEventDraft, StreamId, Writer,
        WriterSeq,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    const ORG: &str = "dataset/agentdojo";

    /// One sink call as a [`HookedSink`] hook sees it.
    enum SinkCall<'a> {
        AppendRaw,
        AppendNormalized,
        AppendDerived,
        RecordGenerations(&'a [GenerationRecord]),
        RecordTrajectoryHeads,
        AppendConfigBlobs,
        AppendAgentConfigVersions,
        EraseTrajectories(&'a [TrajectoryId]),
        EraseConfigBlobs,
    }

    type SinkHook<'h> =
        Box<dyn Fn(&SinkCall<'_>) -> Result<(), TrajectoryStoreError> + Send + Sync + 'h>;

    /// Forwards every call to `inner`, running `before` ahead of it and `after`
    /// once it succeeds. An `Err` from either hook becomes the call's result.
    struct HookedSink<'h> {
        inner: &'h InMemoryTrajectorySink,
        before: SinkHook<'h>,
        after: SinkHook<'h>,
    }

    impl<'h> HookedSink<'h> {
        fn before(
            inner: &'h InMemoryTrajectorySink,
            hook: impl Fn(&SinkCall<'_>) -> Result<(), TrajectoryStoreError> + Send + Sync + 'h,
        ) -> Self {
            Self {
                inner,
                before: Box::new(hook),
                after: Box::new(|_| Ok(())),
            }
        }

        fn after(
            inner: &'h InMemoryTrajectorySink,
            hook: impl Fn(&SinkCall<'_>) -> Result<(), TrajectoryStoreError> + Send + Sync + 'h,
        ) -> Self {
            Self {
                inner,
                before: Box::new(|_| Ok(())),
                after: Box::new(hook),
            }
        }

        /// Fails the first call `matches` accepts with `error`.
        fn failing_once(
            inner: &'h InMemoryTrajectorySink,
            matches: fn(&SinkCall<'_>) -> bool,
            error: TrajectoryStoreError,
        ) -> Self {
            let armed = AtomicBool::new(true);
            Self::before(inner, move |call| {
                if matches(call) && armed.swap(false, Ordering::SeqCst) {
                    return Err(error.clone());
                }
                Ok(())
            })
        }

        fn hooked<'a, T: Send + 'a>(
            &'a self,
            call: SinkCall<'a>,
            forward: impl FnOnce() -> TrajectoryStoreFuture<'a, T> + Send + 'a,
        ) -> TrajectoryStoreFuture<'a, T> {
            Box::pin(async move {
                (self.before)(&call)?;
                let out = forward().await?;
                (self.after)(&call)?;
                Ok(out)
            })
        }
    }

    impl fmt::Debug for HookedSink<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("HookedSink").finish_non_exhaustive()
        }
    }

    impl TrajectoryExportSink for HookedSink<'_> {
        fn append_raw<'a>(
            &'a self,
            o: &'a str,
            e: &'a [RawEvent],
        ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
            self.hooked(SinkCall::AppendRaw, move || self.inner.append_raw(o, e))
        }
        fn append_normalized<'a>(
            &'a self,
            o: &'a str,
            e: &'a [Event],
        ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
            self.hooked(SinkCall::AppendNormalized, move || {
                self.inner.append_normalized(o, e)
            })
        }
        fn append_derived<'a>(
            &'a self,
            o: &'a str,
            r: &'a [DerivedResult],
        ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
            self.hooked(SinkCall::AppendDerived, move || {
                self.inner.append_derived(o, r)
            })
        }
        fn record_generations<'a>(
            &'a self,
            o: &'a str,
            r: &'a [GenerationRecord],
        ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
            self.hooked(SinkCall::RecordGenerations(r), move || {
                self.inner.record_generations(o, r)
            })
        }
        fn record_trajectory_heads<'a>(
            &'a self,
            o: &'a str,
            h: &'a [TrajectoryHead],
        ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
            self.hooked(SinkCall::RecordTrajectoryHeads, move || {
                self.inner.record_trajectory_heads(o, h)
            })
        }
        fn append_config_blobs<'a>(
            &'a self,
            o: &'a str,
            b: &'a [ConfigBlobRecord],
        ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
            self.hooked(SinkCall::AppendConfigBlobs, move || {
                self.inner.append_config_blobs(o, b)
            })
        }
        fn append_agent_config_versions<'a>(
            &'a self,
            o: &'a str,
            v: &'a [AgentConfigVersionRecord],
        ) -> TrajectoryStoreFuture<'a, SinkWriteOutcome> {
            self.hooked(SinkCall::AppendAgentConfigVersions, move || {
                self.inner.append_agent_config_versions(o, v)
            })
        }
        fn erase_trajectories<'a>(
            &'a self,
            o: &'a str,
            t: &'a [TrajectoryId],
        ) -> TrajectoryStoreFuture<'a, ErasureSinkReport> {
            self.hooked(SinkCall::EraseTrajectories(t), move || {
                self.inner.erase_trajectories(o, t)
            })
        }
        fn erase_config_blobs<'a>(
            &'a self,
            o: &'a str,
            f: &'a [ConfigFingerprint],
        ) -> TrajectoryStoreFuture<'a, u64> {
            self.hooked(SinkCall::EraseConfigBlobs, move || {
                self.inner.erase_config_blobs(o, f)
            })
        }
    }

    type PageHook<'h> = Box<dyn Fn(&[Event]) + Send + Sync + 'h>;

    /// Forwards every call to `inner`; a test sets only the override it needs.
    struct HookedSource<'h> {
        inner: &'h InMemoryTrajectorySource,
        /// Sees each lease id as the lease is registered.
        on_begin_export_lease: Box<dyn Fn(&str) + Send + Sync + 'h>,
        /// Returned ahead of `inner`'s pending blobs, skipping its verification.
        extra_pending_config_blobs: Vec<ConfigBlobRecord>,
        /// Reported as erased on top of `inner`'s tombstones, while `inner`
        /// still holds the rows citing them.
        fenced: Mutex<BTreeSet<TrajectoryId>>,
        /// Runs after `inner` returns a normalized page, before the drainer
        /// sees it.
        after_read_normalized: PageHook<'h>,
    }

    impl<'h> HookedSource<'h> {
        fn new(inner: &'h InMemoryTrajectorySource) -> Self {
            Self {
                inner,
                on_begin_export_lease: Box::new(|_| {}),
                extra_pending_config_blobs: Vec::new(),
                fenced: Mutex::new(BTreeSet::new()),
                after_read_normalized: Box::new(|_| {}),
            }
        }
    }

    impl fmt::Debug for HookedSource<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("HookedSource").finish_non_exhaustive()
        }
    }

    macro_rules! forward_to_inner {
        ($lt:lifetime; $(fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $ret:ty;)*) => {
            $(
                fn $name<$lt>(&$lt self, $($arg: $ty),*) -> TrajectoryStoreFuture<$lt, $ret> {
                    self.inner.$name($($arg),*)
                }
            )*
        };
    }

    impl TrajectoryExportSource for HookedSource<'_> {
        forward_to_inner! { 'a;
            fn pending_exports(o: &'a str) -> Vec<(TrajectoryId, u64)>;
            fn active_generation(o: &'a str, t: TrajectoryId) -> Option<GenerationRecord>;
            fn trajectory_head(o: &'a str, t: TrajectoryId) -> Option<TrajectoryHead>;
            fn last_exported_generation(o: &'a str, t: TrajectoryId) -> Option<Generation>;
            fn mark_generation_exported(o: &'a str, t: TrajectoryId, g: Generation) -> ();
            fn last_exported_head(o: &'a str, t: TrajectoryId) -> Option<Digest>;
            fn mark_head_exported(o: &'a str, t: TrajectoryId, d: Digest) -> ();
            fn raw_event_trajectories(
                o: &'a str, r: &'a [RawEventId],
            ) -> BTreeMap<RawEventId, TrajectoryId>;
            fn read_raw_from(o: &'a str, t: TrajectoryId, f: RawSeq, l: usize) -> Vec<RawEvent>;
            fn normalized_generations(o: &'a str, t: TrajectoryId) -> BTreeSet<Generation>;
            fn read_derived_from(
                o: &'a str, t: TrajectoryId, f: DerivedSeq, l: usize,
            ) -> Vec<DerivedResult>;
            fn claim_export_cursors(
                o: &'a str, p: Primitive, t: &'a [(TrajectoryId, Generation)],
            ) -> Vec<ExportCursor>;
            fn advance_export_cursors(
                o: &'a str, p: Primitive, u: &'a [(TrajectoryId, Generation, ExportCursor, u64)],
            ) -> Vec<ExportCursor>;
            fn clear_export_pending_batch(o: &'a str, e: &'a [(TrajectoryId, u64)]) -> u64;
            fn mark_config_blobs_exported(o: &'a str, f: &'a [ConfigFingerprint]) -> ();
            fn pending_agent_config_versions(o: &'a str) -> Vec<AgentConfigVersionRecord>;
            fn mark_agent_config_versions_exported(o: &'a str, e: &'a [EventId]) -> ();
            fn erased_config_blobs(o: &'a str) -> Vec<ConfigFingerprint>;
            fn mark_config_blob_erasure_propagated(o: &'a str, f: &'a [ConfigFingerprint]) -> ();
            fn erased_config_blobs_in(
                o: &'a str, f: &'a [ConfigFingerprint],
            ) -> BTreeSet<ConfigFingerprint>;
            fn clear_config_blob_erasure_propagated(o: &'a str, f: &'a [ConfigFingerprint]) -> ();
            fn erased_seqs_in(
                o: &'a str, t: TrajectoryId, p: Primitive, g: Generation, from: u64, to: u64,
            ) -> BTreeSet<u64>;
            fn erased_trajectories(o: &'a str) -> Vec<TrajectoryId>;
            fn mark_erasure_propagated(o: &'a str, t: TrajectoryId) -> ();
            fn clear_erasure_propagated(o: &'a str, t: TrajectoryId) -> ();
            fn quarantine_erasure(o: &'a str, t: TrajectoryId, reason: &'a str) -> ();
            fn end_export_lease(o: &'a str, lease_id: &'a str) -> ();
            fn resweep_expired_leases(o: &'a str, now: Timestamp) -> Vec<TrajectoryId>;
        }

        fn pending_config_blobs<'a>(
            &'a self,
            o: &'a str,
        ) -> TrajectoryStoreFuture<'a, Vec<ConfigBlobRecord>> {
            Box::pin(async move {
                let mut blobs = self.extra_pending_config_blobs.clone();
                blobs.extend(self.inner.pending_config_blobs(o).await?);
                Ok(blobs)
            })
        }

        fn read_normalized_from<'a>(
            &'a self,
            o: &'a str,
            t: TrajectoryId,
            g: Generation,
            f: EventSeq,
            l: usize,
        ) -> TrajectoryStoreFuture<'a, Vec<Event>> {
            Box::pin(async move {
                let page = self.inner.read_normalized_from(o, t, g, f, l).await?;
                (self.after_read_normalized)(&page);
                Ok(page)
            })
        }

        fn erased_in<'a>(
            &'a self,
            o: &'a str,
            t: &'a [TrajectoryId],
        ) -> TrajectoryStoreFuture<'a, BTreeSet<TrajectoryId>> {
            Box::pin(async move {
                let mut erased = self.inner.erased_in(o, t).await?;
                let fenced = self.fenced.lock().unwrap();
                erased.extend(t.iter().filter(|tid| fenced.contains(tid)));
                Ok(erased)
            })
        }

        fn begin_export_lease<'a>(
            &'a self,
            o: &'a str,
            lease_id: &'a str,
            t: &'a [TrajectoryId],
            expires_at: Timestamp,
        ) -> TrajectoryStoreFuture<'a, ()> {
            (self.on_begin_export_lease)(lease_id);
            self.inner.begin_export_lease(o, lease_id, t, expires_at)
        }
    }

    /// Erase `tid` the way a concurrent eraser whose sink propagation already
    /// finished would: its rows are deleted only if the drainer re-arms it.
    fn erase_as_propagated(source: &InMemoryTrajectorySource, tid: TrajectoryId) {
        source.mark_erased(tid);
        source.lock_recovered().propagated_erasures.insert(tid);
    }

    fn sample_normalizer() -> NormalizerVersion {
        NormalizerVersion::new("agentdojo", 1, 0, 0).with_scrub_version(4)
    }

    fn sample_raw(trajectory: TrajectoryId, seq: u64, payload: &[u8]) -> RawEvent {
        let stream = StreamId::for_import(trajectory, "import", "session-1");
        let writer_seq = WriterSeq::new(seq);
        RawEvent::commit(RawEventDraft {
            trajectory,
            seq: RawSeq::new(seq),
            stream,
            writer_seq,
            writer: Writer::Import,
            received_at: None,
            ingested_at: Timestamp::UNIX_EPOCH,
            runtime: "agentdojo".into(),
            runtime_version: Some("1.0".into()),
            native_kind: "turn".into(),
            capture: Capture {
                writer_version: "0.1.0".into(),
                envelope_major: ENVELOPE_MAJOR,
                envelope_minor: ENVELOPE_MINOR,
                hook_config_digest: None,
                redaction: Default::default(),
                truncated: false,
                pre_truncation: None,
            },
            peer: None,
            payload: payload.to_vec(),
            sdk_hint: None,
            chain: None,
        })
        .unwrap()
    }

    fn sample_event(
        trajectory: TrajectoryId,
        generation: Generation,
        seq: u64,
        raw_id: RawEventId,
    ) -> Event {
        EventDraft {
            fragment: JsonPointer::root().push(seq),
            key: format!("k-{seq}"),
            occurred_at: Observed::Unavailable(UnavailableReason::NotExposed),
            actor: Actor::agent("agent-1"),
            role: Role::Agent,
            execution: None,
            hook: None,
            declared_links: Vec::new(),
            route: None,
            merged_units: Vec::new(),
            provider_call_id: None,
            body: Body::Action(Action::Say {
                to: Role::User,
                content: Content::text(format!("msg-{seq}")),
            }),
        }
        .commit(
            trajectory,
            generation,
            EventSeq::new(seq),
            NonEmpty::one(raw_id),
            Timestamp::UNIX_EPOCH,
            Vec::new(),
        )
        .unwrap()
    }

    fn sample_derived(
        trajectory: TrajectoryId,
        seq: u64,
        input: InputRef,
        producer: &str,
    ) -> DerivedResult {
        DerivedDraft {
            trajectory,
            inputs: NonEmpty::one(input),
            transform: TransformRef::new("eval", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::Finding {
                producer: producer.into(),
                key: format!("key-{seq}"),
                kind: FindingKind::InferredFact,
                output: serde_json::json!({"seq": seq}),
            },
        }
        .commit(DerivedSeq::new(seq))
        .unwrap()
    }

    #[test]
    fn single_org_enforcement_rejects_empty_nil_and_mismatched_orgs() {
        assert_eq!(
            InMemoryTrajectorySource::new("").unwrap_err().kind,
            TrajectoryStoreErrorKind::InvalidInput
        );
        assert_eq!(
            InMemoryTrajectorySource::new(NIL_ORGANIZATION_ID)
                .unwrap_err()
                .kind,
            TrajectoryStoreErrorKind::InvalidInput
        );

        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let sink = InMemoryTrajectorySink::new();

        let err = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            "dataset/tau2",
            DrainOptions::default(),
        ))
        .unwrap_err();
        assert_eq!(err.kind, TrajectoryStoreErrorKind::InvalidInput);

        let err =
            futures::executor::block_on(sink.append_raw(NIL_ORGANIZATION_ID, &[])).unwrap_err();
        assert_eq!(err.kind, TrajectoryStoreErrorKind::InvalidInput);
    }

    #[test]
    fn pending_exports_returns_oldest_first_and_drainer_deduplicates() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        // Pick IDs whose UUID ordering intentionally disagrees with insertion order.
        let mut ids = [
            TrajectoryId::from_legacy(ORG, "z-first"),
            TrajectoryId::from_legacy(ORG, "a-second"),
            TrajectoryId::from_legacy(ORG, "m-third"),
        ];
        ids.sort();
        // Push largest UUID first, then smallest, then middle.
        let [small, mid, large] = ids;
        source
            .push_raw(large, [sample_raw(large, 0, b"{}")])
            .unwrap();
        source
            .push_raw(small, [sample_raw(small, 0, b"{}")])
            .unwrap();
        source.push_raw(mid, [sample_raw(mid, 0, b"{}")]).unwrap();
        // Bumping an already-pending trajectory preserves its original oldest-first position.
        source
            .push_raw(large, [sample_raw(large, 1, b"{}")])
            .unwrap();

        let pending = futures::executor::block_on(source.pending_exports(ORG)).unwrap();
        let tids: Vec<TrajectoryId> = pending.iter().map(|&(t, _)| t).collect();
        assert_eq!(tids, vec![large, small, mid]);
        assert_eq!(pending[0].1, 2);

        // Dedup helper preserves oldest-first order and highest version.
        let duped = vec![(large, 1), (small, 1), (large, 3), (mid, 2)];
        assert_eq!(
            dedup_pending_oldest_first(duped),
            vec![(large, 3), (small, 1), (mid, 2)]
        );
    }

    #[test]
    fn drainer_enforces_gapless_committed_prefix_without_skipping_gaps() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let sink = InMemoryTrajectorySink::new();
        let tid = TrajectoryId::from_legacy(ORG, "gapped");

        // Push seq 0 and seq 2 (gap at seq 1).
        source
            .push_raw(tid, [sample_raw(tid, 0, b"{}"), sample_raw(tid, 2, b"{}")])
            .unwrap();

        let first = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(first.raw_exported, 1);
        assert_eq!(first.pending_cleared, 0);
        assert_eq!(source.cursor(tid, Primitive::Raw, Generation::ZERO).next, 1);
        assert_eq!(sink.raw_events(ORG).len(), 1);
        assert_eq!(sink.raw_events(ORG)[0].seq(), RawSeq::new(0));

        // Now fill seq 1; second drain exports seq 1 and seq 2 and clears pending.
        source.push_raw(tid, [sample_raw(tid, 1, b"{}")]).unwrap();
        let second = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(second.raw_exported, 2);
        assert_eq!(second.pending_cleared, 1);
        assert_eq!(source.cursor(tid, Primitive::Raw, Generation::ZERO).next, 3);
        assert_eq!(sink.raw_events(ORG).len(), 3);
    }

    #[test]
    fn cas_fencing_rejects_stale_epoch_and_backwards_cursor() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let tid = TrajectoryId::from_legacy(ORG, "t1");

        let claim = || {
            futures::executor::block_on(source.claim_export_cursors(
                ORG,
                Primitive::Raw,
                &[(tid, Generation::ZERO)],
            ))
            .unwrap()[0]
        };
        let advance = |expected: ExportCursor, new_next: u64| {
            futures::executor::block_on(source.advance_export_cursors(
                ORG,
                Primitive::Raw,
                &[(tid, Generation::ZERO, expected, new_next)],
            ))
            .map(|cursors| cursors[0])
        };

        let first_claim = claim();
        assert_eq!(first_claim, ExportCursor { next: 0, epoch: 1 });

        let second_claim = claim();
        assert_eq!(second_claim, ExportCursor { next: 0, epoch: 2 });

        let fenced = advance(first_claim, 3).unwrap_err();
        assert_eq!(fenced.kind, TrajectoryStoreErrorKind::Conflict);

        let advanced = advance(second_claim, 5).unwrap();
        assert_eq!(advanced, ExportCursor { next: 5, epoch: 2 });

        let backwards = advance(advanced, 4).unwrap_err();
        assert_eq!(backwards.kind, TrajectoryStoreErrorKind::Conflict);
    }

    #[test]
    fn partial_batch_restart_preserves_counts_and_skips_duplicate_generations() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let sink = InMemoryTrajectorySink::new();
        let tid = TrajectoryId::from_legacy(ORG, "t-restart");

        let raw0 = sample_raw(tid, 0, b"{\"step\":0}");
        let raw1 = sample_raw(tid, 1, b"{\"step\":1}");
        let raw2 = sample_raw(tid, 2, b"{\"step\":2}");
        let evt0 = sample_event(tid, Generation::ZERO, 0, raw0.event_id());
        let evt1 = sample_event(tid, Generation::ZERO, 1, raw1.event_id());
        let drv0 = sample_derived(
            tid,
            0,
            InputRef::Normalized {
                trajectory: tid,
                id: evt0.event_id(),
                generation: Generation::ZERO,
            },
            "judge",
        );

        source.push_raw(tid, [raw0, raw1, raw2]).unwrap();
        source
            .push_normalized(tid, Generation::ZERO, [evt0, evt1])
            .unwrap();
        source.push_derived(tid, [drv0]).unwrap();
        source
            .set_active_generation(GenerationRecord {
                trajectory_id: tid,
                active_generation: Generation::ZERO,
                normalizer: sample_normalizer(),
                updated_at: Timestamp::UNIX_EPOCH,
            })
            .unwrap();

        let failing = HookedSink::failing_once(
            &sink,
            |call| matches!(call, SinkCall::AppendNormalized),
            TrajectoryStoreError::unavailable("transient network reset"),
        );

        let partial = futures::executor::block_on(drain_pending_exports(
            &source,
            &failing,
            ORG,
            DrainOptions {
                page_size: 2,
                ..DrainOptions::default()
            },
        ))
        .unwrap();
        assert_eq!(partial.failures.len(), 1);
        assert_eq!(
            partial.failures[0].error.kind,
            TrajectoryStoreErrorKind::Unavailable
        );
        // Partial wave counts from committed raw rows are preserved in the report.
        assert_eq!(partial.raw_exported, 3);
        assert_eq!(source.cursor(tid, Primitive::Raw, Generation::ZERO).next, 3);
        assert_eq!(
            source
                .cursor(tid, Primitive::Normalized, Generation::ZERO)
                .next,
            0
        );

        // Retry completes normalized + generation + derived without re-sending raw rows.
        let report = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions {
                page_size: 2,
                ..DrainOptions::default()
            },
        ))
        .unwrap();
        assert_eq!(report.raw_exported, 0);
        assert_eq!(report.normalized_exported, 2);
        assert_eq!(report.derived_exported, 1);
        assert_eq!(report.generations_recorded, 1);
        assert_eq!(report.pending_cleared, 1);
        assert_eq!(sink.generations(ORG).len(), 1);
        assert_eq!(sink.generations(ORG)[0].normalizer, sample_normalizer());

        // Appending more raw events without changing generation must NOT duplicate
        // the unchanged trajectory_generations row.
        source
            .push_raw(tid, [sample_raw(tid, 3, b"{\"step\":3}")])
            .unwrap();
        let third = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(third.raw_exported, 1);
        assert_eq!(third.generations_recorded, 0);
        assert_eq!(sink.generations(ORG).len(), 1);
    }

    #[test]
    fn erasure_walks_cross_trajectory_seed_supersedes_citations_and_evidence() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let sink = InMemoryTrajectorySink::new();

        let imported_tid = TrajectoryId::from_legacy(ORG, "imported");
        let live_tid = TrajectoryId::from_legacy(ORG, "live");
        let third_tid = TrajectoryId::from_legacy(ORG, "third");

        let imp_raw = sample_raw(imported_tid, 0, b"{\"secret\":\"none\"}");
        let live_raw = sample_raw(live_tid, 0, b"{\"turn\":0}");
        let live_evt = sample_event(live_tid, Generation::ZERO, 0, live_raw.event_id());

        // 1. Seed in `live_tid` citing `imported_tid` only via `Seed.from` (inputs only cite live_raw).
        let seed_drv = DerivedDraft {
            trajectory: live_tid,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: live_tid,
                id: live_raw.event_id(),
            }),
            transform: TransformRef::new("seeder", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::Seed(
                Seed::for_same_organization(
                    ORG,
                    ORG,
                    imported_tid,
                    SeedAuthority::Admin {
                        principal: "admin".into(),
                    },
                    NonEmpty::one(SeedEffect::RaiseTaint {
                        label: "pii".into(),
                    }),
                )
                .unwrap(),
            ),
        }
        .commit(DerivedSeq::new(0))
        .unwrap();

        // 2. Adjudication in `live_tid` citing `seed_drv` among its inputs.
        // An adjudication cites the seed it relied on as an input.
        let mut adj_inputs = NonEmpty::one(InputRef::Normalized {
            trajectory: live_tid,
            id: live_evt.event_id(),
            generation: Generation::ZERO,
        });
        adj_inputs.push(InputRef::Derived {
            trajectory: seed_drv.trajectory(),
            id: seed_drv.event_id(),
        });
        let adj_drv = DerivedDraft {
            trajectory: live_tid,
            inputs: adj_inputs,
            transform: TransformRef::new("harness", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::Adjudication(Adjudication {
                action: live_evt.event_id(),
                evaluation: EvaluationKey::derive(live_tid, live_evt.event_id(), "e1"),
                decision: Decision::Deny,
                engines: Vec::new(),
                mode: Mode::Govern,
                run_profile: RunProfile::Live,
                manifest: AdjudicationManifest::default(),
                state_in: Vec::new(),
                state_out: Vec::new(),
                config: Observed::Unavailable(UnavailableReason::NotExposed),
                unknown_config: Vec::new(),
                consumed_approval: None,
                module_selection: ModuleSelection::NotRecorded,
                resolves: None,
                signature: None,
                async_fact_snapshot: false,
            }),
        }
        .commit(DerivedSeq::new(1))
        .unwrap();

        // 3. Superseding derived result referencing `adj_drv` via `supersedes`.
        let sup_drv = DerivedDraft {
            trajectory: live_tid,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: live_tid,
                id: live_raw.event_id(),
            }),
            transform: TransformRef::new("harness", "2").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: Some(adj_drv.event_id()),
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::Finding {
                producer: "audit".into(),
                key: "sup".into(),
                kind: FindingKind::InferredFact,
                output: serde_json::json!({"ok": true}),
            },
        }
        .commit(DerivedSeq::new(2))
        .unwrap();

        // 4. Third-trajectory derived result referencing `imp_raw.content_digest()` via `InputRef::Evidence`.
        let third_raw = sample_raw(third_tid, 0, b"{\"third\":true}");
        let mut ev_inputs = NonEmpty::one(InputRef::Raw {
            trajectory: third_tid,
            id: third_raw.event_id(),
        });
        ev_inputs.push(InputRef::Evidence {
            digest: imp_raw.content_digest(),
        });
        let evidence_drv = DerivedDraft {
            trajectory: third_tid,
            inputs: ev_inputs,
            transform: TransformRef::new("ev-check", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::Finding {
                producer: "ev".into(),
                key: "k".into(),
                kind: FindingKind::InferredFact,
                output: serde_json::json!({}),
            },
        }
        .commit(DerivedSeq::new(0))
        .unwrap();

        source.push_raw(imported_tid, [imp_raw]).unwrap();
        source.push_raw(live_tid, [live_raw]).unwrap();
        source
            .push_normalized(live_tid, Generation::ZERO, [live_evt])
            .unwrap();
        source
            .push_derived(live_tid, [seed_drv, adj_drv, sup_drv])
            .unwrap();
        source.push_raw(third_tid, [third_raw]).unwrap();
        source.push_derived(third_tid, [evidence_drv]).unwrap();

        futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(sink.derived_results(ORG).len(), 4);

        // Erase `imported_tid` in source: must freeze writes AND walk lineage locally.
        source.mark_erased(imported_tid);
        assert_eq!(
            source
                .push_raw(imported_tid, [sample_raw(imported_tid, 1, b"{}")])
                .unwrap_err()
                .kind,
            TrajectoryStoreErrorKind::Conflict
        );
        assert!(
            futures::executor::block_on(source.read_derived_from(
                ORG,
                live_tid,
                DerivedSeq::ZERO,
                10
            ))
            .unwrap()
            .is_empty()
        );
        assert!(
            futures::executor::block_on(source.read_derived_from(
                ORG,
                third_tid,
                DerivedSeq::ZERO,
                10
            ))
            .unwrap()
            .is_empty()
        );

        // Propagate erasure to sink: all 4 derived results must be deleted in sink.
        let report = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(report.trajectories_erased, 1);
        assert_eq!(report.raw_deleted, 1);
        assert_eq!(report.derived_deleted, 4);
        assert!(sink.derived_results(ORG).is_empty());
        assert_eq!(sink.raw_events(ORG).len(), 2);
    }

    #[test]
    fn expired_export_lease_rearms_erasure_after_crash() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let sink = InMemoryTrajectorySink::new();
        let tid = TrajectoryId::from_legacy(ORG, "crashed-lease");
        let raw = sample_raw(tid, 0, b"{}");
        source.push_raw(tid, [raw.clone()]).unwrap();
        futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();

        // Simulate a crashed drainer: lease opened in the past and never closed,
        // while erasure was marked propagated before the crashed append landed.
        let past = Timestamp::now() - jiff::SignedDuration::from_secs(60);
        futures::executor::block_on(source.begin_export_lease(ORG, "crashed-1", &[tid], past))
            .unwrap();
        source.mark_erased(tid);
        futures::executor::block_on(source.mark_erasure_propagated(ORG, tid)).unwrap();
        // Simulate late write from crashed worker landing in sink.
        futures::executor::block_on(sink.append_raw(ORG, &[raw])).unwrap();
        assert!(!sink.raw_events(ORG).is_empty());

        // Next drain re-sweeps expired lease -> re-arms erasure -> deletes resurrected row.
        let report = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(report.trajectories_erased, 1);
        assert!(sink.raw_events(ORG).is_empty());
    }

    #[test]
    fn closure_bound_erasure_failure_is_quarantined_without_infinite_rescan() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let sink = InMemoryTrajectorySink::new();
        let a = TrajectoryId::from_legacy(ORG, "perm-a");
        let b = TrajectoryId::from_legacy(ORG, "ok-b");
        source.push_raw(a, [sample_raw(a, 0, b"{}")]).unwrap();
        source.push_raw(b, [sample_raw(b, 0, b"{}")]).unwrap();
        futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();

        source.mark_erased(a);
        source.mark_erased(b);
        let failing = HookedSink::failing_once(
            &sink,
            |call| matches!(call, SinkCall::EraseTrajectories(_)),
            TrajectoryStoreError::erasure_closure_exceeded("closure exceeded"),
        );

        let first = futures::executor::block_on(drain_pending_exports(
            &source,
            &failing,
            ORG,
            DrainOptions {
                erasure_batch_size: 1,
                ..DrainOptions::default()
            },
        ))
        .unwrap();
        assert_eq!(first.trajectories_erased, 1);
        assert_eq!(first.failures.len(), 1);
        assert_eq!(
            first.failures[0].error.kind,
            TrajectoryStoreErrorKind::ErasureClosureExceeded
        );
        assert_eq!(source.quarantined_erasures().len(), 1);

        // Subsequent drain must not retry the quarantined failure.
        let second = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert!(second.failures.is_empty());
        assert_eq!(second.trajectories_erased, 0);
    }

    #[test]
    fn config_blobs_and_agent_config_versions_export_and_erase() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let sink = InMemoryTrajectorySink::new();

        let blob = ConfigBlobRecord::commit(
            ConfigComponent::Instructions,
            None,
            serde_json::json!({"system": "be helpful"}),
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();
        let mut components = BTreeMap::new();
        components.insert(
            ConfigComponent::Instructions,
            ComponentState::Known {
                fingerprint: blob.fingerprint,
                visibility: Visibility::Watched,
            },
        );
        let version = AgentConfigVersionRecord::commit(
            "agent-1",
            ConfigGeneration::FIRST,
            EventId::from_tagged("sondera.test.cfg.v1", &[b"v1"]),
            Writer::ConsoleReview,
            components,
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();
        source.push_config_blob(blob.clone()).unwrap();
        source.push_agent_config_version(version.clone()).unwrap();

        let report = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(report.config_blobs_exported, 1);
        assert_eq!(report.agent_config_versions_exported, 1);
        assert_eq!(sink.config_blobs(ORG), vec![blob.clone()]);
        assert_eq!(sink.agent_config_versions(ORG), vec![version]);

        source.mark_config_blob_erased(blob.fingerprint);
        let erase_report = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(erase_report.config_blobs_deleted, 1);
        assert!(sink.config_blobs(ORG).is_empty());
    }

    #[test]
    fn trajectory_heads_export_and_erase_with_trajectory() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let sink = InMemoryTrajectorySink::new();
        let tid = TrajectoryId::from_legacy(ORG, "headed");
        let head = TrajectoryHead {
            trajectory: tid,
            root_trajectory: tid,
            parent_trajectory: None,
            fork_event: None,
            agent: AgentRef {
                agent_id: "agent-1".into(),
                card_id: Observed::Known("card-1".into()),
            },
            host: None,
            writer: Writer::Daemon,
            normalizer_major: 2,
            active_generation: Generation::ZERO,
            started_at: Observed::Known(Timestamp::UNIX_EPOCH),
            dataset_split: None,
            capture_capability: None,
            unobservable_config: BTreeSet::new(),
        };
        source.set_trajectory_head(head.clone()).unwrap();
        let report = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(report.heads_recorded, 1);
        assert_eq!(sink.trajectory_heads(ORG), vec![head]);

        source.mark_erased(tid);
        let erase_report = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(erase_report.trajectories_erased, 1);
        assert!(sink.trajectory_heads(ORG).is_empty());
    }

    #[test]
    fn mid_append_erasure_rearms_propagation_and_leaves_zero_erased_rows() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let inner = InMemoryTrajectorySink::new();
        let tid = TrajectoryId::from_legacy(ORG, "erase-race");
        source.push_raw(tid, [sample_raw(tid, 0, b"{}")]).unwrap();
        let sink = HookedSink::before(&inner, |call| {
            if matches!(call, SinkCall::AppendRaw) {
                erase_as_propagated(&source, tid);
            }
            Ok(())
        });

        let report = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(report.trajectories_erased, 1);
        assert!(
            inner.raw_events(ORG).is_empty(),
            "post-wave erasure must delete rows appended during a concurrent erasure"
        );
    }

    /// A parent whose raw row is already archived, and a child holding a row
    /// routed from that raw event (`dependent`) beside one of its own
    /// (`unrelated`), pending export.
    struct RoutedChild {
        parent: TrajectoryId,
        child: TrajectoryId,
        child_raw: RawEventId,
        dependent: EventId,
        unrelated: EventId,
    }

    fn routed_child(
        source: &InMemoryTrajectorySource,
        sink: &InMemoryTrajectorySink,
    ) -> RoutedChild {
        let parent = TrajectoryId::from_legacy(ORG, "lineage-parent");
        let child = TrajectoryId::from_legacy(ORG, "lineage-child");
        let parent_raw = sample_raw(parent, 0, b"{\"turn\":\"spawn\"}");
        let child_raw = sample_raw(child, 0, b"{\"turn\":\"own\"}");
        let dependent = sample_event(child, Generation::ZERO, 0, parent_raw.event_id());
        let unrelated = sample_event(child, Generation::ZERO, 1, child_raw.event_id());
        let fixture = RoutedChild {
            parent,
            child,
            child_raw: child_raw.event_id(),
            dependent: dependent.event_id(),
            unrelated: unrelated.event_id(),
        };

        source.push_raw(parent, [parent_raw]).unwrap();
        let first = futures::executor::block_on(drain_pending_exports(
            source,
            sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(first.raw_exported, 1);

        source.push_raw(child, [child_raw]).unwrap();
        source
            .push_normalized(child, Generation::ZERO, [dependent, unrelated])
            .unwrap();
        source
            .set_active_generation(GenerationRecord {
                trajectory_id: child,
                active_generation: Generation::ZERO,
                normalizer: sample_normalizer(),
                updated_at: Timestamp::UNIX_EPOCH,
            })
            .unwrap();
        fixture
    }

    fn drain_clean(source: &dyn TrajectoryExportSource, sink: &dyn TrajectoryExportSink) {
        let report = futures::executor::block_on(drain_pending_exports(
            source,
            sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert!(report.failures.is_empty(), "{:?}", report.failures);
    }

    fn assert_only_unrelated_child_rows_remain(sink: &InMemoryTrajectorySink, f: &RoutedChild) {
        let landed: BTreeSet<EventId> = sink
            .normalized_events(ORG)
            .iter()
            .map(Event::event_id)
            .collect();
        assert_eq!(landed, BTreeSet::from([f.unrelated]));
        assert!(!landed.contains(&f.dependent));
        let raw_landed: BTreeSet<RawEventId> = sink
            .raw_events(ORG)
            .iter()
            .map(RawEvent::event_id)
            .collect();
        assert_eq!(raw_landed, BTreeSet::from([f.child_raw]));
    }

    #[test]
    fn erasure_fence_follows_raw_origin_of_a_routed_child_row() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let sink = InMemoryTrajectorySink::new();
        let f = routed_child(&source, &sink);

        // The drainer holds the child's page while the parent's erasure
        // completes in the source and the archive, then resumes.
        let paused = AtomicBool::new(true);
        let mut hooked = HookedSource::new(&source);
        hooked.after_read_normalized = Box::new(|page| {
            if page.iter().any(|e| e.trajectory() == f.child)
                && paused.swap(false, Ordering::SeqCst)
            {
                erase_as_propagated(&source, f.parent);
                sink.erase_trajectories_sync(ORG, &[f.parent]).unwrap();
            }
        });
        drain_clean(&hooked, &sink);
        drain_clean(&source, &sink);

        assert_only_unrelated_child_rows_remain(&sink, &f);
    }

    #[test]
    fn parent_erasure_completing_mid_append_of_a_routed_child_row_is_rerun() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let inner = InMemoryTrajectorySink::new();
        let f = routed_child(&source, &inner);

        let armed = AtomicBool::new(true);
        let sink = HookedSink::before(&inner, |call| {
            if matches!(call, SinkCall::AppendNormalized) && armed.swap(false, Ordering::SeqCst) {
                erase_as_propagated(&source, f.parent);
                inner.erase_trajectories_sync(ORG, &[f.parent])?;
            }
            Ok(())
        });
        drain_clean(&source, &sink);
        drain_clean(&source, &sink);

        assert_only_unrelated_child_rows_remain(&inner, &f);
    }

    #[test]
    fn generation_flip_before_first_drain_still_archives_the_input_a_result_cites() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let sink = InMemoryTrajectorySink::new();
        let tid = TrajectoryId::from_legacy(ORG, "regenerated");
        let raw = sample_raw(tid, 0, b"{}");
        let cited = sample_event(tid, Generation::ZERO, 0, raw.event_id());
        let current = sample_event(tid, Generation::new(1), 0, raw.event_id());
        let verdict = sample_derived(
            tid,
            0,
            InputRef::Normalized {
                trajectory: tid,
                id: cited.event_id(),
                generation: Generation::ZERO,
            },
            "judge",
        );
        let pointer = |generation| GenerationRecord {
            trajectory_id: tid,
            active_generation: generation,
            normalizer: sample_normalizer(),
            updated_at: Timestamp::UNIX_EPOCH,
        };
        source.push_raw(tid, [raw]).unwrap();
        source
            .push_normalized(tid, Generation::ZERO, [cited.clone()])
            .unwrap();
        source
            .set_active_generation(pointer(Generation::ZERO))
            .unwrap();
        source.push_derived(tid, [verdict.clone()]).unwrap();
        source
            .push_normalized(tid, Generation::new(1), [current.clone()])
            .unwrap();
        source
            .set_active_generation(pointer(Generation::new(1)))
            .unwrap();

        for _ in 0..2 {
            drain_clean(&source, &sink);
        }

        let archived = sink.normalized_events(ORG);
        let Some(InputRef::Normalized {
            trajectory,
            id,
            generation,
        }) = sink.derived_results(ORG)[0].inputs().iter().next().cloned()
        else {
            panic!("verdict lost its normalized input");
        };
        let read_back: Vec<&Event> = archived
            .iter()
            .filter(|e| {
                e.trajectory() == trajectory && e.event_id() == id && e.generation() == generation
            })
            .collect();
        assert_eq!(read_back, vec![&cited]);
        read_back[0].verify().unwrap();
        assert_eq!(archived.len(), 2, "each generation's row lands once");
        assert!(archived.contains(&current));
        assert_eq!(sink.generations(ORG), vec![pointer(Generation::new(1))]);
    }

    #[test]
    fn drainer_restarted_between_append_and_cursor_advance_redelivers_without_loss() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let inner = InMemoryTrajectorySink::new();
        let tid = TrajectoryId::from_legacy(ORG, "restart-after-append");
        let raws: Vec<RawEvent> = (0..3)
            .map(|seq| sample_raw(tid, seq, format!("{{\"step\":{seq}}}").as_bytes()))
            .collect();
        let events: Vec<Event> = raws
            .iter()
            .enumerate()
            .map(|(seq, raw)| sample_event(tid, Generation::ZERO, seq as u64, raw.event_id()))
            .collect();
        source.push_raw(tid, raws.clone()).unwrap();
        source
            .push_normalized(tid, Generation::ZERO, events.clone())
            .unwrap();
        source
            .set_active_generation(GenerationRecord {
                trajectory_id: tid,
                active_generation: Generation::ZERO,
                normalizer: sample_normalizer(),
                updated_at: Timestamp::UNIX_EPOCH,
            })
            .unwrap();

        // The rows land, then the drainer dies before advancing its cursor.
        let armed = AtomicBool::new(true);
        let crashing = HookedSink::after(&inner, |call| {
            if matches!(call, SinkCall::AppendNormalized) && armed.swap(false, Ordering::SeqCst) {
                return Err(TrajectoryStoreError::unavailable("drainer lost"));
            }
            Ok(())
        });
        let crashed = futures::executor::block_on(drain_pending_exports(
            &source,
            &crashing,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(crashed.failures.len(), 1);
        assert_eq!(
            source
                .cursor(tid, Primitive::Normalized, Generation::ZERO)
                .next,
            0
        );

        // A fresh drainer resumes from the durable cursor.
        drain_clean(&source, &inner);
        assert_eq!(
            source
                .cursor(tid, Primitive::Normalized, Generation::ZERO)
                .next,
            3
        );
        assert!(
            futures::executor::block_on(source.pending_exports(ORG))
                .unwrap()
                .is_empty()
        );

        let landed = inner.normalized_events(ORG);
        assert_eq!(landed.len(), 2 * events.len(), "a redelivery, nothing more");
        let by_key: BTreeMap<ExportRowKey, Digest> = landed
            .iter()
            .map(|e| (e.export_key(), e.export_digest()))
            .collect();
        let expected: BTreeMap<ExportRowKey, Digest> = events
            .iter()
            .map(|e| (e.export_key(), e.export_digest()))
            .collect();
        assert_eq!(by_key, expected);
        let raw_keys: BTreeSet<ExportRowKey> = inner
            .raw_events(ORG)
            .iter()
            .map(ExportRow::export_key)
            .collect();
        assert_eq!(raw_keys, raws.iter().map(ExportRow::export_key).collect());
    }

    #[test]
    fn sink_refuses_a_redelivered_key_with_other_content() {
        let sink = InMemoryTrajectorySink::new();
        let tid = TrajectoryId::from_legacy(ORG, "rekeyed");
        let first = sample_raw(tid, 0, b"{}");
        let other = sample_raw(tid, 0, b"{\"changed\":true}");
        futures::executor::block_on(sink.append_raw(ORG, std::slice::from_ref(&first))).unwrap();
        futures::executor::block_on(sink.append_raw(ORG, std::slice::from_ref(&first))).unwrap();
        let err = futures::executor::block_on(sink.append_raw(ORG, &[other])).unwrap_err();
        assert_eq!(err.kind, TrajectoryStoreErrorKind::Conflict);
        assert_eq!(sink.raw_events(ORG), vec![first.clone(), first]);
    }

    #[test]
    fn post_record_generations_erasure_race_rearms_and_deletes_generation() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let inner = InMemoryTrajectorySink::new();
        let tid = TrajectoryId::from_legacy(ORG, "gen-erase-race");
        let raw = sample_raw(tid, 0, b"{}");
        let evt = sample_event(tid, Generation::ZERO, 0, raw.event_id());
        source.push_raw(tid, [raw]).unwrap();
        source
            .push_normalized(tid, Generation::ZERO, [evt])
            .unwrap();
        source
            .set_active_generation(GenerationRecord {
                trajectory_id: tid,
                active_generation: Generation::ZERO,
                normalizer: sample_normalizer(),
                updated_at: Timestamp::UNIX_EPOCH,
            })
            .unwrap();

        let sink = HookedSink::after(&inner, |call| {
            if matches!(call, SinkCall::RecordGenerations(_)) {
                erase_as_propagated(&source, tid);
            }
            Ok(())
        });
        let report = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(report.trajectories_erased, 1);
        assert!(
            inner.generations(ORG).is_empty(),
            "post-record_generations dual fence must re-arm erasure and delete generation row"
        );
    }

    #[test]
    fn empty_verified_generations_never_calls_record_generations() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let inner = InMemoryTrajectorySink::new();
        let tid = TrajectoryId::from_legacy(ORG, "empty-gen-guard");
        let raw = sample_raw(tid, 0, b"{}");
        let evt = sample_event(tid, Generation::ZERO, 0, raw.event_id());
        source.push_raw(tid, [raw]).unwrap();
        source
            .push_normalized(tid, Generation::ZERO, [evt])
            .unwrap();
        source
            .set_active_generation(GenerationRecord {
                trajectory_id: tid,
                active_generation: Generation::ZERO,
                normalizer: sample_normalizer(),
                updated_at: Timestamp::UNIX_EPOCH,
            })
            .unwrap();

        let record_generations_calls = AtomicUsize::new(0);
        let sink = HookedSink::before(&inner, |call| {
            match call {
                // Erasing here clears `active_generation` before the drainer
                // re-verifies it, so no generation is left to publish.
                SinkCall::AppendNormalized => source.mark_erased(tid),
                SinkCall::RecordGenerations(records) => {
                    record_generations_calls.fetch_add(1, Ordering::SeqCst);
                    assert!(
                        !records.is_empty(),
                        "record_generations must never be invoked with an empty slice"
                    );
                }
                _ => {}
            }
            Ok(())
        });
        let report = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(record_generations_calls.load(Ordering::SeqCst), 0);
        assert_eq!(report.trajectories_erased, 1);
    }

    #[test]
    fn concurrent_generation_flip_fences_stale_drainer() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let inner = InMemoryTrajectorySink::new();
        let tid = TrajectoryId::from_legacy(ORG, "flip-race");
        let raw = sample_raw(tid, 0, b"{}");
        let evt = sample_event(tid, Generation::ZERO, 0, raw.event_id());
        source.push_raw(tid, [raw]).unwrap();
        source
            .push_normalized(tid, Generation::ZERO, [evt])
            .unwrap();
        source
            .set_active_generation(GenerationRecord {
                trajectory_id: tid,
                active_generation: Generation::ZERO,
                normalizer: sample_normalizer(),
                updated_at: Timestamp::UNIX_EPOCH,
            })
            .unwrap();

        let sink = HookedSink::before(&inner, |call| {
            if matches!(call, SinkCall::AppendNormalized) {
                source
                    .set_active_generation(GenerationRecord {
                        trajectory_id: tid,
                        active_generation: Generation::new(1),
                        normalizer: sample_normalizer(),
                        updated_at: Timestamp::UNIX_EPOCH,
                    })
                    .unwrap();
            }
            Ok(())
        });
        let report = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(report.failures.len(), 1);
        assert_eq!(
            report.failures[0].error.kind,
            TrajectoryStoreErrorKind::Conflict
        );
        assert!(inner.generations(ORG).is_empty());
    }

    #[test]
    fn mid_stream_erasure_breaks_without_looping_and_keeps_live_citing_trajectory_pending() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let inner = InMemoryTrajectorySink::new();
        let cited_tid = TrajectoryId::from_legacy(ORG, "cited-erased");
        let live_tid = TrajectoryId::from_legacy(ORG, "live-citing-multi-batch");

        let cited_raw = sample_raw(cited_tid, 0, b"{}");
        let live_raw = sample_raw(live_tid, 0, b"{}");
        source.push_raw(cited_tid, [cited_raw.clone()]).unwrap();
        source.push_raw(live_tid, [live_raw.clone()]).unwrap();

        // 4 derived rows (>= batch_rows * 2 with batch_rows = 2): seq 0 cites cited_tid,
        // seq 1..=3 cite only live_tid.
        let mut derived = Vec::new();
        derived.push(sample_derived(
            live_tid,
            0,
            InputRef::Raw {
                trajectory: cited_tid,
                id: cited_raw.event_id(),
            },
            "cross",
        ));
        for seq in 1..=3 {
            derived.push(sample_derived(
                live_tid,
                seq,
                InputRef::Raw {
                    trajectory: live_tid,
                    id: live_raw.event_id(),
                },
                "local",
            ));
        }
        source.push_derived(live_tid, derived).unwrap();

        let append_calls = AtomicUsize::new(0);
        let sink = HookedSink::before(&inner, |call| {
            // Erase the cited trajectory during the first mid-stream flush
            // (with >= batch_rows * 2 rows total on the live trajectory).
            if matches!(call, SinkCall::AppendDerived)
                && append_calls.fetch_add(1, Ordering::SeqCst) == 0
            {
                source.mark_erased(cited_tid);
            }
            Ok(())
        });

        let first = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions {
                page_size: 2,
                batch_rows: 2,
                ..DrainOptions::default()
            },
        ))
        .unwrap();

        // Must terminate in bounded calls (1 derived append call) without looping forever.
        assert_eq!(append_calls.load(Ordering::SeqCst), 1);
        assert_eq!(first.trajectories_erased, 1);
        // Live trajectory's cursor advance was suppressed so its pending mark MUST NOT be cleared.
        assert_eq!(first.pending_cleared, 0);
        let pending_after = futures::executor::block_on(source.pending_exports(ORG)).unwrap();
        assert!(pending_after.iter().any(|&(tid, _)| tid == live_tid));
        // Cited trajectory's derived row was erased from sink.
        assert!(
            inner
                .derived_results(ORG)
                .iter()
                .all(|d| !d.cited_trajectories().contains(&cited_tid))
        );

        // Second drain advances past tombstoned seq 0 and exports remaining live derived rows 1..=3!
        let second = futures::executor::block_on(drain_pending_exports(
            &source,
            &inner,
            ORG,
            DrainOptions {
                page_size: 2,
                batch_rows: 2,
                ..DrainOptions::default()
            },
        ))
        .unwrap();
        assert_eq!(second.derived_exported, 3);
        assert_eq!(second.pending_cleared, 1);
        assert_eq!(
            source
                .cursor(live_tid, Primitive::Derived, Generation::ZERO)
                .next,
            4
        );
    }

    #[test]
    fn wave_error_cleans_up_lease_and_rearms_erasure_and_extends_lease_for_cited_trajectories() {
        // (a) Mid-wave sink append error cleans up lease and re-arms erasure.
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let inner = InMemoryTrajectorySink::new();
        let tid = TrajectoryId::from_legacy(ORG, "err-lease-cleanup");
        source.push_raw(tid, [sample_raw(tid, 0, b"{}")]).unwrap();
        // Rows land before an RPC failure while an erasure races.
        let sink = HookedSink::after(&inner, |call| {
            if matches!(call, SinkCall::AppendRaw) {
                erase_as_propagated(&source, tid);
                return Err(TrajectoryStoreError::unavailable("post-commit ack lost"));
            }
            Ok(())
        });
        let report = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(report.failures.len(), 1);
        assert_eq!(source.active_lease_count(), 0);
        // Cleanup re-armed erasure and post-wave propagate_erasures deleted the partial row.
        assert_eq!(report.trajectories_erased, 1);
        assert!(inner.raw_events(ORG).is_empty());

        // (b) Cross-trajectory cited trajectory is added to the active lease before append
        //     so an expired lease re-sweep re-arms the cited trajectory too.
        let source2 = InMemoryTrajectorySource::new(ORG).unwrap();
        let inner2 = InMemoryTrajectorySink::new();
        let cited = TrajectoryId::from_legacy(ORG, "cited-lease-target");
        let live = TrajectoryId::from_legacy(ORG, "live-citing-lease");
        let cited_raw = sample_raw(cited, 0, b"{}");
        source2.push_raw(cited, [cited_raw.clone()]).unwrap();
        // Drain `cited` first so only `live` is in the second wave!
        futures::executor::block_on(drain_pending_exports(
            &source2,
            &inner2,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        let drv = sample_derived(
            live,
            0,
            InputRef::Raw {
                trajectory: cited,
                id: cited_raw.event_id(),
            },
            "cross",
        );
        source2.push_derived(live, [drv.clone()]).unwrap();
        let observed_cited_in_lease = AtomicBool::new(false);
        let cap_sink = HookedSink::before(&inner2, |call| {
            if matches!(call, SinkCall::AppendDerived) {
                let covered = source2
                    .lock_recovered()
                    .active_leases
                    .values()
                    .any(|lease| lease.trajectories.contains(&cited));
                observed_cited_in_lease.store(covered, Ordering::SeqCst);
            }
            Ok(())
        });
        futures::executor::block_on(drain_pending_exports(
            &source2,
            &cap_sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert!(observed_cited_in_lease.load(Ordering::SeqCst));
        assert_eq!(source2.active_lease_count(), 0);

        // Simulate crash holding an extended lease covering `[live, cited]`, then resweep.
        let past = Timestamp::now() - jiff::SignedDuration::from_secs(30);
        futures::executor::block_on(source2.begin_export_lease(
            ORG,
            "crashed-extended",
            &[live, cited],
            past,
        ))
        .unwrap();
        source2.mark_erased(cited);
        futures::executor::block_on(source2.mark_erasure_propagated(ORG, cited)).unwrap();
        let rearmed =
            futures::executor::block_on(source2.resweep_expired_leases(ORG, Timestamp::now()))
                .unwrap();
        assert_eq!(rearmed, vec![cited]);

        // (c) Distinct lease IDs across concurrent drainers.
        let source3 = InMemoryTrajectorySource::new(ORG).unwrap();
        let lease_ids = Mutex::new(Vec::new());
        let rec_src = HookedSource {
            on_begin_export_lease: Box::new(|lease_id| {
                lease_ids.lock().unwrap().push(lease_id.to_owned());
            }),
            ..HookedSource::new(&source3)
        };
        let sink3 = InMemoryTrajectorySink::new();
        for i in 0..4u64 {
            let t = TrajectoryId::from_legacy(ORG, &format!("lease-distinct-{i}"));
            source3.push_raw(t, [sample_raw(t, 0, b"{}")]).unwrap();
        }
        futures::executor::block_on(drain_pending_exports(
            &rec_src,
            &sink3,
            ORG,
            DrainOptions {
                batch_trajectories: 1,
                max_concurrency: 4,
                ..DrainOptions::default()
            },
        ))
        .unwrap();
        let ids = lease_ids.lock().unwrap().clone();
        assert_eq!(ids.len(), 4);
        let unique: BTreeSet<String> = ids.into_iter().collect();
        assert_eq!(unique.len(), 4);
    }

    #[test]
    fn propagate_erasures_isolates_only_a_closure_bound_failure() {
        #[derive(Default)]
        struct EraseCalls {
            batch: AtomicUsize,
            single: AtomicUsize,
        }
        // A multi-trajectory erase is a batch call and fails with `batch_error`;
        // a one-trajectory erase fails only for `bad_tid`, the same way.
        fn counting_erase_sink<'h>(
            inner: &'h InMemoryTrajectorySink,
            calls: &'h EraseCalls,
            batch_error: TrajectoryStoreError,
            bad_tid: Option<TrajectoryId>,
        ) -> HookedSink<'h> {
            HookedSink::before(inner, move |call| match call {
                SinkCall::EraseTrajectories([tid]) => {
                    calls.single.fetch_add(1, Ordering::SeqCst);
                    if bad_tid == Some(*tid) {
                        return Err(batch_error.clone());
                    }
                    Ok(())
                }
                SinkCall::EraseTrajectories(_) => {
                    calls.batch.fetch_add(1, Ordering::SeqCst);
                    Err(batch_error.clone())
                }
                _ => Ok(()),
            })
        }

        // 1. RateLimited and Unavailable must make exactly 1 batch call and 0 individual calls.
        for err in [
            TrajectoryStoreError::rate_limited("rate limit"),
            TrajectoryStoreError::unavailable("transient"),
        ] {
            let source = InMemoryTrajectorySource::new(ORG).unwrap();
            let inner = InMemoryTrajectorySink::new();
            let calls = EraseCalls::default();
            let sink = counting_erase_sink(&inner, &calls, err.clone(), None);
            for i in 0..4u64 {
                let tid = TrajectoryId::from_legacy(ORG, &format!("rl-{i}"));
                source.mark_erased(tid);
            }
            let report = futures::executor::block_on(drain_pending_exports(
                &source,
                &sink,
                ORG,
                DrainOptions::default(),
            ))
            .unwrap();
            assert_eq!(calls.batch.load(Ordering::SeqCst), 1);
            assert_eq!(calls.single.load(Ordering::SeqCst), 0);
            assert_eq!(report.failures.len(), 4);
            assert!(report.failures.iter().all(|f| f.error.kind == err.kind));
        }

        // 2. A closure-bound batch failure bisects per trajectory, quarantining
        //    the one over the bound and erasing the rest.
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let bad = TrajectoryId::from_legacy(ORG, "perm-bad");
        let good1 = TrajectoryId::from_legacy(ORG, "perm-good-1");
        let good2 = TrajectoryId::from_legacy(ORG, "perm-good-2");
        source.mark_erased(bad);
        source.mark_erased(good1);
        source.mark_erased(good2);

        let inner = InMemoryTrajectorySink::new();
        let calls = EraseCalls::default();
        let sink = counting_erase_sink(
            &inner,
            &calls,
            TrajectoryStoreError::erasure_closure_exceeded("closure exceeded"),
            Some(bad),
        );
        let report = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(calls.batch.load(Ordering::SeqCst), 1);
        assert_eq!(calls.single.load(Ordering::SeqCst), 3);
        assert_eq!(report.trajectories_erased, 2);
        assert_eq!(report.failures.len(), 1);
        assert_eq!(
            report.failures[0].target,
            ExportFailureTarget::Erasure { trajectory_id: bad }
        );
        assert_eq!(
            source
                .quarantined_erasures()
                .into_keys()
                .collect::<Vec<_>>(),
            vec![bad]
        );
    }

    #[test]
    fn dataset_wide_erasure_failure_leaves_every_erasure_pending_and_unquarantined() {
        for erasure_batch_size in [64, 1] {
            let source = InMemoryTrajectorySource::new(ORG).unwrap();
            let inner = InMemoryTrajectorySink::new();
            let tids: BTreeSet<TrajectoryId> = (0..3u64)
                .map(|i| TrajectoryId::from_legacy(ORG, &format!("over-cap-{i}")))
                .collect();
            for &tid in &tids {
                source.push_raw(tid, [sample_raw(tid, 0, b"{}")]).unwrap();
            }
            futures::executor::block_on(drain_pending_exports(
                &source,
                &inner,
                ORG,
                DrainOptions::default(),
            ))
            .unwrap();
            for &tid in &tids {
                source.mark_erased(tid);
            }

            let batch_calls = AtomicUsize::new(0);
            let single_calls = AtomicUsize::new(0);
            let over_cap = HookedSink::before(&inner, |call| match call {
                SinkCall::EraseTrajectories([_]) => {
                    single_calls.fetch_add(1, Ordering::SeqCst);
                    Err(TrajectoryStoreError::permanent("bytes billed over cap"))
                }
                SinkCall::EraseTrajectories(_) => {
                    batch_calls.fetch_add(1, Ordering::SeqCst);
                    Err(TrajectoryStoreError::permanent("bytes billed over cap"))
                }
                _ => Ok(()),
            });
            let options = DrainOptions {
                erasure_batch_size,
                ..DrainOptions::default()
            };
            let failed = futures::executor::block_on(drain_pending_exports(
                &source, &over_cap, ORG, options,
            ))
            .unwrap();

            assert_eq!(failed.trajectories_erased, 0);
            assert!(!failed.failures.is_empty());
            assert!(failed.failures.iter().all(|failure| {
                failure.error.kind == TrajectoryStoreErrorKind::Permanent
                    && matches!(failure.target, ExportFailureTarget::Erasure { .. })
            }));
            assert!(source.quarantined_erasures().is_empty());
            let pending: BTreeSet<TrajectoryId> =
                futures::executor::block_on(source.erased_trajectories(ORG))
                    .unwrap()
                    .into_iter()
                    .collect();
            assert_eq!(pending, tids);
            if erasure_batch_size > 1 {
                // The batch is not bisected into one failing call per trajectory.
                assert_eq!(batch_calls.load(Ordering::SeqCst), 1);
                assert_eq!(single_calls.load(Ordering::SeqCst), 0);
            }

            // Once the dataset is fixed, the next pass erases all of them.
            let retried =
                futures::executor::block_on(drain_pending_exports(&source, &inner, ORG, options))
                    .unwrap();
            assert!(retried.failures.is_empty());
            assert_eq!(retried.trajectories_erased, 3);
            assert_eq!(retried.raw_deleted, 3);
            assert!(inner.raw_events(ORG).is_empty());
        }
    }

    #[test]
    fn unchanged_head_is_appended_once_and_a_changed_head_again() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let sink = InMemoryTrajectorySink::new();
        let tid = TrajectoryId::from_legacy(ORG, "head-dedup");
        let head = TrajectoryHead {
            trajectory: tid,
            root_trajectory: tid,
            parent_trajectory: None,
            fork_event: None,
            agent: AgentRef {
                agent_id: "agent-1".into(),
                card_id: Observed::Known("card-1".into()),
            },
            host: None,
            writer: Writer::Daemon,
            normalizer_major: 2,
            active_generation: Generation::ZERO,
            started_at: Observed::Known(Timestamp::UNIX_EPOCH),
            dataset_split: None,
            capture_capability: None,
            unobservable_config: BTreeSet::new(),
        };
        source.set_trajectory_head(head.clone()).unwrap();
        let drain = || {
            futures::executor::block_on(drain_pending_exports(
                &source,
                &sink,
                ORG,
                DrainOptions::default(),
            ))
            .unwrap()
        };
        assert_eq!(drain().heads_recorded, 1);

        // New rows make the trajectory pending again with the same head.
        source.push_raw(tid, [sample_raw(tid, 0, b"{}")]).unwrap();
        let unchanged = drain();
        assert_eq!(unchanged.raw_exported, 1);
        assert_eq!(unchanged.heads_recorded, 0);
        assert_eq!(sink.trajectory_heads(ORG), vec![head.clone()]);

        let moved = TrajectoryHead {
            active_generation: Generation::new(1),
            ..head.clone()
        };
        source.set_trajectory_head(moved.clone()).unwrap();
        assert_eq!(drain().heads_recorded, 1);
        assert_eq!(sink.trajectory_heads(ORG), vec![head, moved]);
    }

    #[test]
    fn fenced_trajectory_lands_no_rows_while_held_and_each_row_once_after_release() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let sink = InMemoryTrajectorySink::new();
        let cited_tid = TrajectoryId::from_legacy(ORG, "fence-cited");
        let live_tid = TrajectoryId::from_legacy(ORG, "fence-live");
        let cited_raw = sample_raw(cited_tid, 0, b"{}");
        let live_raw = sample_raw(live_tid, 0, b"{}");

        // Seq 0 cites the fenced trajectory; seq 1..=3 cite only the live one.
        let mut derived = vec![sample_derived(
            live_tid,
            0,
            InputRef::Raw {
                trajectory: cited_tid,
                id: cited_raw.event_id(),
            },
            "cross",
        )];
        for seq in 1..=3 {
            derived.push(sample_derived(
                live_tid,
                seq,
                InputRef::Raw {
                    trajectory: live_tid,
                    id: live_raw.event_id(),
                },
                "local",
            ));
        }
        let derived_ids: BTreeSet<DerivedId> =
            derived.iter().map(DerivedResult::event_id).collect();
        source.push_derived(live_tid, derived).unwrap();

        let fenced_source = HookedSource::new(&source);
        fenced_source.fenced.lock().unwrap().insert(cited_tid);
        let drain = || {
            futures::executor::block_on(drain_pending_exports(
                &fenced_source,
                &sink,
                ORG,
                DrainOptions::default(),
            ))
            .unwrap()
        };

        for _ in 0..2 {
            let held = drain();
            assert_eq!(held.derived_exported, 0);
            assert_eq!(held.pending_cleared, 0);
            assert!(sink.derived_results(ORG).is_empty());
            assert_eq!(
                source
                    .cursor(live_tid, Primitive::Derived, Generation::ZERO)
                    .next,
                0
            );
        }

        fenced_source.fenced.lock().unwrap().clear();
        let released = drain();
        assert_eq!(released.derived_exported, 4);
        assert_eq!(released.pending_cleared, 1);
        let landed = sink.derived_results(ORG);
        assert_eq!(landed.len(), 4);
        assert_eq!(
            landed
                .iter()
                .map(DerivedResult::event_id)
                .collect::<BTreeSet<_>>(),
            derived_ids
        );
    }

    #[test]
    fn lease_of_a_wave_outliving_its_ttl_is_extended_from_the_clock() {
        use futures::FutureExt;

        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let inner = InMemoryTrajectorySink::new();
        let tid = TrajectoryId::from_legacy(ORG, "long-wave");
        source
            .push_raw(tid, (0..3).map(|seq| sample_raw(tid, seq, b"{}")))
            .unwrap();

        let elapsed_secs = std::sync::atomic::AtomicI64::new(0);
        let clock = || {
            Timestamp::UNIX_EPOCH
                + jiff::SignedDuration::from_secs(elapsed_secs.load(Ordering::SeqCst))
        };
        let appends = AtomicUsize::new(0);
        let leases_after_reap = AtomicUsize::new(usize::MAX);
        // Each append takes 200s of a 300s lease.
        let sink = HookedSink::before(&inner, |call| {
            if matches!(call, SinkCall::AppendRaw) {
                elapsed_secs.fetch_add(200, Ordering::SeqCst);
                if appends.fetch_add(1, Ordering::SeqCst) == 1 {
                    // Another drainer reaps expired leases 400s into this wave.
                    source
                        .resweep_expired_leases(ORG, clock())
                        .now_or_never()
                        .expect("the in-memory source answers at once")?;
                    leases_after_reap.store(source.active_lease_count(), Ordering::SeqCst);
                }
            }
            Ok(())
        });

        let report = futures::executor::block_on(drain_with_clock(
            &source,
            &sink,
            ORG,
            DrainOptions {
                page_size: 1,
                batch_rows: 1,
                export_lease_ttl: Duration::from_secs(300),
                ..DrainOptions::default()
            },
            &clock,
            |_| {},
        ))
        .unwrap();

        assert_eq!(report.raw_exported, 3);
        assert_eq!(appends.load(Ordering::SeqCst), 3);
        assert_eq!(leases_after_reap.load(Ordering::SeqCst), 1);
        assert_eq!(source.active_lease_count(), 0);
    }

    #[test]
    fn erasure_closure_covers_inferred_link_lapse_and_gap_and_live_trajectory_advances_past_hole() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let sink = InMemoryTrajectorySink::new();
        let erased_tid = TrajectoryId::from_legacy(ORG, "link-erased");
        let live_tid = TrajectoryId::from_legacy(ORG, "link-live");

        let e_raw = sample_raw(erased_tid, 0, b"{}");
        let e_evt = sample_event(erased_tid, Generation::ZERO, 0, e_raw.event_id());
        let l_raw = sample_raw(live_tid, 0, b"{}");
        let l_evt = sample_event(live_tid, Generation::ZERO, 0, l_raw.event_id());

        // seq 0 on live_tid: clean derived result
        let clean0 = sample_derived(
            live_tid,
            0,
            InputRef::Raw {
                trajectory: live_tid,
                id: l_raw.event_id(),
            },
            "clean0",
        );
        // seq 1 on live_tid: InferredLink referencing erased_tid only via body `from`
        let link1 = DerivedDraft {
            trajectory: live_tid,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: live_tid,
                id: l_raw.event_id(),
            }),
            transform: TransformRef::new("linker", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::InferredLink {
                rel: LinkRel::CausedBy,
                from: EventRef {
                    trajectory: erased_tid,
                    event: e_evt.event_id(),
                },
                to: EventRef {
                    trajectory: live_tid,
                    event: l_evt.event_id(),
                },
                method: "heuristic".into(),
                confidence: Confidence::new(0.9).unwrap(),
            },
        }
        .commit(DerivedSeq::new(1))
        .unwrap();
        // seq 2 on live_tid: Lapse referencing e_evt only via body `action`
        let lapse2 = DerivedDraft {
            trajectory: live_tid,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: live_tid,
                id: l_raw.event_id(),
            }),
            transform: TransformRef::new("lapse", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::Lapse {
                action: e_evt.event_id(),
                cause: LapseCause::SessionEnded,
            },
        }
        .commit(DerivedSeq::new(2))
        .unwrap();
        // seq 3 on live_tid: Gap::Unparsed referencing e_raw only via body `raw`
        let gap3 = DerivedDraft {
            trajectory: live_tid,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: live_tid,
                id: l_raw.event_id(),
            }),
            transform: TransformRef::new("gap", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::Gap(Gap::Unparsed {
                raw: e_raw.event_id(),
            }),
        }
        .commit(DerivedSeq::new(3))
        .unwrap();
        // seq 4 on live_tid: clean derived result AFTER the erased holes!
        let clean4 = sample_derived(
            live_tid,
            4,
            InputRef::Raw {
                trajectory: live_tid,
                id: l_raw.event_id(),
            },
            "clean4",
        );

        source.push_raw(erased_tid, [e_raw]).unwrap();
        source
            .push_normalized(erased_tid, Generation::ZERO, [e_evt])
            .unwrap();
        source.push_raw(live_tid, [l_raw]).unwrap();
        source
            .push_normalized(live_tid, Generation::ZERO, [l_evt])
            .unwrap();
        source
            .push_derived(live_tid, [clean0, link1, lapse2, gap3, clean4])
            .unwrap();

        // Erase erased_tid BEFORE draining live_tid: removes seq 1, 2, 3 from live_tid
        // and tombstones those sequence numbers so live_tid does NOT livelock!
        source.mark_erased(erased_tid);

        let report = futures::executor::block_on(drain_pending_exports(
            &source,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(report.derived_exported, 2);
        assert_eq!(report.pending_cleared, 1);
        assert_eq!(
            source
                .cursor(live_tid, Primitive::Derived, Generation::ZERO)
                .next,
            5
        );
        let exported_seqs: Vec<u64> = sink
            .derived_results(ORG)
            .into_iter()
            .map(|d| d.seq().get())
            .collect();
        assert_eq!(exported_seqs, vec![0, 4]);
    }

    #[test]
    fn cross_org_seed_and_mismatched_coordinates_are_rejected() {
        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        let sink = InMemoryTrajectorySink::new();
        let t1 = TrajectoryId::from_legacy(ORG, "coord-t1");
        let t2 = TrajectoryId::from_legacy(ORG, "coord-t2");

        let raw_t1 = sample_raw(t1, 0, b"{}");
        let evt_t1_g0 = sample_event(t1, Generation::ZERO, 0, raw_t1.event_id());
        let drv_t1 = sample_derived(
            t1,
            0,
            InputRef::Raw {
                trajectory: t1,
                id: raw_t1.event_id(),
            },
            "p",
        );

        // Trajectory mismatches in push_raw, push_normalized, push_derived
        assert_eq!(
            source.push_raw(t2, [raw_t1.clone()]).unwrap_err().kind,
            TrajectoryStoreErrorKind::InvalidInput
        );
        assert_eq!(
            source
                .push_normalized(t2, Generation::ZERO, [evt_t1_g0.clone()])
                .unwrap_err()
                .kind,
            TrajectoryStoreErrorKind::InvalidInput
        );
        // Generation mismatch in push_normalized
        assert_eq!(
            source
                .push_normalized(t1, Generation::new(1), [evt_t1_g0])
                .unwrap_err()
                .kind,
            TrajectoryStoreErrorKind::InvalidInput
        );
        assert_eq!(
            source.push_derived(t2, [drv_t1]).unwrap_err().kind,
            TrajectoryStoreErrorKind::InvalidInput
        );

        // Cross-org Derived::Seed rejected by both source and sink
        let other_org_seed = DerivedDraft {
            trajectory: t1,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: t1,
                id: raw_t1.event_id(),
            }),
            transform: TransformRef::new("seeder", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::Seed(
                Seed::new(
                    "dataset/other-org",
                    t2,
                    SeedAuthority::Admin {
                        principal: "admin".into(),
                    },
                    NonEmpty::one(SeedEffect::RaiseTaint {
                        label: "secret".into(),
                    }),
                )
                .unwrap(),
            ),
        }
        .commit(DerivedSeq::ZERO)
        .unwrap();

        assert_eq!(
            source
                .push_derived(t1, [other_org_seed.clone()])
                .unwrap_err()
                .kind,
            TrajectoryStoreErrorKind::InvalidInput
        );
        assert_eq!(
            futures::executor::block_on(sink.append_derived(ORG, &[other_org_seed]))
                .unwrap_err()
                .kind,
            TrajectoryStoreErrorKind::InvalidInput
        );
    }

    #[test]
    fn drain_pending_configs_continues_past_invalid_blob_and_fences_mid_append_blob_erasure() {
        // (a) Invalid blob does not block valid blobs or agent_config_versions.
        let valid_blob = ConfigBlobRecord::commit(
            ConfigComponent::Instructions,
            None,
            serde_json::json!({"system": "valid"}),
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();
        let mut corrupted_blob = ConfigBlobRecord::commit(
            ConfigComponent::Instructions,
            None,
            serde_json::json!({"system": "original"}),
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();
        corrupted_blob.content = serde_json::json!({"system": "tampered"});

        let mut components = BTreeMap::new();
        components.insert(
            ConfigComponent::Instructions,
            ComponentState::Known {
                fingerprint: valid_blob.fingerprint,
                visibility: Visibility::Watched,
            },
        );
        let version = AgentConfigVersionRecord::commit(
            "agent-cfg",
            ConfigGeneration::FIRST,
            EventId::from_tagged("sondera.test.cfg.skip", &[b"v1"]),
            Writer::ConsoleReview,
            components,
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();

        let source = InMemoryTrajectorySource::new(ORG).unwrap();
        source.push_config_blob(valid_blob.clone()).unwrap();
        source.push_agent_config_version(version.clone()).unwrap();
        let src = HookedSource {
            extra_pending_config_blobs: vec![corrupted_blob],
            ..HookedSource::new(&source)
        };
        let sink = InMemoryTrajectorySink::new();

        let report = futures::executor::block_on(drain_pending_exports(
            &src,
            &sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(report.failures.len(), 1);
        assert_eq!(report.failures[0].target, ExportFailureTarget::Config);
        assert_eq!(
            report.failures[0].error.kind,
            TrajectoryStoreErrorKind::InvalidInput
        );
        assert_eq!(report.config_blobs_exported, 1);
        assert_eq!(report.agent_config_versions_exported, 1);
        assert_eq!(sink.config_blobs(ORG), vec![valid_blob]);
        assert_eq!(sink.agent_config_versions(ORG), vec![version]);

        // (b) Config blob erased mid-append is re-armed and deleted in post-wave erasure.
        let source2 = InMemoryTrajectorySource::new(ORG).unwrap();
        let inner2 = InMemoryTrajectorySink::new();
        let raced_blob = ConfigBlobRecord::commit(
            ConfigComponent::Instructions,
            None,
            serde_json::json!({"system": "raced"}),
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();
        source2.push_config_blob(raced_blob.clone()).unwrap();
        let race_sink = HookedSink::before(&inner2, |call| {
            if matches!(call, SinkCall::AppendConfigBlobs) {
                let fp = raced_blob.fingerprint;
                source2.mark_config_blob_erased(fp);
                source2
                    .lock_recovered()
                    .propagated_config_blob_erasures
                    .insert(fp);
            }
            Ok(())
        });

        let race_report = futures::executor::block_on(drain_pending_exports(
            &source2,
            &race_sink,
            ORG,
            DrainOptions::default(),
        ))
        .unwrap();
        assert_eq!(race_report.config_blobs_deleted, 1);
        assert!(inner2.config_blobs(ORG).is_empty());
        // The appended blob was erased, so nothing counts as exported.
        assert_eq!(race_report.config_blobs_exported, 0);
    }
}
