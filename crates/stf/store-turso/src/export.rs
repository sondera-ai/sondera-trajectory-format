//! [`TrajectoryExportSource`] implementation for [`TursoStore`].

use std::collections::{BTreeMap, BTreeSet};

use sondera_trajectory_record::{
    ConfigFingerprint, DerivedResult, DerivedSeq, Event, EventSeq, Generation, Primitive,
    TrajectoryHead,
};
use sondera_trajectory_store::{
    AgentConfigVersionRecord, ConfigBlobRecord, ExportCursor, GenerationRecord,
    TrajectoryExportSource, TrajectoryStoreFuture,
};
use sondera_trajectory_transcript::{
    Digest, EventId, RawEvent, RawEventId, RawSeq, Timestamp, TrajectoryId,
};

use crate::store::{TrajectoryStatus, TursoStore};

impl TrajectoryExportSource for TursoStore {
    fn pending_exports<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<(TrajectoryId, u64)>> {
        self.scoped(organization_id, TursoStore::pending_exports(self))
    }

    fn active_generation<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<GenerationRecord>> {
        self.scoped(organization_id, async move {
            let Some(head) = self.head(trajectory).await? else {
                return Ok(None);
            };
            if head.status == TrajectoryStatus::Erased {
                return Ok(None);
            }
            let normalizer = self
                .generation_normalizer(trajectory, head.active_generation)
                .await?
                .unwrap_or(head.normalizer);
            Ok(Some(GenerationRecord {
                trajectory_id: trajectory,
                active_generation: head.active_generation,
                normalizer,
                updated_at: head.generation_set_at,
            }))
        })
    }

    fn trajectory_head<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<TrajectoryHead>> {
        self.scoped(organization_id, async move {
            let Some(head) = self.head(trajectory).await? else {
                return Ok(None);
            };
            if head.status == TrajectoryStatus::Erased {
                return Ok(None);
            }
            Ok(Some(head.to_record_head()))
        })
    }

    fn last_exported_generation<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<Generation>> {
        self.scoped(
            organization_id,
            TursoStore::last_exported_generation(self, trajectory),
        )
    }

    fn mark_generation_exported<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        generation: Generation,
    ) -> TrajectoryStoreFuture<'a, ()> {
        self.scoped(
            organization_id,
            TursoStore::mark_generation_exported(self, trajectory, generation),
        )
    }

    fn last_exported_head<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<Digest>> {
        self.scoped(
            organization_id,
            TursoStore::last_exported_head(self, trajectory),
        )
    }

    fn mark_head_exported<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        digest: Digest,
    ) -> TrajectoryStoreFuture<'a, ()> {
        self.scoped(
            organization_id,
            TursoStore::mark_head_exported(self, trajectory, digest),
        )
    }

    fn raw_event_trajectories<'a>(
        &'a self,
        organization_id: &'a str,
        raw_ids: &'a [RawEventId],
    ) -> TrajectoryStoreFuture<'a, BTreeMap<RawEventId, TrajectoryId>> {
        self.scoped(
            organization_id,
            TursoStore::raw_event_trajectories(self, raw_ids),
        )
    }

    fn read_raw_from<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        from_seq: RawSeq,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<RawEvent>> {
        self.scoped(
            organization_id,
            self.raw_events_from(trajectory, from_seq, limit),
        )
    }

    fn normalized_generations<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, BTreeSet<Generation>> {
        self.scoped(
            organization_id,
            TursoStore::normalized_generations(self, trajectory),
        )
    }

    fn read_normalized_from<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        generation: Generation,
        from_seq: EventSeq,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<Event>> {
        self.scoped(
            organization_id,
            self.events_in_generation_from(trajectory, generation, from_seq, limit),
        )
    }

    fn read_derived_from<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        from_seq: DerivedSeq,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<DerivedResult>> {
        self.scoped(
            organization_id,
            self.derived_results_from(trajectory, from_seq, limit),
        )
    }

    fn claim_export_cursors<'a>(
        &'a self,
        organization_id: &'a str,
        primitive: Primitive,
        targets: &'a [(TrajectoryId, Generation)],
    ) -> TrajectoryStoreFuture<'a, Vec<ExportCursor>> {
        self.scoped(
            organization_id,
            TursoStore::claim_export_cursors(self, primitive, targets),
        )
    }

    fn advance_export_cursors<'a>(
        &'a self,
        organization_id: &'a str,
        primitive: Primitive,
        updates: &'a [(TrajectoryId, Generation, ExportCursor, u64)],
    ) -> TrajectoryStoreFuture<'a, Vec<ExportCursor>> {
        self.scoped(
            organization_id,
            TursoStore::advance_export_cursors(self, primitive, updates),
        )
    }

    fn clear_export_pending_batch<'a>(
        &'a self,
        organization_id: &'a str,
        entries: &'a [(TrajectoryId, u64)],
    ) -> TrajectoryStoreFuture<'a, u64> {
        self.scoped(
            organization_id,
            TursoStore::clear_export_pending_batch(self, entries),
        )
    }

    fn pending_config_blobs<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<ConfigBlobRecord>> {
        self.scoped(organization_id, TursoStore::pending_config_blobs(self))
    }

    fn mark_config_blobs_exported<'a>(
        &'a self,
        organization_id: &'a str,
        fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, ()> {
        self.scoped(
            organization_id,
            TursoStore::mark_config_blobs_exported(self, fingerprints),
        )
    }

    fn pending_agent_config_versions<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<AgentConfigVersionRecord>> {
        self.scoped(
            organization_id,
            TursoStore::pending_agent_config_versions(self),
        )
    }

    fn mark_agent_config_versions_exported<'a>(
        &'a self,
        organization_id: &'a str,
        event_ids: &'a [EventId],
    ) -> TrajectoryStoreFuture<'a, ()> {
        self.scoped(
            organization_id,
            TursoStore::mark_agent_config_versions_exported(self, event_ids),
        )
    }

    fn erased_config_blobs<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<ConfigFingerprint>> {
        self.scoped(organization_id, TursoStore::erased_config_blobs(self))
    }

    fn mark_config_blob_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, ()> {
        self.scoped(
            organization_id,
            TursoStore::mark_config_blob_erasure_propagated(self, fingerprints),
        )
    }

    fn erased_config_blobs_in<'a>(
        &'a self,
        organization_id: &'a str,
        fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, BTreeSet<ConfigFingerprint>> {
        self.scoped(
            organization_id,
            TursoStore::erased_config_blobs_in(self, fingerprints),
        )
    }

    fn clear_config_blob_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, ()> {
        self.scoped(
            organization_id,
            TursoStore::clear_config_blob_erasure_propagated(self, fingerprints),
        )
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
        self.scoped(
            organization_id,
            TursoStore::erased_seqs_in(
                self,
                trajectory,
                primitive,
                generation,
                from_seq,
                to_seq_exclusive,
            ),
        )
    }

    fn erased_trajectories<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<TrajectoryId>> {
        self.scoped(organization_id, TursoStore::pending_erasure_exports(self))
    }

    fn mark_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, ()> {
        self.scoped(
            organization_id,
            TursoStore::mark_erasure_propagated(self, trajectory),
        )
    }

    fn erased_in<'a>(
        &'a self,
        organization_id: &'a str,
        trajectories: &'a [TrajectoryId],
    ) -> TrajectoryStoreFuture<'a, BTreeSet<TrajectoryId>> {
        self.scoped(organization_id, TursoStore::erased_in(self, trajectories))
    }

    fn clear_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, ()> {
        self.scoped(
            organization_id,
            TursoStore::clear_erasure_propagated(self, trajectory),
        )
    }

    fn quarantine_erasure<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        reason: &'a str,
    ) -> TrajectoryStoreFuture<'a, ()> {
        self.scoped(
            organization_id,
            TursoStore::quarantine_erasure(self, trajectory, reason),
        )
    }

    fn begin_export_lease<'a>(
        &'a self,
        organization_id: &'a str,
        lease_id: &'a str,
        trajectories: &'a [TrajectoryId],
        expires_at: Timestamp,
    ) -> TrajectoryStoreFuture<'a, ()> {
        self.scoped(
            organization_id,
            TursoStore::begin_export_lease(self, lease_id, trajectories, expires_at),
        )
    }

    fn end_export_lease<'a>(
        &'a self,
        organization_id: &'a str,
        lease_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, ()> {
        self.scoped(
            organization_id,
            TursoStore::end_export_lease(self, lease_id),
        )
    }

    fn resweep_expired_leases<'a>(
        &'a self,
        organization_id: &'a str,
        now: Timestamp,
    ) -> TrajectoryStoreFuture<'a, Vec<TrajectoryId>> {
        self.scoped(
            organization_id,
            TursoStore::resweep_expired_leases(self, now),
        )
    }
}
