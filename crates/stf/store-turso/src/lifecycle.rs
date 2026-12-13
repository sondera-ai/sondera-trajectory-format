//! Export cursors, export leases, erasure and deleting an organization's file.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use sondera_trajectory_record::{DerivedResult, Generation, Primitive};
use sondera_trajectory_transcript::{
    DerivedId, Digest, EventId, RawEventId, Timestamp, TrajectoryId,
};
use turso::{Connection, Value};

use crate::codec::{
    self, DERIVED_COLUMNS, did, eid, exec, generation_value, get_did, get_digest, get_eid, get_i64,
    get_json, get_rid, get_text, get_tid, get_u64, int, query_all, query_one, rid, text, tid, ts,
};
use crate::error::{Result, StoreError, Subject};
use crate::store::{TrajectoryStatus, TursoStore, begin, finish, read_head};

/// SQLite's default bound-parameter limit is far above this; one chunk covers
/// a default drain batch.
const ERASED_PROBE_CHUNK: usize = 500;

/// The subset of `trajectories` with an erasure tombstone.
async fn erased_among(
    conn: &Connection,
    trajectories: &[TrajectoryId],
) -> Result<BTreeSet<TrajectoryId>> {
    let mut found = BTreeSet::new();
    for chunk in trajectories.chunks(ERASED_PROBE_CHUNK) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let rows = query_all(
            conn,
            &format!(
                "SELECT trajectory_id FROM erased_trajectories WHERE trajectory_id IN ({placeholders})"
            ),
            chunk.iter().copied().map(tid).collect(),
        )
        .await?;
        for row in &rows {
            found.insert(get_tid(row, 0)?);
        }
    }
    Ok(found)
}

async fn clear_erasure_propagated_on(conn: &Connection, trajectory: TrajectoryId) -> Result<()> {
    exec(
        conn,
        "clear erasure propagated",
        "UPDATE export_cursors \
         SET next = 0, epoch = epoch + 1 \
         WHERE trajectory_id = ? AND primitive = 'erasure' AND generation = 0",
        vec![tid(trajectory)],
    )
    .await?;
    Ok(())
}

pub use sondera_trajectory_store::ExportCursor;

/// What an erasure deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct ErasureReport {
    pub raw: u64,
    /// Across all generations.
    pub normalized: u64,
    pub derived: u64,
    /// Normalized events in other trajectories (children whose raw events
    /// live in the erased root's ledger) read from an erased raw event.
    pub normalized_elsewhere: u64,
    /// Derived results in other trajectories (inferred links, verdicts, seeds,
    /// findings) in the transitive cross-trajectory lineage closure of the
    /// erased trajectory.
    pub cited_elsewhere: u64,
    pub approvals: u64,
    /// Whether the write-ahead log was checkpointed and truncated after the
    /// erasure committed, so it no longer holds the erased pages' earlier
    /// images. Always `false` in memory.
    pub wal_truncated: bool,
}

async fn read_cursor(
    conn: &Connection,
    trajectory: TrajectoryId,
    primitive: Primitive,
    generation: Generation,
) -> Result<ExportCursor> {
    let row = query_one(
        conn,
        "SELECT next, epoch FROM export_cursors WHERE trajectory_id = ? AND primitive = ? AND generation = ?",
        vec![tid(trajectory), text(primitive.as_str()), generation_value(generation)],
    )
    .await?;
    row.map_or(Ok(ExportCursor::default()), |row| {
        Ok(ExportCursor {
            next: get_u64(&row, 0)?,
            epoch: get_u64(&row, 1)?,
        })
    })
}

async fn write_cursor(
    conn: &Connection,
    org: &str,
    trajectory: TrajectoryId,
    primitive: Primitive,
    generation: Generation,
    cursor: ExportCursor,
) -> Result<()> {
    exec(
        conn,
        "write export cursor",
        "INSERT INTO export_cursors (trajectory_id, primitive, generation, organization_id, next, epoch) \
         VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (trajectory_id, primitive, generation) \
         DO UPDATE SET next = excluded.next, epoch = excluded.epoch",
        vec![
            tid(trajectory),
            text(primitive.as_str()),
            generation_value(generation),
            text(org),
            int(cursor.next)?,
            int(cursor.epoch)?,
        ],
    )
    .await?;
    Ok(())
}

impl TursoStore {
    /// A cursor as stored; zero when never written.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn export_cursor(
        &self,
        trajectory: TrajectoryId,
        primitive: Primitive,
        generation: Generation,
    ) -> Result<ExportCursor> {
        let connection = self.lock().await?;
        read_cursor(&connection, trajectory, primitive, generation).await
    }

    /// Claim a cursor for a new drainer: its epoch advances, so a previous
    /// drainer's next advance fails.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn claim_export_cursor(
        &self,
        trajectory: TrajectoryId,
        primitive: Primitive,
        generation: Generation,
    ) -> Result<ExportCursor> {
        self.claim_export_cursors(primitive, &[(trajectory, generation)])
            .await
            .map(|mut claimed| claimed.remove(0))
    }

    /// Compare-and-set the cursor from `expected` to `next` in the same epoch.
    ///
    /// Refuses erased trajectories and clears any erasure-propagated mark on
    /// them so a subsequent drain pass re-erases any rows an in-flight append
    /// may have sent to the sink.
    ///
    /// # Errors
    /// [`StoreError::Erased`] when `trajectory` is erased,
    /// [`StoreError::Conflict`] when the stored cursor is not `expected`
    /// (another drainer moved or claimed it) or `next` moves backwards.
    pub async fn advance_export_cursor(
        &self,
        trajectory: TrajectoryId,
        primitive: Primitive,
        generation: Generation,
        expected: ExportCursor,
        next: u64,
    ) -> Result<ExportCursor> {
        self.advance_export_cursors(primitive, &[(trajectory, generation, expected, next)])
            .await
            .map(|mut advanced| advanced.remove(0))
    }

    /// Trajectories with appends not yet exported, oldest mark first, each
    /// with its mark's version. Every append that advances a trajectory
    /// gives the mark a new version, so pass the version read here to
    /// [`TursoStore::clear_export_pending`].
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn pending_exports(&self) -> Result<Vec<(TrajectoryId, u64)>> {
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            "SELECT trajectory_id, version FROM export_pending ORDER BY since, trajectory_id",
            vec![],
        )
        .await?;
        rows.iter()
            .map(|row| Ok((get_tid(row, 0)?, get_u64(row, 1)?)))
            .collect()
    }

    /// Clear a trajectory's pending mark after an exporter drained it, only
    /// if the mark is still at `version`: an append that landed while the
    /// exporter drained gave the mark a new version, and it stays. Returns
    /// whether the mark was cleared.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn clear_export_pending(
        &self,
        trajectory: TrajectoryId,
        version: u64,
    ) -> Result<bool> {
        Ok(self
            .clear_export_pending_batch(&[(trajectory, version)])
            .await?
            > 0)
    }

    /// Claim export cursors for all `(trajectory, generation)` targets under
    /// one primitive in a single SQLite transaction, returning cursors in the
    /// exact order of `targets`.
    ///
    /// # Errors
    /// Engine or integer-range failures.
    pub async fn claim_export_cursors(
        &self,
        primitive: Primitive,
        targets: &[(TrajectoryId, Generation)],
    ) -> Result<Vec<ExportCursor>> {
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        self.write("begin claim batch", async |tx| {
            let mut claimed_all = Vec::with_capacity(targets.len());
            for &(trajectory, generation) in targets {
                let current = read_cursor(tx, trajectory, primitive, generation).await?;
                let claimed = ExportCursor {
                    next: current.next,
                    epoch: current.epoch.checked_add(1).ok_or_else(|| {
                        StoreError::invalid(Subject::ExportCursor(trajectory), "epoch overflow")
                    })?,
                };
                write_cursor(
                    tx,
                    &self.organization_id,
                    trajectory,
                    primitive,
                    generation,
                    claimed,
                )
                .await?;
                claimed_all.push(claimed);
            }
            Ok(claimed_all)
        })
        .await
    }

    /// Compare-and-set export cursors for a batch of
    /// `(trajectory, generation, expected, next)` updates atomically in one
    /// SQLite transaction. Any CAS conflict or erased trajectory rolls back the
    /// entire batch; erased trajectories also have their erasure-propagated
    /// mark cleared so a subsequent drain pass re-erases any rows that may
    /// have landed in the sink.
    ///
    /// # Errors
    /// [`StoreError::Erased`] when any target trajectory is erased,
    /// [`StoreError::Conflict`] when any stored cursor moved or `next` moves
    /// backwards, or engine failures.
    pub async fn advance_export_cursors(
        &self,
        primitive: Primitive,
        updates: &[(TrajectoryId, Generation, ExportCursor, u64)],
    ) -> Result<Vec<ExportCursor>> {
        if updates.is_empty() {
            return Ok(Vec::new());
        }
        let connection = self.lock().await?;
        begin(&connection, "begin advance batch").await?;
        let tx = &*connection;
        let mut erased_hits = Vec::new();
        let outcome = async {
            let targets: Vec<TrajectoryId> = updates.iter().map(|update| update.0).collect();
            let erased = erased_among(tx, &targets).await?;
            erased_hits.extend(targets.into_iter().filter(|t| erased.contains(t)));
            if let Some(&first) = erased_hits.first() {
                return Err(StoreError::Erased(first));
            }
            let mut updated_all = Vec::with_capacity(updates.len());
            for &(trajectory, generation, expected, next) in updates {
                let current = read_cursor(tx, trajectory, primitive, generation).await?;
                if current != expected {
                    return Err(StoreError::conflict(
                        Subject::ExportCursor(trajectory),
                        "the export cursor moved since it was read",
                    ));
                }
                if next < current.next {
                    return Err(StoreError::conflict(
                        Subject::ExportCursor(trajectory),
                        "the export cursor cannot move backwards",
                    ));
                }
                let advanced = ExportCursor {
                    next,
                    epoch: current.epoch,
                };
                write_cursor(
                    tx,
                    &self.organization_id,
                    trajectory,
                    primitive,
                    generation,
                    advanced,
                )
                .await?;
                updated_all.push(advanced);
            }
            Ok(updated_all)
        }
        .await;
        let result = finish(tx, outcome).await;
        // Re-arm every erased trajectory, then report the first failure in
        // place of the refusal: a dropped one would leave the sink's rows
        // with the mark still set.
        let mut rearmed = Ok(());
        for trajectory in erased_hits {
            let cleared = clear_erasure_propagated_on(&connection, trajectory).await;
            if rearmed.is_ok() {
                rearmed = cleared;
            }
        }
        rearmed?;
        result
    }

    /// Clear pending marks for a batch of `(trajectory, version)` entries in a
    /// single SQLite transaction, returning the number of marks cleared.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn clear_export_pending_batch(&self, entries: &[(TrajectoryId, u64)]) -> Result<u64> {
        if entries.is_empty() {
            return Ok(0);
        }
        self.write("begin clear pending batch", async |tx| {
            let mut cleared = 0u64;
            for &(trajectory, version) in entries {
                let rows = exec(
                    tx,
                    "clear export pending",
                    "DELETE FROM export_pending WHERE trajectory_id = ? AND version = ?",
                    vec![tid(trajectory), int(version)?],
                )
                .await?;
                if rows > 0 {
                    cleared = cleared.saturating_add(1);
                }
            }
            Ok(cleared)
        })
        .await
    }

    /// Sequence numbers within `(trajectory, primitive, generation)` in
    /// `[from_seq, to_seq_exclusive)` permanently removed by cross-trajectory
    /// lineage erasure while `trajectory` remained live.
    ///
    /// # Errors
    /// Engine, decode, or integer-range failures.
    pub async fn erased_seqs_in(
        &self,
        trajectory: TrajectoryId,
        primitive: Primitive,
        generation: Generation,
        from_seq: u64,
        to_seq_exclusive: u64,
    ) -> Result<BTreeSet<u64>> {
        if from_seq >= to_seq_exclusive {
            return Ok(BTreeSet::new());
        }
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            "SELECT seq FROM erased_seqs \
             WHERE trajectory_id = ? AND primitive = ? AND generation = ? \
               AND seq >= ? AND seq < ? \
             ORDER BY seq",
            vec![
                tid(trajectory),
                text(primitive.as_str()),
                generation_value(generation),
                int(from_seq)?,
                int(to_seq_exclusive)?,
            ],
        )
        .await?;
        rows.iter().map(|row| get_u64(row, 0)).collect()
    }

    /// Every erased trajectory recorded in `erased_trajectories`, oldest
    /// erasure first.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn erased_trajectories(&self) -> Result<Vec<TrajectoryId>> {
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            "SELECT trajectory_id FROM erased_trajectories ORDER BY erased_at, trajectory_id",
            vec![],
        )
        .await?;
        rows.iter().map(|row| get_tid(row, 0)).collect()
    }

    /// Erased trajectories whose tombstones have neither been marked as
    /// propagated via [`TursoStore::mark_erasure_propagated`] nor quarantined
    /// via [`TursoStore::quarantine_erasure`], oldest erasure first.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn pending_erasure_exports(&self) -> Result<Vec<TrajectoryId>> {
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            "SELECT e.trajectory_id \
             FROM erased_trajectories AS e \
             WHERE NOT EXISTS ( \
                 SELECT 1 FROM export_cursors AS c \
                 WHERE c.trajectory_id = e.trajectory_id \
                   AND c.primitive = 'erasure' \
                   AND c.generation = 0 \
                   AND c.next > 0 \
             ) \
             AND NOT EXISTS ( \
                 SELECT 1 FROM quarantined_erasures AS q \
                 WHERE q.trajectory_id = e.trajectory_id \
             ) \
             ORDER BY e.erased_at, e.trajectory_id",
            vec![],
        )
        .await?;
        rows.iter().map(|row| get_tid(row, 0)).collect()
    }

    /// Record that the erasure tombstone for `trajectory` has been propagated
    /// to the export sink so subsequent drain passes skip re-scanning the sink.
    ///
    /// Stored as a sentinel row (`primitive = 'erasure'`, `generation = 0`) in
    /// `export_cursors`.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn mark_erasure_propagated(&self, trajectory: TrajectoryId) -> Result<()> {
        let connection = self.lock().await?;
        exec(
            &connection,
            "mark erasure propagated",
            "INSERT INTO export_cursors \
                 (trajectory_id, primitive, generation, organization_id, next, epoch) \
             VALUES (?, 'erasure', 0, ?, 1, 1) \
             ON CONFLICT (trajectory_id, primitive, generation) \
             DO UPDATE SET next = 1, epoch = export_cursors.epoch + 1",
            vec![tid(trajectory), Value::Text(self.organization_id.clone())],
        )
        .await?;
        Ok(())
    }

    /// Return the subset of `trajectories` that currently have an erasure
    /// tombstone in `erased_trajectories` (regardless of propagation state).
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn erased_in(&self, trajectories: &[TrajectoryId]) -> Result<BTreeSet<TrajectoryId>> {
        if trajectories.is_empty() {
            return Ok(BTreeSet::new());
        }
        let connection = self.lock().await?;
        erased_among(&connection, trajectories).await
    }

    /// Clear the erasure-propagated sentinel for `trajectory` so a subsequent
    /// drain pass re-runs `sink.erase_trajectories`.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn clear_erasure_propagated(&self, trajectory: TrajectoryId) -> Result<()> {
        let connection = self.lock().await?;
        clear_erasure_propagated_on(&connection, trajectory).await
    }

    /// Quarantine an erasure whose lineage closure exceeded the sink's safety
    /// bound (`ErasureClosureExceeded`) so subsequent drain passes skip it
    /// until operator remediation.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn quarantine_erasure(&self, trajectory: TrajectoryId, reason: &str) -> Result<()> {
        let connection = self.lock().await?;
        exec(
            &connection,
            "quarantine erasure",
            "INSERT INTO quarantined_erasures (trajectory_id, organization_id, reason, quarantined_at) \
             VALUES (?, ?, ?, ?) \
             ON CONFLICT (trajectory_id) \
             DO UPDATE SET reason = excluded.reason, quarantined_at = excluded.quarantined_at",
            vec![
                tid(trajectory),
                text(self.organization_id.clone()),
                text(reason),
                ts(&self.now()),
            ],
        )
        .await?;
        Ok(())
    }

    /// Inspect quarantined erasure-closure failures recorded on this store.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn quarantined_erasures(&self) -> Result<BTreeMap<TrajectoryId, String>> {
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            "SELECT trajectory_id, reason FROM quarantined_erasures ORDER BY quarantined_at, trajectory_id",
            vec![],
        )
        .await?;
        let mut out = BTreeMap::new();
        for row in &rows {
            out.insert(get_tid(row, 0)?, get_text(row, 1)?);
        }
        Ok(out)
    }

    /// Register an in-flight export lease covering `trajectories` until
    /// `expires_at`; an existing `lease_id` has its trajectory set and
    /// expiry replaced, as the trait specifies.
    ///
    /// # Errors
    /// Engine or serialization failures.
    pub async fn begin_export_lease(
        &self,
        lease_id: &str,
        trajectories: &[TrajectoryId],
        expires_at: Timestamp,
    ) -> Result<()> {
        let connection = self.lock().await?;
        exec(
            &connection,
            "begin export lease",
            "INSERT INTO export_leases (lease_id, organization_id, trajectories, expires_at) \
             VALUES (?, ?, ?, ?) \
             ON CONFLICT (lease_id) \
             DO UPDATE SET trajectories = excluded.trajectories, expires_at = excluded.expires_at",
            vec![
                text(lease_id),
                text(self.organization_id.clone()),
                codec::json(trajectories)?,
                ts(&expires_at),
            ],
        )
        .await?;
        Ok(())
    }

    /// Release an active export lease.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn end_export_lease(&self, lease_id: &str) -> Result<()> {
        let connection = self.lock().await?;
        exec(
            &connection,
            "end export lease",
            "DELETE FROM export_leases WHERE lease_id = ?",
            vec![text(lease_id)],
        )
        .await?;
        Ok(())
    }

    /// Reap expired unclosed export leases at `now`, clearing
    /// `erasure_propagated` for any erased trajectory covered by an expired
    /// lease, and return the trajectories re-armed for erasure.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn resweep_expired_leases(&self, now: Timestamp) -> Result<Vec<TrajectoryId>> {
        self.write("begin resweep leases", async |tx| {
            let rows = query_all(
                tx,
                "SELECT lease_id, trajectories FROM export_leases WHERE expires_at <= ?",
                vec![ts(&now)],
            )
            .await?;
            if rows.is_empty() {
                return Ok(Vec::new());
            }
            let mut expired_ids = Vec::with_capacity(rows.len());
            let mut covered = BTreeSet::new();
            for row in &rows {
                expired_ids.push(get_text(row, 0)?);
                let tids: Vec<TrajectoryId> = get_json(row, 1)?;
                covered.extend(tids);
            }
            for lease_id in &expired_ids {
                exec(
                    tx,
                    "delete expired lease",
                    "DELETE FROM export_leases WHERE lease_id = ?",
                    vec![text(lease_id.clone())],
                )
                .await?;
            }
            let covered_vec: Vec<TrajectoryId> = covered.into_iter().collect();
            let erased = erased_among(tx, &covered_vec).await?;
            for &tid_erased in &erased {
                clear_erasure_propagated_on(tx, tid_erased).await?;
            }
            Ok(erased.into_iter().collect())
        })
        .await
    }

    /// Number of currently active (unclosed) export leases in this store.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn active_lease_count(&self) -> Result<u64> {
        let connection = self.lock().await?;
        let row = query_one(&connection, "SELECT COUNT(*) FROM export_leases", vec![])
            .await?
            .ok_or_else(|| StoreError::corrupt("COUNT returned no row"))?;
        get_u64(&row, 0)
    }

    /// Erase a trajectory, closing over its full cross-trajectory lineage
    /// (`raw_events` -> `normalized_events` by `raw_event_ids` ->
    /// `derived_results` by [`DerivedResult::references`] and content digests):
    ///
    /// - its raw, normalized (every generation) and derived rows, approval
    ///   consumptions, streams, generation metadata, and export mark;
    /// - normalized events in any other trajectory read from one of its raw
    ///   events (children route their raw events to the root's ledger),
    ///   recording their sequence positions in `erased_seqs`;
    /// - derived results in any other trajectory whose
    ///   [`DerivedResult::references`] cite the erased trajectory, any erased
    ///   record id, or any erased content digest, iterated to a fixed point,
    ///   recording their sequence positions in `erased_seqs`.
    ///
    /// The head stays, marked erased, and an `erased_trajectories`
    /// tombstone is kept even for a head-less trajectory (derived results
    /// only), so positions are never reused and every later write is
    /// refused. Export cursors stay as sink-dedup tombstones. Child
    /// trajectories keep their heads; erase them by their own call.
    ///
    /// Residue: turso 0.7.2 has no `secure_delete`, so freed pages keep the
    /// erased bytes until reused. After the commit a file-backed store runs
    /// `PRAGMA wal_checkpoint(TRUNCATE)` so the WAL no longer holds earlier
    /// page images ([`ErasureReport::wal_truncated`]). In-place `VACUUM` is
    /// experimental in turso 0.7.2 and not enabled here; scrubbing every
    /// byte means [`TursoStore::delete_organization_file`].
    ///
    /// Cancellation: see [`TursoStore`]; a dropped erasure deletes nothing
    /// unless its `COMMIT` was sent, and it is safe to repeat.
    ///
    /// # Errors
    /// [`StoreError::UnknownTrajectory`] when the file holds nothing for the
    /// trajectory, and engine failures.
    pub async fn erase_trajectory(&self, trajectory: TrajectoryId) -> Result<ErasureReport> {
        let connection = self.lock().await?;
        begin(&connection, "begin erasure").await?;
        let outcome = erase_tx(&connection, &self.organization_id, trajectory, self.now()).await;
        let mut report = finish(&connection, outcome).await?;
        if self.path().is_some() {
            report.wal_truncated = truncate_wal(&connection).await;
        }
        Ok(report)
    }

    /// The trajectory that owns each raw event in `raw_ids`, including ids
    /// whose owner trajectory has already been erased.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub(crate) async fn raw_event_trajectories(
        &self,
        raw_ids: &[RawEventId],
    ) -> Result<BTreeMap<RawEventId, TrajectoryId>> {
        if raw_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let connection = self.lock().await?;
        let mut owners = BTreeMap::new();
        for chunk in raw_ids.chunks(ERASED_PROBE_CHUNK) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let params: Vec<Value> = chunk.iter().copied().map(rid).collect();
            for table in ["raw_events", "erased_raw_owners"] {
                let rows = query_all(
                    &connection,
                    &format!(
                        "SELECT event_id, trajectory_id FROM {table} WHERE event_id IN ({placeholders})"
                    ),
                    params.clone(),
                )
                .await?;
                for row in &rows {
                    owners.insert(get_rid(row, 0)?, get_tid(row, 1)?);
                }
            }
        }
        Ok(owners)
    }

    /// Every generation of `trajectory` currently holding normalized events,
    /// active or not.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub(crate) async fn normalized_generations(
        &self,
        trajectory: TrajectoryId,
    ) -> Result<BTreeSet<Generation>> {
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            "SELECT DISTINCT generation FROM normalized_events WHERE trajectory_id = ? ORDER BY generation",
            vec![tid(trajectory)],
        )
        .await?;
        let mut generations = BTreeSet::new();
        for row in &rows {
            let value = u32::try_from(get_i64(row, 0)?).map_err(StoreError::corrupt)?;
            generations.insert(Generation::new(value));
        }
        Ok(generations)
    }

    /// Remove an organization's database file and its WAL sidecars, for
    /// erasure or retention of a whole organization. Drop every handle on
    /// the file first. The WAL and its index go before the database, so a
    /// failure part way never leaves a WAL that a fresh database file would
    /// replay. Returns whether the database file existed.
    ///
    /// This is blocking filesystem IO; call it from a blocking context.
    ///
    /// # Errors
    /// [`StoreError::InvalidOrganization`], and IO failures.
    pub fn delete_organization_file(dir: &Path, organization_id: &str) -> Result<bool> {
        let path = Self::file_path(dir, organization_id)?;
        let mut existed = false;
        for suffix in ["-wal", "-tshm", ""] {
            let mut file = path.clone().into_os_string();
            file.push(suffix);
            match std::fs::remove_file(&file) {
                Ok(()) => existed |= suffix.is_empty(),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(StoreError::Io {
                        context: "remove organization file",
                        source,
                    });
                }
            }
        }
        Ok(existed)
    }
}

/// `PRAGMA wal_checkpoint(TRUNCATE)`: whether it ran and was not busy. A
/// failure leaves the erasure committed; the WAL is truncated by a later
/// checkpoint.
pub(crate) async fn truncate_wal(conn: &Connection) -> bool {
    match query_all(conn, "PRAGMA wal_checkpoint(TRUNCATE)", vec![]).await {
        Ok(rows) => rows
            .first()
            .is_some_and(|row| matches!(get_i64(row, 0), Ok(0))),
        Err(_) => false,
    }
}

async fn raw_ids_and_digests_of(
    conn: &Connection,
    trajectory: TrajectoryId,
) -> Result<(BTreeSet<RawEventId>, BTreeSet<Digest>)> {
    let rows = query_all(
        conn,
        "SELECT event_id, content_digest FROM raw_events WHERE trajectory_id = ?",
        vec![tid(trajectory)],
    )
    .await?;
    let mut ids = BTreeSet::new();
    let mut digests = BTreeSet::new();
    for row in &rows {
        ids.insert(get_rid(row, 0)?);
        digests.insert(get_digest(row, 1)?);
    }
    Ok((ids, digests))
}

async fn event_ids_and_digests_of(
    conn: &Connection,
    trajectory: TrajectoryId,
) -> Result<(BTreeSet<EventId>, BTreeSet<Digest>)> {
    let rows = query_all(
        conn,
        "SELECT event_id, content_digest FROM normalized_events WHERE trajectory_id = ?",
        vec![tid(trajectory)],
    )
    .await?;
    let mut ids = BTreeSet::new();
    let mut digests = BTreeSet::new();
    for row in &rows {
        ids.insert(get_eid(row, 0)?);
        digests.insert(get_digest(row, 1)?);
    }
    Ok((ids, digests))
}

async fn derived_ids_and_digests_of(
    conn: &Connection,
    trajectory: TrajectoryId,
) -> Result<(BTreeSet<DerivedId>, BTreeSet<Digest>)> {
    let rows = query_all(
        conn,
        "SELECT event_id, content_digest FROM derived_results WHERE trajectory_id = ?",
        vec![tid(trajectory)],
    )
    .await?;
    let mut ids = BTreeSet::new();
    let mut digests = BTreeSet::new();
    for row in &rows {
        ids.insert(get_did(row, 0)?);
        digests.insert(get_digest(row, 1)?);
    }
    Ok((ids, digests))
}

/// A normalized event in another trajectory read from an erased raw event.
struct NormalizedElsewhere {
    trajectory: TrajectoryId,
    generation: i64,
    seq: u64,
    id: EventId,
}

async fn record_erased_seq(
    conn: &Connection,
    org: &str,
    trajectory: TrajectoryId,
    primitive: Primitive,
    generation: i64,
    seq: u64,
) -> Result<()> {
    exec(
        conn,
        "record erased seq",
        "INSERT INTO erased_seqs (trajectory_id, primitive, generation, seq, organization_id) \
         VALUES (?, ?, ?, ?, ?) ON CONFLICT (trajectory_id, primitive, generation, seq) DO NOTHING",
        vec![
            tid(trajectory),
            text(primitive.as_str()),
            Value::Integer(generation),
            int(seq)?,
            text(org),
        ],
    )
    .await?;
    Ok(())
}

async fn erase_tx(
    conn: &Connection,
    org: &str,
    trajectory: TrajectoryId,
    now: Timestamp,
) -> Result<ErasureReport> {
    let held = |sql: &'static str| async move {
        query_one(conn, sql, vec![tid(trajectory)])
            .await
            .map(|row| row.is_some())
    };
    if read_head(conn, trajectory).await?.is_none()
        && !held("SELECT 1 FROM derived_results WHERE trajectory_id = ? LIMIT 1").await?
        && !held("SELECT 1 FROM trajectory_derived_heads WHERE trajectory_id = ?").await?
        && !held("SELECT 1 FROM export_pending WHERE trajectory_id = ?").await?
        && !held("SELECT 1 FROM approval_consumptions WHERE trajectory_id = ? LIMIT 1").await?
        && !held("SELECT 1 FROM erased_trajectories WHERE trajectory_id = ?").await?
    {
        return Err(StoreError::UnknownTrajectory(trajectory));
    }

    let (raw_ids, mut content_digests) = raw_ids_and_digests_of(conn, trajectory).await?;
    let (mut event_ids, event_digests) = event_ids_and_digests_of(conn, trajectory).await?;
    content_digests.extend(event_digests);
    let (mut derived_ids, derived_digests) = derived_ids_and_digests_of(conn, trajectory).await?;
    content_digests.extend(derived_digests);

    // Raw to normalized: events elsewhere read from an erased raw event.
    // Normalized events cite raw events only, so one pass is the closure.
    let mut normalized_elsewhere = Vec::new();
    if !raw_ids.is_empty() {
        let rows = query_all(
            conn,
            "SELECT trajectory_id, generation, seq, event_id, raw_event_ids, content_digest \
             FROM normalized_events WHERE trajectory_id <> ?",
            vec![tid(trajectory)],
        )
        .await?;
        for row in &rows {
            let cited: Vec<String> = get_json(row, 4)?;
            let mut reads_erased = false;
            for raw in &cited {
                reads_erased |= raw_ids
                    .contains(&RawEventId::parse_bare_uuid(raw).map_err(StoreError::corrupt)?);
            }
            if reads_erased {
                let id = get_eid(row, 3)?;
                event_ids.insert(id);
                content_digests.insert(get_digest(row, 5)?);
                normalized_elsewhere.push(NormalizedElsewhere {
                    trajectory: get_tid(row, 0)?,
                    generation: get_i64(row, 1)?,
                    seq: get_u64(row, 2)?,
                    id,
                });
            }
        }
    }

    // Normalized, raw, trajectory, digest, and derived to derived: full
    // transitive closure across other trajectories using `DerivedResult::references()`.
    let elsewhere: Vec<DerivedResult> = query_all(
        conn,
        &format!("SELECT {DERIVED_COLUMNS} FROM derived_results WHERE trajectory_id <> ?"),
        vec![tid(trajectory)],
    )
    .await?
    .iter()
    .map(codec::derived_from_row)
    .collect::<Result<Vec<_>>>()?;

    let mut cited: Vec<&DerivedResult> = Vec::new();
    loop {
        let before = cited.len();
        for item in &elsewhere {
            if derived_ids.contains(&item.event_id()) {
                continue;
            }
            let refs = item.references();
            let matched = refs.trajectories.contains(&trajectory)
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
                cited.push(item);
            }
        }
        if cited.len() == before {
            break;
        }
    }

    let mut report = ErasureReport::default();
    for item in &cited {
        let deleted = exec(
            conn,
            "erase citing result",
            "DELETE FROM derived_results WHERE trajectory_id = ? AND event_id = ?",
            vec![tid(item.trajectory()), did(item.event_id())],
        )
        .await?;
        if deleted > 0 {
            record_erased_seq(
                conn,
                org,
                item.trajectory(),
                Primitive::Derived,
                0,
                item.seq().get(),
            )
            .await?;
        }
        report.cited_elsewhere += deleted;
    }
    for event in &normalized_elsewhere {
        let deleted = exec(
            conn,
            "erase normalized elsewhere",
            "DELETE FROM normalized_events WHERE trajectory_id = ? AND generation = ? AND event_id = ?",
            vec![
                tid(event.trajectory),
                Value::Integer(event.generation),
                eid(event.id),
            ],
        )
        .await?;
        if deleted > 0 {
            record_erased_seq(
                conn,
                org,
                event.trajectory,
                Primitive::Normalized,
                event.generation,
                event.seq,
            )
            .await?;
        }
        report.normalized_elsewhere += deleted;
    }

    let t = || vec![tid(trajectory)];
    // Preserve raw-event ownership across erasure so export drainers can
    // still fence normalized rows against an erased raw owner.
    exec(
        conn,
        "preserve erased raw owners",
        "INSERT INTO erased_raw_owners (event_id, trajectory_id, organization_id) \
         SELECT event_id, trajectory_id, organization_id FROM raw_events WHERE trajectory_id = ? \
         ON CONFLICT (event_id) DO NOTHING",
        t(),
    )
    .await?;
    report.raw = exec(
        conn,
        "erase raw",
        "DELETE FROM raw_events WHERE trajectory_id = ?",
        t(),
    )
    .await?;
    report.normalized = exec(
        conn,
        "erase normalized",
        "DELETE FROM normalized_events WHERE trajectory_id = ?",
        t(),
    )
    .await?;
    report.derived = exec(
        conn,
        "erase derived",
        "DELETE FROM derived_results WHERE trajectory_id = ?",
        t(),
    )
    .await?;
    report.approvals = exec(
        conn,
        "erase approvals",
        "DELETE FROM approval_consumptions WHERE trajectory_id = ?",
        t(),
    )
    .await?;
    exec(
        conn,
        "erase config changes",
        "DELETE FROM trajectory_config_changes WHERE trajectory_id = ?",
        t(),
    )
    .await?;
    exec(
        conn,
        "erase streams",
        "DELETE FROM transcript_streams WHERE trajectory_id = ?",
        t(),
    )
    .await?;
    exec(
        conn,
        "erase export pending",
        "DELETE FROM export_pending WHERE trajectory_id = ?",
        t(),
    )
    .await?;
    exec(
        conn,
        "erase trajectory generations",
        "DELETE FROM trajectory_generations WHERE trajectory_id = ?",
        t(),
    )
    .await?;
    exec(
        conn,
        "erase exported generations",
        "DELETE FROM exported_generations WHERE trajectory_id = ?",
        t(),
    )
    .await?;
    exec(
        conn,
        "erase exported heads",
        "DELETE FROM exported_heads WHERE trajectory_id = ?",
        t(),
    )
    .await?;
    exec(
        conn,
        "erase erased seqs",
        "DELETE FROM erased_seqs WHERE trajectory_id = ?",
        t(),
    )
    .await?;
    exec(
        conn,
        "erase quarantine",
        "DELETE FROM quarantined_erasures WHERE trajectory_id = ?",
        t(),
    )
    .await?;
    exec(
        conn,
        "mark erased",
        "UPDATE trajectory_heads SET status = ?, legacy_trajectory_id = NULL WHERE trajectory_id = ?",
        vec![text(TrajectoryStatus::Erased.as_str()), tid(trajectory)],
    )
    .await?;
    // The tombstone refuses later writes even without a head; the derived
    // head is left so derived positions stay unique.
    exec(
        conn,
        "tombstone erased trajectory",
        "INSERT INTO erased_trajectories (trajectory_id, organization_id, erased_at) VALUES (?, ?, ?) \
         ON CONFLICT (trajectory_id) DO NOTHING",
        vec![tid(trajectory), text(org), ts(&now)],
    )
    .await?;
    clear_erasure_propagated_on(conn, trajectory).await?;
    Ok(report)
}
