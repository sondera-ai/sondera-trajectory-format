//! Derived results: committed at the derived head, which is kept apart from
//! the trajectory head so derived writers never contend with capture.

use sondera_trajectory_record::{Derived, DerivedDraft, DerivedResult, DerivedSeq, EvidenceGrade};
use sondera_trajectory_store::{DerivedResultStore, DerivedStoreFuture};
use sondera_trajectory_transcript::{DerivedId, EventId, TrajectoryId};
use turso::Connection;

use crate::codec::{
    self, DERIVED_COLUMNS, DERIVED_INSERT, DERIVED_SELECT_BY_ID, did, eid, exec, get_u64,
    query_all, query_one, text, tid,
};
use crate::error::{Result, StoreError, Subject};
use crate::store::{
    Committed, TrajectoryStatus, TursoStore, ensure_not_erased, mark_export_pending, read_head,
};

/// Commit `draft` at the trajectory's next derived position, or return the
/// result already kept under its id when its content digest matches. A
/// trajectory with no head is allowed: a policy engine may keep verdicts
/// for trajectories this file does not capture. An erased trajectory (head
/// or tombstone, primary or cited) is refused, and so is a seed naming
/// another organization or carrying an evidence grade other than
/// [`EvidenceGrade::Reconstructed`].
pub(crate) async fn put_tx(
    conn: &Connection,
    org: &str,
    draft: DerivedDraft,
) -> Result<Committed<DerivedResult>> {
    let trajectory = draft.trajectory;
    if let Derived::Seed(seed) = &draft.body {
        if seed.organization() != org {
            return Err(StoreError::OrganizationMismatch);
        }
        if draft.grade != EvidenceGrade::Reconstructed {
            return Err(StoreError::invalid(
                Subject::Derived(draft.event_id()),
                "a seed must have reconstructed evidence grade",
            ));
        }
    }
    ensure_not_erased(conn, trajectory).await?;
    if read_head(conn, trajectory)
        .await?
        .is_some_and(|head| head.status == TrajectoryStatus::Erased)
    {
        return Err(StoreError::Erased(trajectory));
    }
    // Committed at a placeholder position first, for validation, id, digest and references.
    let draft_id = draft.event_id();
    let candidate = draft
        .commit(DerivedSeq::ZERO)
        .map_err(|e| StoreError::invalid(Subject::Derived(draft_id), e.to_string()))?;
    candidate
        .verify()
        .map_err(|e| StoreError::invalid(Subject::Derived(draft_id), e.to_string()))?;
    for cited in candidate.references().trajectories {
        ensure_not_erased(conn, cited).await?;
    }
    if let Some(kept) = find(conn, trajectory, candidate.event_id()).await? {
        if kept.content_digest() != candidate.content_digest() {
            return Err(StoreError::conflict(
                Subject::Derived(candidate.event_id()),
                "a resent derived result carries other content than the kept one",
            ));
        }
        return Ok(Committed::Kept(kept));
    }
    exec(
        conn,
        "create derived head",
        "INSERT INTO trajectory_derived_heads (trajectory_id, organization_id, seq_head) VALUES (?, ?, 0) \
         ON CONFLICT (trajectory_id) DO NOTHING",
        vec![tid(trajectory), text(org)],
    )
    .await?;
    let seq_head = query_one(
        conn,
        "SELECT seq_head FROM trajectory_derived_heads WHERE trajectory_id = ?",
        vec![tid(trajectory)],
    )
    .await?
    .ok_or_else(|| StoreError::corrupt("derived head vanished"))?;
    let mut parts = candidate.into_parts();
    parts.seq = DerivedSeq::new(get_u64(&seq_head, 0)?);
    let result = DerivedResult::from_stored(parts)
        .map_err(|e| StoreError::invalid(Subject::Derived(draft_id), e.to_string()))?;
    exec(
        conn,
        "insert derived result",
        DERIVED_INSERT,
        codec::derived_params(org, &result)?,
    )
    .await?;
    exec(
        conn,
        "advance derived head",
        "UPDATE trajectory_derived_heads SET seq_head = seq_head + 1 WHERE trajectory_id = ?",
        vec![tid(trajectory)],
    )
    .await?;
    if matches!(result.body(), Derived::Abandonment { .. }) {
        // A running trajectory that went silent is abandoned, so
        // reprocessing can select it; an ended one stays ended.
        exec(
            conn,
            "mark abandoned",
            "UPDATE trajectory_heads SET status = ? WHERE trajectory_id = ? AND status = ?",
            vec![
                text(TrajectoryStatus::Abandoned.as_str()),
                tid(trajectory),
                text(TrajectoryStatus::Running.as_str()),
            ],
        )
        .await?;
    }
    Ok(Committed::New(result))
}

pub(crate) async fn find(
    conn: &Connection,
    trajectory: TrajectoryId,
    id: DerivedId,
) -> Result<Option<DerivedResult>> {
    let row = query_one(conn, DERIVED_SELECT_BY_ID, vec![tid(trajectory), did(id)]).await?;
    row.as_ref().map(codec::derived_from_row).transpose()
}

impl TursoStore {
    /// Commit one derived draft in its own transaction. A new result sets
    /// its trajectory's export mark (or bumps its version), with or without
    /// a head.
    ///
    /// Cancellation: see [`TursoStore`]; a dropped call commits nothing
    /// unless its `COMMIT` was sent, and a retry reports the kept result.
    ///
    /// # Errors
    /// [`StoreError::Erased`] for an erased trajectory,
    /// [`StoreError::OrganizationMismatch`] for a seed naming another
    /// organization, [`StoreError::Invalid`] for an invalid draft or a seed
    /// whose evidence grade is not [`EvidenceGrade::Reconstructed`],
    /// [`StoreError::Conflict`] for a resend under a kept id with other
    /// content, and engine failures.
    pub async fn put_derived(&self, draft: DerivedDraft) -> Result<Committed<DerivedResult>> {
        self.write("begin derived", async |tx| {
            let committed = put_tx(tx, &self.organization_id, draft).await?;
            if let Committed::New(result) = &committed {
                mark_export_pending(tx, &self.organization_id, result.trajectory(), self.now())
                    .await?;
            }
            Ok(committed)
        })
        .await
    }

    /// Whether any seed is kept for the trajectory, read from the
    /// `kind` column without decoding results.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn has_seed(&self, trajectory: TrajectoryId) -> Result<bool> {
        let connection = self.lock().await?;
        let row = query_one(
            &connection,
            "SELECT 1 FROM derived_results WHERE trajectory_id = ? AND kind = 'seed' LIMIT 1",
            vec![tid(trajectory)],
        )
        .await?;
        Ok(row.is_some())
    }

    /// One derived result by id.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn derived_result(
        &self,
        trajectory: TrajectoryId,
        id: DerivedId,
    ) -> Result<Option<DerivedResult>> {
        let connection = self.lock().await?;
        find(&connection, trajectory, id).await
    }

    /// A trajectory's derived results in derived `seq` order.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn derived_results(&self, trajectory: TrajectoryId) -> Result<Vec<DerivedResult>> {
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            &format!(
                "SELECT {DERIVED_COLUMNS} FROM derived_results WHERE trajectory_id = ? ORDER BY seq"
            ),
            vec![tid(trajectory)],
        )
        .await?;
        rows.iter().map(codec::derived_from_row).collect()
    }

    /// A trajectory's derived results whose subject is the normalized event
    /// `subject`, in derived `seq` order.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn derived_results_about(
        &self,
        trajectory: TrajectoryId,
        subject: EventId,
    ) -> Result<Vec<DerivedResult>> {
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            &format!(
                "SELECT {DERIVED_COLUMNS} FROM derived_results WHERE trajectory_id = ? \
                 AND subject_primitive = 'normalized' AND subject_event_id = ? ORDER BY seq"
            ),
            vec![tid(trajectory), eid(subject)],
        )
        .await?;
        rows.iter().map(codec::derived_from_row).collect()
    }

    /// Up to `limit` derived results of `trajectory` starting at `from_seq`,
    /// in ascending `seq` order.
    ///
    /// # Errors
    /// Engine, decode, or integer-range failures.
    pub async fn derived_results_from(
        &self,
        trajectory: TrajectoryId,
        from_seq: DerivedSeq,
        limit: usize,
    ) -> Result<Vec<DerivedResult>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_val = codec::limit(limit)?;
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            &format!(
                "SELECT {DERIVED_COLUMNS} FROM derived_results \
                 WHERE trajectory_id = ? AND seq >= ? ORDER BY seq LIMIT ?"
            ),
            vec![tid(trajectory), codec::int(from_seq.get())?, limit_val],
        )
        .await?;
        rows.iter().map(codec::derived_from_row).collect()
    }
}

impl DerivedResultStore for TursoStore {
    fn put<'a>(
        &'a self,
        organization_id: &'a str,
        draft: DerivedDraft,
    ) -> DerivedStoreFuture<'a, DerivedResult> {
        self.scoped(organization_id, async move {
            self.put_derived(draft).await.map(Committed::into_value)
        })
    }

    fn get<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        id: DerivedId,
    ) -> DerivedStoreFuture<'a, Option<DerivedResult>> {
        self.scoped(organization_id, self.derived_result(trajectory, id))
    }

    fn list<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> DerivedStoreFuture<'a, Vec<DerivedResult>> {
        self.scoped(organization_id, self.derived_results(trajectory))
    }

    fn has_seed<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> DerivedStoreFuture<'a, bool> {
        self.scoped(organization_id, TursoStore::has_seed(self, trajectory))
    }
}
