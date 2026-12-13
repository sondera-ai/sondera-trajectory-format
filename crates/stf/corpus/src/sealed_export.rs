//! Drain a sealed dataset store into an export sink without writing to it.
//!
//! The store is opened through the non-writing open, and checked against the
//! export's store manifest when it has one. Everything a drain records (its
//! export cursors, the pending marks it cleared, the erasures it propagated)
//! goes to a cursor file beside the store, one per sink target, so the store
//! stays the file its manifest describes and a later run resumes from the
//! file.

use crate::atomic::write_atomic;
use crate::dataset::{check_export_allowed, dataset_source};
use crate::manifest::{STORE_MANIFEST, StoreManifest, StoreMismatch};
use crate::{CorpusError, Result};
use serde::{Deserialize, Serialize};
use sondera_db_turso::TursoStore;
use sondera_trajectory_record::{
    ConfigFingerprint, DerivedResult, DerivedSeq, Event, EventSeq, Generation, Primitive,
    TrajectoryHead,
};
use sondera_trajectory_store::{
    AgentConfigVersionRecord, ConfigBlobRecord, DrainOptions, DrainProgress, DrainReport,
    ExportCursor, GenerationRecord, TrajectoryExportSink, TrajectoryExportSource,
    TrajectoryStoreError, TrajectoryStoreFuture, drain_pending_exports_with_progress,
};
use sondera_trajectory_transcript::{Digest, EventId, RawEvent, RawEventId, RawSeq, TrajectoryId};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use tokio::sync::{Mutex, MutexGuard};

/// The cursor file format this module writes and reads.
const CURSOR_FILE_VERSION: u32 = 1;

/// Drain `organization`'s store in `stores` into `sink`, keeping the drain's
/// state in the cursor file for `target` (the sink's destination, such as
/// `project.dataset`). When `stores` holds a store manifest, the store must
/// be the one it describes.
///
/// # Errors
/// [`CorpusError::StoreManifestMismatch`] for a store that is not its
/// manifest's, store and cursor-file failures, and drain failures.
pub async fn drain_sealed_store(
    stores: &Path,
    organization: &str,
    target: &str,
    sink: &dyn TrajectoryExportSink,
    options: DrainOptions,
    on_progress: impl FnMut(&DrainProgress),
) -> Result<DrainReport> {
    check_export_allowed(organization)?;
    let manifest = stores.join(STORE_MANIFEST);
    let source = dataset_source(organization).ok_or_else(|| CorpusError::UnknownSource {
        source_name: organization.to_owned(),
    })?;
    if !tokio::fs::try_exists(&manifest)
        .await
        .map_err(|e| CorpusError::io(&manifest, e))?
    {
        return Err(CorpusError::StoreManifestMismatch {
            source_name: source.to_owned(),
            reason: StoreMismatch::MissingManifest,
        });
    }
    // The manifest beside the store about to be opened, wherever `stores`
    // is and whatever it is named.
    StoreManifest::load_in(stores)
        .await?
        .verify_in(stores, source)
        .await?;
    let store = TursoStore::open_existing(stores, organization)
        .await
        .map_err(|e| CorpusError::store(format!("open store for {organization}"), e))?;
    let path = cursor_file_path(stores, organization, target)?;
    let cursors = CursorFile::load(&path, organization, target).await?;
    let source = SealedSource {
        store: &store,
        cursors,
    };
    drain_pending_exports_with_progress(&source, sink, organization, options, on_progress)
        .await
        .map_err(|source| CorpusError::Export {
            organization: organization.to_owned(),
            source,
        })
}

/// Where the drain state for `organization`'s store and `target` lives:
/// beside the store file, named for both.
///
/// # Errors
/// When `target` holds a character outside `[A-Za-z0-9._-]`, or the
/// organization has no store file name.
pub fn cursor_file_path(stores: &Path, organization: &str, target: &str) -> Result<PathBuf> {
    let valid = !target.is_empty()
        && target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid {
        return Err(CorpusError::InvalidExportTarget {
            target: target.to_owned(),
        });
    }
    let store = TursoStore::file_path(stores, organization)
        .map_err(|e| CorpusError::store(format!("resolve store path for {organization}"), e))?;
    let mut name = store
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(format!(".export.{target}.json"));
    Ok(store.with_file_name(name))
}

/// What one drain into one target has done, as written to its cursor file.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct CursorState {
    version: u32,
    organization: String,
    target: String,
    /// `<trajectory>/<primitive>/<generation>` to its cursor.
    cursors: BTreeMap<String, StoredCursor>,
    /// Trajectory to the pending-mark version the drain cleared.
    cleared: BTreeMap<String, u64>,
    /// Trajectory to the active generation last published to the sink.
    #[serde(default)]
    exported_generations: BTreeMap<String, u32>,
    /// Trajectory to the hex head digest last published to the sink.
    #[serde(default)]
    exported_heads: BTreeMap<String, String>,
    /// Configuration blob fingerprints exported to the sink.
    #[serde(default)]
    config_blobs_exported: BTreeSet<String>,
    /// Agent-scope configuration version event ids exported to the sink.
    #[serde(default)]
    agent_config_versions_exported: BTreeSet<String>,
    /// Erased trajectories whose erasure reached the sink.
    erasures_propagated: BTreeSet<String>,
    /// Erased configuration blob fingerprints whose erasure reached the sink.
    #[serde(default)]
    config_blob_erasures_propagated: BTreeSet<String>,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
struct StoredCursor {
    next: u64,
    epoch: u64,
}

impl From<StoredCursor> for ExportCursor {
    fn from(c: StoredCursor) -> Self {
        Self {
            next: c.next,
            epoch: c.epoch,
        }
    }
}

impl From<ExportCursor> for StoredCursor {
    fn from(c: ExportCursor) -> Self {
        Self {
            next: c.next,
            epoch: c.epoch,
        }
    }
}

fn cursor_key(trajectory: TrajectoryId, primitive: Primitive, generation: Generation) -> String {
    format!("{trajectory}/{}/{}", primitive.as_str(), generation.get())
}

struct CursorFile {
    path: PathBuf,
    state: Mutex<CursorState>,
}

impl fmt::Debug for CursorFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CursorFile")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl CursorFile {
    /// Read the cursor file at `path`, or start empty where none exists.
    async fn load(path: &Path, organization: &str, target: &str) -> Result<Self> {
        let state = match tokio::fs::read(path).await {
            Ok(bytes) => {
                let state: CursorState = serde_json::from_slice(&bytes)
                    .map_err(|e| CorpusError::json(path.display().to_string(), e))?;
                if state.version != CURSOR_FILE_VERSION
                    || state.organization != organization
                    || state.target != target
                {
                    return Err(CorpusError::ForeignCursorFile {
                        path: path.to_path_buf(),
                    });
                }
                state
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => CursorState {
                version: CURSOR_FILE_VERSION,
                organization: organization.to_owned(),
                target: target.to_owned(),
                ..CursorState::default()
            },
            Err(e) => return Err(CorpusError::io(path, e)),
        };
        Ok(Self {
            path: path.to_path_buf(),
            state: Mutex::new(state),
        })
    }

    async fn lock(&self) -> MutexGuard<'_, CursorState> {
        self.state.lock().await
    }

    /// Write `state` whole or not at all: sync a staged file beside it before
    /// renaming into place.
    async fn save(&self, state: &CursorState) -> std::result::Result<(), TrajectoryStoreError> {
        let unavailable = |e: &dyn fmt::Display| {
            TrajectoryStoreError::unavailable(format!("{}: {e}", self.path.display()))
        };
        let bytes = serde_json::to_vec_pretty(state).map_err(|e| unavailable(&e))?;
        write_atomic(&self.path, &bytes)
            .await
            .map_err(|e| unavailable(&e))
    }
}

/// The sealed store's reads with the cursor file's writes.
struct SealedSource<'s> {
    store: &'s TursoStore,
    cursors: CursorFile,
}

impl fmt::Debug for SealedSource<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedSource")
            .field("cursors", &self.cursors)
            .finish_non_exhaustive()
    }
}

impl SealedSource<'_> {
    fn check_organization(
        &self,
        organization_id: &str,
    ) -> std::result::Result<(), TrajectoryStoreError> {
        if organization_id == self.store.organization_id() {
            return Ok(());
        }
        Err(TrajectoryStoreError::invalid_input(format!(
            "store holds {}, not {organization_id}",
            self.store.organization_id()
        )))
    }

    /// Claim each target's cursor: its epoch advances, so an earlier
    /// claim's advance fails.
    async fn claim(
        &self,
        primitive: Primitive,
        targets: &[(TrajectoryId, Generation)],
    ) -> std::result::Result<Vec<ExportCursor>, TrajectoryStoreError> {
        let mut state = self.cursors.lock().await;
        let mut claimed = Vec::with_capacity(targets.len());
        for &(trajectory, generation) in targets {
            let key = cursor_key(trajectory, primitive, generation);
            let current = state.cursors.get(&key).copied().unwrap_or_default();
            let cursor = StoredCursor {
                next: current.next,
                epoch: current.epoch.checked_add(1).ok_or_else(|| {
                    TrajectoryStoreError::conflict(format!("{key}: epoch overflow"))
                })?,
            };
            state.cursors.insert(key, cursor);
            claimed.push(cursor.into());
        }
        self.cursors.save(&state).await?;
        Ok(claimed)
    }

    /// Compare-and-set every cursor, all or none.
    async fn advance(
        &self,
        primitive: Primitive,
        updates: &[(TrajectoryId, Generation, ExportCursor, u64)],
    ) -> std::result::Result<Vec<ExportCursor>, TrajectoryStoreError> {
        let mut state = self.cursors.lock().await;
        let mut advanced = Vec::with_capacity(updates.len());
        for &(trajectory, generation, expected, next) in updates {
            let key = cursor_key(trajectory, primitive, generation);
            let current: ExportCursor = state.cursors.get(&key).copied().unwrap_or_default().into();
            if current != expected {
                return Err(TrajectoryStoreError::conflict(format!(
                    "{key}: the export cursor moved since it was read"
                )));
            }
            if next < current.next {
                return Err(TrajectoryStoreError::conflict(format!(
                    "{key}: the export cursor cannot move backwards"
                )));
            }
            advanced.push((
                key,
                ExportCursor {
                    next,
                    epoch: current.epoch,
                },
            ));
        }
        for (key, cursor) in &advanced {
            state.cursors.insert(key.clone(), (*cursor).into());
        }
        self.cursors.save(&state).await?;
        Ok(advanced.into_iter().map(|(_, cursor)| cursor).collect())
    }

    /// Record each pending mark as drained at its version; returns how many
    /// were not already recorded.
    async fn clear(
        &self,
        entries: &[(TrajectoryId, u64)],
    ) -> std::result::Result<u64, TrajectoryStoreError> {
        let mut state = self.cursors.lock().await;
        let mut cleared = 0u64;
        for &(trajectory, version) in entries {
            if state.cleared.insert(trajectory.to_string(), version) != Some(version) {
                cleared = cleared.saturating_add(1);
            }
        }
        self.cursors.save(&state).await?;
        Ok(cleared)
    }
}

impl TrajectoryExportSource for SealedSource<'_> {
    fn pending_exports<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<(TrajectoryId, u64)>> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let marks =
                TrajectoryExportSource::pending_exports(self.store, organization_id).await?;
            let state = self.cursors.lock().await;
            Ok(marks
                .into_iter()
                .filter(|(trajectory, version)| {
                    state.cleared.get(&trajectory.to_string()) != Some(version)
                })
                .collect())
        })
    }

    fn active_generation<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<GenerationRecord>> {
        TrajectoryExportSource::active_generation(self.store, organization_id, trajectory)
    }

    fn trajectory_head<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<TrajectoryHead>> {
        TrajectoryExportSource::trajectory_head(self.store, organization_id, trajectory)
    }

    fn last_exported_generation<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<Generation>> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let state = self.cursors.lock().await;
            Ok(state
                .exported_generations
                .get(&trajectory.to_string())
                .copied()
                .map(Generation::new))
        })
    }

    fn mark_generation_exported<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        generation: Generation,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let mut state = self.cursors.lock().await;
            state
                .exported_generations
                .insert(trajectory.to_string(), generation.get());
            self.cursors.save(&state).await
        })
    }

    fn last_exported_head<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, Option<Digest>> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let state = self.cursors.lock().await;
            let Some(hex) = state.exported_heads.get(&trajectory.to_string()) else {
                return Ok(None);
            };
            Digest::from_hex(hex).map(Some).map_err(|err| {
                TrajectoryStoreError::unavailable(format!(
                    "corrupt exported head digest for {trajectory}: {err}"
                ))
            })
        })
    }

    fn mark_head_exported<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        digest: Digest,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let mut state = self.cursors.lock().await;
            state
                .exported_heads
                .insert(trajectory.to_string(), digest.to_hex());
            self.cursors.save(&state).await
        })
    }

    fn raw_event_trajectories<'a>(
        &'a self,
        organization_id: &'a str,
        raw_ids: &'a [RawEventId],
    ) -> TrajectoryStoreFuture<'a, BTreeMap<RawEventId, TrajectoryId>> {
        TrajectoryExportSource::raw_event_trajectories(self.store, organization_id, raw_ids)
    }

    fn read_raw_from<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        from_seq: RawSeq,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<RawEvent>> {
        TrajectoryExportSource::read_raw_from(
            self.store,
            organization_id,
            trajectory,
            from_seq,
            limit,
        )
    }

    fn normalized_generations<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, BTreeSet<Generation>> {
        TrajectoryExportSource::normalized_generations(self.store, organization_id, trajectory)
    }

    fn read_normalized_from<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        generation: Generation,
        from_seq: EventSeq,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<Event>> {
        TrajectoryExportSource::read_normalized_from(
            self.store,
            organization_id,
            trajectory,
            generation,
            from_seq,
            limit,
        )
    }

    fn read_derived_from<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        from_seq: DerivedSeq,
        limit: usize,
    ) -> TrajectoryStoreFuture<'a, Vec<DerivedResult>> {
        TrajectoryExportSource::read_derived_from(
            self.store,
            organization_id,
            trajectory,
            from_seq,
            limit,
        )
    }

    fn claim_export_cursors<'a>(
        &'a self,
        organization_id: &'a str,
        primitive: Primitive,
        targets: &'a [(TrajectoryId, Generation)],
    ) -> TrajectoryStoreFuture<'a, Vec<ExportCursor>> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            self.claim(primitive, targets).await
        })
    }

    fn advance_export_cursors<'a>(
        &'a self,
        organization_id: &'a str,
        primitive: Primitive,
        updates: &'a [(TrajectoryId, Generation, ExportCursor, u64)],
    ) -> TrajectoryStoreFuture<'a, Vec<ExportCursor>> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            self.advance(primitive, updates).await
        })
    }

    fn clear_export_pending_batch<'a>(
        &'a self,
        organization_id: &'a str,
        entries: &'a [(TrajectoryId, u64)],
    ) -> TrajectoryStoreFuture<'a, u64> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            self.clear(entries).await
        })
    }

    fn pending_config_blobs<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<ConfigBlobRecord>> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let blobs =
                TrajectoryExportSource::pending_config_blobs(self.store, organization_id).await?;
            let state = self.cursors.lock().await;
            Ok(blobs
                .into_iter()
                .filter(|b| {
                    !state
                        .config_blobs_exported
                        .contains(&b.fingerprint.digest().to_string())
                })
                .collect())
        })
    }

    fn mark_config_blobs_exported<'a>(
        &'a self,
        organization_id: &'a str,
        fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let mut state = self.cursors.lock().await;
            for fp in fingerprints {
                state.config_blobs_exported.insert(fp.digest().to_string());
            }
            self.cursors.save(&state).await
        })
    }

    fn pending_agent_config_versions<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<AgentConfigVersionRecord>> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let versions =
                TrajectoryExportSource::pending_agent_config_versions(self.store, organization_id)
                    .await?;
            let state = self.cursors.lock().await;
            Ok(versions
                .into_iter()
                .filter(|v| {
                    !state
                        .agent_config_versions_exported
                        .contains(&v.event_id.to_string())
                })
                .collect())
        })
    }

    fn mark_agent_config_versions_exported<'a>(
        &'a self,
        organization_id: &'a str,
        event_ids: &'a [EventId],
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let mut state = self.cursors.lock().await;
            for id in event_ids {
                state.agent_config_versions_exported.insert(id.to_string());
            }
            self.cursors.save(&state).await
        })
    }

    fn erased_config_blobs<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<ConfigFingerprint>> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let erased =
                TrajectoryExportSource::erased_config_blobs(self.store, organization_id).await?;
            let state = self.cursors.lock().await;
            Ok(erased
                .into_iter()
                .filter(|fp| {
                    !state
                        .config_blob_erasures_propagated
                        .contains(&fp.digest().to_string())
                })
                .collect())
        })
    }

    fn mark_config_blob_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let mut state = self.cursors.lock().await;
            for fp in fingerprints {
                state
                    .config_blob_erasures_propagated
                    .insert(fp.digest().to_string());
            }
            self.cursors.save(&state).await
        })
    }

    fn erased_config_blobs_in<'a>(
        &'a self,
        organization_id: &'a str,
        fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, BTreeSet<ConfigFingerprint>> {
        TrajectoryExportSource::erased_config_blobs_in(self.store, organization_id, fingerprints)
    }

    fn clear_config_blob_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        fingerprints: &'a [ConfigFingerprint],
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let mut state = self.cursors.lock().await;
            for fp in fingerprints {
                state
                    .config_blob_erasures_propagated
                    .remove(&fp.digest().to_string());
            }
            self.cursors.save(&state).await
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
        TrajectoryExportSource::erased_seqs_in(
            self.store,
            organization_id,
            trajectory,
            primitive,
            generation,
            from_seq,
            to_seq_exclusive,
        )
    }

    fn erased_trajectories<'a>(
        &'a self,
        organization_id: &'a str,
    ) -> TrajectoryStoreFuture<'a, Vec<TrajectoryId>> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let erased =
                TrajectoryExportSource::erased_trajectories(self.store, organization_id).await?;
            let state = self.cursors.lock().await;
            Ok(erased
                .into_iter()
                .filter(|t| !state.erasures_propagated.contains(&t.to_string()))
                .collect())
        })
    }

    fn mark_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let mut state = self.cursors.lock().await;
            state.erasures_propagated.insert(trajectory.to_string());
            self.cursors.save(&state).await
        })
    }

    fn erased_in<'a>(
        &'a self,
        organization_id: &'a str,
        trajectories: &'a [TrajectoryId],
    ) -> TrajectoryStoreFuture<'a, BTreeSet<TrajectoryId>> {
        TrajectoryExportSource::erased_in(self.store, organization_id, trajectories)
    }

    fn clear_erasure_propagated<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> TrajectoryStoreFuture<'a, ()> {
        Box::pin(async move {
            self.check_organization(organization_id)?;
            let mut state = self.cursors.lock().await;
            state.erasures_propagated.remove(&trajectory.to_string());
            self.cursors.save(&state).await
        })
    }
}
