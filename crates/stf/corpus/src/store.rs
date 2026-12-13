//! Reading a stored import back as the raw trajectory it was recorded from:
//! its raw events as source units, and its external judgments as the
//! labels they were made from. Recording that again under another
//! organization re-derives every id there; the normalized events are a
//! function of the raw bytes, so they come out as they went in.

use crate::dataset::dataset_organization;
use crate::error::{CorpusError, Result};
use crate::manifest::StoreManifest;
use sondera_db_turso::{Origin, TrajectoryHead, TursoStore};
use sondera_trajectory_normalize::{
    ExternalLabel, RawTrajectory, RawUnit, extract_external_labels,
};
use sondera_trajectory_record::{DerivedResult, Event};
use sondera_trajectory_transcript::{RawEvent, TrajectoryId};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The imported root trajectories of `store` that name their source
/// trajectory, by that name.
///
/// # Errors
/// Store failures.
pub async fn roots(store: &TursoStore) -> Result<Vec<(String, TrajectoryHead)>> {
    let mut out: Vec<(String, TrajectoryHead)> = store
        .list_trajectories()
        .await
        .map_err(|e| CorpusError::store("list trajectories", e))?
        .into_iter()
        .filter(|h| h.origin == Origin::Imported && h.root == h.trajectory)
        .filter_map(|h| h.legacy_trajectory_id.clone().map(|id| (id, h)))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// The raw trajectory `head` was recorded from.
///
/// # Errors
/// Store failures.
pub async fn raw_trajectory(
    store: &TursoStore,
    source_trajectory: &str,
    head: &TrajectoryHead,
) -> Result<RawTrajectory> {
    let raw = store
        .raw_events(head.trajectory)
        .await
        .map_err(|e| CorpusError::store(source_trajectory, e))?;
    let events = store
        .events(head.trajectory)
        .await
        .map_err(|e| CorpusError::store(source_trajectory, e))?;
    let derived = store
        .derived_results(head.trajectory)
        .await
        .map_err(|e| CorpusError::store(source_trajectory, e))?;
    let labels = labels(&raw, &events, &derived);
    Ok(RawTrajectory {
        trajectory_id: source_trajectory.to_owned(),
        agent_id: head.agent_id.clone(),
        units: raw
            .into_iter()
            .map(|r| {
                let parts = r.into_parts();
                RawUnit {
                    native_kind: parts.native_kind,
                    runtime_version: parts.runtime_version,
                    received_at: parts.received_at,
                    redaction: parts.capture.redaction,
                    payload: parts.payload,
                }
            })
            .collect(),
        labels,
    })
}

/// Reconstruct [`ExternalLabel`]s from stored external-judgment derived
/// results. Delegates to [`extract_external_labels`].
#[must_use]
pub fn labels(raw: &[RawEvent], events: &[Event], derived: &[DerivedResult]) -> Vec<ExternalLabel> {
    extract_external_labels(raw, events, derived)
}

/// The directory of an export's stores.
#[must_use]
pub fn stores(export: &Path) -> PathBuf {
    export.join("stores")
}

/// One stored source trajectory: its root's raw events, and the events and
/// derived results of the root and any child it routed to.
#[derive(Debug, Clone)]
pub struct StoredTrajectory {
    /// The source's own name for it.
    pub id: String,
    pub trajectory: TrajectoryId,
    pub raw: Vec<RawEvent>,
    pub events: Vec<Event>,
    pub derived: Vec<DerivedResult>,
}

/// Open `source`'s store in `export` for reading. Nothing is written, so
/// the file stays the one the export's manifest describes.
///
/// # Errors
/// When the dataset store is missing or cannot be opened.
pub async fn open(export: &Path, source: &str) -> Result<TursoStore> {
    let (dir, organization) = existing(export, source).await?;
    TursoStore::open_existing(&dir, &organization)
        .await
        .map_err(|e| CorpusError::store(format!("open store for {source}"), e))
}

/// The directory and organization of `source`'s store in `export`, which
/// must exist.
async fn existing(export: &Path, source: &str) -> Result<(PathBuf, String)> {
    let organization = dataset_organization(source);
    let dir = stores(export);
    let file_path = TursoStore::file_path(&dir, &organization)
        .map_err(|e| CorpusError::store(format!("resolve store path for {source}"), e))?;
    if !tokio::fs::try_exists(&file_path)
        .await
        .map_err(|e| CorpusError::io(&file_path, e))?
    {
        return Err(CorpusError::MissingSourceStore {
            source_name: source.to_owned(),
            path: file_path,
        });
    }
    Ok((dir, organization))
}

/// Open `source`'s store in `export` for reading, after proving it is the
/// file `manifest` describes. Nothing is written: a store that fails the
/// check is never opened.
///
/// # Errors
/// [`CorpusError::StoreManifestMismatch`] when the store is not the
/// manifest's, and store failures opening it.
pub async fn open_verified(
    export: &Path,
    source: &str,
    manifest: &StoreManifest,
) -> Result<TursoStore> {
    manifest.verify(export, source).await?;
    TursoStore::open_existing(&stores(export), &dataset_organization(source))
        .await
        .map_err(|e| CorpusError::store(format!("open store for {source}"), e))
}

/// Call `each` asynchronously with every source trajectory of `store`, in
/// source-id order, holding one at a time.
///
/// # Errors
/// Store failures or errors returned by `each`.
pub async fn for_each_async<E>(
    store: &TursoStore,
    each: impl AsyncFnMut(StoredTrajectory) -> std::result::Result<(), E>,
) -> std::result::Result<(), E>
where
    E: From<CorpusError>,
{
    for_each_selected_async(store, |_| true, each).await
}

/// [`for_each_async`] over only the roots whose stored id `wanted` accepts.
/// A root it rejects is never read from the store.
///
/// # Errors
/// When the store cannot be read, or `each` fails.
pub async fn for_each_selected_async<E>(
    store: &TursoStore,
    wanted: impl Fn(&str) -> bool,
    mut each: impl AsyncFnMut(StoredTrajectory) -> std::result::Result<(), E>,
) -> std::result::Result<(), E>
where
    E: From<CorpusError>,
{
    let mut children: BTreeMap<TrajectoryId, Vec<TrajectoryId>> = BTreeMap::new();
    let mut root_heads: Vec<(String, TrajectoryHead)> = Vec::new();
    for head in store
        .list_trajectories()
        .await
        .map_err(|e| CorpusError::store("list trajectories", e))?
    {
        if head.root != head.trajectory {
            children.entry(head.root).or_default().push(head.trajectory);
        } else if head.origin == Origin::Imported
            && let Some(id) = head.legacy_trajectory_id.clone()
            && wanted(&id)
        {
            root_heads.push((id, head));
        }
    }
    root_heads.sort_by(|a, b| a.0.cmp(&b.0));
    for (id, head) in root_heads {
        let mut events = store
            .events(head.trajectory)
            .await
            .map_err(|e| CorpusError::store(&id, e))?;
        let mut derived = store
            .derived_results(head.trajectory)
            .await
            .map_err(|e| CorpusError::store(&id, e))?;
        for child in children.get(&head.trajectory).into_iter().flatten() {
            events.extend(
                store
                    .events(*child)
                    .await
                    .map_err(|e| CorpusError::store(&id, e))?,
            );
            derived.extend(
                store
                    .derived_results(*child)
                    .await
                    .map_err(|e| CorpusError::store(&id, e))?,
            );
        }
        let raw = store
            .raw_events(head.trajectory)
            .await
            .map_err(|e| CorpusError::store(&id, e))?;
        each(StoredTrajectory {
            id,
            trajectory: head.trajectory,
            raw,
            events,
            derived,
        })
        .await?;
    }
    Ok(())
}

/// Call `each` with every source trajectory of `store`, in source-id
/// order, holding one at a time.
///
/// # Errors
/// Store failures or errors returned by `each`.
pub async fn for_each<E>(
    store: &TursoStore,
    mut each: impl FnMut(StoredTrajectory) -> std::result::Result<(), E>,
) -> std::result::Result<(), E>
where
    E: From<CorpusError>,
{
    for_each_async(store, async |trajectory| each(trajectory)).await
}
