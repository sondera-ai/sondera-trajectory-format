//! The manifest an export writes beside its stores
//! (`<export>/stores/STORE_MANIFEST.json`): for each source's store file,
//! its SHA-256, row counts and the versions that produced it, so a reader
//! can prove it reads the export it names.

use crate::atomic::write_atomic;
use crate::dataset::dataset_organization;
use crate::error::{CorpusError, Result};
use crate::provenance::sha256_hex;
use crate::store::stores;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sondera_db_turso::{StoreThread, TursoStore};
use sondera_trajectory_transcript::Digest;
use sondera_trajectory_transcript::Timestamp;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The manifest's file name within an export's `stores/`.
pub const STORE_MANIFEST: &str = "STORE_MANIFEST.json";

/// The manifest format this crate writes and reads.
pub const STORE_MANIFEST_VERSION: u32 = 1;

/// A normalizer that produced events in a store.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NormalizerPin {
    pub name: String,
    pub major: u16,
    pub minor: u16,
    #[serde(default)]
    pub patch: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrub_version: Option<u32>,
}

/// One source's store file as the export left it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceStore {
    /// The store file's name within `stores/`.
    pub file: String,
    /// SHA-256 of the store file, taken after its write-ahead log was
    /// checkpointed into it.
    pub sha256: String,
    /// SHA-256 of the rows the store holds
    /// ([`TursoStore::logical_digest`]); `None` in a manifest written
    /// before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_sha256: Option<String>,
    pub trajectories: u64,
    pub raw_events: u64,
    pub normalized_events: u64,
    pub derived_results: u64,
    pub normalizers: BTreeSet<NormalizerPin>,
    pub tool_table_versions: BTreeSet<u32>,
    pub store_schema_version: u32,
    pub reconciler_version: String,
    /// SHA-256 of the raw download's manifest the store was built from;
    /// `None` when the raw directory had none.
    pub raw_manifest_sha256: Option<String>,
    /// The git commit of the exporter build; `None` when the caller gave
    /// none.
    pub exporter_commit: Option<String>,
    /// [`raw_source_sha256`] of the source's raw directory; `None` in a
    /// manifest written before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_sha256: Option<String>,
    /// The recorder clock the store was built with; `None` in a manifest
    /// written before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<Timestamp>,
}

/// `STORE_MANIFEST.json`: every source store of one export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreManifest {
    pub manifest_version: u32,
    pub sources: BTreeMap<String, SourceStore>,
    /// SHA-256 of the manifest file this was loaded from; empty for one
    /// not yet written.
    #[serde(skip)]
    pub sha256: String,
}

impl Default for StoreManifest {
    fn default() -> Self {
        Self {
            manifest_version: STORE_MANIFEST_VERSION,
            sources: BTreeMap::new(),
            sha256: String::new(),
        }
    }
}

/// Why a store is not the one its manifest describes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreMismatch {
    /// `STORE_MANIFEST.json` is absent from the stores directory.
    MissingManifest,
    /// The manifest has no entry for the source.
    Unlisted,
    /// The store file is absent.
    Missing,
    /// The write-ahead log holds pages the manifest's digest does not cover.
    UncheckpointedLog,
    /// A normalizer recorded in the manifest was built without the current
    /// Credential scrub rules version.
    StaleScrubVersion {
        normalizer: String,
        found: Option<u32>,
        expected: u32,
    },
    /// The file's digest is not the manifest's.
    Digest { expected: String, found: String },
}

impl StoreManifest {
    /// Where an export keeps its manifest.
    #[must_use]
    pub fn path(export: &Path) -> PathBuf {
        stores(export).join(STORE_MANIFEST)
    }

    /// Read `export`'s manifest.
    ///
    /// # Errors
    /// When the manifest is absent, unreadable, not JSON, or written in
    /// another manifest format.
    pub async fn load(export: &Path) -> Result<Self> {
        Self::load_in(&stores(export)).await
    }

    /// [`Self::load`], given the store directory itself rather than the
    /// export that holds it.
    pub async fn load_in(stores_dir: &Path) -> Result<Self> {
        let path = stores_dir.join(STORE_MANIFEST);
        let bytes = tokio::fs::read(&path)
            .await
            .map_err(|e| CorpusError::io(&path, e))?;
        let mut manifest: Self = serde_json::from_slice(&bytes)
            .map_err(|e| CorpusError::json(path.display().to_string(), e))?;
        if manifest.manifest_version != STORE_MANIFEST_VERSION {
            return Err(CorpusError::StoreManifestVersion {
                path,
                found: manifest.manifest_version,
                supported: STORE_MANIFEST_VERSION,
            });
        }
        manifest.sha256 = sha256_hex(&bytes);
        Ok(manifest)
    }

    /// Read `export`'s manifest, or an empty one when the export is known
    /// to have none yet. A probe that fails says nothing of absence, and an
    /// empty manifest saved over one that exists would unlist its stores.
    ///
    /// # Errors
    /// As [`Self::load`], and when the manifest cannot be probed.
    pub(crate) async fn load_or_default(export: &Path) -> Result<Self> {
        let path = Self::path(export);
        match tokio::fs::try_exists(&path).await {
            Ok(true) => Self::load(export).await,
            Ok(false) => Ok(Self::default()),
            Err(e) => Err(CorpusError::io(&path, e)),
        }
    }

    /// Write the manifest into `export`, whole or not at all: syncing a
    /// staged file beside it before renaming into place.
    ///
    /// # Errors
    /// I/O failures.
    pub async fn save(&mut self, export: &Path) -> Result<()> {
        let path = Self::path(export);
        let mut bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| CorpusError::json(path.display().to_string(), e))?;
        bytes.push(b'\n');
        write_atomic(&path, &bytes)
            .await
            .map_err(|e| CorpusError::io(&path, e))?;
        self.sha256 = sha256_hex(&bytes);
        Ok(())
    }

    /// Check that `source`'s store file in `export` is the one this
    /// manifest describes, byte for byte, with current scrub rules
    /// and nothing waiting in its log.
    ///
    /// # Errors
    /// [`CorpusError::StoreManifestMismatch`] naming what differs, and I/O
    /// failures reading the file.
    pub async fn verify(&self, export: &Path, source: &str) -> Result<()> {
        self.verify_in(&stores(export), source).await
    }

    /// [`Self::verify`], given the store directory itself rather than the
    /// export that holds it.
    pub async fn verify_in(&self, stores_dir: &Path, source: &str) -> Result<()> {
        let mismatch = |reason| CorpusError::StoreManifestMismatch {
            source_name: source.to_owned(),
            reason,
        };
        let entry = self
            .sources
            .get(source)
            .ok_or_else(|| mismatch(StoreMismatch::Unlisted))?;
        let expected_scrub = sondera_trajectory_normalize::SCRUB_RULES_VERSION;
        for pin in &entry.normalizers {
            if pin.scrub_version != Some(expected_scrub) {
                return Err(mismatch(StoreMismatch::StaleScrubVersion {
                    normalizer: pin.name.clone(),
                    found: pin.scrub_version,
                    expected: expected_scrub,
                }));
            }
        }
        let path = stores_dir.join(&entry.file);
        if !tokio::fs::try_exists(&path).await.unwrap_or(false) {
            return Err(mismatch(StoreMismatch::Missing));
        }
        if log_holds_pages(&path).await? {
            return Err(mismatch(StoreMismatch::UncheckpointedLog));
        }
        let found = file_sha256(&path).await?;
        if found != entry.sha256 {
            return Err(mismatch(StoreMismatch::Digest {
                expected: entry.sha256.clone(),
                found,
            }));
        }
        Ok(())
    }
}

/// The write-ahead log beside a store file.
fn log_path(store: &Path) -> PathBuf {
    let mut name = store.as_os_str().to_owned();
    name.push("-wal");
    PathBuf::from(name)
}

async fn log_holds_pages(store: &Path) -> Result<bool> {
    let log = log_path(store);
    match tokio::fs::metadata(&log).await {
        Ok(meta) => Ok(meta.len() > 0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CorpusError::io(&log, e)),
    }
}

/// SHA-256 of a file's bytes, streamed rather than held in memory.
fn hash_file(path: &Path) -> Result<[u8; 32]> {
    let mut file = std::fs::File::open(path).map_err(|e| CorpusError::io(path, e))?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher).map_err(|e| CorpusError::io(path, e))?;
    Ok(hasher.finalize().into())
}

/// SHA-256 of a file, read in a blocking task.
async fn file_sha256(path: &Path) -> Result<String> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || Ok(Digest::from_bytes(hash_file(&owned)?).to_hex())).await?
}

/// The tag of [`raw_source_sha256`]'s digest.
const RAW_SOURCE_TAG: &str = "sondera.corpus.raw-source.v1";

/// Digest of every entry under a source's raw directory but a directory,
/// hidden ones included: each one's path relative to it and the SHA-256 of
/// its bytes (of its target's path, for a link to anything but a file; of
/// its kind alone, for anything else), in path order.
///
/// # Errors
/// When the directory or a file in it cannot be read.
pub(crate) async fn raw_source_sha256(dir: &Path) -> Result<String> {
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut found: Vec<(String, PathBuf, bool)> = crate::dataset::walk(&dir)?
            .into_iter()
            .map(|(relative, path, file_type)| {
                let name = relative
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                (name, path, file_type.is_symlink())
            })
            .collect();
        found.sort();
        let mut fields: Vec<Vec<u8>> = Vec::with_capacity(found.len() * 2);
        for (name, path, link) in found {
            // A pipe, socket or device is named, never opened: reading one
            // can block.
            let digest: [u8; 32] = if std::fs::metadata(&path).is_ok_and(|meta| meta.is_file()) {
                hash_file(&path)?
            } else if link {
                let target = std::fs::read_link(&path).map_err(|e| CorpusError::io(&path, e))?;
                let mut hasher = Sha256::new();
                hasher.update(b"link\0");
                hasher.update(target.as_os_str().as_encoded_bytes());
                hasher.finalize().into()
            } else {
                Sha256::digest(b"special\0").into()
            };
            fields.push(name.into_bytes());
            fields.push(digest.to_vec());
        }
        let fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        Ok(Digest::tagged(RAW_SOURCE_TAG, &fields).to_hex())
    })
    .await?
}

/// What the exporter knows about a store beyond its file.
#[derive(Debug, Clone)]
pub(crate) struct Built {
    pub(crate) normalizers: BTreeSet<NormalizerPin>,
    pub(crate) tool_table_versions: BTreeSet<u32>,
    pub(crate) raw_manifest_sha256: Option<String>,
    pub(crate) exporter_commit: Option<String>,
    pub(crate) raw_sha256: Option<String>,
    pub(crate) clock: Timestamp,
}

/// Checkpoint `store`'s log into its file, close it, and describe the file.
///
/// # Errors
/// [`CorpusError::StoreNotCheckpointed`] when the log still holds pages,
/// and store or I/O failures.
pub(crate) async fn seal(
    store: StoreThread,
    export: &Path,
    source: &str,
    built: Built,
) -> Result<SourceStore> {
    let path = TursoStore::file_path(&stores(export), &dataset_organization(source))
        .map_err(|e| CorpusError::store(format!("seal store for {source}"), e))?;
    let file = describe(store, &path, source).await?;
    Ok(SourceStore {
        file: file.name,
        sha256: file.sha256,
        logical_sha256: Some(file.logical_sha256),
        trajectories: file.counts.trajectories,
        raw_events: file.counts.raw_events,
        normalized_events: file.counts.normalized_events,
        derived_results: file.counts.derived_results,
        normalizers: built.normalizers,
        tool_table_versions: built.tool_table_versions,
        store_schema_version: sondera_db_turso::SCHEMA_VERSION,
        reconciler_version: sondera_trajectory_normalize::RECONCILER_VERSION.to_owned(),
        raw_manifest_sha256: built.raw_manifest_sha256,
        exporter_commit: built.exporter_commit,
        raw_sha256: built.raw_sha256,
        clock: Some(built.clock),
    })
}

/// A store file after its log was checkpointed into it.
struct StoreFile {
    name: String,
    sha256: String,
    logical_sha256: String,
    counts: sondera_db_turso::RowCounts,
}

/// Checkpoint `store`'s log into `path`, close it, and describe the file.
///
/// # Errors
/// [`CorpusError::StoreNotCheckpointed`] when the log still holds pages,
/// and store or I/O failures.
async fn describe(store: StoreThread, path: &Path, label: &str) -> Result<StoreFile> {
    let store_err = |e| CorpusError::store(format!("seal store for {label}"), e);
    let described = store
        .run(|store| {
            Box::pin(async move {
                let counts = store.row_counts().await?;
                let logical = store.logical_digest().await?;
                store.checkpoint().await?;
                Ok((counts, logical))
            })
        })
        .await
        .and_then(|described| described)
        .map_err(store_err);
    // Closed before returning, on failure too, so a retry finds the file
    // closed.
    let closed = store.close().await.map_err(store_err);
    let (counts, logical) = described?;
    closed?;
    if log_holds_pages(path).await? {
        return Err(CorpusError::StoreNotCheckpointed {
            path: path.to_path_buf(),
        });
    }
    Ok(StoreFile {
        name: path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default(),
        sha256: file_sha256(path).await?,
        logical_sha256: logical.to_hex(),
        counts,
    })
}

/// `SEAL.json`: what pins one merged store, a store several sources were
/// loaded into under one organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedSeal {
    /// The store file's name beside the seal.
    pub file: String,
    /// SHA-256 of the store file, taken after its log was checkpointed.
    pub sha256: String,
    /// SHA-256 of the rows the store holds
    /// ([`TursoStore::logical_digest`]); `None` in a seal written before it
    /// was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_sha256: Option<String>,
    pub organization: String,
    pub trajectories: u64,
    pub raw_events: u64,
    pub normalized_events: u64,
    pub derived_results: u64,
    pub store_schema_version: u32,
    /// The recorder clock every load into the store used.
    pub clock: Timestamp,
    /// SHA-256 of each selection manifest loaded, in load order.
    pub selections: Vec<String>,
    /// The git commit of the loader build; `None` when the caller gave none.
    pub loader_commit: Option<String>,
}

/// File name of a merged store's seal.
pub const MERGED_SEAL: &str = "SEAL.json";

impl MergedSeal {
    /// Read `<dir>/SEAL.json`; `None` when the directory holds none.
    ///
    /// # Errors
    /// An unreadable seal or one that is not JSON.
    pub async fn load(dir: &Path) -> Result<Option<Self>> {
        let path = dir.join(MERGED_SEAL);
        let bytes = match tokio::fs::read(&path).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(CorpusError::io(&path, e)),
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| CorpusError::json(path.display().to_string(), e))
    }

    /// Check that `<dir>/<file>` is the store this seal pins, byte for
    /// byte, with nothing waiting in its log.
    ///
    /// # Errors
    /// [`CorpusError::StoreManifestMismatch`] naming what differs, and I/O
    /// failures reading the file.
    pub async fn verify(&self, dir: &Path) -> Result<()> {
        let mismatch = |reason| CorpusError::StoreManifestMismatch {
            source_name: self.organization.clone(),
            reason,
        };
        let path = dir.join(&self.file);
        if !tokio::fs::try_exists(&path).await.unwrap_or(false) {
            return Err(mismatch(StoreMismatch::Missing));
        }
        if log_holds_pages(&path).await? {
            return Err(mismatch(StoreMismatch::UncheckpointedLog));
        }
        let found = file_sha256(&path).await?;
        if found != self.sha256 {
            return Err(mismatch(StoreMismatch::Digest {
                expected: self.sha256.clone(),
                found,
            }));
        }
        Ok(())
    }
}

/// The SHA-256 a seal or manifest would record for the store file at
/// `path`, which no seal pins.
///
/// # Errors
/// [`CorpusError::StoreNotCheckpointed`] when its log holds pages, and I/O
/// failures reading the file.
pub async fn store_file_sha256(path: &Path) -> Result<String> {
    if log_holds_pages(path).await? {
        return Err(CorpusError::StoreNotCheckpointed {
            path: path.to_path_buf(),
        });
    }
    file_sha256(path).await
}

/// Checkpoint the store `<dir>/<organization>.db`, describe it, and write
/// `<dir>/SEAL.json`.
///
/// # Errors
/// [`CorpusError::StoreNotCheckpointed`] when the log still holds pages,
/// and store or I/O failures.
pub async fn seal_merged(
    dir: &Path,
    organization: &str,
    clock: Timestamp,
    selections: Vec<String>,
    loader_commit: Option<String>,
) -> Result<MergedSeal> {
    let store_err = |e| CorpusError::store(format!("seal store for {organization}"), e);
    let path = TursoStore::file_path(dir, organization).map_err(store_err)?;
    let store = StoreThread::open_existing(dir, organization)
        .await
        .map_err(store_err)?;
    let file = describe(store, &path, organization).await?;
    let seal = MergedSeal {
        file: file.name,
        sha256: file.sha256,
        logical_sha256: Some(file.logical_sha256),
        organization: organization.to_owned(),
        trajectories: file.counts.trajectories,
        raw_events: file.counts.raw_events,
        normalized_events: file.counts.normalized_events,
        derived_results: file.counts.derived_results,
        store_schema_version: sondera_db_turso::SCHEMA_VERSION,
        clock,
        selections,
        loader_commit,
    };
    let out = dir.join(MERGED_SEAL);
    let mut bytes = serde_json::to_vec_pretty(&seal)
        .map_err(|e| CorpusError::json(out.display().to_string(), e))?;
    bytes.push(b'\n');
    write_atomic(&out, &bytes)
        .await
        .map_err(|e| CorpusError::io(&out, e))?;
    Ok(seal)
}
