//! Typed errors for corpus loading, store inspection, and export.

use sondera_trajectory_transcript::TrajectoryId;
use std::path::{Path, PathBuf};

/// Result alias using [`CorpusError`].
pub type Result<T> = std::result::Result<T, CorpusError>;

/// Errors returned by corpus loading, store reading, and export operations.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum CorpusError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{context}: {source}")]
    Json {
        context: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("{context}: {source}")]
    Store {
        context: String,
        #[source]
        source: sondera_db_turso::StoreError,
    },
    #[error("{source_name}: {source}")]
    Source {
        source_name: String,
        #[source]
        source: sondera_trajectory_normalize::SourceError,
    },
    #[error("{source_name}: unknown source")]
    UnknownSource { source_name: String },
    #[error("{source_name} is excluded (private, unlicenced, or redistribution-encumbered)")]
    ExcludedSource { source_name: String },
    #[error("{path}: no raw directory for source {source_name}")]
    MissingSourceDirectory { source_name: String, path: PathBuf },
    #[error("{path}: no store file for source {source_name}")]
    MissingSourceStore { source_name: String, path: PathBuf },
    #[error("{source_name}: {missing} selected trajectories are not in the input, first {first}")]
    MissingSelectedTrajectories {
        source_name: String,
        missing: usize,
        first: String,
    },
    #[error("{path}: the target store is the one being read")]
    TargetOverlapsInput { path: PathBuf },
    #[error("{source_name}: unsafe trajectory filename {trajectory}")]
    UnsafeFilename {
        source_name: String,
        trajectory: TrajectoryId,
    },
    #[error("{source_name}: embedded trajectory group {root} was never complete")]
    IncompleteGroup { source_name: String, root: String },
    #[error("{path}: store manifest format {found} is not the supported {supported}")]
    StoreManifestVersion {
        path: PathBuf,
        found: u32,
        supported: u32,
    },
    #[error("{source_name}: the store is not the one its manifest describes: {reason:?}")]
    StoreManifestMismatch {
        source_name: String,
        reason: crate::manifest::StoreMismatch,
    },
    #[error("{path}: the write-ahead log still holds pages after a checkpoint")]
    StoreNotCheckpointed { path: PathBuf },
    #[error("{organization}: export drain failed: {source}")]
    Export {
        organization: String,
        #[source]
        source: sondera_trajectory_store::TrajectoryStoreError,
    },
    #[error("{target}: an export target names a file beside the store; use [A-Za-z0-9._-] only")]
    InvalidExportTarget { target: String },
    #[error("{path}: the cursor file belongs to another organization, target or format")]
    ForeignCursorFile { path: PathBuf },
    #[error("background task failed: {0}")]
    TaskJoin(#[from] tokio::task::JoinError),
}

impl CorpusError {
    pub(crate) fn io(path: impl AsRef<Path>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.as_ref().to_path_buf(),
            source,
        }
    }

    pub(crate) fn json(context: impl Into<String>, source: serde_json::Error) -> Self {
        Self::Json {
            context: context.into(),
            source,
        }
    }

    pub(crate) fn store(context: impl Into<String>, source: sondera_db_turso::StoreError) -> Self {
        Self::Store {
            context: context.into(),
            source,
        }
    }
}
