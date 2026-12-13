//! Which trajectories a run has loaded, so a later run resumes after them.

use crate::atomic::write_atomic;
use crate::error::{CorpusError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Trajectories committed between saves. One committed but not yet saved
/// is appended again on resume, which the store keeps as it is.
pub const SAVE_EVERY_TRAJECTORIES: usize = 64;

/// Trajectories committed to the store, by source and input file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub completed: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
}

impl Checkpoint {
    /// The checkpoint at `path`, or an empty one when there is none yet.
    ///
    /// # Errors
    /// When the file exists but cannot be read or parsed.
    pub async fn load(path: &Path) -> Result<Self> {
        match tokio::fs::read(path).await {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
                CorpusError::json(format!("{} is not a checkpoint", path.display()), e)
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(CorpusError::io(path, error)),
        }
    }

    #[must_use]
    pub fn is_complete(&self, source: &str, file: &str, trajectory_id: &str) -> bool {
        self.completed
            .get(source)
            .and_then(|files| files.get(file))
            .is_some_and(|done| done.contains(trajectory_id))
    }

    pub fn mark_complete(&mut self, source: &str, file: &str, trajectory_id: String) {
        self.completed
            .entry(source.to_owned())
            .or_default()
            .entry(file.to_owned())
            .or_default()
            .insert(trajectory_id);
    }

    /// Replace the file at `path` with this checkpoint, whole or not at all,
    /// syncing the staged file to disk before renaming.
    ///
    /// # Errors
    /// When the file cannot be serialized or written.
    pub async fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec(self)
            .map_err(|e| CorpusError::json(path.display().to_string(), e))?;
        write_atomic(path, &bytes)
            .await
            .map_err(|e| CorpusError::io(path, e))
    }
}
