//! Where a dataset's labels came from: the release the raw manifest pins
//! for a source, and the file each label was read from.

use crate::error::{CorpusError, Result};
use serde_json::Value;
use sondera_trajectory_normalize::RawTrajectory;
use sondera_trajectory_transcript::Digest;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The manifest a raw download keeps beside its source directories.
pub const RAW_MANIFEST: &str = "MANIFEST.json";

/// Lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    Digest::sha256(bytes).to_hex()
}

/// What `<raw>/MANIFEST.json` says about the download: its own digest and
/// the revision (tag or commit) each dataset was fetched at.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawManifest {
    /// SHA-256 of the manifest file; `None` when the directory has none.
    pub sha256: Option<String>,
    revisions: BTreeMap<String, String>,
}

impl RawManifest {
    /// Read `<raw>/MANIFEST.json`. A directory without one has no pinned
    /// revisions.
    ///
    /// # Errors
    /// When the manifest exists and cannot be read or is not JSON.
    pub async fn load(raw: &Path) -> Result<Self> {
        let path = raw.join(RAW_MANIFEST);
        let bytes = match tokio::fs::read(&path).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(CorpusError::io(&path, e)),
        };
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|e| CorpusError::json(path.display().to_string(), e))?;
        let revisions = value["datasets"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(source, entry)| {
                let revision = entry["revision"].as_str()?.trim();
                (!revision.is_empty()).then(|| (source.clone(), revision.to_owned()))
            })
            .collect();
        Ok(Self {
            sha256: Some(sha256_hex(&bytes)),
            revisions,
        })
    }

    /// The revision `source` was fetched at, when the manifest pins one.
    #[must_use]
    pub fn revision(&self, source: &str) -> Option<&str> {
        self.revisions.get(source).map(String::as_str)
    }
}

/// States, on every label of one source, the file it was read from and the
/// dataset release it belongs to: the manifest's revision, else the SHA-256
/// of that file.
#[derive(Debug)]
pub(crate) struct LabelProvenance {
    dir: PathBuf,
    revision: Option<String>,
    file_digests: BTreeMap<String, String>,
}

impl LabelProvenance {
    pub(crate) fn new(raw: &Path, source: &str, manifest: &RawManifest) -> Self {
        Self {
            dir: raw.join(source),
            revision: manifest.revision(source).map(str::to_owned),
            file_digests: BTreeMap::new(),
        }
    }

    /// The digest of `file`'s bytes, when no revision is pinned and the
    /// file's digest will stand for the release.
    pub(crate) fn digest_if_needed(&self, bytes: &[u8]) -> Option<String> {
        self.revision.is_none().then(|| sha256_hex(bytes))
    }

    /// Stamp the labels of `trajectories`, split from `file`. `file_digest`
    /// is [`digest_if_needed`](Self::digest_if_needed) of that file.
    ///
    /// # Errors
    /// When a label names a side file that cannot be read.
    pub(crate) async fn stamp(
        &mut self,
        file: &str,
        file_digest: Option<&str>,
        trajectories: &mut [RawTrajectory],
    ) -> Result<()> {
        if let Some(digest) = file_digest {
            self.file_digests
                .entry(file.to_owned())
                .or_insert_with(|| digest.to_owned());
        }
        for label in trajectories.iter_mut().flat_map(|t| &mut t.labels) {
            if label.source_file.is_empty() {
                file.clone_into(&mut label.source_file);
            }
            if !label.release.is_empty() {
                continue;
            }
            label.release = match &self.revision {
                Some(revision) => revision.clone(),
                None => self.digest_of(&label.source_file).await?,
            };
        }
        Ok(())
    }

    async fn digest_of(&mut self, file: &str) -> Result<String> {
        if let Some(digest) = self.file_digests.get(file) {
            return Ok(digest.clone());
        }
        let path = self.dir.join(file);
        let bytes = tokio::fs::read(&path)
            .await
            .map_err(|e| CorpusError::io(&path, e))?;
        let digest = sha256_hex(&bytes);
        self.file_digests.insert(file.to_owned(), digest.clone());
        Ok(digest)
    }
}
