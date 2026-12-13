//! Replacing a file whole or not at all.

use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt as _;

/// Write `bytes` to `path` by staging `<path>.partial`, syncing it to disk
/// and renaming it into place, so a reader never sees a partial file.
///
/// # Errors
/// When the staged file cannot be written, synced or renamed.
pub(crate) async fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut staged = path.to_path_buf().into_os_string();
    staged.push(".partial");
    let staged = PathBuf::from(staged);
    let mut file = tokio::fs::File::create(&staged).await?;
    file.write_all(bytes).await?;
    file.sync_data().await?;
    drop(file);
    tokio::fs::rename(&staged, path).await
}
