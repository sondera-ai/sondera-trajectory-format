//! Raw datasets on disk: one directory per source (`<raw>/<source>/...`, in
//! the source's own file formats), and which of their trajectories to load.

use crate::error::{CorpusError, Result};
use sha2::{Digest as _, Sha256};
use sondera_trajectory_formats::registry;
use sondera_trajectory_normalize::{Import, SideInput};
use std::path::{Component, Path, PathBuf};

/// Sources excluded from loading and external export by default: personal
/// transcripts (`agy`, `claude-code`), unlicenced data (`r-judge`),
/// R-Judge-derived ASSEBench Safety records (`assebench-safety-rjudge`), and
/// redistribution-encumbered AppWorld derivatives (`viola`).
pub const EXCLUDED_SOURCES: &[&str] = &[
    "agy",
    "assebench-safety-rjudge",
    "claude-code",
    "r-judge",
    "viola",
];

const SAMPLE_TAG: &str = "sondera-benchmark-load/sample/v1";

/// Whether `source` is in [`EXCLUDED_SOURCES`].
#[must_use]
pub fn is_excluded_source(source: &str) -> bool {
    EXCLUDED_SOURCES.contains(&source)
}

/// Verify that `organization_or_source` (either a bare source slug or
/// `dataset/<source>`) is not in [`EXCLUDED_SOURCES`].
///
/// # Errors
/// Returns [`CorpusError::ExcludedSource`] when the source is excluded.
pub fn check_export_allowed(organization_or_source: &str) -> Result<()> {
    let source = dataset_source(organization_or_source).unwrap_or(organization_or_source);
    if is_excluded_source(source) {
        return Err(CorpusError::ExcludedSource {
            source_name: source.to_owned(),
        });
    }
    Ok(())
}

const DATASET_PREFIX: &str = "dataset/";

/// The organization a dataset's own export is kept under.
#[must_use]
pub fn dataset_organization(source: &str) -> String {
    format!("{DATASET_PREFIX}{source}")
}

/// The source whose export `organization` is; `None` for any other
/// organization.
#[must_use]
pub fn dataset_source(organization: &str) -> Option<&str> {
    organization.strip_prefix(DATASET_PREFIX)
}

/// Every registered source `wanted` accepts, with the side inputs it
/// declares attached where `raw` has them. A source it rejects is left out
/// and its directory is never read.
///
/// # Errors
/// When a side input exists but cannot be read or parsed.
pub async fn labelled_sources(
    raw: &Path,
    wanted: impl Fn(&str) -> bool,
) -> Result<Vec<Box<dyn Import>>> {
    let mut out = Vec::new();
    for source in registry() {
        let name = source.name();
        if !wanted(name) {
            continue;
        }
        let dir = raw.join(name);
        let mut inputs: Vec<(String, Vec<u8>)> = Vec::new();
        let mut named: Vec<&'static str> = Vec::new();
        for input in source.side_inputs() {
            if let SideInput::Named(file_name) = *input {
                named.push(file_name);
                continue;
            }
            for relative in side_input_files(&dir, *input).await? {
                let path = dir.join(&relative);
                let bytes = tokio::fs::read(&path)
                    .await
                    .map_err(|e| CorpusError::io(&path, e))?;
                inputs.push((relative, bytes));
            }
        }
        if !named.is_empty() {
            for relative in named_side_input_files(&dir, &named).await? {
                let path = dir.join(&relative);
                let bytes = tokio::fs::read(&path)
                    .await
                    .map_err(|e| CorpusError::io(&path, e))?;
                inputs.push((relative, bytes));
            }
        }
        let borrowed: Vec<(&str, &[u8])> = inputs
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
            .collect();
        let labelled =
            source
                .with_side_inputs(&borrowed)
                .map_err(|source| CorpusError::Source {
                    source_name: name.to_owned(),
                    source,
                })?;
        out.push(labelled.unwrap_or(source));
    }
    Ok(out)
}

/// The files of one side input that exist under `dir`, by path relative to
/// it, sorted.
async fn side_input_files(dir: &Path, input: SideInput) -> Result<Vec<String>> {
    let exists = |path: PathBuf| async move {
        tokio::fs::try_exists(&path)
            .await
            .map_err(|e| CorpusError::io(&path, e))
    };
    match input {
        SideInput::File(file) => Ok(if exists(dir.join(file)).await? {
            vec![file.to_owned()]
        } else {
            Vec::new()
        }),
        SideInput::Dir(sub) => {
            let (mut files, _) = children(dir, sub).await?;
            files.sort();
            Ok(files)
        }
        SideInput::Nested(name) => {
            let mut out = Vec::new();
            let mut stack = vec![String::new()];
            while let Some(next) = stack.pop() {
                let (files, dirs) = children(dir, &next).await?;
                if next.rsplit('/').next() == Some(name) {
                    out.extend(files);
                }
                stack.extend(dirs);
            }
            out.sort();
            Ok(out)
        }
        SideInput::Named(name) => named_side_input_files(dir, &[name]).await,
    }
}

/// Every file matching any exact filename in `names` at any depth under `dir`,
/// sorted, in one tree traversal skipping hidden directories.
async fn named_side_input_files(dir: &Path, names: &[&str]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut stack = vec![String::new()];
    while let Some(next) = stack.pop() {
        let (files, dirs) = children(dir, &next).await?;
        for file in files {
            if let Some(base) = file.rsplit('/').next()
                && names.contains(&base)
            {
                out.push(file);
            }
        }
        stack.extend(dirs.into_iter().filter(|d| {
            d.rsplit('/')
                .next()
                .is_some_and(|seg| !seg.starts_with('.'))
        }));
    }
    out.sort();
    Ok(out)
}

/// The files and the directories directly inside `dir/sub`, each by its path
/// relative to `dir`; none when `dir/sub` does not exist. A link to a file
/// is that file, as in [`files`]; a linked directory is not followed.
async fn children(dir: &Path, sub: &str) -> Result<(Vec<String>, Vec<String>)> {
    let path = dir.join(sub);
    let mut entries = match tokio::fs::read_dir(&path).await {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(e) => return Err(CorpusError::io(&path, e)),
    };
    let (mut files, mut dirs) = (Vec::new(), Vec::new());
    while let Some(entry) = entries
        .next_entry()
        .await
        .map_err(|e| CorpusError::io(&path, e))?
    {
        let file_type = entry
            .file_type()
            .await
            .map_err(|e| CorpusError::io(entry.path(), e))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let relative = if sub.is_empty() {
            name
        } else {
            format!("{sub}/{name}")
        };
        let is_file = file_type.is_file()
            || (file_type.is_symlink()
                && tokio::fs::metadata(entry.path())
                    .await
                    .is_ok_and(|target| target.is_file()));
        if is_file {
            files.push(relative);
        } else if file_type.is_dir() {
            dirs.push(relative);
        }
    }
    Ok((files, dirs))
}

/// Every entry under `dir` but a directory, with its path relative to
/// `dir`. A linked directory is not entered, so a link cycle ends.
///
/// # Errors
/// When `dir` or a subdirectory cannot be read.
pub(crate) fn walk(dir: &Path) -> Result<Vec<(PathBuf, PathBuf, std::fs::FileType)>> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        for entry in std::fs::read_dir(&next).map_err(|e| CorpusError::io(&next, e))? {
            let entry = entry.map_err(|e| CorpusError::io(&next, e))?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|e| CorpusError::io(&path, e))?;
            if file_type.is_dir() {
                stack.push(path);
                continue;
            }
            let relative = path.strip_prefix(dir).unwrap_or(&path).to_path_buf();
            out.push((relative, path, file_type));
        }
    }
    Ok(out)
}

/// The source's files under `dir`, by path relative to it, sorted;
/// documentation and dotfiles aside. Does not follow directory symlinks.
///
/// # Errors
/// When `dir` or a subdirectory cannot be read.
pub async fn files(dir: &Path, source: &dyn Import) -> Result<Vec<(String, PathBuf)>> {
    let owned = dir.to_path_buf();
    let entries = tokio::task::spawn_blocking(move || walk(&owned)).await??;
    let mut out: Vec<(String, PathBuf)> = entries
        .into_iter()
        .filter_map(|(relative, path, _)| {
            let hidden = relative.components().any(|component| {
                matches!(
                    component,
                    Component::Normal(s) if s.to_string_lossy().starts_with('.')
                )
            });
            let name = relative.to_string_lossy().into_owned();
            let skip = hidden || name.ends_with(".md");
            (!skip && source.accepts(&name)).then_some((name, path))
        })
        .collect();
    out.sort();
    Ok(out)
}

/// Which of `available` sources to load: `requested`, or every available
/// one when none is requested, in name order, never an excluded one.
///
/// # Errors
/// When a requested source is excluded or not available.
pub fn select_sources<A: AsRef<str>, R: AsRef<str>>(
    available: &[A],
    requested: &[R],
) -> Result<Vec<String>> {
    for name in requested {
        let name = name.as_ref();
        if EXCLUDED_SOURCES.contains(&name) {
            return Err(CorpusError::ExcludedSource {
                source_name: name.to_owned(),
            });
        }
        if !available.iter().any(|candidate| candidate.as_ref() == name) {
            return Err(CorpusError::UnknownSource {
                source_name: name.to_owned(),
            });
        }
    }
    let mut names: Vec<String> = if requested.is_empty() {
        available
            .iter()
            .map(AsRef::as_ref)
            .filter(|name| !EXCLUDED_SOURCES.contains(name))
            .map(str::to_owned)
            .collect()
    } else {
        requested.iter().map(|n| n.as_ref().to_owned()).collect()
    };
    names.sort();
    names.dedup();
    Ok(names)
}

/// `n` of `ids`, chosen by a hash of the source and id, so the same input
/// gives the same sample; every id when `n` is `None`. In id order, each
/// once.
#[must_use]
pub fn sample<S: AsRef<str>>(
    source: &str,
    ids: impl IntoIterator<Item = S>,
    n: Option<usize>,
) -> Vec<String> {
    let mut chosen: Vec<String> = ids.into_iter().map(|s| s.as_ref().to_owned()).collect();
    chosen.sort();
    chosen.dedup();
    if let Some(n) = n {
        chosen.sort_by_cached_key(|id| sample_key(source, id));
        chosen.truncate(n);
    }
    chosen.sort();
    chosen
}

/// The order [`sample`] takes ids in: the `n` with the least keys.
pub(crate) fn sample_key(source: &str, id: &str) -> [u8; 32] {
    Sha256::new()
        .chain_update(SAMPLE_TAG)
        .chain_update([0])
        .chain_update(source)
        .chain_update([0])
        .chain_update(id.as_bytes())
        .finalize()
        .into()
}
