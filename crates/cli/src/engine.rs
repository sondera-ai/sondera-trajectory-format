//! What every `stf-cli` command shares: the store it reads and the
//! engine it runs a policy with.
//!
//! Each engine is one [`Engine`] variant and one adapter constructor here.

use anyhow::{Context as _, Result};
use clap::{Args, ValueEnum};
use sondera_db_turso::{TursoStore, organization_of_file_name};
use sondera_trajectory_corpus::MergedSeal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use stf_engine_adapters::{StfCedarAdapter, StfRegoAdapter};
use stf_engine_asp::AspAdapter;

/// The trajectory store a command reads.
#[derive(Debug, Clone, Args)]
pub struct StoreArgs {
    /// Trajectory store: a `.db` file, or a directory holding one.
    #[arg(long)]
    pub store: PathBuf,
    /// Organization the store was written for. Default: the organization
    /// `SEAL.json` beside the store records, else the one its file name
    /// encodes. Needed when the directory holds several stores and no seal.
    #[arg(long)]
    pub organization: Option<String>,
}

impl StoreArgs {
    /// The store these arguments name, and its organization.
    ///
    /// # Errors
    /// As [`locate_store`].
    pub async fn locate(&self) -> Result<LocatedStore> {
        locate_store(&self.store, self.organization.as_deref()).await
    }
}

/// A store found on disk: its file, directory and organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedStore {
    /// The store's `.db` file, as named (a link is not followed).
    pub file: PathBuf,
    /// Directory holding the store's `.db` file.
    pub dir: PathBuf,
    /// Organization the store was written for.
    pub organization: String,
}

/// Why the store a command names cannot be used.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreLocateError {
    /// The path is neither a store file nor a directory holding one.
    NoStore { path: PathBuf },
    /// The directory holds stores of several organizations; `--organization`
    /// or a `.db` path picks one.
    SeveralStores {
        dir: PathBuf,
        organizations: Vec<String>,
    },
    /// The file's name is not one a store is given.
    NotAStoreFile { path: PathBuf },
    /// `--organization` names another organization than the store's.
    OrganizationMismatch { given: String, store: String },
}

impl std::fmt::Display for StoreLocateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoStore { path } => write!(f, "no trajectory store at {}", path.display()),
            Self::SeveralStores { dir, organizations } => write!(
                f,
                "{} holds stores of several organizations ({}); pass --organization or the store's .db file",
                dir.display(),
                organizations.join(", ")
            ),
            Self::NotAStoreFile { path } => {
                write!(f, "{} is not named as a trajectory store", path.display())
            }
            Self::OrganizationMismatch { given, store } => write!(
                f,
                "--organization {given} does not match the store, which is written for {store}"
            ),
        }
    }
}

impl std::error::Error for StoreLocateError {}

/// Find the store at `path` (a `.db` file, or a directory holding one) and
/// its organization: the organization the `SEAL.json` beside the store
/// records for that file, else the one its file name encodes. A sealed
/// store may carry any file name (the trajectory viewer still requires the
/// name its organization gives). A link is
/// named and sealed where it is, not where it points. `organization`, when
/// given, picks the store in a directory of several and must match the
/// store's.
///
/// # Errors
/// A [`StoreLocateError`], or an unreadable directory or seal.
pub async fn locate_store(path: &Path, organization: Option<&str>) -> Result<LocatedStore> {
    // The name and the seal are read beside the path given, not where a link
    // points: a store published as a link to a content-addressed file
    // keeps its name only on the link. The store opens through the link.
    let path = std::path::absolute(path).with_context(|| format!("resolve {}", path.display()))?;
    if !path.exists() {
        return Err(StoreLocateError::NoStore { path }.into());
    }
    let path = path.as_path();
    let (dir, file_name, seal) = if path.is_dir() {
        let seal = load_seal(path).await?;
        // The file a seal in the directory describes, when it is there.
        let sealed = seal.as_ref().filter(|seal| {
            Path::new(&seal.file).file_name() == Some(std::ffi::OsStr::new(&seal.file))
                && path.join(&seal.file).is_file()
                && organization.is_none_or(|given| given == seal.organization)
        });
        let file_name = match (sealed, organization) {
            (Some(seal), _) => seal.file.clone(),
            (None, Some(given)) => {
                let file = TursoStore::file_path(path, given)?;
                if !file.is_file() {
                    return Err(StoreLocateError::NoStore { path: file }.into());
                }
                file_name_of(&file)?
            }
            (None, None) => {
                let mut names = Vec::new();
                for entry in
                    std::fs::read_dir(path).with_context(|| format!("read {}", path.display()))?
                {
                    let entry = entry?;
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if entry.path().is_file()
                        && organization_of_file_name(&name).is_some_and(|org| !org.is_empty())
                    {
                        names.push(name);
                    }
                }
                names.sort();
                match names.as_slice() {
                    [] => {
                        return Err(StoreLocateError::NoStore {
                            path: path.to_path_buf(),
                        }
                        .into());
                    }
                    [one] => one.clone(),
                    several => {
                        return Err(StoreLocateError::SeveralStores {
                            dir: path.to_path_buf(),
                            organizations: several
                                .iter()
                                .filter_map(|name| organization_of_file_name(name))
                                .collect(),
                        }
                        .into());
                    }
                }
            }
        };
        (path.to_path_buf(), file_name, seal)
    } else if path.is_file() {
        let dir = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .to_path_buf();
        let seal = load_seal(&dir).await?;
        (dir, file_name_of(path)?, seal)
    } else {
        return Err(StoreLocateError::NoStore {
            path: path.to_path_buf(),
        }
        .into());
    };
    let store = match seal {
        Some(seal) if seal.file == file_name => seal.organization,
        _ => organization_of_file_name(&file_name).ok_or_else(|| {
            StoreLocateError::NotAStoreFile {
                path: dir.join(&file_name),
            }
        })?,
    };
    if let Some(given) = organization
        && given != store
    {
        return Err(StoreLocateError::OrganizationMismatch {
            given: given.to_owned(),
            store,
        }
        .into());
    }
    Ok(LocatedStore {
        file: dir.join(file_name),
        dir,
        organization: store,
    })
}

async fn load_seal(dir: &Path) -> Result<Option<MergedSeal>> {
    MergedSeal::load(dir)
        .await
        .with_context(|| format!("read the seal in {}", dir.display()))
}

fn file_name_of(path: &Path) -> Result<String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
        .ok_or_else(|| {
            StoreLocateError::NotAStoreFile {
                path: path.to_path_buf(),
            }
            .into()
        })
}

/// The policy engines a command can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Engine {
    /// Cedar policies over STF event context.
    Cedar,
    /// Rego policies in `package sondera`.
    Rego,
    /// ASP policy modules (answer-set programs) over each event's record
    /// facts.
    Asp,
}

impl Engine {
    /// Whether the engine stops a solve at a deadline, which
    /// `--solve-deadline` sets.
    #[must_use]
    pub const fn has_solve_budget(self) -> bool {
        matches!(self, Self::Asp)
    }

    /// The engine's name on the command line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cedar => "cedar",
            Self::Rego => "rego",
            Self::Asp => "asp",
        }
    }
}

/// The Cedar engine's adapter.
#[must_use]
pub fn cedar_adapter() -> Arc<StfCedarAdapter> {
    Arc::new(StfCedarAdapter::default())
}

/// The Rego engine's adapter.
#[must_use]
pub fn rego_adapter() -> Arc<StfRegoAdapter> {
    Arc::new(StfRegoAdapter::default())
}

/// The ASP engine's adapter: record facts only, with no fact enricher, no
/// module outputs and no packs beyond the library modules. Each solve
/// stops at `solve_deadline`, or at the adapter's default when none is
/// given.
#[must_use]
pub fn asp_adapter(solve_deadline: Option<Duration>) -> Arc<AspAdapter> {
    let adapter = AspAdapter::new();
    Arc::new(match solve_deadline {
        Some(deadline) => adapter.with_solve_deadline(deadline),
        None => adapter,
    })
}

/// Why a `--solve-deadline` value cannot be read.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SolveDeadlineError {
    /// Not a whole number followed by `s` or `ms`.
    Malformed { given: String },
    /// A deadline of zero, which no solve can meet.
    Zero,
}

impl std::fmt::Display for SolveDeadlineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed { given } => write!(
                f,
                "`{given}` is not a duration; give a whole number of seconds or milliseconds, as 30s or 500ms"
            ),
            Self::Zero => write!(f, "a solve deadline must be above zero"),
        }
    }
}

impl std::error::Error for SolveDeadlineError {}

/// Read a `--solve-deadline` value: a whole number followed by `s` or
/// `ms`, above zero.
///
/// # Errors
/// A [`SolveDeadlineError`].
pub fn parse_solve_deadline(text: &str) -> Result<Duration, SolveDeadlineError> {
    let malformed = || SolveDeadlineError::Malformed {
        given: text.to_owned(),
    };
    let (digits, from): (&str, fn(u64) -> Duration) = if let Some(n) = text.strip_suffix("ms") {
        (n, Duration::from_millis)
    } else if let Some(n) = text.strip_suffix('s') {
        (n, Duration::from_secs)
    } else {
        return Err(malformed());
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(malformed());
    }
    let value: u64 = digits.parse().map_err(|_| malformed())?;
    if value == 0 {
        return Err(SolveDeadlineError::Zero);
    }
    Ok(from(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sondera_trajectory_corpus::MERGED_SEAL;
    use sondera_trajectory_transcript::Timestamp;

    #[test]
    fn a_solve_deadline_is_whole_seconds_or_milliseconds_above_zero() {
        assert_eq!(parse_solve_deadline("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(
            parse_solve_deadline("250ms"),
            Ok(Duration::from_millis(250))
        );
        assert_eq!(parse_solve_deadline("0s"), Err(SolveDeadlineError::Zero));
        assert_eq!(parse_solve_deadline("0ms"), Err(SolveDeadlineError::Zero));
        for given in ["10", "1.5s", "s", "ms", "-1s", "+1s", "10m", "10 s", ""] {
            assert_eq!(
                parse_solve_deadline(given),
                Err(SolveDeadlineError::Malformed {
                    given: given.to_owned()
                }),
                "{given}"
            );
        }
    }

    #[test]
    fn only_asp_has_a_solve_budget() {
        for engine in Engine::value_variants() {
            assert_eq!(
                engine.has_solve_budget(),
                *engine == Engine::Asp,
                "{engine:?}"
            );
        }
    }

    /// An empty file named as `organization`'s store in `dir`.
    fn touch(dir: &Path, organization: &str) -> PathBuf {
        let path = TursoStore::file_path(dir, organization).expect("store path");
        std::fs::write(&path, b"").expect("write store file");
        path
    }

    fn seal(dir: &Path, file: &Path, organization: &str) {
        let seal = MergedSeal {
            file: file
                .file_name()
                .and_then(|n| n.to_str())
                .expect("file name")
                .to_owned(),
            sha256: String::new(),
            logical_sha256: None,
            organization: organization.to_owned(),
            trajectories: 0,
            raw_events: 0,
            normalized_events: 0,
            derived_results: 0,
            store_schema_version: 0,
            clock: Timestamp::UNIX_EPOCH,
            selections: Vec::new(),
            loader_commit: None,
        };
        std::fs::write(
            dir.join(MERGED_SEAL),
            serde_json::to_vec(&seal).expect("serialize seal"),
        )
        .expect("write seal");
    }

    async fn refusal(path: &Path, organization: Option<&str>) -> StoreLocateError {
        locate_store(path, organization)
            .await
            .expect_err("refused")
            .downcast::<StoreLocateError>()
            .expect("a StoreLocateError")
    }

    #[tokio::test]
    async fn a_single_store_is_found_from_its_directory_or_its_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = touch(dir.path(), "acme");
        let expected = LocatedStore {
            file: file.clone(),
            dir: dir.path().to_path_buf(),
            organization: "acme".to_owned(),
        };
        assert_eq!(locate_store(dir.path(), None).await.expect("dir"), expected);
        assert_eq!(locate_store(&file, None).await.expect("file"), expected);
        assert_eq!(
            locate_store(dir.path(), Some("acme")).await.expect("given"),
            expected
        );
    }

    #[tokio::test]
    async fn the_seal_beside_a_store_gives_its_organization_over_the_name() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = touch(dir.path(), "Dataset/Agents");
        seal(dir.path(), &file, "Dataset/Agents");
        assert_eq!(
            locate_store(dir.path(), None)
                .await
                .expect("sealed")
                .organization,
            "Dataset/Agents"
        );
        seal(dir.path(), &file, "someone-else");
        assert_eq!(
            locate_store(dir.path(), None)
                .await
                .expect("sealed for another")
                .organization,
            "someone-else"
        );
        // A seal that names another file says nothing about this one.
        seal(dir.path(), &dir.path().join("other.db"), "someone-else");
        assert_eq!(
            locate_store(dir.path(), None)
                .await
                .expect("unsealed")
                .organization,
            "Dataset/Agents"
        );
    }

    #[tokio::test]
    async fn a_renamed_sealed_store_is_found_from_its_directory_or_its_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("preview.db");
        std::fs::write(&file, b"").expect("write store file");
        seal(dir.path(), &file, "acme");
        let expected = LocatedStore {
            file: file.clone(),
            dir: dir.path().to_path_buf(),
            organization: "acme".to_owned(),
        };
        assert_eq!(locate_store(&file, None).await.expect("file"), expected);
        assert_eq!(locate_store(dir.path(), None).await.expect("dir"), expected);
        assert_eq!(
            locate_store(dir.path(), Some("acme")).await.expect("given"),
            expected
        );
        // The seal picks its file among several stores.
        touch(dir.path(), "beta");
        assert_eq!(locate_store(dir.path(), None).await.expect("dir"), expected);
    }

    #[tokio::test]
    async fn a_seal_naming_a_path_outside_its_directory_is_not_followed() {
        let root = tempfile::tempdir().expect("temp dir");
        let dir = root.path().join("store");
        std::fs::create_dir(&dir).expect("store dir");
        let outside = touch(root.path(), "other");
        touch(&dir, "acme");
        seal(&dir, Path::new("../other.db"), "other");
        // seal() records only the file name; write the escaping path by hand.
        let text = std::fs::read_to_string(dir.join(MERGED_SEAL)).expect("seal");
        std::fs::write(
            dir.join(MERGED_SEAL),
            text.replace("\"other.db\"", "\"../other.db\""),
        )
        .expect("rewrite seal");
        assert!(outside.is_file());
        assert_eq!(
            locate_store(&dir, None).await.expect("dir").organization,
            "acme"
        );
    }

    #[tokio::test]
    async fn a_directory_of_several_stores_needs_the_organization() {
        let dir = tempfile::tempdir().expect("temp dir");
        touch(dir.path(), "alpha");
        touch(dir.path(), "beta");
        assert_eq!(
            refusal(dir.path(), None).await,
            StoreLocateError::SeveralStores {
                dir: dir.path().to_path_buf(),
                organizations: vec!["alpha".to_owned(), "beta".to_owned()],
            }
        );
        assert_eq!(
            locate_store(dir.path(), Some("beta"))
                .await
                .expect("picked")
                .organization,
            "beta"
        );
    }

    #[tokio::test]
    async fn a_given_organization_must_match_the_store() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = touch(dir.path(), "alpha");
        assert!(matches!(
            refusal(&file, Some("beta")).await,
            StoreLocateError::OrganizationMismatch { .. }
        ));
        assert!(matches!(
            refusal(dir.path(), Some("beta")).await,
            StoreLocateError::NoStore { .. }
        ));
    }

    #[tokio::test]
    async fn a_path_without_a_store_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        assert!(matches!(
            refusal(dir.path(), None).await,
            StoreLocateError::NoStore { .. }
        ));
        let notes = dir.path().join("notes.txt");
        std::fs::write(&notes, b"").expect("write notes");
        assert!(matches!(
            refusal(&notes, None).await,
            StoreLocateError::NotAStoreFile { .. }
        ));
        assert!(matches!(
            refusal(&dir.path().join("absent"), None).await,
            StoreLocateError::NoStore { .. }
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_store_linked_to_a_content_addressed_file_keeps_its_name_and_seal() {
        // A model-hub cache: the snapshot holds the store's name as a link to
        // a file named for its hash, elsewhere.
        let root = tempfile::tempdir().expect("temp dir");
        let blobs = root.path().join("blobs");
        let snapshot = root.path().join("snapshots").join("rev");
        std::fs::create_dir_all(&blobs).expect("blobs dir");
        std::fs::create_dir_all(&snapshot).expect("snapshot dir");
        let blob = blobs.join("4f1c9e2a7b");
        std::fs::write(&blob, b"").expect("write blob");
        let link = TursoStore::file_path(&snapshot, "Dataset/Agents").expect("store path");
        std::os::unix::fs::symlink(&blob, &link).expect("link the store");
        seal(&snapshot, &link, "Dataset/Agents");
        let expected = LocatedStore {
            file: link.clone(),
            dir: snapshot.clone(),
            organization: "Dataset/Agents".to_owned(),
        };
        assert_eq!(locate_store(&link, None).await.expect("link"), expected);
        assert_eq!(
            locate_store(&snapshot, None).await.expect("snapshot"),
            expected
        );
    }
}
