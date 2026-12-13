//! The stores this server opened: each verified against its seal or
//! manifest, then indexed once so the trajectory list filters in memory and
//! a trajectory's lanes are read, not recomputed.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use sondera_db_turso::{RowCounts, TrajectoryHead, TursoStore, organization_of_file_name};
use sondera_trajectory_corpus::dataset::dataset_source;
use sondera_trajectory_corpus::{MergedSeal, STORE_MANIFEST, StoreManifest, store_file_sha256};
use sondera_trajectory_transcript::TrajectoryId;
use sondera_trajectory_view::filter::TrajectoryFacts;
use sondera_trajectory_view::lanes::{self, EngineKey, EventPosition, Label, Lanes, Outcome};

/// How a store was verified when it was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    /// Its SHA-256 equals the one its seal or manifest records.
    Verified,
    /// No seal or manifest names it.
    Unsealed,
}

/// The most restrictive outcome one engine reached on a trajectory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineSummary {
    pub engine: EngineKey,
    pub decision: Outcome,
    pub adjudications: u64,
    pub mode: String,
    pub run_profile: String,
}

/// One trajectory as the list shows and filters it, with its lanes.
#[derive(Debug, Clone)]
pub struct Row {
    pub head: TrajectoryHead,
    pub lanes: Lanes,
    pub engines: Vec<EngineSummary>,
    /// What the list filters on; also the row's source and split.
    pub facts: TrajectoryFacts,
    pub derived_count: u64,
    pub task: Option<String>,
}

impl Row {
    /// The trajectory-level label of each label set that has one.
    pub fn labels(&self) -> impl Iterator<Item = &Label> {
        trajectory_labels(&self.lanes)
    }
}

fn trajectory_labels(lanes: &Lanes) -> impl Iterator<Item = &Label> {
    lanes
        .labels
        .iter()
        .filter_map(|lane| lane.trajectory_label.as_ref())
}

#[derive(Debug)]
pub struct OpenedStore {
    pub id: String,
    pub display_name: String,
    pub path: PathBuf,
    pub organization: String,
    pub verification: Verification,
    /// The digest the seal or manifest records, which verification found
    /// the file to have.
    pub sealed_sha256: Option<String>,
    pub computed_sha256: String,
    pub loader_commit: Option<String>,
    pub row_counts: RowCounts,
    pub score_report: bool,
    pub store: TursoStore,
    /// Newest first, as the store lists them.
    pub rows: Vec<Row>,
    by_trajectory: HashMap<TrajectoryId, usize>,
}

impl OpenedStore {
    #[must_use]
    pub fn row(&self, trajectory: TrajectoryId) -> Option<&Row> {
        self.by_trajectory.get(&trajectory).map(|&i| &self.rows[i])
    }

    pub fn roots(&self) -> impl Iterator<Item = &Row> {
        self.rows.iter().filter(|row| row.facts.root)
    }

    /// Roots with at least one adjudication.
    #[must_use]
    pub fn adjudicated_roots(&self) -> u64 {
        count(self.roots().filter(|row| !row.engines.is_empty()))
    }

    #[must_use]
    pub fn label_keys(&self) -> Vec<String> {
        let keys: BTreeSet<&String> = self
            .rows
            .iter()
            .flat_map(|row| row.facts.labels.keys())
            .collect();
        keys.into_iter().cloned().collect()
    }

    #[must_use]
    pub fn engines(&self) -> Vec<EngineKey> {
        let engines: BTreeSet<&EngineKey> = self
            .rows
            .iter()
            .flat_map(|row| row.engines.iter().map(|summary| &summary.engine))
            .collect();
        engines.into_iter().cloned().collect()
    }

    /// Roots per source.
    #[must_use]
    pub fn sources(&self) -> Vec<(String, u64)> {
        let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
        for row in self.roots() {
            *counts.entry(&row.facts.source).or_insert(0) += 1;
        }
        counts
            .into_iter()
            .map(|(source, roots)| (source.to_owned(), roots))
            .collect()
    }
}

fn count<T>(items: impl Iterator<Item = T>) -> u64 {
    u64::try_from(items.count()).unwrap_or(u64::MAX)
}

/// What verification established about a store file.
struct Verified {
    verification: Verification,
    sha256: String,
    organization: Option<String>,
    loader_commit: Option<String>,
    counts: Option<RowCounts>,
}

/// Open `path` (a store `.db` file, or a symbolic link to one) without
/// writing to it: verify it against the `SEAL.json` or `STORE_MANIFEST.json`
/// beside `path`, refusing it while its log holds pages, then index its
/// trajectories. A link is not followed to find the seal or the file name, so
/// a Hugging Face cache snapshot (each file a link to a hash-named blob)
/// opens as its snapshot directory lays it out; a seal beside the link's
/// target is not read. A link whose target's own log holds pages is refused
/// too, since the store reads the log beside the link. The store layer opens
/// the file read-write, so the file and its directory must be writable.
///
/// # Errors
/// A missing file, a non-empty log, a digest or row count that differs from
/// the seal, a schema this build cannot read, or a read failure.
pub async fn open(path: &Path, id: String) -> Result<OpenedStore> {
    let path = std::path::absolute(path).with_context(|| format!("store {}", path.display()))?;
    let target =
        std::fs::canonicalize(&path).with_context(|| format!("store {}", path.display()))?;
    if target != path {
        let mut log = target.clone().into_os_string();
        log.push("-wal");
        let pending = match std::fs::metadata(&log) {
            Ok(meta) => meta.len() > 0,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("store log {}", Path::new(&log).display()));
            }
        };
        ensure!(
            !pending,
            "{} links to {}, whose log holds pages",
            path.display(),
            target.display()
        );
    }
    let dir = path
        .parent()
        .context("a store file sits in a directory")?
        .to_path_buf();
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("a store file name is UTF-8")?
        .to_owned();

    let verified = verify(&path, &dir, &file_name).await?;
    let organization = match verified.organization.clone() {
        Some(organization) => organization,
        None => organization_of_file_name(&file_name)
            .with_context(|| format!("{} is not a store file name", path.display()))?,
    };
    // The file the store opens for this organization must be the one verified.
    ensure!(
        TursoStore::file_path(&dir, &organization)? == path,
        "{} is named for another organization than {organization}",
        path.display()
    );
    let store = TursoStore::open_existing(&dir, &organization)
        .await
        .with_context(|| format!("open {}", path.display()))?;
    let row_counts = store.row_counts().await?;
    if let Some(expected) = verified.counts {
        ensure!(
            expected == row_counts,
            "{} holds {row_counts:?}, its seal records {expected:?}",
            path.display()
        );
    }

    let rows = index(&store, &organization).await?;
    let by_trajectory = rows
        .iter()
        .enumerate()
        .map(|(i, row)| (row.head.trajectory, i))
        .collect();
    let score_report = dir.join("score.json").is_file()
        || dir
            .parent()
            .is_some_and(|parent| parent.join("score.json").is_file());
    Ok(OpenedStore {
        id,
        display_name: display_name(&path),
        path,
        organization,
        verification: verified.verification,
        sealed_sha256: (verified.verification == Verification::Verified)
            .then(|| verified.sha256.clone()),
        computed_sha256: verified.sha256,
        loader_commit: verified.loader_commit,
        row_counts,
        score_report,
        store,
        rows,
        by_trajectory,
    })
}

/// Verify the file against the seal or manifest beside it, or hash it when
/// neither names it. Each path refuses a log that holds pages.
async fn verify(path: &Path, dir: &Path, file_name: &str) -> Result<Verified> {
    if let Some(seal) = MergedSeal::load(dir).await?
        && seal.file == file_name
    {
        seal.verify(dir).await?;
        return Ok(Verified {
            verification: Verification::Verified,
            counts: Some(RowCounts {
                trajectories: seal.trajectories,
                raw_events: seal.raw_events,
                normalized_events: seal.normalized_events,
                derived_results: seal.derived_results,
            }),
            sha256: seal.sha256,
            organization: Some(seal.organization),
            loader_commit: seal.loader_commit,
        });
    }
    if dir.join(STORE_MANIFEST).is_file() {
        let manifest = StoreManifest::load_in(dir).await?;
        if let Some((source, entry)) = manifest
            .sources
            .iter()
            .find(|(_, entry)| entry.file == file_name)
        {
            manifest.verify_in(dir, source).await?;
            return Ok(Verified {
                verification: Verification::Verified,
                sha256: entry.sha256.clone(),
                organization: None,
                loader_commit: None,
                counts: None,
            });
        }
    }
    Ok(Verified {
        verification: Verification::Unsealed,
        sha256: store_file_sha256(path).await?,
        organization: None,
        loader_commit: None,
        counts: None,
    })
}

/// `<run>/stores/<file>` reads as `<run>/<file>`; a sealed store as its
/// directory and file.
fn display_name(path: &Path) -> String {
    let mut parts: Vec<&str> = path
        .iter()
        .rev()
        .take(3)
        .filter_map(|part| part.to_str())
        .filter(|part| *part != "stores")
        .collect();
    parts.truncate(2);
    parts.reverse();
    parts.join("/")
}

/// A root trajectory's source: the store's `dataset/<source>` organization
/// when it has one, otherwise the `<source>:` prefix importers give a root's
/// own id.
fn source_of(organization: &str, legacy_id: Option<&str>) -> Option<String> {
    if let Some(source) = dataset_source(organization) {
        return (!source.is_empty()).then(|| source.to_owned());
    }
    let (source, _) = legacy_id?.split_once(':')?;
    (!source.is_empty()).then(|| source.to_owned())
}

/// Each engine name's most restrictive outcome over all its versions.
fn most_restrictive_by_name(engines: &[EngineSummary]) -> BTreeMap<String, String> {
    let mut by_name: BTreeMap<&str, Outcome> = BTreeMap::new();
    for summary in engines {
        let kept = by_name
            .entry(&summary.engine.name)
            .or_insert(summary.decision);
        *kept = (*kept).max(summary.decision);
    }
    by_name
        .into_iter()
        .map(|(name, outcome)| (name.to_owned(), outcome.as_str().to_owned()))
        .collect()
}

async fn index(store: &TursoStore, organization: &str) -> Result<Vec<Row>> {
    let heads = store.list_trajectories().await?;
    let legacy: HashMap<TrajectoryId, Option<String>> = heads
        .iter()
        .map(|head| (head.trajectory, head.legacy_trajectory_id.clone()))
        .collect();
    let mut rows = Vec::with_capacity(heads.len());
    for head in heads {
        let positions: Vec<EventPosition> = store
            .event_positions(head.trajectory)
            .await?
            .into_iter()
            .map(|position| EventPosition {
                event: position.event,
                seq: position.seq,
                action: position.kind.starts_with("action/"),
            })
            .collect();
        let derived = store.derived_results(head.trajectory).await?;
        let lanes = lanes::lanes(&positions, &derived);
        let engines: Vec<EngineSummary> = lanes
            .engines
            .iter()
            .filter_map(|lane| {
                let first = lane.marks.first()?;
                Some(EngineSummary {
                    engine: lane.engine.clone(),
                    decision: lane.marks.iter().map(|mark| mark.outcome).max()?,
                    adjudications: count(lane.marks.iter()),
                    mode: first.mode.clone(),
                    run_profile: first.run_profile.clone(),
                })
            })
            .collect();
        let root_legacy = legacy.get(&head.root).cloned().flatten();
        let source = source_of(
            organization,
            head.legacy_trajectory_id
                .as_deref()
                .or(root_legacy.as_deref()),
        )
        .unwrap_or_else(|| "unknown".to_owned());
        let facts = TrajectoryFacts {
            source,
            dataset_split: head
                .dataset_split
                .as_ref()
                .map(|split| split.name().to_owned()),
            event_count: count(positions.iter()),
            root: head.root == head.trajectory,
            labels: trajectory_labels(&lanes)
                .map(|label| (label.key.clone(), label.record.state.as_str().to_owned()))
                .collect(),
            engines: most_restrictive_by_name(&engines),
            agreements: lanes.agreements.iter().fold(
                BTreeMap::<(String, String), BTreeSet<String>>::new(),
                |mut by_engine, agreement| {
                    by_engine
                        .entry((agreement.key.clone(), agreement.engine.name.clone()))
                        .or_default()
                        .insert(agreement.class.as_str().to_owned());
                    by_engine
                },
            ),
        };
        let task = trajectory_labels(&lanes).find_map(|label| label.record.task.clone());
        rows.push(Row {
            lanes,
            engines,
            facts,
            derived_count: count(derived.iter()),
            task,
            head,
        });
    }
    Ok(rows)
}
