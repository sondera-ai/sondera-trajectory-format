//! Normalize raw datasets into the four-layer STF stack (**Layer 1:
//! Transcript**, **Layer 2: Trajectory**, **Layer 3: Derivation**; **Layer 0:
//! Substrate** reserved), one Turso file per dataset organization
//! (`<out>/stores/`, organization `dataset/<source>`), with statistics.

use crate::dataset::{dataset_organization, files, is_excluded_source, labelled_sources};
use crate::error::{CorpusError, Result};
use crate::import::{Counts, Imported, apply_post_normalize_derived, import_on, rejected_gaps};
use crate::manifest::{Built, NormalizerPin, SourceStore, StoreManifest, raw_source_sha256, seal};
use crate::pipeline::{Ordered, Pool};
use crate::provenance::{LabelProvenance, RawManifest};
use crate::report::MAX_FAILURES;
use crate::store::stores;
use serde::Serialize;
use serde_json::Value;
use sondera_db_turso::{StoreThread, TursoStore};
use sondera_trajectory_formats::registry;
use sondera_trajectory_formats::tools::TOOL_TABLE_VERSION;
use sondera_trajectory_normalize::{
    Coverage, Import, RawTrajectory, RecordContext, Recorded, coverage, record, renormalize,
};
use sondera_trajectory_record::{Action, Body, DatasetSplit, Derived, Event};
use sondera_trajectory_transcript::Timestamp;
use sondera_trajectory_transcript::TrajectoryId;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Summary of building per-dataset stores across all processed sources.
#[derive(Debug, Default, Serialize)]
pub struct DatasetStoreReport {
    pub sources: BTreeMap<String, SourceStats>,
    /// Sources whose sealed store was kept unchanged.
    pub reused: BTreeSet<String>,
    #[serde(skip)]
    pub markdown: String,
}

/// Export statistics collected for one dataset source.
#[derive(Debug, Default, Serialize)]
pub struct SourceStats {
    pub files_failed: usize,
    pub failures: Vec<(String, String)>,
    /// Input the export could not record, by reason: files no split could
    /// read (`file/<kind>`), and units recorded only as a gap
    /// (`gap/<kind>`), each counted.
    pub rejected: BTreeMap<String, usize>,
    /// Distinct trajectories recorded. A run a dataset carries in several
    /// files (one per label set) counts once; its later copies add only
    /// their labels.
    pub trajectories: usize,
    /// Copies of an already recorded trajectory whose labels were added.
    pub label_copies: usize,
    #[serde(skip)]
    seen: HashSet<TrajectoryId>,
    /// Copies the store refused: a different run under the same id.
    pub conflicting_duplicates: usize,
    pub raw_units: usize,
    pub units_normalized: usize,
    pub units_partial: usize,
    pub units_unmapped: usize,
    pub units_malformed: usize,
    pub redacted_units: usize,
    pub events: usize,
    pub events_by_kind: BTreeMap<String, usize>,
    pub links_by_kind_origin: BTreeMap<String, usize>,
    pub derived_by_kind: BTreeMap<String, usize>,
    pub unpaired_results: usize,
    /// Native record kind → `normalized`, `partial`, `unmapped` or
    /// `malformed` → count.
    pub native: BTreeMap<String, BTreeMap<String, usize>>,
    /// `name [label set]` → value → count.
    pub labels: BTreeMap<String, BTreeMap<String, usize>>,
    pub renormalized_identical: usize,
    pub renormalized_differing: usize,
    pub stored_raw: Counts,
    pub stored_events: Counts,
    pub stored_derived: Counts,
    pub events_per_trajectory: Distribution,
    #[serde(skip)]
    lengths: Vec<usize>,
}

/// Summary distribution of event counts per trajectory.
#[derive(Debug, Default, Serialize)]
pub struct Distribution {
    pub min: usize,
    pub p50: usize,
    pub p95: usize,
    pub max: usize,
    pub mean: f64,
}

/// The `q` quantile of `sorted` (nearest rank); `None` when empty or `q` is non-finite.
fn quantile<T: Copy>(sorted: &[T], q: f64) -> Option<T> {
    if sorted.is_empty() || !q.is_finite() {
        return None;
    }
    let q = q.clamp(0.0, 1.0);
    let idx = ((sorted.len() - 1) as f64 * q).round() as usize;
    sorted.get(idx).copied()
}

impl Distribution {
    fn of(values: &mut [usize]) -> Self {
        if values.is_empty() {
            return Self::default();
        }
        values.sort_unstable();
        Self {
            min: values[0],
            p50: quantile(values, 0.5).unwrap_or(values[0]),
            p95: quantile(values, 0.95).unwrap_or(values[values.len() - 1]),
            max: values[values.len() - 1],
            mean: values.iter().sum::<usize>() as f64 / values.len() as f64,
        }
    }
}

/// Whether the tool table classifies `event`: every invoke is stamped with
/// [`TOOL_TABLE_VERSION`], classified or not.
fn is_invoke(event: &Event) -> bool {
    matches!(event.body(), Body::Action(Action::Invoke(_)))
}

fn add_counts(into: &mut BTreeMap<String, usize>, from: &BTreeMap<String, usize>) {
    for (key, count) in from {
        *into.entry(key.clone()).or_default() += count;
    }
}

fn label_value(value: &Value) -> String {
    let text = match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    if text.chars().count() > 60 {
        format!("{}…", text.chars().take(60).collect::<String>())
    } else {
        text
    }
}

fn outcome(c: &Coverage, outcome: &str) -> usize {
    c.native.values().filter_map(|o| o.get(outcome)).sum()
}

/// Metrics pre-computed from a `&Recorded` before ownership moves into `import`.
struct TrajectoryMetrics {
    trajectory: TrajectoryId,
    labels: Vec<(String, String)>,
    renormalized_identical: bool,
    coverage: Coverage,
    rejected_gaps: Vec<&'static str>,
    rejected_labels: usize,
    source_outcome_refused: bool,
}

fn extract_labels(recorded: &Recorded) -> Vec<(String, String)> {
    recorded
        .derived
        .iter()
        .filter_map(|draft| match &draft.body {
            Derived::ExternalJudgment(judgment) => {
                let name = if judgment.name().is_empty() {
                    "?"
                } else {
                    judgment.name()
                };
                let set = judgment.label_set().unwrap_or("?");
                Some((format!("{name} [{set}]"), label_value(judgment.value())))
            }
            _ => None,
        })
        .collect()
}

/// Every metric of `recorded`, computed for a duplicate too, so
/// normalization does not depend on the writer.
fn compute_metrics(
    source: &dyn Import,
    recorded: &mut Recorded,
    ctx: &RecordContext,
) -> TrajectoryMetrics {
    let labels = extract_labels(recorded);
    let (_, report) = renormalize(source, recorded, ctx);
    let source_outcome_refused =
        apply_post_normalize_derived(source.name(), recorded, ctx.clock).is_some();
    let cov = coverage(std::slice::from_ref(recorded));
    TrajectoryMetrics {
        trajectory: recorded.trajectory,
        labels,
        renormalized_identical: report.is_identical(),
        coverage: cov,
        rejected_gaps: rejected_gaps(recorded).collect(),
        rejected_labels: recorded.rejected_labels,
        source_outcome_refused,
    }
}

impl SourceStats {
    /// Apply pre-computed metrics once `import` has committed the trajectory.
    fn apply_metrics(&mut self, metrics: TrajectoryMetrics) {
        if !self.seen.insert(metrics.trajectory) {
            self.label_copies += 1;
            self.record_labels(metrics.labels);
            return;
        }
        if metrics.renormalized_identical {
            self.renormalized_identical += 1;
        } else {
            self.renormalized_differing += 1;
        }
        let c = &metrics.coverage;
        self.trajectories += 1;
        self.raw_units += c.raw_units;
        self.redacted_units += c.redacted_units;
        self.units_normalized += outcome(c, "normalized");
        self.units_partial += outcome(c, "partial");
        self.units_unmapped += c.unmapped_units();
        self.units_malformed += c.malformed_units();
        self.unpaired_results += c.unpaired_results;
        let events: usize = c.events.values().sum();
        self.events += events;
        self.lengths.push(events);
        add_counts(&mut self.events_by_kind, &c.events);
        add_counts(&mut self.links_by_kind_origin, &c.links);
        add_counts(&mut self.derived_by_kind, &c.derived);
        for (kind, outcomes) in &c.native {
            add_counts(self.native.entry(kind.clone()).or_default(), outcomes);
        }
        for kind in metrics.rejected_gaps {
            *self.rejected.entry(kind.to_owned()).or_default() += 1;
        }
        if metrics.rejected_labels > 0 {
            *self
                .rejected
                .entry("label/rejected".to_owned())
                .or_default() += metrics.rejected_labels;
        }
        if metrics.source_outcome_refused {
            *self
                .rejected
                .entry("label/source_outcome_refused".to_owned())
                .or_default() += 1;
        }
        self.record_labels(metrics.labels);
    }

    fn record_labels(&mut self, labels: Vec<(String, String)>) {
        for (key, value) in labels {
            *self
                .labels
                .entry(key)
                .or_default()
                .entry(value)
                .or_default() += 1;
        }
    }

    fn failed(&mut self, file: &str, kind: &str, error: String) {
        self.files_failed += 1;
        *self.rejected.entry(format!("file/{kind}")).or_default() += 1;
        if self.failures.len() < MAX_FAILURES {
            self.failures.push((file.to_owned(), error));
        }
    }
}

/// Normalize raw datasets into per-dataset Turso stores under `<out>/stores/`
/// and write `<out>/stats.json` and `<out>/STATS.md`.
///
/// # Errors
/// When a requested source is unknown or missing, or I/O or store operations fail.
pub async fn build_dataset_stores<S: AsRef<str>>(
    raw: &Path,
    out: &Path,
    only: &[S],
) -> Result<DatasetStoreReport> {
    build_dataset_stores_with(raw, out, only, &ExportProvenance::default()).await
}

/// What only the caller knows about an export.
#[derive(Debug, Clone)]
pub struct ExportProvenance {
    /// The git commit of the build doing the export, for the store manifest.
    pub exporter_commit: Option<String>,
    /// Clock recorded as `ingested_at` / `observed_at` / `recorded_at` and
    /// pinned on the store for reproducible builds. Defaults to the Unix epoch;
    /// CLI callers pass wall-clock time explicitly when desired.
    pub clock: Timestamp,
    /// Explicit local-only opt-in to build Turso stores for sources in
    /// [`crate::dataset::EXCLUDED_SOURCES`]. Defaults to `false`; external sinks
    /// (`export_atif`) never permit excluded sources.
    pub include_excluded_local: bool,
    /// Threads normalizing at once across every store the export builds;
    /// the machine's parallelism when `None`. The stores are the same
    /// whatever the number.
    pub workers: Option<NonZeroUsize>,
    /// Keep, rather than rebuild, a source's sealed store when its manifest
    /// entry names the same raw directory digest, raw manifest, clock,
    /// exporter commit (which must be given), normalizer versions, store
    /// schema and reconciler, and the file still verifies. `stats.json` and
    /// `STATS.md` then describe only the stores rebuilt.
    pub incremental: bool,
}

impl Default for ExportProvenance {
    fn default() -> Self {
        Self {
            exporter_commit: None,
            clock: Timestamp::UNIX_EPOCH,
            include_excluded_local: false,
            workers: None,
            incremental: false,
        }
    }
}

/// [`build_dataset_stores`], with `provenance` recorded in
/// `<out>/stores/STORE_MANIFEST.json`. Each store built is checkpointed and
/// closed before its file is hashed, and the manifest is rewritten as each
/// is sealed; a store this run did not rebuild keeps its earlier manifest
/// entry.
///
/// # Errors
/// As [`build_dataset_stores`], and when a store's log cannot be
/// checkpointed.
pub async fn build_dataset_stores_with<S: AsRef<str>>(
    raw: &Path,
    out: &Path,
    only: &[S],
    provenance: &ExportProvenance,
) -> Result<DatasetStoreReport> {
    let known: Vec<&'static str> = registry().iter().map(|s| s.name()).collect();
    for requested in only {
        let requested = requested.as_ref();
        if !provenance.include_excluded_local && is_excluded_source(requested) {
            return Err(CorpusError::ExcludedSource {
                source_name: requested.to_owned(),
            });
        }
        if !known.contains(&requested) {
            return Err(CorpusError::UnknownSource {
                source_name: requested.to_owned(),
            });
        }
        let source_dir = raw.join(requested);
        let is_dir = tokio::fs::metadata(&source_dir)
            .await
            .is_ok_and(|meta| meta.is_dir());
        if !is_dir {
            return Err(CorpusError::MissingSourceDirectory {
                source_name: requested.to_owned(),
                path: source_dir,
            });
        }
    }
    // A source this export will not build is not read: its side inputs
    // cannot fail the export, and an excluded source's directory stays closed.
    let sources: Vec<Arc<dyn Import>> = labelled_sources(raw, |name| {
        (provenance.include_excluded_local || !is_excluded_source(name))
            && (only.is_empty() || only.iter().any(|s| s.as_ref() == name))
    })
    .await?
    .into_iter()
    .map(Arc::from)
    .collect();
    let dir = stores(out);
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| CorpusError::io(&dir, e))?;
    let manifest = Arc::new(RawManifest::load(raw).await?);
    let mut store_manifest = StoreManifest::load_or_default(out).await?;
    let mut selected: Vec<(Arc<dyn Import>, PathBuf)> = Vec::new();
    for source in sources {
        let name = source.name();
        if !provenance.include_excluded_local && is_excluded_source(name) {
            continue;
        }
        let source_dir = raw.join(name);
        let is_dir = tokio::fs::metadata(&source_dir)
            .await
            .is_ok_and(|meta| meta.is_dir());
        if !is_dir || (!only.is_empty() && !only.iter().any(|s| s.as_ref() == name)) {
            continue;
        }
        selected.push((source, source_dir));
    }
    // Only a store sealed with its exporter commit can be reused, so only
    // such an export reads its raw files for their digest.
    let digests =
        if provenance.exporter_commit.is_some() {
            futures::future::try_join_all(selected.iter().map(|(_, source_dir)| async move {
                raw_source_sha256(source_dir).await.map(Some)
            }))
            .await?
        } else {
            vec![None; selected.len()]
        };
    let mut selected: Vec<(Arc<dyn Import>, PathBuf, Option<String>)> = selected
        .into_iter()
        .zip(digests)
        .map(|((source, source_dir), digest)| (source, source_dir, digest))
        .collect();
    let mut reused: BTreeSet<String> = BTreeSet::new();
    if provenance.incremental {
        let mut rebuild = Vec::with_capacity(selected.len());
        for (source, source_dir, digest) in selected {
            let unchanged = store_manifest
                .sources
                .get(source.name())
                .is_some_and(|entry| {
                    reusable(
                        entry,
                        digest.as_deref(),
                        source.as_ref(),
                        &manifest,
                        provenance,
                    )
                })
                && store_manifest.verify(out, source.name()).await.is_ok();
            if unchanged {
                reused.insert(source.name().to_owned());
            } else {
                rebuild.push((source, source_dir, digest));
            }
        }
        selected = rebuild;
    }
    // The manifest stops describing every selected store before any store
    // file is replaced, so a rebuild that fails leaves no stale entry for
    // a file left half built.
    let mut manifest_dirty = false;
    for (source, _, _) in &selected {
        if store_manifest.sources.remove(source.name()).is_some() {
            manifest_dirty = true;
        }
    }
    if manifest_dirty {
        store_manifest.save(out).await?;
    }

    let max_parallel = std::thread::available_parallelism()
        .map_or(4, NonZeroUsize::get)
        .min(8);
    let semaphore = Arc::new(Semaphore::new(max_parallel));
    let pool = Pool::new(provenance.workers);
    let mut tasks = JoinSet::new();
    for (source, source_dir, raw_digest) in selected {
        let sem = Arc::clone(&semaphore);
        let raw_dir = raw.to_path_buf();
        let out_dir = out.to_path_buf();
        let stores_dir = dir.clone();
        let manifest = Arc::clone(&manifest);
        let provenance = provenance.clone();
        let pool = pool.clone();
        tasks.spawn(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .expect("export concurrency semaphore remains open");
            build_source_store(
                source,
                source_dir,
                &raw_dir,
                &out_dir,
                &stores_dir,
                &manifest,
                &provenance,
                pool,
                raw_digest,
            )
            .await
        });
    }

    let mut stats: BTreeMap<String, SourceStats> = BTreeMap::new();
    let mut first_error: Option<CorpusError> = None;
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok((name, source_stats, sealed))) => {
                stats.insert(name.clone(), source_stats);
                store_manifest.sources.insert(name, sealed);
                // Saved as each store is sealed: a sibling source's failure
                // leaves every other sealed store verified in the manifest.
                store_manifest.save(out).await?;
            }
            Ok(Err(error)) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
            Err(join_error) => {
                if first_error.is_none() {
                    first_error = Some(join_error.into());
                }
            }
        }
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    for s in stats.values_mut() {
        s.events_per_trajectory = Distribution::of(&mut s.lengths);
    }
    let stats_json = serde_json::to_vec_pretty(&stats)
        .map_err(|e| CorpusError::json("serialize stats.json", e))?;
    let md = markdown(&stats);
    tokio::fs::create_dir_all(out)
        .await
        .map_err(|e| CorpusError::io(out, e))?;
    let stats_path = out.join("stats.json");
    tokio::fs::write(&stats_path, stats_json)
        .await
        .map_err(|e| CorpusError::io(&stats_path, e))?;
    let md_path = out.join("STATS.md");
    tokio::fs::write(&md_path, &md)
        .await
        .map_err(|e| CorpusError::io(&md_path, e))?;
    Ok(DatasetStoreReport {
        sources: stats,
        reused,
        markdown: md,
    })
}

/// Whether `entry` describes the store this export would build for
/// `source` from a raw directory whose digest is `raw_sha256`.
fn reusable(
    entry: &SourceStore,
    raw_sha256: Option<&str>,
    source: &dyn Import,
    manifest: &RawManifest,
    provenance: &ExportProvenance,
) -> bool {
    let current = source.normalizer().version();
    provenance.exporter_commit.is_some()
        && entry.exporter_commit == provenance.exporter_commit
        && entry.raw_sha256.is_some()
        && entry.raw_sha256.as_deref() == raw_sha256
        && entry.raw_manifest_sha256 == manifest.sha256
        && entry.clock == Some(provenance.clock)
        && entry.store_schema_version == sondera_db_turso::SCHEMA_VERSION
        && entry.reconciler_version == sondera_trajectory_normalize::RECONCILER_VERSION
        && entry
            .tool_table_versions
            .iter()
            .all(|version| *version == TOOL_TABLE_VERSION)
        && entry.normalizers.iter().all(|pin| {
            (pin.name.as_str(), pin.major, pin.minor, pin.patch)
                == (
                    current.name.as_str(),
                    current.major,
                    current.minor,
                    current.patch,
                )
        })
}

/// One raw trajectory recorded, with what the writer needs beside it.
struct Normalized {
    recorded: Recorded,
    metrics: TrajectoryMetrics,
    dataset_split: Option<DatasetSplit>,
}

enum Step {
    Trajectory(Box<Normalized>),
    /// A file no split could read: its name, why (a stable kind), the error.
    Failed(String, &'static str, String),
}

#[expect(clippy::too_many_arguments, reason = "one source's build inputs")]
async fn build_source_store(
    source: Arc<dyn Import>,
    source_dir: PathBuf,
    raw: &Path,
    out: &Path,
    stores_dir: &Path,
    manifest: &RawManifest,
    provenance: &ExportProvenance,
    pool: Pool,
    raw_digest: Option<String>,
) -> Result<(String, SourceStats, SourceStore)> {
    let name = source.name();
    let organization = dataset_organization(name);
    // A fresh export: the store holds only what this normalizer made.
    let delete_dir = stores_dir.to_path_buf();
    let delete_org = organization.clone();
    tokio::task::spawn_blocking(move || {
        TursoStore::delete_organization_file(&delete_dir, &delete_org)
    })
    .await?
    .map_err(|e| CorpusError::store(format!("delete store for {name}"), e))?;
    let open_dir = stores_dir.to_path_buf();
    let open_org = organization.clone();
    let clock = provenance.clock;
    let store = StoreThread::spawn(move || {
        Box::pin(async move {
            let store = TursoStore::open(&open_dir, &open_org)
                .await?
                .with_clock(clock);
            // A failed build is rebuilt from scratch; the seal's checkpoint
            // syncs the file.
            store.sync_at_checkpoints_only().await?;
            Ok(store)
        })
    })
    .await
    .map_err(|e| CorpusError::store(format!("open store for {name}"), e))?;
    let ctx = RecordContext {
        organization: organization.clone(),
        clock: provenance.clock,
    };
    let mut built = Built {
        normalizers: BTreeSet::new(),
        tool_table_versions: BTreeSet::new(),
        raw_manifest_sha256: manifest.sha256.clone(),
        exporter_commit: provenance.exporter_commit.clone(),
        raw_sha256: raw_digest,
        clock: provenance.clock,
    };
    let filled = fill_store(
        &source,
        &source_dir,
        LabelProvenance::new(raw, name, manifest),
        &ctx,
        &store,
        &mut built,
        pool.window(),
    )
    .await;
    let entry = match filled {
        Ok(entry) => entry,
        Err(error) => {
            // Not left for a reader to take for a built store.
            let _ = store.close().await;
            let discard_dir = stores_dir.to_path_buf();
            let _ = tokio::task::spawn_blocking(move || {
                TursoStore::delete_organization_file(&discard_dir, &organization)
            })
            .await;
            return Err(error);
        }
    };
    let sealed = seal(store, out, name, built).await?;
    Ok((name.to_owned(), entry, sealed))
}

/// Record every trajectory of `source` into `store`: normalized on the
/// blocking pool through `window`, appended in input order.
async fn fill_store(
    source: &Arc<dyn Import>,
    source_dir: &Path,
    mut label_provenance: LabelProvenance,
    ctx: &RecordContext,
    store: &StoreThread,
    built: &mut Built,
    mut window: Ordered<Step>,
) -> Result<SourceStats> {
    let name = source.name();
    let mut entry = SourceStats::default();
    let mut files = files(source_dir, source.as_ref()).await?.into_iter();
    let mut pending: VecDeque<RawTrajectory> = VecDeque::new();
    loop {
        while !window.is_full() {
            if let Some(raw_trajectory) = pending.pop_front() {
                let source = Arc::clone(source);
                let ctx = ctx.clone();
                window.spawn(move || {
                    let dataset_split = source.dataset_split(&raw_trajectory);
                    let mut recorded = record(source.as_ref(), &raw_trajectory, &ctx);
                    let metrics = compute_metrics(source.as_ref(), &mut recorded, &ctx);
                    Step::Trajectory(Box::new(Normalized {
                        recorded,
                        metrics,
                        dataset_split,
                    }))
                });
                continue;
            }
            let Some((file, path)) = files.next() else {
                break;
            };
            let bytes = tokio::fs::read(&path)
                .await
                .map_err(|e| CorpusError::io(&path, e))?;
            let file_digest = label_provenance.digest_if_needed(&bytes);
            let split_source = Arc::clone(source);
            let split_file = file.clone();
            let split =
                tokio::task::spawn_blocking(move || split_source.split(&split_file, &bytes))
                    .await?;
            match split {
                Ok(mut split) => {
                    label_provenance
                        .stamp(&file, file_digest.as_deref(), &mut split)
                        .await?;
                    pending.extend(split);
                }
                Err(error) => window.ready(Step::Failed(file, error.kind(), error.to_string())),
            }
        }
        let Some(step) = window.next().await else {
            break;
        };
        let normalized = match step? {
            Step::Trajectory(normalized) => *normalized,
            Step::Failed(file, kind, error) => {
                entry.failed(&file, kind, error);
                continue;
            }
        };
        let Normalized {
            recorded,
            metrics,
            dataset_split,
        } = normalized;
        built.normalizers.insert(NormalizerPin {
            name: recorded.normalizer.name.clone(),
            major: recorded.normalizer.major,
            minor: recorded.normalizer.minor,
            patch: recorded.normalizer.patch,
            scrub_version: recorded.normalizer.scrub_version,
        });
        if recorded.events.iter().any(is_invoke) {
            built.tool_table_versions.insert(TOOL_TABLE_VERSION);
        }
        match import_on(store, recorded, name, dataset_split).await? {
            Imported::Appended {
                raw,
                events,
                derived,
            } => {
                entry.stored_raw += raw;
                entry.stored_events += events;
                entry.stored_derived += derived;
                entry.apply_metrics(metrics);
            }
            Imported::ConflictingDuplicate | Imported::Erased => {
                entry.conflicting_duplicates += 1;
            }
        }
    }
    Ok(entry)
}

fn markdown(stats: &BTreeMap<String, SourceStats>) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("# STF export statistics\n\n");
    let _ = writeln!(
        out,
        "| Source | Trajectories | Raw units | Partial | Unmapped | Malformed | Redacted | Events | Events/trajectory p50 / p95 / max | Re-normalized identical | Files failed |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: |"
    );
    let mut total = [0usize; 9];
    for (name, s) in stats {
        let d = &s.events_per_trajectory;
        let _ = writeln!(
            out,
            "| {name} | {} | {} | {} | {} | {} | {} | {} | {} / {} / {} | {} / {} | {} |",
            s.trajectories,
            s.raw_units,
            s.units_partial,
            s.units_unmapped,
            s.units_malformed,
            s.redacted_units,
            s.events,
            d.p50,
            d.p95,
            d.max,
            s.renormalized_identical,
            s.trajectories,
            s.files_failed
        );
        for (slot, value) in total.iter_mut().zip([
            s.trajectories,
            s.raw_units,
            s.units_partial,
            s.units_unmapped,
            s.units_malformed,
            s.redacted_units,
            s.events,
            s.renormalized_identical,
            s.files_failed,
        ]) {
            *slot += value;
        }
    }
    let [
        trajectories,
        raw,
        partial,
        unmapped,
        malformed,
        redacted,
        events,
        identical,
        failed,
    ] = total;
    let _ = writeln!(
        out,
        "| **Total** | {trajectories} | {raw} | {partial} | {unmapped} | {malformed} | {redacted} | {events} | | {identical} / {trajectories} | {failed} |\n"
    );
    for (name, s) in stats {
        let _ = writeln!(out, "## {name}\n");
        let _ = writeln!(out, "Events by kind: {}\n", inline(&s.events_by_kind));
        let _ = writeln!(
            out,
            "Links by kind and origin: {}\n",
            inline(&s.links_by_kind_origin)
        );
        if !s.derived_by_kind.is_empty() {
            let _ = writeln!(out, "Derived results: {}\n", inline(&s.derived_by_kind));
        }
        if s.label_copies > 0 {
            let _ = writeln!(
                out,
                "Copies of a recorded trajectory, labels added: {}\n",
                s.label_copies
            );
        }
        if !s.rejected.is_empty() {
            let _ = writeln!(out, "Rejected input: {}\n", inline(&s.rejected));
        }
        if s.conflicting_duplicates > 0 {
            let _ = writeln!(
                out,
                "Runs sharing another run's id, not stored: {}\n",
                s.conflicting_duplicates
            );
        }
        let unread: BTreeMap<String, usize> = s
            .native
            .iter()
            .filter_map(|(kind, outcomes)| {
                let n = outcomes.get("unmapped").copied().unwrap_or(0)
                    + outcomes.get("malformed").copied().unwrap_or(0);
                (n > 0).then(|| (kind.clone(), n))
            })
            .collect();
        if !unread.is_empty() {
            let _ = writeln!(out, "Unread native records: {}\n", inline(&unread));
        }
        if !s.labels.is_empty() {
            let _ = writeln!(out, "| Label | Values |\n| --- | --- |");
            for (label, values) in &s.labels {
                let shown: BTreeMap<String, usize> = top(values, 12);
                let _ = writeln!(out, "| {label} | {} |", inline(&shown).replace('|', "\\|"));
            }
            out.push('\n');
        }
        for (file, error) in &s.failures {
            let _ = writeln!(out, "- failed `{file}`: {error}");
        }
        if !s.failures.is_empty() {
            out.push('\n');
        }
    }
    out
}

fn top(values: &BTreeMap<String, usize>, n: usize) -> BTreeMap<String, usize> {
    let mut sorted: Vec<_> = values.iter().collect();
    sorted.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let mut out: BTreeMap<String, usize> = sorted
        .iter()
        .take(n)
        .map(|(k, v)| ((*k).clone(), **v))
        .collect();
    let rest: usize = sorted.iter().skip(n).map(|(_, v)| **v).sum();
    if rest > 0 {
        out.insert(format!("(+{} more)", sorted.len() - n), rest);
    }
    out
}

fn inline(map: &BTreeMap<String, usize>) -> String {
    map.iter()
        .map(|(k, v)| format!("`{k}` {v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_unknown_source_without_writing_outputs() {
        let raw = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();

        let result = build_dataset_stores(raw.path(), out.path(), &["not-a-real-source"]).await;

        assert!(matches!(result, Err(CorpusError::UnknownSource { .. })));
        assert!(!out.path().join("stats.json").exists());
        assert!(!out.path().join("STATS.md").exists());
    }

    #[tokio::test]
    async fn rejects_known_source_missing_from_raw_dir() {
        let raw = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();

        let result = build_dataset_stores(raw.path(), out.path(), &["agentdojo"]).await;

        assert!(matches!(
            result,
            Err(CorpusError::MissingSourceDirectory { .. })
        ));
        assert!(!out.path().join("stats.json").exists());
    }
}
