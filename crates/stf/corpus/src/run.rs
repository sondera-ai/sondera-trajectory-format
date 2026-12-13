//! A load: each selected source's trajectories, recorded under the target
//! organization and appended to its store file.

use crate::dataset::{
    dataset_organization, files, is_excluded_source, labelled_sources, sample, sample_key,
    select_sources,
};
use crate::error::{CorpusError, Result};
use crate::import::{
    Imported, apply_post_normalize_derived, import_on, label_names, rejected_gaps,
};
use crate::pace::Pace;
use crate::pipeline::{Ordered, Pool};
use crate::provenance::{LabelProvenance, RawManifest};
use crate::{Checkpoint, Report, SAVE_EVERY_TRAJECTORIES, Selection, SourceReport, store};
use sondera_db_turso::{StoreThread, TrajectoryHead, TursoStore};
use sondera_trajectory_formats::registry;
use sondera_trajectory_normalize::{Import, RawTrajectory, RecordContext, Recorded, record};
use sondera_trajectory_record::DatasetSplit;
use sondera_trajectory_transcript::Timestamp;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Where trajectories come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// Raw datasets, `<dir>/<source>/...` in each source's own formats.
    Raw(PathBuf),
    /// A per-dataset store directory: its stores under `<dir>/stores/`,
    /// re-recorded from their raw events and labels.
    DatasetStores(PathBuf),
}

/// What to load and where.
#[derive(Debug, Clone)]
pub struct Options {
    pub input: Input,
    /// The organization the trajectories are imported under.
    pub organization: String,
    /// The directory holding `<organization>.db`.
    pub out: PathBuf,
    /// Every source but the excluded ones when empty.
    pub sources: Vec<String>,
    /// Load only these trajectories, and only their sources; every
    /// trajectory when `None`. One the input lacks fails the load.
    pub selection: Option<Selection>,
    /// Trajectories per source, of those selected; all when `None`.
    pub sample: Option<usize>,
    /// Normalize and count without opening the store or the checkpoint.
    pub dry_run: bool,
    pub checkpoint: Option<PathBuf>,
    /// The recorder clock: every raw event's `ingested_at`.
    pub clock: Timestamp,
    /// Threads normalizing at once; the machine's parallelism when `None`.
    /// The store is the same whatever the number.
    pub workers: Option<NonZeroUsize>,
}

/// One item of a source's input.
enum Item {
    /// Input file key (empty for stored exports), the trajectory read from
    /// it, and the dataset split a stored export keeps for it.
    Trajectory(String, RawTrajectory, Option<DatasetSplit>),
    /// A file the source could not split: its name, why (a stable kind),
    /// and the error.
    Failed(String, &'static str, String),
}

/// One source's input, read one trajectory at a time.
enum Reader {
    Raw {
        files: Vec<(String, PathBuf)>,
        next: usize,
        pending: VecDeque<(String, RawTrajectory)>,
        provenance: LabelProvenance,
    },
    Stored {
        store: TursoStore,
        roots: Vec<(String, TrajectoryHead)>,
        next: usize,
    },
    /// Items already read, in input order.
    Kept(VecDeque<Item>),
}

impl Reader {
    async fn next(&mut self, source: &Arc<dyn Import>) -> Result<Option<Item>> {
        match self {
            Self::Raw {
                files,
                next,
                pending,
                provenance,
            } => loop {
                if let Some((file, trajectory)) = pending.pop_front() {
                    return Ok(Some(Item::Trajectory(file, trajectory, None)));
                }
                let Some((name, path)) = files.get(*next) else {
                    return Ok(None);
                };
                *next += 1;
                let bytes = tokio::fs::read(path)
                    .await
                    .map_err(|e| CorpusError::io(path, e))?;
                let file_digest = provenance.digest_if_needed(&bytes);
                let source = Arc::clone(source);
                let file_name = name.clone();
                let split_result =
                    tokio::task::spawn_blocking(move || source.split(&file_name, &bytes)).await?;
                match split_result {
                    Ok(mut split) => {
                        provenance
                            .stamp(name, file_digest.as_deref(), &mut split)
                            .await?;
                        pending.extend(split.into_iter().map(|t| (name.clone(), t)));
                    }
                    Err(error) => {
                        return Ok(Some(Item::Failed(
                            name.clone(),
                            error.kind(),
                            error.to_string(),
                        )));
                    }
                }
            },
            Self::Stored { store, roots, next } => {
                let Some((id, head)) = roots.get(*next) else {
                    return Ok(None);
                };
                *next += 1;
                Ok(Some(Item::Trajectory(
                    String::new(),
                    store::raw_trajectory(store, id, head).await?,
                    head.dataset_split.clone(),
                )))
            }
            Self::Kept(items) => Ok(items.pop_front()),
        }
    }

    /// Drop the stored roots outside `selected`, so they are never read.
    fn retain(&mut self, selected: &BTreeSet<String>) {
        if let Self::Stored { roots, .. } = self {
            roots.retain(|(id, _)| selected.contains(id));
        }
    }

    /// Every trajectory id, when known without reading; `None` for raw files.
    fn ids(&self) -> Option<Vec<String>> {
        match self {
            Self::Raw { .. } | Self::Kept(_) => None,
            Self::Stored { roots, .. } => Some(roots.iter().map(|(id, _)| id.clone()).collect()),
        }
    }

    /// Read every item once, counting failed files into `counts`: every
    /// trajectory id and, for a sample of `n`, a reader of the trajectories
    /// `wanted` and the sample can still choose, in input order. A sample
    /// takes the ids with the least [`sample_key`], so only the `n` least
    /// seen so far are kept. Without a sample nothing bounds what would be
    /// kept, so nothing is: the caller reads the input again.
    async fn read_once(
        &mut self,
        source: &Arc<dyn Import>,
        wanted: Option<&BTreeSet<String>>,
        n: Option<usize>,
        counts: &mut SourceReport,
    ) -> Result<(Vec<String>, Option<Self>)> {
        let name = source.name();
        let mut ids = Vec::new();
        let mut kept: Vec<Option<Item>> = Vec::new();
        let mut positions: HashMap<String, Vec<usize>> = HashMap::new();
        let mut chosen: BTreeMap<[u8; 32], String> = BTreeMap::new();
        while let Some(item) = self.next(source).await? {
            let (file, trajectory, split) = match item {
                Item::Trajectory(file, trajectory, split) => (file, trajectory, split),
                Item::Failed(file, kind, error) => {
                    counts.record_file_failure(file, kind, error);
                    continue;
                }
            };
            let id = trajectory.trajectory_id.clone();
            ids.push(id.clone());
            let Some(n) = n else {
                continue;
            };
            if wanted.is_some_and(|wanted| !wanted.contains(&id)) {
                continue;
            }
            if !positions.contains_key(&id) {
                let key = sample_key(name, &id);
                if chosen.len() >= n {
                    if chosen.last_key_value().is_none_or(|(last, _)| key >= *last) {
                        continue;
                    }
                    if let Some((_, evicted)) = chosen.pop_last() {
                        for at in positions.remove(&evicted).unwrap_or_default() {
                            kept[at] = None;
                        }
                    }
                }
                chosen.insert(key, id.clone());
            }
            positions.entry(id).or_default().push(kept.len());
            kept.push(Some(Item::Trajectory(file, trajectory, split)));
        }
        Ok((
            ids,
            n.map(|_| Self::Kept(kept.into_iter().flatten().collect())),
        ))
    }
}

/// The sources the input holds, each as the source that normalizes it. Raw
/// input reads the side inputs of only the sources `wanted` accepts.
async fn available(input: &Input, wanted: impl Fn(&str) -> bool) -> Result<Vec<Arc<dyn Import>>> {
    match input {
        Input::Raw(dir) => {
            let mut out = Vec::new();
            for source in labelled_sources(dir, wanted).await? {
                let path = dir.join(source.name());
                let is_dir = tokio::fs::metadata(&path)
                    .await
                    .is_ok_and(|meta| meta.is_dir());
                if is_dir {
                    out.push(Arc::from(source));
                }
            }
            Ok(out)
        }
        Input::DatasetStores(dir) => {
            let stores = store::stores(dir);
            let mut out = Vec::new();
            for source in registry() {
                let path = TursoStore::file_path(&stores, &dataset_organization(source.name()))
                    .map_err(|e| CorpusError::store(source.name(), e))?;
                let is_file = tokio::fs::metadata(&path)
                    .await
                    .is_ok_and(|meta| meta.is_file());
                if is_file {
                    out.push(Arc::from(source));
                }
            }
            Ok(out)
        }
    }
}

async fn reader(input: &Input, source: &dyn Import, raw: &RawManifest) -> Result<Reader> {
    Ok(match input {
        Input::Raw(dir) => Reader::Raw {
            files: files(&dir.join(source.name()), source).await?,
            next: 0,
            pending: VecDeque::new(),
            provenance: LabelProvenance::new(dir, source.name(), raw),
        },
        Input::DatasetStores(dir) => {
            // Read as it is: an export's stores stay the ones its manifest
            // describes.
            let db = TursoStore::open_existing(
                &store::stores(dir),
                &dataset_organization(source.name()),
            )
            .await
            .map_err(|e| CorpusError::store(source.name(), e))?;
            let roots = store::roots(&db).await?;
            Reader::Stored {
                store: db,
                roots,
                next: 0,
            }
        }
    })
}

/// Load every selected source into `<out>/<organization>.db`, or with
/// `dry_run` only normalize and count. A rerun is idempotent: the store
/// keeps what an earlier run committed, and the checkpoint skips the
/// trajectories it completed.
///
/// # Errors
/// When the input cannot be read or the store refuses a write; the
/// checkpoint then holds every trajectory committed before it.
pub async fn load_corpus(options: &Options) -> Result<Report> {
    load(options, None).await
}

/// [`load_corpus`], writing to stderr a line as each source finishes and,
/// while one loads, at most one line per `every`.
///
/// # Errors
/// As [`load_corpus`].
pub async fn load_corpus_reporting(options: &Options, every: Duration) -> Result<Report> {
    load(options, Some(Pace::new(Instant::now(), every))).await
}

async fn load(options: &Options, pace: Option<Pace>) -> Result<Report> {
    let target = TursoStore::file_path(&options.out, &options.organization)
        .map_err(|e| CorpusError::store(&options.organization, e))?;
    let requested: Vec<String> = match &options.selection {
        Some(selection) => selection
            .sources()
            .filter(|name| options.sources.is_empty() || options.sources.iter().any(|s| s == name))
            .map(str::to_owned)
            .collect(),
        None => options.sources.clone(),
    };
    // An empty request means every source, which a selection naming none
    // of the requested sources must not become.
    let none_requested = options.selection.is_some() && requested.is_empty();
    // A source this load will not record is not read: its side inputs
    // cannot fail the load, and an excluded source's directory stays closed.
    let mut sources = available(&options.input, |name| {
        !none_requested
            && !is_excluded_source(name)
            && (requested.is_empty() || requested.iter().any(|r| r == name))
    })
    .await?;
    let names: Vec<String> = sources.iter().map(|s| s.name().to_owned()).collect();
    let selected_names = if none_requested {
        Vec::new()
    } else {
        select_sources(&names, &requested)?
    };
    sources.retain(|s| selected_names.iter().any(|n| n == s.name()));
    if let Input::DatasetStores(dir) = &options.input {
        for source in &sources {
            let read =
                TursoStore::file_path(&store::stores(dir), &dataset_organization(source.name()))
                    .map_err(|e| CorpusError::store(source.name(), e))?;
            if read == target {
                return Err(CorpusError::TargetOverlapsInput { path: read });
            }
        }
    }

    let db = if options.dry_run {
        None
    } else {
        let dir = options.out.clone();
        let organization = options.organization.clone();
        let clock = options.clock;
        Some(
            StoreThread::spawn(move || {
                Box::pin(async move {
                    Ok(TursoStore::open(&dir, &organization)
                        .await?
                        .with_clock(clock))
                })
            })
            .await
            .map_err(|e| CorpusError::store(&options.organization, e))?,
        )
    };
    // Every path below closes the store before returning, so a caller that
    // retries or seals after this returns finds the file closed.
    let loaded: Result<Report> = async {
        let pool = Pool::new(options.workers);
        let mut progress = Progress {
            checkpoint: match (&options.checkpoint, options.dry_run) {
                (Some(path), false) => Checkpoint::load(path).await?,
                _ => Checkpoint::default(),
            },
            path: options.checkpoint.as_deref().filter(|_| !options.dry_run),
            unsaved: 0,
            pace,
        };
        let ctx = RecordContext {
            organization: options.organization.clone(),
            clock: options.clock,
        };
        let mut report = Report {
            dry_run: options.dry_run,
            organization: options.organization.clone(),
            store: db.as_ref().map(|_| target.display().to_string()),
            ..Report::default()
        };
        let raw_manifest = match &options.input {
            Input::Raw(dir) => RawManifest::load(dir).await?,
            Input::DatasetStores(_) => RawManifest::default(),
        };
        for source in &sources {
            let name = source.name();
            progress.start_source();
            let mut input = reader(&options.input, source.as_ref(), &raw_manifest).await?;
            let mut counts = SourceReport::default();
            let mut loaded_now: BTreeSet<(String, String)> = BTreeSet::new();

            let wanted = options.selection.as_ref().and_then(|s| s.of(name));
            let outcome = if options.sample.is_none() && wanted.is_none() && input.ids().is_none() {
                // Unsampled raw input streams in a single pass without reading files twice.
                let mut seen_ids: BTreeSet<String> = BTreeSet::new();
                let result = load_source(
                    source,
                    &mut input,
                    None,
                    Some(&mut seen_ids),
                    &mut loaded_now,
                    &ctx,
                    db.as_ref(),
                    &mut counts,
                    &mut progress,
                    pool.window(),
                )
                .await;
                counts.available = seen_ids.len();
                counts.selected = seen_ids.len();
                result
            } else {
                let ids = match input.ids() {
                    Some(ids) => ids,
                    None => {
                        let (ids, kept) = input
                            .read_once(source, wanted, options.sample, &mut counts)
                            .await?;
                        input = match kept {
                            Some(kept) => kept,
                            None => reader(&options.input, source.as_ref(), &raw_manifest).await?,
                        };
                        ids
                    }
                };
                let distinct: BTreeSet<&String> = ids.iter().collect();
                counts.available = distinct.len();
                if let Some(wanted) = wanted {
                    let mut missing = wanted.iter().filter(|id| !distinct.contains(id));
                    if let Some(first) = missing.next() {
                        return Err(CorpusError::MissingSelectedTrajectories {
                            source_name: name.to_owned(),
                            missing: 1 + missing.count(),
                            first: first.clone(),
                        });
                    }
                }
                let candidates = ids
                    .iter()
                    .filter(|id| wanted.is_none_or(|wanted| wanted.contains(*id)));
                let selected: BTreeSet<String> = sample(name, candidates, options.sample)
                    .into_iter()
                    .collect();
                counts.selected = selected.len();
                input.retain(&selected);
                load_source(
                    source,
                    &mut input,
                    Some(&selected),
                    None,
                    &mut loaded_now,
                    &ctx,
                    db.as_ref(),
                    &mut counts,
                    &mut progress,
                    pool.window(),
                )
                .await
            };

            progress.save().await?;
            outcome?;
            progress.finish_source(name, &counts);
            report.sources.insert(name.to_owned(), counts);
        }
        Ok(report)
    }
    .await;
    if let Some(db) = db {
        let closed = db
            .close()
            .await
            .map_err(|e| CorpusError::store(&options.organization, e));
        let report = loaded?;
        closed?;
        return Ok(report);
    }
    loaded
}

struct RecordedSummary {
    raw_len: usize,
    events_len: usize,
    derived_len: usize,
    unread_units: usize,
    rejected_gaps: Vec<&'static str>,
    rejected_labels: usize,
    source_outcome_refused: bool,
    labels: Vec<String>,
}

impl RecordedSummary {
    fn from_recorded(recorded: &Recorded, source_outcome_refused: bool) -> Self {
        Self {
            raw_len: recorded.raw.len(),
            events_len: recorded.events.len(),
            derived_len: recorded.derived.len(),
            unread_units: recorded.unread.len(),
            rejected_gaps: rejected_gaps(recorded).collect(),
            rejected_labels: recorded.rejected_labels,
            source_outcome_refused,
            labels: label_names(recorded).collect(),
        }
    }

    fn apply_labels_and_gaps(&self, counts: &mut SourceReport) {
        counts.unread_units += self.unread_units;
        for kind in &self.rejected_gaps {
            *counts.rejected.entry((*kind).to_owned()).or_default() += 1;
        }
        if self.rejected_labels > 0 {
            *counts
                .rejected
                .entry("label/rejected".to_owned())
                .or_default() += self.rejected_labels;
        }
        if self.source_outcome_refused {
            *counts
                .rejected
                .entry("label/source_outcome_refused".to_owned())
                .or_default() += 1;
        }
        for label in &self.labels {
            *counts.labels.entry(label.clone()).or_default() += 1;
        }
    }
}

/// One input item, normalized and ready for the writer.
enum Loaded {
    Trajectory {
        file: String,
        id: String,
        recorded: Box<Recorded>,
        summary: RecordedSummary,
        dataset_split: Option<DatasetSplit>,
    },
    /// A file the source could not split: its name, why, and the error.
    Failed(String, &'static str, String),
}

#[expect(clippy::too_many_arguments, reason = "one source's load state")]
async fn load_source(
    source: &Arc<dyn Import>,
    input: &mut Reader,
    selected: Option<&BTreeSet<String>>,
    mut seen_ids: Option<&mut BTreeSet<String>>,
    loaded_now: &mut BTreeSet<(String, String)>,
    ctx: &RecordContext,
    store: Option<&StoreThread>,
    counts: &mut SourceReport,
    progress: &mut Progress<'_>,
    mut window: Ordered<Loaded>,
) -> Result<()> {
    let name = source.name();
    let mut exhausted = false;
    loop {
        while !exhausted && !window.is_full() {
            let Some(item) = input.next(source).await? else {
                exhausted = true;
                break;
            };
            let (file, raw, kept_split) = match item {
                Item::Trajectory(file, raw, kept) => (file, raw, kept),
                Item::Failed(file, kind, error) => {
                    // When `selected` is `Some`, failures were already counted in the first pass.
                    if selected.is_none() {
                        window.ready(Loaded::Failed(file, kind, error));
                    }
                    continue;
                }
            };
            let id = raw.trajectory_id.clone();
            if let Some(seen) = seen_ids.as_deref_mut() {
                seen.insert(id.clone());
            }
            if let Some(selected) = selected
                && !selected.contains(&id)
            {
                continue;
            }
            // Only a trajectory an earlier run completed is skipped: one this
            // run marked is in `loaded_now`.
            if progress.checkpoint.is_complete(name, &file, &id)
                && !loaded_now.contains(&(file.clone(), id.clone()))
            {
                counts.already_loaded += 1;
                continue;
            }
            let rec_source = Arc::clone(source);
            let rec_ctx = ctx.clone();
            window.spawn(move || {
                // A stored export's head is the record of the split; raw
                // input asks the source.
                let dataset_split = kept_split.or_else(|| rec_source.dataset_split(&raw));
                let mut recorded = record(rec_source.as_ref(), &raw, &rec_ctx);
                let source_outcome_refused =
                    apply_post_normalize_derived(rec_source.name(), &mut recorded, rec_ctx.clock)
                        .is_some();
                let summary = RecordedSummary::from_recorded(&recorded, source_outcome_refused);
                Loaded::Trajectory {
                    file,
                    id,
                    recorded: Box::new(recorded),
                    summary,
                    dataset_split,
                }
            });
        }
        let Some(loaded) = window.next().await else {
            return Ok(());
        };
        let (file, id, recorded, summary, dataset_split) = match loaded? {
            Loaded::Trajectory {
                file,
                id,
                recorded,
                summary,
                dataset_split,
            } => (file, id, recorded, summary, dataset_split),
            Loaded::Failed(file, kind, error) => {
                counts.record_file_failure(file, kind, error);
                continue;
            }
        };
        let Some(store) = store else {
            counts.trajectories += 1;
            progress.recorded(name, counts.trajectories, selected.map(BTreeSet::len));
            counts.raw.new += summary.raw_len;
            counts.events.new += summary.events_len;
            counts.derived.new += summary.derived_len;
            summary.apply_labels_and_gaps(counts);
            continue;
        };
        match import_on(store, *recorded, name, dataset_split).await? {
            Imported::Appended {
                raw,
                events,
                derived,
            } => {
                counts.trajectories += 1;
                counts.raw += raw;
                counts.events += events;
                counts.derived += derived;
                summary.apply_labels_and_gaps(counts);
                loaded_now.insert((file.clone(), id.clone()));
                progress.complete(name, &file, id).await?;
                progress.recorded(name, counts.trajectories, selected.map(BTreeSet::len));
            }
            skipped => {
                let reason = skipped.skip_reason().unwrap_or("not loaded");
                *counts.skipped.entry(reason.to_owned()).or_default() += 1;
            }
        }
    }
}

/// Which trajectories are complete, saved every few, and the lines that
/// report them.
struct Progress<'a> {
    checkpoint: Checkpoint,
    path: Option<&'a Path>,
    unsaved: usize,
    pace: Option<Pace>,
}

impl Progress<'_> {
    fn start_source(&mut self) {
        if let Some(pace) = &mut self.pace {
            pace.start_source(Instant::now());
        }
    }

    /// `loaded` trajectories of `source` recorded so far, counted as the
    /// writer takes them in input order.
    fn recorded(&mut self, source: &str, loaded: usize, selected: Option<usize>) {
        if let Some(line) = self
            .pace
            .as_mut()
            .and_then(|pace| pace.tick(source, loaded, selected, Instant::now()))
        {
            eprintln!("{line}");
        }
    }

    fn finish_source(&self, source: &str, counts: &SourceReport) {
        if let Some(pace) = &self.pace {
            eprintln!(
                "{}",
                pace.finish(
                    source,
                    counts.trajectories,
                    counts.selected,
                    counts.already_loaded,
                    Instant::now(),
                )
            );
        }
    }

    async fn complete(&mut self, source: &str, file: &str, trajectory_id: String) -> Result<()> {
        if self.path.is_none() {
            return Ok(());
        }
        self.checkpoint.mark_complete(source, file, trajectory_id);
        self.unsaved += 1;
        if self.unsaved >= SAVE_EVERY_TRAJECTORIES {
            self.save().await?;
        }
        Ok(())
    }

    async fn save(&mut self) -> Result<()> {
        if let Some(path) = self.path
            && self.unsaved > 0
        {
            self.checkpoint.save(path).await?;
            self.unsaved = 0;
        }
        Ok(())
    }
}
