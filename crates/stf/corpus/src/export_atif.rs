//! Write each stored root trajectory as one Harbor ATIF v1.8 file,
//! `<out>/<source>/<trajectory id>.json`, with its losses by kind in
//! `<out>/<source>/losses.jsonl`. A trajectory the importer split out of
//! another (`<parent>#<child>`) is embedded in its parent's file.
//!
//! Excluded sources ([`crate::dataset::EXCLUDED_SOURCES`]) are refused before
//! any store is opened or output directory created.

use crate::dataset::check_export_allowed;
use crate::error::{CorpusError, Result};
use crate::store::{StoredTrajectory, for_each_async, open, roots};
use serde::Serialize;
use serde_json::{Value, json};
use sondera_trajectory_formats::atif_model::to_json_bytes;
use sondera_trajectory_formats::{
    Atif, Export, ExportOptions, TrajectoryView, embedding_root, raw_arguments,
};
use sondera_trajectory_normalize::RawArguments;
use sondera_trajectory_transcript::TrajectoryId;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt as _;

/// Options for exporting stored dataset trajectories to Harbor ATIF v1.8.
#[derive(Debug, Clone)]
pub struct AtifExportOptions {
    /// A per-dataset store directory containing `<dataset_stores>/stores/`.
    pub dataset_stores: PathBuf,
    /// Output directory.
    pub out: PathBuf,
    /// Sources to export.
    pub sources: Vec<String>,
    /// The raw datasets' `MANIFEST.json`. A source whose records name no
    /// agent version takes its pinned revision's date
    /// (`datasets.<source>.revision_date`) as a calendar version.
    pub manifest: Option<PathBuf>,
}

/// Per-source ATIF export summary.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AtifSourceReport {
    pub files: usize,
    pub failed: usize,
    pub failures: Vec<String>,
    pub losses: BTreeMap<String, usize>,
}

/// ATIF export summary across all requested sources.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AtifExportReport {
    pub sources: BTreeMap<String, AtifSourceReport>,
}

/// Write each stored root trajectory of the selected sources as ATIF v1.8.
///
/// # Errors
/// When a source is unknown, its store is missing, or I/O fails.
pub async fn export_atif(options: &AtifExportOptions) -> Result<AtifExportReport> {
    let manifest: Value = match &options.manifest {
        Some(path) => {
            let bytes = tokio::fs::read(path)
                .await
                .map_err(|e| CorpusError::io(path, e))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| CorpusError::json(path.display().to_string(), e))?
        }
        None => Value::Null,
    };
    // Every source is checked before any is written, so a refused or
    // unknown one leaves no earlier source's files behind.
    let mut checked = Vec::with_capacity(options.sources.len());
    for source in &options.sources {
        check_export_allowed(source)?;
        let Some(raw_args) = raw_arguments(source) else {
            return Err(CorpusError::UnknownSource {
                source_name: source.clone(),
            });
        };
        checked.push((source, raw_args));
    }
    let mut report = AtifExportReport::default();
    for (source, raw_args) in checked {
        let version = calendar_version(&manifest["datasets"][source]["revision_date"]);
        let dir = options.out.join(source);
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|e| CorpusError::io(&dir, e))?;
        let source_report = export_source(
            &options.dataset_stores,
            source,
            raw_args,
            version.as_deref(),
            &dir,
        )
        .await?;
        report.sources.insert(source.clone(), source_report);
    }
    Ok(report)
}

/// `2025-03-14` or `2025-03-14T…` as `2025.03.14`.
fn calendar_version(date: &Value) -> Option<String> {
    let date = date.as_str()?.get(..10)?;
    let parts: Vec<&str> = date.split('-').collect();
    (parts.len() == 3 && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit())))
        .then(|| parts.join("."))
}

/// The root each name is embedded under, or the name itself.
fn groups(names: &[String]) -> HashMap<String, String> {
    let known: HashSet<&str> = names.iter().map(String::as_str).collect();
    names
        .iter()
        .map(|name| (name.clone(), embedding_root(name, &known).to_owned()))
        .collect()
}

type RenderedView = std::result::Result<(TrajectoryId, Vec<u8>, BTreeMap<String, usize>), String>;

fn render_group(
    group: &[StoredTrajectory],
    source: &str,
    raw_args: &'static dyn RawArguments,
    version: Option<&str>,
) -> Vec<RenderedView> {
    let views = TrajectoryView::nest(
        group
            .iter()
            .map(|t| {
                TrajectoryView::new(t.id.clone(), t.trajectory, &t.raw, &t.events, &t.derived)
                    .with_source_name(source)
                    .with_raw_arguments(raw_args)
                    .with_dataset_version(version)
            })
            .collect(),
    );
    views
        .into_iter()
        .map(|view| match Atif.export(&view, &ExportOptions::default()) {
            Ok(exported) => {
                let bytes = to_json_bytes(&exported.document);
                let counts = exported.loss_counts();
                Ok((view.trajectory, bytes, counts))
            }
            Err(error) => Err(error.to_string()),
        })
        .collect()
}

async fn export_source(
    export: &Path,
    source: &str,
    raw_args: &'static dyn RawArguments,
    version: Option<&str>,
    dir: &Path,
) -> Result<AtifSourceReport> {
    let store = open(export, source).await?;
    let names: Vec<String> = roots(&store).await?.into_iter().map(|(id, _)| id).collect();
    let group_of = groups(&names);
    let mut size: HashMap<String, usize> = HashMap::new();
    for root in group_of.values() {
        *size.entry(root.clone()).or_default() += 1;
    }
    let losses_path = dir.join("losses.jsonl");
    let losses_handle = tokio::fs::File::create(&losses_path)
        .await
        .map_err(|e| CorpusError::io(&losses_path, e))?;
    let mut losses_file = tokio::io::BufWriter::new(losses_handle);
    let mut pending: HashMap<String, Vec<StoredTrajectory>> = HashMap::new();
    let mut report = AtifSourceReport::default();

    for_each_async(&store, async |trajectory| {
        let root = group_of
            .get(&trajectory.id)
            .cloned()
            .unwrap_or_else(|| trajectory.id.clone());
        let expected_size = size.get(&root).copied().unwrap_or(1);
        let group = pending.entry(root.clone()).or_default();
        group.push(trajectory);
        if group.len() < expected_size {
            return Ok(());
        }
        let group = pending.remove(&root).unwrap_or_default();
        let source_owned = source.to_owned();
        let version_owned = version.map(str::to_owned);
        let rendered = tokio::task::spawn_blocking(move || {
            render_group(&group, &source_owned, raw_args, version_owned.as_deref())
        })
        .await?;

        for outcome in rendered {
            match outcome {
                Ok((trajectory_id, bytes, counts)) => {
                    let safe_stem: String = trajectory_id
                        .to_string()
                        .chars()
                        .map(|c| {
                            if c == '/' || c == '\\' || c == '\0' {
                                '_'
                            } else {
                                c
                            }
                        })
                        .collect();
                    if safe_stem.is_empty()
                        || safe_stem == "."
                        || safe_stem == ".."
                        || safe_stem.contains("..")
                    {
                        return Err(CorpusError::UnsafeFilename {
                            source_name: source.to_owned(),
                            trajectory: trajectory_id,
                        });
                    }
                    let path = dir.join(format!("{safe_stem}.json"));
                    tokio::fs::write(&path, bytes)
                        .await
                        .map_err(|e| CorpusError::io(&path, e))?;
                    report.files += 1;
                    for (kind, count) in &counts {
                        *report.losses.entry(kind.clone()).or_default() += count;
                    }
                    let mut line =
                        json!({"trajectory": trajectory_id, "losses": counts}).to_string();
                    line.push('\n');
                    losses_file
                        .write_all(line.as_bytes())
                        .await
                        .map_err(|e| CorpusError::io(&losses_path, e))?;
                }
                Err(error) => {
                    report.failed += 1;
                    report.failures.push(error);
                }
            }
        }
        Ok(())
    })
    .await?;

    if let Some(root) = pending.keys().next() {
        return Err(CorpusError::IncompleteGroup {
            source_name: source.to_owned(),
            root: root.clone(),
        });
    }
    losses_file
        .flush()
        .await
        .map_err(|e| CorpusError::io(&losses_path, e))?;
    Ok(report)
}
