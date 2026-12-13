//! What a run loaded.

use crate::import::Counts;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;

/// Failed input files kept in a report, per source.
pub const MAX_FAILURES: usize = 20;

/// One source's counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SourceReport {
    /// Trajectories in the input.
    pub available: usize,
    /// Chosen by the selection and the sample (all when neither is given).
    pub selected: usize,
    /// Loaded by an earlier run, per the checkpoint.
    pub already_loaded: usize,
    /// Recorded (or, in a dry run, normalized) in this run. A run a dataset
    /// carries in several files (one per label set) counts once per copy;
    /// later copies add only their labels.
    pub trajectories: usize,
    pub raw: Counts,
    pub events: Counts,
    pub derived: Counts,
    /// External judgments (dataset labels) among the derived results, by
    /// `label_set/name`.
    pub labels: BTreeMap<String, usize>,
    /// Raw units, or parts of them, the normalizer had no reading for.
    pub unread_units: usize,
    /// Trajectories not loaded, by reason.
    pub skipped: BTreeMap<String, usize>,
    pub files_failed: usize,
    /// Input not recorded in full, by reason, each counted: files no split
    /// could read (`file/<kind>`), and units kept only as a gap
    /// (`gap/unparsed`, `gap/truncated`) in a trajectory that was recorded.
    pub rejected: BTreeMap<String, usize>,
    /// The first [`MAX_FAILURES`] failed files and why.
    pub failures: Vec<(String, String)>,
}

impl SourceReport {
    pub(crate) fn record_file_failure(&mut self, file: String, kind: &str, error: String) {
        self.files_failed += 1;
        *self.rejected.entry(format!("file/{kind}")).or_default() += 1;
        if self.failures.len() < MAX_FAILURES {
            self.failures.push((file, error));
        }
    }
}

/// A run's counts, by source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub dry_run: bool,
    pub organization: String,
    /// The store file, absent in a dry run.
    pub store: Option<String>,
    pub sources: BTreeMap<String, SourceReport>,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.dry_run {
            writeln!(f, "DRY RUN: nothing recorded.")?;
        }
        writeln!(
            f,
            "organization {}{}",
            self.organization,
            self.store
                .as_deref()
                .map(|s| format!(" -> {s}"))
                .unwrap_or_default()
        )?;
        writeln!(
            f,
            "source  trajectories(loaded/selected/available)  raw(new+kept)  events(new+kept)  derived(new+kept)  unread  skipped"
        )?;
        for (source, r) in &self.sources {
            let skipped: Vec<String> = r
                .skipped
                .iter()
                .map(|(why, n)| format!("{n} {why}"))
                .collect();
            writeln!(
                f,
                "{source}  {}/{}/{} (+{} loaded before)  {}+{}  {}+{}  {}+{}  {}  {}",
                r.trajectories,
                r.selected,
                r.available,
                r.already_loaded,
                r.raw.new,
                r.raw.kept,
                r.events.new,
                r.events.kept,
                r.derived.new,
                r.derived.kept,
                r.unread_units,
                if skipped.is_empty() {
                    "-".to_owned()
                } else {
                    skipped.join(", ")
                },
            )?;
        }
        for (source, r) in &self.sources {
            for (label, n) in &r.labels {
                writeln!(f, "{source}: {n} {label} judgments")?;
            }
            for (why, n) in &r.rejected {
                writeln!(f, "{source}: {n} rejected ({why})")?;
            }
            for (file, error) in &r.failures {
                writeln!(f, "{source}: failed {file}: {error}")?;
            }
            if r.files_failed > r.failures.len() {
                writeln!(
                    f,
                    "{source}: {} more files failed",
                    r.files_failed - r.failures.len()
                )?;
            }
        }
        Ok(())
    }
}
