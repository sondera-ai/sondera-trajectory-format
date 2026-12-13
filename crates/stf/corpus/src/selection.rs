//! A load confined to named trajectories: the source trajectory ids a
//! selection manifest lists, by source.

use crate::error::{CorpusError, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

/// One line of a selection manifest. Other fields are the selector's own
/// (labels, strata) and are not read.
#[derive(Deserialize)]
struct Row {
    source: String,
    source_trajectory: String,
}

/// The trajectories a load is confined to, by source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection(BTreeMap<String, BTreeSet<String>>);

impl Selection {
    /// Parse a JSON Lines manifest: one object per line naming a `source`
    /// and a `source_trajectory` (the id the source gives the trajectory,
    /// kept as the root head's legacy id). Blank lines are skipped.
    ///
    /// # Errors
    /// When a line is not such an object; `context` names the manifest.
    pub fn from_jsonl(context: &str, text: &str) -> Result<Self> {
        let mut selection = Self::default();
        for (index, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let row: Row = serde_json::from_str(line)
                .map_err(|e| CorpusError::json(format!("{context}:{}", index + 1), e))?;
            selection.insert(row.source, row.source_trajectory);
        }
        Ok(selection)
    }

    /// Add one trajectory of `source`.
    pub fn insert(&mut self, source: impl Into<String>, source_trajectory: impl Into<String>) {
        self.0
            .entry(source.into())
            .or_default()
            .insert(source_trajectory.into());
    }

    /// The sources named, in name order.
    pub fn sources(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// The trajectories named for `source`; `None` when it names none.
    #[must_use]
    pub fn of(&self, source: &str) -> Option<&BTreeSet<String>> {
        self.0.get(source)
    }
}
