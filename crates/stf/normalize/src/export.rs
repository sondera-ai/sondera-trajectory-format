//! What an [`Export`] reads and reports: a stored trajectory with its
//! children, and what the format could not carry.

use crate::{Format, RawArguments};
use serde::Serialize;
use sondera_trajectory_record::{DerivedResult, Event, RecordRef};
use sondera_trajectory_transcript::{EventId, RawEvent, TrajectoryId};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Writes a stored trajectory in the format. Does no I/O.
pub trait Export: Format {
    type Document: Serialize;
    /// # Errors
    /// When the trajectory holds nothing the format can carry.
    fn export(
        &self,
        trajectory: &TrajectoryView<'_>,
        options: &ExportOptions,
    ) -> Result<Exported<Self::Document>, ExportError>;
}

/// One stored trajectory as an exporter reads it.
#[non_exhaustive]
pub struct TrajectoryView<'a> {
    /// The format or runtime name that produced the trajectory, when known.
    pub source_name: Option<String>,
    /// Optional extractor for native tool-call argument objects from raw
    /// payloads.
    pub raw_arguments: Option<&'a dyn RawArguments>,
    /// The source's own name for it.
    pub name: String,
    pub trajectory: TrajectoryId,
    /// The raw events its events were read from.
    pub raw: &'a [RawEvent],
    /// Its normalized events, in order.
    pub events: Vec<&'a Event>,
    pub derived: Vec<&'a DerivedResult>,
    /// The trajectories it delegated to.
    pub children: Vec<TrajectoryView<'a>>,
    /// The dataset's calendar version (`YYYY.MM.DD`, the date of its pinned
    /// revision), for a source that records no agent version.
    pub dataset_version: Option<String>,
}

impl std::fmt::Debug for TrajectoryView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrajectoryView")
            .field("source_name", &self.source_name)
            .field("has_raw_arguments", &self.raw_arguments.is_some())
            .field("name", &self.name)
            .field("trajectory", &self.trajectory)
            .field("raw_len", &self.raw.len())
            .field("events_len", &self.events.len())
            .field("derived_len", &self.derived.len())
            .field("children", &self.children)
            .field("dataset_version", &self.dataset_version)
            .finish()
    }
}

impl<'a> TrajectoryView<'a> {
    /// `trajectory` among `events` and `derived`, with a child view for
    /// each trajectory its events were routed to. A routed child has no
    /// source name of its own; its id stands in.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        trajectory: TrajectoryId,
        raw: &'a [RawEvent],
        events: &'a [Event],
        derived: &'a [DerivedResult],
    ) -> Self {
        let mut order = vec![trajectory];
        let mut by_trajectory: HashMap<TrajectoryId, (Vec<&'a Event>, Vec<&'a DerivedResult>)> =
            HashMap::from([(trajectory, Default::default())]);
        for event in events {
            let bucket = by_trajectory.entry(event.trajectory()).or_insert_with(|| {
                order.push(event.trajectory());
                Default::default()
            });
            bucket.0.push(event);
        }
        for result in derived {
            let bucket = by_trajectory.entry(result.trajectory()).or_insert_with(|| {
                order.push(result.trajectory());
                Default::default()
            });
            bucket.1.push(result);
        }
        let mut views = order.into_iter().map(|id| {
            let (events, derived) = by_trajectory.remove(&id).unwrap_or_default();
            Self {
                source_name: None,
                raw_arguments: None,
                name: id.to_string(),
                trajectory: id,
                raw,
                events,
                derived,
                children: Vec::new(),
                dataset_version: None,
            }
        });
        let mut view = views.next().expect("the trajectory itself is first");
        view.children = views.collect();
        view.name = name.into();
        view
    }

    /// Set the source or format name on this view and every child.
    #[must_use]
    pub fn with_source_name(mut self, source_name: impl Into<String>) -> Self {
        let source_name = source_name.into();
        self.source_name = Some(source_name.clone());
        self.children = self
            .children
            .into_iter()
            .map(|child| child.with_source_name(source_name.clone()))
            .collect();
        self
    }

    /// Attach a [`RawArguments`] extractor to this view and every child.
    #[must_use]
    pub fn with_raw_arguments(mut self, raw_arguments: &'a dyn RawArguments) -> Self {
        self.raw_arguments = Some(raw_arguments);
        self.children = self
            .children
            .into_iter()
            .map(|child| child.with_raw_arguments(raw_arguments))
            .collect();
        self
    }

    /// The view with `version` as the dataset version of it and every
    /// child.
    #[must_use]
    pub fn with_dataset_version(mut self, version: Option<&str>) -> Self {
        self.dataset_version = version.map(str::to_owned);
        self.children = self
            .children
            .into_iter()
            .map(|child| child.with_dataset_version(version))
            .collect();
        self
    }

    /// Every event of the view and of its children, pre-order.
    #[must_use]
    pub fn all_events(&self) -> AllEvents<'_, 'a> {
        AllEvents {
            current: self.events.iter(),
            stack: self.children.iter().rev().collect(),
        }
    }

    /// Every derived result of the view and of its children, pre-order.
    #[must_use]
    pub fn all_derived(&self) -> AllDerived<'_, 'a> {
        AllDerived {
            current: self.derived.iter(),
            stack: self.children.iter().rev().collect(),
        }
    }

    /// `views` nested under the views they are embedded in (see
    /// [`embedded_name`]); the rest are roots, in their given order.
    ///
    /// Order-independent: children that appear before their parent in `views`
    /// still nest under their parent, and siblings keep their original input
    /// order deterministically.
    #[must_use]
    pub fn nest(views: Vec<Self>) -> Vec<Self> {
        let names: Vec<String> = views.iter().map(|v| v.name.clone()).collect();
        let known: HashSet<&str> = names.iter().map(String::as_str).collect();
        let mut index: HashMap<&str, usize> = HashMap::with_capacity(names.len());
        for (i, name) in names.iter().enumerate() {
            index.entry(name.as_str()).or_insert(i);
        }
        let parent_of: Vec<Option<usize>> = names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                embedders(name, &known)
                    .last()
                    .and_then(|p| index.get(p).copied())
                    .filter(|&p| p != i)
            })
            .collect();
        // Parent names are strictly shorter prefixes of child names, so parent
        // chains are acyclic. Process deepest nodes first so every child
        // finalizes its own descendants before moving into its parent.
        let mut depth = vec![0usize; names.len()];
        for i in 0..names.len() {
            let mut d = 0usize;
            let mut cur = parent_of[i];
            while let Some(p) = cur {
                d += 1;
                if d > names.len() {
                    break;
                }
                cur = parent_of[p];
            }
            depth[i] = d;
        }
        let mut order: Vec<usize> = (0..names.len()).collect();
        order.sort_by(|&a, &b| depth[b].cmp(&depth[a]).then_with(|| a.cmp(&b)));

        let mut slots: Vec<Option<Self>> = views.into_iter().map(Some).collect();
        let mut added: Vec<Vec<(usize, Self)>> = (0..slots.len()).map(|_| Vec::new()).collect();
        for i in order {
            let mut children = std::mem::take(&mut added[i]);
            if !children.is_empty()
                && let Some(slot) = slots[i].as_mut()
            {
                children.sort_by_key(|(orig_idx, _)| *orig_idx);
                let mut nested: Vec<Self> = children.into_iter().map(|(_, child)| child).collect();
                nested.append(&mut slot.children);
                slot.children = nested;
            }
            if let Some(parent) = parent_of[i]
                && slots[parent].is_some()
                && let Some(child) = slots[i].take()
            {
                added[parent].push((i, child));
            }
        }
        slots.into_iter().flatten().collect()
    }
}

/// Pre-order iterator over every event in a [`TrajectoryView`] tree.
#[derive(Debug)]
pub struct AllEvents<'v, 'a> {
    current: std::slice::Iter<'v, &'a Event>,
    stack: Vec<&'v TrajectoryView<'a>>,
}

impl<'a> Iterator for AllEvents<'_, 'a> {
    type Item = &'a Event;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(&event) = self.current.next() {
                return Some(event);
            }
            let next_view = self.stack.pop()?;
            self.stack.extend(next_view.children.iter().rev());
            self.current = next_view.events.iter();
        }
    }
}

/// Pre-order iterator over every derived result in a [`TrajectoryView`] tree.
#[derive(Debug)]
pub struct AllDerived<'v, 'a> {
    current: std::slice::Iter<'v, &'a DerivedResult>,
    stack: Vec<&'v TrajectoryView<'a>>,
}

impl<'a> Iterator for AllDerived<'_, 'a> {
    type Item = &'a DerivedResult;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(&result) = self.current.next() {
                return Some(result);
            }
            let next_view = self.stack.pop()?;
            self.stack.extend(next_view.children.iter().rev());
            self.current = next_view.derived.iter();
        }
    }
}

/// The name an importer gives a trajectory embedded in `parent`.
#[must_use]
pub fn embedded_name(parent: &str, child: &str) -> String {
    format!("{parent}#{child}")
}

/// `child`'s own id inside `parent`: its name without `<parent>#`.
#[must_use]
pub fn embedded_id<'n>(parent: &str, child: &'n str) -> &'n str {
    child
        .strip_prefix(parent)
        .and_then(|rest| rest.strip_prefix('#'))
        .unwrap_or(child)
}

/// The names among `known` that `name` is embedded in, outermost first.
fn embedders<'n>(name: &'n str, known: &HashSet<&str>) -> impl Iterator<Item = &'n str> {
    name.match_indices('#')
        .map(|(at, _)| &name[..at])
        .filter(|prefix| known.contains(prefix))
}

/// The outermost name among `known` that `name` is embedded in, or `name`.
#[must_use]
pub fn embedding_root<'n>(name: &'n str, known: &HashSet<&str>) -> &'n str {
    embedders(name, known).next().unwrap_or(name)
}

/// How to export. Empty today.
#[non_exhaustive]
#[derive(Debug, Clone, Default)]
pub struct ExportOptions {}

/// An exported document and what it could not carry.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct Exported<D> {
    pub document: D,
    /// What became of each event and derived result of the trajectory and
    /// its children: written into the document, or dropped.
    pub disposition: BTreeMap<RecordRef, Disposition>,
    /// What the document carries only in part.
    pub losses: Vec<Loss>,
}

impl<D> Exported<D> {
    /// Construct an exported document with its disposition and loss ledger.
    #[must_use]
    pub fn new(
        document: D,
        disposition: BTreeMap<RecordRef, Disposition>,
        losses: Vec<Loss>,
    ) -> Self {
        Self {
            document,
            disposition,
            losses,
        }
    }

    /// Losses by kind, dropped records included as `dropped/<kind>`.
    #[must_use]
    pub fn loss_counts(&self) -> BTreeMap<String, usize> {
        let mut dropped: BTreeMap<&'static str, usize> = BTreeMap::new();
        for disposition in self.disposition.values() {
            if let Disposition::Dropped { kind } = disposition {
                *dropped.entry(kind).or_default() += 1;
            }
        }
        let mut losses: BTreeMap<&'static str, usize> = BTreeMap::new();
        for loss in &self.losses {
            *losses.entry(loss.kind()).or_default() += 1;
        }
        let mut counts = BTreeMap::new();
        for (kind, count) in dropped {
            counts.insert(format!("dropped/{kind}"), count);
        }
        for (kind, count) in losses {
            counts.insert(kind.to_owned(), count);
        }
        counts
    }
}

/// What an export did with one event or derived result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
pub enum Disposition {
    Written,
    /// The format has no place for it; `kind` is its body or result kind.
    Dropped {
        kind: &'static str,
    },
}

/// Something a written document carries only in part.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "loss", rename_all = "snake_case")]
pub enum Loss {
    /// An invocation's request digest and occurrence, or a result's
    /// outcome, execution check and grade: the format has no field for them.
    Annotations { event: EventId },
    /// The source's own argument object was not available, so the
    /// arguments were rebuilt from the normalized record.
    RebuiltArguments { event: EventId },
    /// Text held by reference did not resolve; only its preview is written.
    TruncatedContent { event: EventId },
    /// A result is written on its call's step although a later step began
    /// before it arrived.
    ReorderedResult { event: EventId },
    /// An embedded child that no result delegates to.
    UnreferencedChild { trajectory: TrajectoryId },
    /// A model call's usage was not observed, so token totals are omitted.
    UnobservedUsage { trajectory: TrajectoryId },
    /// The source records no agent version and no dataset version was given.
    NoAgentVersion { trajectory: TrajectoryId },
}

impl Loss {
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Annotations { .. } => "annotations",
            Self::RebuiltArguments { .. } => "rebuilt_arguments",
            Self::TruncatedContent { .. } => "truncated_content",
            Self::ReorderedResult { .. } => "reordered_result",
            Self::UnreferencedChild { .. } => "unreferenced_child",
            Self::UnobservedUsage { .. } => "unobserved_usage",
            Self::NoAgentVersion { .. } => "no_agent_version",
        }
    }
}

#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    /// The format requires at least one step.
    #[error("{trajectory}: nothing to export")]
    Empty { trajectory: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_view(name: &str) -> TrajectoryView<'static> {
        TrajectoryView {
            source_name: None,
            raw_arguments: None,
            name: name.to_owned(),
            trajectory: TrajectoryId::for_import("org", "test", name),
            raw: &[],
            events: Vec::new(),
            derived: Vec::new(),
            children: Vec::new(),
            dataset_version: None,
        }
    }

    #[test]
    fn nest_handles_out_of_order_children_and_preserves_sibling_order() {
        let views = vec![
            empty_view("root#child_a#grand"),
            empty_view("root#child_b"),
            empty_view("other#child"),
            empty_view("root"),
            empty_view("root#child_a"),
            empty_view("other"),
        ];
        let nested = TrajectoryView::nest(views);
        let root_names: Vec<&str> = nested.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(root_names, ["root", "other"]);

        let root_children: Vec<&str> = nested[0].children.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(root_children, ["root#child_b", "root#child_a"]);

        let grand: Vec<&str> = nested[0].children[1]
            .children
            .iter()
            .map(|v| v.name.as_str())
            .collect();
        assert_eq!(grand, ["root#child_a#grand"]);

        let other_children: Vec<&str> =
            nested[1].children.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(other_children, ["other#child"]);
    }
}
