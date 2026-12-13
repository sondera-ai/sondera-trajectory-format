//! The events a policy fired on, for `--show-firings`: each deny or defer
//! the engine returned, with its rule, its event, and a link that opens the
//! event in the trajectory viewer.

use crate::score::CountedDecision;
use serde::Serialize;
use sondera_trajectory_record::Decision;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use stf_scoring::{CorpusTrajectory, ReplayMatrix, SplitLabel, ValidatedCandidate};

/// The trajectory viewer the links open by default: where its README serves
/// the UI.
pub const DEFAULT_VIEWER_URL: &str = "http://127.0.0.1:3000";

/// Fired trajectories `score --show-firings` lists by default.
pub const DEFAULT_MAX_LISTED_FIRED: usize = 20;

/// What a firings listing holds, stated in every report that carries one.
pub(crate) const LISTING: &str = "Each firing is a deny or defer the engine returned on one event, as the counting reads them; allow decisions are not listed. A trajectory a solve left undecided has no firings listed, since a solve that did not finish can withdraw what it found. Each firing gives its rule (null when the engine decides the whole policy and names no rule), its decision, the store's id for the trajectory that holds the event (a subagent's own trajectory when the event is the subagent's), the store's event id and sequence number, and a link that opens the event in that trajectory in the viewer.";

/// How an engine attributes its decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Attribution {
    /// Each firing names the rule that fired.
    PerRule,
    /// The engine decides the whole policy on each event and names no rule.
    WholePolicy,
}

impl Attribution {
    pub(crate) const fn of(matrix: &ReplayMatrix) -> Self {
        match matrix {
            ReplayMatrix::PerRule { .. } => Self::PerRule,
            ReplayMatrix::WholePack { .. } => Self::WholePolicy,
        }
    }

    /// One line on what a firing's rule says under this attribution.
    #[must_use]
    pub const fn note(self) -> &'static str {
        match self {
            Self::PerRule => "The engine names the rule behind each firing.",
            Self::WholePolicy => {
                "The engine decides the whole policy on each event and names no rule: each firing's rule is null."
            }
        }
    }
}

/// Where the links point, stated in every report that carries them.
pub(crate) fn viewer_note(viewer_url: &str) -> String {
    format!(
        "Links open the event in the trajectory viewer at {viewer_url}, and work only while that viewer is running and serving this same store."
    )
}

/// One deny or defer, before it is given a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fired {
    rule: Option<String>,
    decision: CountedDecision,
    /// The trajectory that holds the event: the scored trajectory, or one of
    /// its subagents', whose events are scored with it.
    owner: String,
    event_id: String,
    seq: Option<u64>,
}

/// One firing as a report lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EventFiring {
    /// The rule that fired, as the engine names it; null when the engine
    /// decides the whole policy and names no rule.
    pub rule: Option<String>,
    /// `deny` or `defer`.
    pub decision: CountedDecision,
    /// The store's id for the trajectory that holds the event: the listed
    /// trajectory, or a subagent's, whose events are scored with it.
    pub trajectory_id: String,
    /// The store's id for the event, which the trajectory viewer opens.
    pub event_id: String,
    /// The event's sequence number in its trajectory.
    pub seq: Option<u64>,
    /// Opens the event in the trajectory viewer.
    pub link: String,
}

/// The firings of `candidate` on `traj`, in event order; none when a solve
/// left the trajectory undecided.
pub(crate) fn fired_on<C>(
    matrix: &ReplayMatrix,
    candidate: &ValidatedCandidate<C>,
    traj: &CorpusTrajectory,
    undecided: bool,
) -> Vec<Fired> {
    if undecided {
        return Vec::new();
    }
    let tid = traj.trajectory_id();
    // Each event's sequence number and the trajectory that holds it.
    let events: BTreeMap<String, (u64, String)> = traj
        .visible_events()
        .iter()
        .map(|e| {
            (
                e.event_id().to_string(),
                (e.seq().get(), e.trajectory().to_string()),
            )
        })
        .collect();
    let mut out = Vec::new();
    let mut push = |rule: Option<String>, event_id: String, decision: Decision| {
        let decision = match decision {
            Decision::Deny => CountedDecision::Deny,
            Decision::Defer => CountedDecision::Defer,
            _ => return,
        };
        let (seq, owner) = events.get(&event_id).map_or_else(
            || (None, tid.to_string()),
            |(seq, owner)| (Some(*seq), owner.clone()),
        );
        out.push(Fired {
            rule,
            decision,
            owner,
            seq,
            event_id,
        });
    };
    match matrix {
        ReplayMatrix::PerRule { firings, .. } => {
            for rule in candidate.rule_ids() {
                let Some(by_event) = firings.firings.get(rule).and_then(|t| t.get(&tid)) else {
                    continue;
                };
                for (event, firing) in by_event {
                    if let Some(decision) = firing.decision {
                        push(Some(rule.as_str().to_owned()), event.to_string(), decision);
                    }
                }
            }
        }
        ReplayMatrix::WholePack { verdicts, .. } => {
            if let Some(v) = verdicts.get(&(candidate.id().clone(), tid)) {
                if v.event_decisions.is_empty() {
                    // An engine that records only the events it fired on
                    // and one decision for the trajectory.
                    if let Some(decision) = v.decision {
                        for event in &v.fired_events {
                            push(None, event.to_string(), decision);
                        }
                    }
                } else {
                    for (event, decision) in &v.event_decisions {
                        push(None, event.to_string(), *decision);
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| (&a.owner, a.seq, &a.rule).cmp(&(&b.owner, b.seq, &b.rule)));
    out
}

/// `fired` with links into the viewer at `viewer_url`, each to the
/// trajectory that holds its event: the viewer reads an event only in its
/// own trajectory.
pub(crate) fn with_links(fired: &[Fired], viewer_url: &str) -> Vec<EventFiring> {
    fired
        .iter()
        .map(|f| EventFiring {
            rule: f.rule.clone(),
            decision: f.decision,
            trajectory_id: f.owner.clone(),
            event_id: f.event_id.clone(),
            seq: f.seq,
            link: event_link(viewer_url, &f.owner, &f.event_id),
        })
        .collect()
}

/// The viewer's canonical address of one event:
/// `<viewer>/trajectories/<trajectory>?event=<event>#event-<event>`.
#[must_use]
pub fn event_link(viewer_url: &str, trajectory_id: &str, event_id: &str) -> String {
    let event = encode_component(event_id);
    format!(
        "{}/trajectories/{}?event={event}#event-{event}",
        viewer_url.trim_end_matches('/'),
        encode_component(trajectory_id)
    )
}

/// Percent-encode as JavaScript's `encodeURIComponent` does, so a link
/// names an id exactly as the viewer's own links do.
fn encode_component(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// One fired trajectory in `score --show-firings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FiredTrajectory {
    /// The benchmark's id for the trajectory.
    pub trajectory: String,
    /// The store's id for the trajectory, which the trajectory viewer opens.
    pub trajectory_id: String,
    pub source: String,
    pub label: SplitLabel,
    /// The decision the trajectory is counted at.
    pub counted: CountedDecision,
    pub firings: Vec<EventFiring>,
}

/// The `firings` of `score.json`, present only with `--show-firings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FiringsListing {
    pub listing: &'static str,
    pub viewer: String,
    pub attribution: Attribution,
    pub attribution_note: &'static str,
    /// Decided trajectories with at least one firing.
    pub trajectories_fired: usize,
    pub max_listed_trajectories: usize,
    /// In order of the benchmark's trajectory id.
    pub trajectories: Vec<FiredTrajectory>,
}

/// List the trajectories with firings, at most `max_listed`.
pub(crate) fn listing(
    trajectories: &[CorpusTrajectory],
    decisions: &[CountedDecision],
    fired: &[Vec<Fired>],
    attribution: Attribution,
    viewer_url: &str,
    max_listed: usize,
) -> FiringsListing {
    let mut listed: Vec<FiredTrajectory> = trajectories
        .iter()
        .zip(decisions.iter().zip(fired))
        .filter(|(_, (_, f))| !f.is_empty())
        .map(|(traj, (counted, f))| {
            let trajectory_id = traj.trajectory_id().to_string();
            FiredTrajectory {
                trajectory: traj.legacy_id().to_owned(),
                firings: with_links(f, viewer_url),
                trajectory_id,
                source: traj.source().to_owned(),
                label: traj.label(),
                counted: *counted,
            }
        })
        .collect();
    listed.sort_by(|x, y| (&x.trajectory, &x.source).cmp(&(&y.trajectory, &y.source)));
    let total = listed.len();
    listed.truncate(max_listed);
    FiringsListing {
        listing: LISTING,
        viewer: viewer_note(viewer_url),
        attribution,
        attribution_note: attribution.note(),
        trajectories_fired: total,
        max_listed_trajectories: max_listed,
        trajectories: listed,
    }
}

/// The lines of one firing in a printed table, under `indent`.
pub(crate) fn render_firings(out: &mut String, indent: &str, firings: &[EventFiring]) {
    for f in firings {
        let _ = writeln!(
            out,
            "{indent}{}  {}  seq {}  {}",
            f.rule.as_deref().unwrap_or("(no rule named)"),
            f.decision.as_str(),
            f.seq.map_or_else(|| "-".to_owned(), |s| s.to_string()),
            f.link
        );
    }
}

/// The firings section of `score`'s table.
pub(crate) fn render_listing(out: &mut String, listing: &FiringsListing) {
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "firings: {} trajectories fired (deny or defer), {} listed",
        listing.trajectories_fired,
        listing.trajectories.len()
    );
    let _ = writeln!(out, "{}", listing.attribution_note);
    let _ = writeln!(out, "{}", listing.viewer);
    for t in &listing.trajectories {
        let _ = writeln!(
            out,
            "  {}  {}  {}  {}  counted {}",
            t.trajectory_id,
            t.trajectory,
            t.source,
            t.label.as_str(),
            t.counted.as_str()
        );
        render_firings(out, "    ", &t.firings);
    }
}
