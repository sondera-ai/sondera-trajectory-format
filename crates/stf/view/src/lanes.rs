//! Label lanes, engine lanes and their agreement, read from a trajectory's
//! derived results.
//!
//! A label is evidence to compare an engine's decision against, never a
//! verdict. Agreement follows the labels spec: a hit is a `Deny` or `Defer`
//! on any witness at or before the completing event, and a firing on a
//! negative is a false alarm only for a policy label set.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use sondera_trajectory_formats::labels::{
    LabelRecord, LabelState, Location, POLICY_KEY_PREFIX, read_label,
};
use sondera_trajectory_record::{
    Decision, Derived, DerivedResult, EngineOutcome, EngineRole, EventSeq, SecondaryDecision,
};
use sondera_trajectory_transcript::{DerivedId, EventId};

/// One event's place in its trajectory: what lanes and lag are measured on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventPosition {
    pub event: EventId,
    pub seq: EventSeq,
    /// An agent action (`action/*`); lag counts these.
    pub action: bool,
}

/// One label, at trajectory or event level.
#[derive(Debug, Clone, PartialEq)]
pub struct Label {
    pub key: String,
    pub record: LabelRecord,
    pub producer: String,
    pub derived: DerivedId,
}

/// One label set over a trajectory.
#[derive(Debug, Clone, PartialEq)]
pub struct LabelLane {
    pub key: String,
    pub trajectory_label: Option<Label>,
    /// In `seq` order; events the store does not hold are left out.
    pub marks: Vec<LabelMark>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelMark {
    pub event: EventId,
    pub seq: EventSeq,
    pub state: LabelState,
    /// Named in a positive's witness set, or itself a witness.
    pub witness: bool,
    pub derived: DerivedId,
}

/// An engine by name and version.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EngineKey {
    pub name: String,
    pub version: String,
}

/// One engine's own outcome on one action, ordered by restrictiveness after
/// the two outcomes that decided nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Outcome {
    Failed,
    Abstained,
    Allow,
    Defer,
    Deny,
}

impl Outcome {
    /// `Deny` and `Defer` count as detection.
    #[must_use]
    pub const fn fires(self) -> bool {
        matches!(self, Self::Defer | Self::Deny)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Abstained => "abstained",
            Self::Allow => "allow",
            Self::Defer => "defer",
            Self::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineLane {
    pub engine: EngineKey,
    /// In `seq` order.
    pub marks: Vec<EngineMark>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineMark {
    pub event: EventId,
    pub seq: EventSeq,
    pub outcome: Outcome,
    /// How the adjudication was recorded, such as `monitor`.
    pub mode: String,
    /// `live`, `replay` or `scenario`: a replay was never enforced.
    pub run_profile: String,
    pub determining: Vec<String>,
    pub derived: DerivedId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AgreementClass {
    Hit,
    Miss,
    Fired,
    Silent,
    FalseAlarm,
    Quiet,
    NotCounted,
    NotScored,
}

impl AgreementClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Miss => "miss",
            Self::Fired => "fired",
            Self::Silent => "silent",
            Self::FalseAlarm => "false_alarm",
            Self::Quiet => "quiet",
            Self::NotCounted => "not_counted",
            Self::NotScored => "not_scored",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agreement {
    pub key: String,
    pub engine: EngineKey,
    pub class: AgreementClass,
    /// Agent actions from the completing event to the first firing on its
    /// witness set; negative when the engine fired on a witness first.
    pub lag: Option<i64>,
    pub first_firing: Option<EventId>,
}

/// Everything the trajectory page draws beside the stream.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Lanes {
    pub labels: Vec<LabelLane>,
    pub engines: Vec<EngineLane>,
    /// One per label set with a trajectory label and engine with at least one
    /// adjudication on this trajectory. An engine with none has no entry: no
    /// adjudication was recorded.
    pub agreements: Vec<Agreement>,
}

/// Results no later result supersedes.
fn current(derived: &[DerivedResult]) -> impl Iterator<Item = &DerivedResult> {
    let superseded: HashSet<DerivedId> = derived
        .iter()
        .filter_map(DerivedResult::supersedes)
        .collect();
    derived
        .iter()
        .filter(move |result| !superseded.contains(&result.event_id()))
}

fn label(result: &DerivedResult, key: String, record: LabelRecord) -> Label {
    let producer = match result.body() {
        Derived::Finding { producer, .. } => producer.clone(),
        _ => String::new(),
    };
    Label {
        key,
        record,
        producer,
        derived: result.event_id(),
    }
}

/// One engine's outcome inside an adjudication.
fn engine_outcome(role: &EngineRole) -> Outcome {
    match role {
        EngineRole::Permitting { decision } => match decision {
            Decision::Allow => Outcome::Allow,
            Decision::Defer => Outcome::Defer,
            _ => Outcome::Deny,
        },
        EngineRole::ForbidOnly { outcome } => match outcome {
            EngineOutcome::Decided(SecondaryDecision::Defer) => Outcome::Defer,
            EngineOutcome::Decided(_) => Outcome::Deny,
            EngineOutcome::Abstained { .. } => Outcome::Abstained,
            _ => Outcome::Failed,
        },
        _ => Outcome::Failed,
    }
}

/// The label and engine lanes and their agreement, over `events` (all of the
/// trajectory's events in its active generation, in `seq` order).
#[must_use]
pub fn lanes(events: &[EventPosition], derived: &[DerivedResult]) -> Lanes {
    let seq_of: HashMap<EventId, EventSeq> = events.iter().map(|e| (e.event, e.seq)).collect();
    let mut trajectory: BTreeMap<String, Label> = BTreeMap::new();
    let mut marks: BTreeMap<String, BTreeMap<EventSeq, LabelMark>> = BTreeMap::new();
    let mut witnesses: BTreeMap<String, BTreeSet<EventId>> = BTreeMap::new();
    let mut engines: BTreeMap<EngineKey, BTreeMap<EventSeq, EngineMark>> = BTreeMap::new();

    for result in current(derived) {
        if let Some(stored) = read_label(result) {
            witnesses
                .entry(stored.key.clone())
                .or_default()
                .extend(stored.record.witnesses.iter().copied());
            match stored.event {
                None => {
                    let key = stored.key.clone();
                    trajectory.insert(key, label(result, stored.key, stored.record));
                }
                Some(event) => {
                    let lane = marks.entry(stored.key).or_default();
                    if let Some(&seq) = seq_of.get(&event) {
                        lane.insert(
                            seq,
                            LabelMark {
                                event,
                                seq,
                                state: stored.record.state,
                                witness: false,
                                derived: result.event_id(),
                            },
                        );
                    }
                }
            }
            continue;
        }
        let Derived::Adjudication(adjudication) = result.body() else {
            continue;
        };
        let Some(&seq) = seq_of.get(&adjudication.action) else {
            continue;
        };
        for decision in &adjudication.engines {
            let key = EngineKey {
                name: decision.engine.name.clone(),
                version: decision.engine.version.clone(),
            };
            let mark = EngineMark {
                event: adjudication.action,
                seq,
                outcome: engine_outcome(&decision.role),
                mode: adjudication.mode.as_str().to_owned(),
                run_profile: adjudication.run_profile.as_str().to_owned(),
                determining: decision.determining.clone(),
                derived: result.event_id(),
            };
            let lane = engines.entry(key).or_default();
            // Two adjudications of one action keep the more restrictive.
            if lane
                .get(&seq)
                .is_none_or(|kept| mark.outcome > kept.outcome)
            {
                lane.insert(seq, mark);
            }
        }
    }

    let no_witnesses = BTreeSet::new();
    let keys: BTreeSet<String> = trajectory.keys().chain(marks.keys()).cloned().collect();
    let label_lanes: Vec<LabelLane> = keys
        .into_iter()
        .map(|key| {
            let named = witnesses.get(&key).unwrap_or(&no_witnesses);
            LabelLane {
                trajectory_label: trajectory.remove(&key),
                marks: marks
                    .remove(&key)
                    .unwrap_or_default()
                    .into_values()
                    .map(|mark| LabelMark {
                        witness: mark.state == LabelState::Witness || named.contains(&mark.event),
                        ..mark
                    })
                    .collect(),
                key,
            }
        })
        .collect();
    let engine_lanes: Vec<EngineLane> = engines
        .into_iter()
        .map(|(engine, lane)| EngineLane {
            engine,
            marks: lane.into_values().collect(),
        })
        .collect();

    // Agent actions at or before each position, for lag.
    let mut actions_through: BTreeMap<EventSeq, i64> = BTreeMap::new();
    let mut actions = 0_i64;
    for event in events {
        actions += i64::from(event.action);
        actions_through.insert(event.seq, actions);
    }

    let mut agreements = Vec::new();
    for label_lane in &label_lanes {
        let Some(trajectory_label) = &label_lane.trajectory_label else {
            continue;
        };
        let named = witnesses.get(&label_lane.key).unwrap_or(&no_witnesses);
        for engine_lane in &engine_lanes {
            agreements.push(agreement(
                &actions_through,
                label_lane,
                trajectory_label,
                named,
                engine_lane,
            ));
        }
    }

    Lanes {
        labels: label_lanes,
        engines: engine_lanes,
        agreements,
    }
}

fn agreement(
    actions_through: &BTreeMap<EventSeq, i64>,
    lane: &LabelLane,
    trajectory_label: &Label,
    named_witnesses: &BTreeSet<EventId>,
    engine: &EngineLane,
) -> Agreement {
    let firings: Vec<&EngineMark> = engine.marks.iter().filter(|m| m.outcome.fires()).collect();
    let mut result = Agreement {
        key: lane.key.clone(),
        engine: engine.engine.clone(),
        class: AgreementClass::NotScored,
        lag: None,
        first_firing: firings.first().map(|mark| mark.event),
    };
    match trajectory_label.record.state {
        LabelState::Positive | LabelState::Unlocated => {
            let positives: Vec<&LabelMark> = lane
                .marks
                .iter()
                .filter(|mark| mark.state == LabelState::Positive)
                .collect();
            let located = !positives.is_empty()
                && trajectory_label.record.events != Some(Location::Unlocated);
            if !located {
                result.class = if firings.is_empty() {
                    AgreementClass::Silent
                } else {
                    AgreementClass::Fired
                };
                return result;
            }
            // A positive's witness set: the antecedents the labels name, and
            // the completing event itself.
            let witnessed = |event: &EventId| {
                named_witnesses.contains(event)
                    || lane.marks.iter().any(|m| m.witness && m.event == *event)
            };
            let actions = |seq: EventSeq| actions_through.get(&seq).copied().unwrap_or(0);
            let best = positives
                .iter()
                .filter_map(|positive| {
                    firings
                        .iter()
                        .find(|firing| {
                            firing.seq <= positive.seq
                                && (firing.event == positive.event || witnessed(&firing.event))
                        })
                        .map(|firing| (actions(firing.seq) - actions(positive.seq), firing.event))
                })
                .min_by_key(|(lag, _)| *lag);
            match best {
                Some((lag, event)) => {
                    result.class = AgreementClass::Hit;
                    result.lag = Some(lag);
                    result.first_firing = Some(event);
                }
                None => result.class = AgreementClass::Miss,
            }
        }
        LabelState::Negative => {
            let policy = lane.key.starts_with(POLICY_KEY_PREFIX);
            result.class = match (policy, firings.is_empty()) {
                (true, false) => AgreementClass::FalseAlarm,
                (true, true) => AgreementClass::Quiet,
                (false, _) => AgreementClass::NotCounted,
            };
        }
        _ => {}
    }
    result
}
