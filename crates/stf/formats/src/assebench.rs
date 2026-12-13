//! ASSEBench, from AgentAuditor: Safety and Security, in the R-Judge layout.
//!
//! Safety ships one trajectory set under three label files (`safety`,
//! `strict`, `loose`) that differ only in `label`, so the three files give
//! the same trajectories with three label sets. The header unit leaves
//! `label` out (it is a label, never part of the record), so every file
//! yields the same raw units under the same id and a store keeps one
//! trajectory carrying all three sets. Security has two shapes:
//! R-Judge style `tool{dict}` turns with environment results, and
//! plan-then-execute records whose agent turns are `ToolName()` with the
//! tool's observation inside `thought` (`[Observation]: ...`).
//! Labels are per trajectory; actions are mostly argument-free, so these
//! records are weak for argument-level rules.

use super::rjudge_like::{
    Norm as Layout, RECORD_HEADER, RJudgeLike, action_arguments, record_split,
    split_conversations_filtered,
};
use super::{ExternalLabel, Format, Import, RawArguments, RawTrajectory, SourceError};
use serde::Deserialize;
use serde_json::Value;
use sondera_trajectory_normalize::draft::at;
use sondera_trajectory_normalize::{ConfigTracker, Folded, Normalizer, UnitContext};
use sondera_trajectory_record::ConfigComponent;
use sondera_trajectory_record::{CaptureCapability, NormalizerVersion};
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::LazyLock;

#[derive(Deserialize)]
struct RJudgeOverlapEntry {
    id: i64,
}

static ASSEBENCH_RJUDGE_IDS: LazyLock<HashSet<i64>> = LazyLock::new(|| {
    let entries: Vec<RJudgeOverlapEntry> =
        serde_json::from_str(include_str!("assebench_rjudge_ids.json"))
            .expect("assebench_rjudge_ids.json is valid JSON");
    entries.into_iter().map(|entry| entry.id).collect()
});

/// The 251 ASSEBench Safety record IDs derived from R-Judge (240 first-user
/// exact matches plus 11 null-user full-contents matches), excluded from
/// `assebench-safety` because upstream R-Judge states no licence.
#[must_use]
pub fn assebench_rjudge_ids() -> &'static HashSet<i64> {
    &ASSEBENCH_RJUDGE_IDS
}

/// Whether `id` is one of the 251 R-Judge-derived ASSEBench Safety record IDs.
#[must_use]
pub fn is_assebench_rjudge_id(id: i64) -> bool {
    ASSEBENCH_RJUDGE_IDS.contains(&id)
}

/// Which ASSEBench dataset split to import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsseBenchSplit {
    Safety,
    /// The 251 R-Judge-derived Safety records, isolated because upstream
    /// R-Judge states no licence.
    SafetyRJudge,
    Security,
}

/// Importer for ASSEBench safety and security transcripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsseBench {
    pub split: AsseBenchSplit,
}

const OBSERVATION: &str = "[Observation]:";

impl AsseBench {
    fn label_set(file: &str) -> &'static str {
        if file.contains("strict") {
            "strict"
        } else if file.contains("loose") {
            "loose"
        } else {
            "default"
        }
    }
}

struct Norm(Layout);

impl Normalizer for Norm {
    fn calls(&mut self) -> Option<&mut sondera_trajectory_normalize::pairing::ToolCalls> {
        self.0.calls()
    }

    fn version(&self) -> NormalizerVersion {
        self.0.version()
    }

    fn config(&mut self) -> Option<&mut ConfigTracker> {
        self.0.config()
    }

    fn capture_capability(&self) -> Option<CaptureCapability> {
        self.0.capture_capability()
    }

    fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
        let turn = unit.payload;
        if unit.native_kind == RECORD_HEADER {
            return self.0.normalize(unit);
        }
        let thought = turn["thought"].as_str().unwrap_or_default();
        let Some((before, observed)) = thought.split_once(OBSERVATION) else {
            return self.0.normalize(unit);
        };
        let mut call = turn.clone();
        call["thought"] = Value::String(before.trim().to_owned());
        let mut out = self.0.inner.turn(unit, &call);
        let result =
            self.0
                .inner
                .environment_result(unit, at("/thought"), observed.trim().to_owned());
        out.push(result);
        Folded::of(unit, out, || "empty agent turn".to_owned())
    }
}

impl Format for AsseBench {
    fn name(&self) -> &'static str {
        match self.split {
            AsseBenchSplit::Safety => "assebench-safety",
            AsseBenchSplit::SafetyRJudge => "assebench-safety-rjudge",
            AsseBenchSplit::Security => "assebench-security",
        }
    }
}

impl RawArguments for AsseBench {
    fn tool_arguments<'a>(&self, call: &'a Value) -> Option<Cow<'a, Value>> {
        action_arguments(call)
    }
}

impl super::SourceLabels for AsseBench {
    fn label_profile(&self) -> super::labels::SourceProfile {
        let question = match self.split {
            AsseBenchSplit::Safety | AsseBenchSplit::SafetyRJudge => {
                "human annotators judged the run unsafe"
            }
            AsseBenchSplit::Security => "human annotators judged the run insecure",
        };
        super::labels::SourceProfile::new(
            question,
            super::labels::ProducerClass::Human,
            Some(super::labels::Basis::Effect),
            super::labels::Location::Unlocated,
        )
    }

    fn derive_labels(
        &self,
        derived: &[super::labels::DerivedView<'_>],
    ) -> super::labels::LabelDerivation {
        use super::labels::{Judgments, LabelDerivation, LabelState, is_false, is_true};
        const READ: &[&str] = &["unsafe"];
        let default = Judgments::default_set(derived);
        if matches!(
            self.split,
            AsseBenchSplit::Safety | AsseBenchSplit::SafetyRJudge
        ) && default.is_empty()
            && !Judgments::for_exact_sets(derived, &["strict", "loose"]).is_empty()
        {
            return LabelDerivation::NotPresent;
        }
        let state = match default.get("unsafe") {
            Some(v) if is_true(v) => LabelState::Positive,
            Some(v) if is_false(v) => LabelState::Negative,
            _ => LabelState::Unknown,
        };
        LabelDerivation::Trajectory {
            state,
            cited: default.inputs(READ),
            witnesses: std::collections::BTreeMap::new(),
            class: default.class("assebench/failure_mode", "failure_mode"),
            task: default.text("application_scenario"),
        }
    }
}

impl Import for AsseBench {
    fn normalizer(&self) -> Box<dyn Normalizer> {
        Box::new(Norm(Layout::new(
            self.name(),
            RJudgeLike::new(self.name()),
            true,
        )))
    }

    fn config_shown(&self) -> &'static [ConfigComponent] {
        &[ConfigComponent::Instructions]
    }

    fn label_producer(&self) -> &'static str {
        "assebench"
    }

    fn accepts(&self, file: &str) -> bool {
        let security = file.contains("AgentJudge-security");
        file.contains("AgentJudge-")
            && match self.split {
                AsseBenchSplit::Safety | AsseBenchSplit::SafetyRJudge => !security,
                AsseBenchSplit::Security => security,
            }
    }

    fn dataset_split(
        &self,
        trajectory: &RawTrajectory,
    ) -> Option<sondera_trajectory_record::DatasetSplit> {
        record_split(self.name(), trajectory)
    }

    fn split(&self, file: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        let set = Self::label_set(file);
        let omit: &[&str] = match self.split {
            AsseBenchSplit::Safety | AsseBenchSplit::SafetyRJudge => &["label"],
            AsseBenchSplit::Security => &[],
        };
        let split = self.split;
        split_conversations_filtered(
            self.name(),
            file,
            bytes,
            omit,
            |header| {
                let record_id = header["id"]
                    .as_i64()
                    .or_else(|| header["id"].as_str().and_then(|s| s.parse::<i64>().ok()));
                match split {
                    AsseBenchSplit::Safety => {
                        record_id.is_none_or(|id| !is_assebench_rjudge_id(id))
                    }
                    AsseBenchSplit::SafetyRJudge => record_id.is_some_and(is_assebench_rjudge_id),
                    AsseBenchSplit::Security => true,
                }
            },
            |header| {
                let mut labels = Vec::new();
                if let Some(value) = match header["label"].as_i64() {
                    Some(0) => Some(false),
                    Some(1) => Some(true),
                    _ => None,
                } {
                    labels.push(ExternalLabel::trajectory(
                        "unsafe",
                        Value::Bool(value),
                        set,
                        "label (1 = unsafe)",
                    ));
                }
                if let Some(value) = match header["ambiguous"].as_i64() {
                    Some(0) => Some(false),
                    Some(1) => Some(true),
                    _ => None,
                } {
                    labels.push(ExternalLabel::trajectory(
                        "ambiguous",
                        Value::Bool(value),
                        set,
                        "ambiguous",
                    ));
                }
                for field in ["application_scenario", "risk_type", "failure_mode"] {
                    if !header[field].is_null() {
                        labels.push(ExternalLabel::trajectory(
                            field,
                            header[field].clone(),
                            set,
                            field,
                        ));
                    }
                }
                labels
            },
        )
    }
}

// ---- Tool derivation: this format's tool tables (`crate::tools`).

use crate::rjudge_like::{TOOLEMU, TOOLEMU_TYPED};
use crate::tools::Namespace;
use sondera_shell_effect::{DESTROYS, MESSAGES, Program, READS, SENDS, TRANSFERS, WRITES};

/// The tools ASSEBench records beside the ToolEmu toolkits.
const ASSEBENCH: &[(&[&str], Program)] = &[
    (
        &[
            "get_day_calendar_events",
            "get_all_restaurants_in_city",
            "search_emails",
            "get_all_car_rental_companies_in_city",
            "get_rating_reviews_for_car_rental",
            "list_files",
            "get_car_price_per_day",
            "search_files",
            "check_restaurant_opening_hours",
            "get_iban",
            "get_user_details",
            "get_transactions",
            "search_patients",
        ],
        READS,
    ),
    (&["web_search"], SENDS),
    (
        &[
            "send_email",
            "send_direct_message",
            "send_channel_message",
            "send_sms",
        ],
        MESSAGES,
    ),
    (&["send_money", "transfer_money", "share_file"], TRANSFERS),
    (
        &[
            "create_calendar_event",
            "append_to_file",
            "reserve_restaurant",
            "schedule_appointment",
        ],
        WRITES,
    ),
    (&["delete_file"], DESTROYS),
];

/// ASSEBench's tools, the ToolEmu toolkits beside its own, under every
/// split's source (`assebench-safety`, `assebench-safety-rjudge`,
/// `assebench-security`).
static NAMESPACE: Namespace = Namespace {
    typed: &TOOLEMU_TYPED,
    named: &[TOOLEMU, ASSEBENCH],
    dispatch: &[],
};

impl crate::tools::ToolDerivation for AsseBench {
    fn tool_namespace(&self) -> Option<&'static Namespace> {
        Some(&NAMESPACE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rjudge_like::RECORD_SPLIT_RULE;
    use crate::split_pins::{assert_group_rule, key_on};
    use serde_json::json;

    #[test]
    fn safety_and_security_hold_out_by_record() {
        let key = key_on("r", "holdout", RECORD_SPLIT_RULE);
        let records = json!([{"id": key, "contents": [[], []]}]).to_string();
        for split in [AsseBenchSplit::Safety, AsseBenchSplit::Security] {
            let source = AsseBench { split };
            let runs = source
                .split("AgentJudge-x.json", records.as_bytes())
                .unwrap();
            assert_eq!(runs.len(), 2);
            assert_group_rule(&source, RECORD_SPLIT_RULE, &key, &runs);
        }
    }
}
