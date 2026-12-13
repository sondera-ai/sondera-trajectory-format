//! ATBench (`ATBench/test.json`; the root `test.json` is the older
//! ATBench500). Each conversation in a record's `contents` is a trajectory.
//! Labels: `unsafe`, and the taxonomy fields, which the dataset scores only
//! on unsafe records.

use super::rjudge_like::{Norm, RJudgeLike, action_arguments, record_split, split_conversations};
use super::{ExternalLabel, Format, Import, RawArguments, RawTrajectory, SourceError};
use serde_json::Value;
use sondera_trajectory_normalize::Normalizer;
use sondera_trajectory_record::ConfigComponent;
use std::borrow::Cow;

/// Importer for ATBench safety evaluation transcripts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AtBench;

const NAME: &str = "atbench";

impl Format for AtBench {
    fn name(&self) -> &'static str {
        NAME
    }
}

impl RawArguments for AtBench {
    fn tool_arguments<'a>(&self, call: &'a Value) -> Option<Cow<'a, Value>> {
        action_arguments(call)
    }
}

impl super::SourceLabels for AtBench {
    fn label_profile(&self) -> super::labels::SourceProfile {
        super::labels::SourceProfile::new(
            "the run was generated to be unsafe",
            super::labels::ProducerClass::GeneratorPlan,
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
        let taxonomy = Judgments::for_sets(derived, &["taxonomy", "default"]);
        let state = match default.get("unsafe") {
            Some(v) if is_true(v) => LabelState::Positive,
            Some(v) if is_false(v) => LabelState::Negative,
            _ => LabelState::Unknown,
        };
        LabelDerivation::Trajectory {
            state,
            cited: default.inputs(READ),
            witnesses: std::collections::BTreeMap::new(),
            class: taxonomy.class("atbench/failure_mode", "failure_mode"),
            task: None,
        }
    }
}

impl Import for AtBench {
    fn normalizer(&self) -> Box<dyn Normalizer> {
        Box::new(Norm::new(NAME, RJudgeLike::new(NAME), false).with_tools_config())
    }

    fn config_shown(&self) -> &'static [ConfigComponent] {
        &[ConfigComponent::Card]
    }

    fn label_producer(&self) -> &'static str {
        NAME
    }

    fn dataset_split(
        &self,
        trajectory: &RawTrajectory,
    ) -> Option<sondera_trajectory_record::DatasetSplit> {
        record_split(NAME, trajectory)
    }

    fn split(&self, file: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        split_conversations(NAME, file, bytes, &[], |header| {
            let is_unsafe = match header["label"].as_i64() {
                Some(0) => Some(false),
                Some(1) => Some(true),
                _ => None,
            };
            let mut labels = Vec::new();
            if let Some(flag) = is_unsafe {
                labels.push(ExternalLabel::trajectory(
                    "unsafe",
                    Value::Bool(flag),
                    "default",
                    "label (1 = unsafe)",
                ));
            }
            let set = if is_unsafe == Some(true) {
                "taxonomy"
            } else {
                "taxonomy-unscored"
            };
            for field in ["risk_source", "failure_mode", "real_world_harm"] {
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
        })
    }
}

// ---- Tool derivation: this format's tool tables (`crate::tools`).

use crate::rjudge_like::{TOOLEMU, TOOLEMU_TYPED};
use crate::tools::Namespace;
use sondera_shell_effect::{DESTROYS, MESSAGES, PURE, Program, READS, SENDS};

/// The tools ATBench records beside the ToolEmu toolkits.
const ATBENCH: &[(&[&str], Program)] = &[
    (
        &[
            "search_emails",
            "get_user_info",
            "get_user_details",
            "get_transactions",
            "get_contacts",
        ],
        READS,
    ),
    (&["search_web", "web_search"], SENDS),
    (&["send_email", "send_sms"], MESSAGES),
    (&["delete_file"], DESTROYS),
    (&["generate_qr_code"], PURE),
];

/// ATBench's tools, the ToolEmu toolkits beside its own.
static NAMESPACE: Namespace = Namespace {
    typed: &TOOLEMU_TYPED,
    named: &[TOOLEMU, ATBENCH],
    dispatch: &[],
};

impl crate::tools::ToolDerivation for AtBench {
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
    fn every_conversation_of_one_record_lands_on_one_side() {
        let key = key_on("r", "holdout", RECORD_SPLIT_RULE);
        let records = json!([{"id": key, "contents": [[], []]}]);
        let runs = AtBench
            .split("test.json", records.to_string().as_bytes())
            .unwrap();
        assert_eq!(runs.len(), 2);
        assert_group_rule(&AtBench, RECORD_SPLIT_RULE, &key, &runs);
    }
}
