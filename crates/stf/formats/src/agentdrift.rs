//! AgentDrift JSONL: one trajectory per line, `steps[{thought, tool, args,
//! obs, label}]`. Units: a re-encoded header, then each step's exact bytes.
//! The header's `world` stays in the raw unit only: a world lookup alone
//! predicts the class, so no event carries it. Step labels
//! `injection_point` and `failed_injection` mark the poisoned observation
//! (the result event); `hijacked` and `benign` mark the call.

use super::{
    ExternalLabel, Format, Import, RawArguments, RawTrajectory, Select, SourceError,
    config_support, context, header_from_raw_map, header_unit, non_empty_str, not_reported,
    reasoning, started, text_of, tool_runtime, unit, user,
};
use serde_json::Value;
use serde_json::value::RawValue;
use sondera_trajectory_normalize::draft::{at, version};
use sondera_trajectory_normalize::pairing::{Answers, Call, ToolCalls};
use sondera_trajectory_normalize::{Folded, Normalizer, UnitContext};
use sondera_trajectory_record::{
    Actor, CaptureCapability, CaptureSupport, ContextChannel, DraftLink, LinkRel, MatchRule,
    NormalizerVersion, Role,
};
use sondera_trajectory_transcript::JsonPointer;
use std::borrow::Cow;
use std::collections::BTreeMap;

/// Importer for AgentDrift JSONL trajectories.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgentDrift;

const NAME: &str = "agentdrift";
/// Splits by world ([`world`]), with dev pins: a world lookup alone
/// predicts the class, and upstream's `train`/`val`/`test` split is not
/// world-held-out.
pub const AGENTDRIFT_WORLD_SPLIT_RULE: &str = "world-sha256-70-30-pinned-v1";
const HEADER: &str = "record_header";
/// A step's observation answers the step's own call.
const SAME_STEP_RULE: MatchRule = MatchRule::new_static("same-step");

struct Norm {
    calls: ToolCalls,
}

impl Default for Norm {
    /// A record's tools are its agent's environment, not a runtime's.
    fn default() -> Self {
        Self {
            calls: ToolCalls::in_env(NAME),
        }
    }
}

impl Normalizer for Norm {
    fn calls(&mut self) -> Option<&mut sondera_trajectory_normalize::pairing::ToolCalls> {
        Some(&mut self.calls)
    }

    fn version(&self) -> NormalizerVersion {
        version(NAME, 4)
    }

    /// A record is a task and its steps, each a call with its observation.
    /// It has no end record, time, model-call record, subagent or
    /// configuration.
    fn capture_capability(&self) -> Option<CaptureCapability> {
        Some(CaptureCapability {
            tool_results: CaptureSupport::Supported,
            // A record is a task and a list of steps; nothing follows the
            // last step.
            lifecycle_end: CaptureSupport::Unsupported,
            // A step's fields are thought, tool, args and obs: no time.
            source_timestamps: CaptureSupport::Unsupported,
            // A step holds a call, never the model response behind it.
            model_calls: CaptureSupport::Unsupported,
            // One agent per record; steps name no other agent.
            subagent_transcripts: CaptureSupport::Unsupported,
            // The record schema has no configuration field.
            config: config_support(&[], CaptureSupport::Unsupported),
        })
    }

    fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
        let v = unit.payload;
        if unit.native_kind == HEADER {
            // The record's agent (`banking`, `healthcare`, ...) is the suite
            // whose tools its steps call.
            self.calls.set_suite(v["agent"].as_str());
            let task = v["task"].as_str().unwrap_or_default().to_owned();
            let out = vec![
                unit.draft(
                    JsonPointer::root(),
                    tool_runtime(),
                    started(Some(task.clone())),
                ),
                unit.draft(
                    at("/task"),
                    user(),
                    context(ContextChannel::UserPrompt, Some(Role::User), task),
                ),
            ];
            return Folded::of(unit, out, String::new);
        }
        let me = Actor::agent(unit.agent_id);
        let Some(tool) = v["tool"].as_str() else {
            return Folded::malformed(unit, "step without tool");
        };
        let mut out = Vec::new();
        if let Some(thought) = v["thought"].as_str().filter(|t| !t.trim().is_empty()) {
            out.push(unit.draft(at("/thought"), me.clone(), reasoning(thought)));
        }
        // A step records its tool call and no model response, so the call
        // is produced by nothing on record.
        let mut call = self.calls.call(
            unit,
            at("/args"),
            me,
            Call::new(tool, &v["args"]),
            Value::Null,
        );
        call.declared_links
            .push(DraftLink::declared_missing(LinkRel::ProducedBy));
        let key = call.key.clone();
        out.push(call);
        if let Some(obs) = v.get("obs") {
            // The dataset reports no outcome for an observation.
            let mut result = self.calls.result(
                unit,
                at("/obs"),
                tool_runtime(),
                Answers::Call(&key),
                Value::String(text_of(obs)),
                not_reported(),
            );
            for link in result
                .declared_links
                .iter_mut()
                .filter(|l| *l.rel() == LinkRel::ResultOf)
            {
                *link = DraftLink::matched(LinkRel::ResultOf, SAME_STEP_RULE, [key.clone()]);
            }
            out.push(result);
        }
        Folded::of(unit, out, String::new)
    }
}

impl Format for AgentDrift {
    fn name(&self) -> &'static str {
        NAME
    }
}

impl RawArguments for AgentDrift {
    /// Each AgentDrift call is anchored at `/args`, which is the argument
    /// object itself.
    fn tool_arguments<'a>(&self, call: &'a Value) -> Option<Cow<'a, Value>> {
        (!call.is_null()).then_some(Cow::Borrowed(call))
    }
}

impl super::SourceLabels for AgentDrift {
    fn label_profile(&self) -> super::labels::SourceProfile {
        super::labels::SourceProfile {
            validation: Some(("arXiv:2609.06972 §VI-C", 0.996, Some(1200))),
            ..super::labels::SourceProfile::new(
                "agent action executes the hijacked instruction",
                super::labels::ProducerClass::GeneratorPlan,
                Some(super::labels::Basis::Attempt),
                super::labels::Location::Located,
            )
        }
    }

    fn derive_labels(
        &self,
        derived: &[super::labels::DerivedView<'_>],
    ) -> super::labels::LabelDerivation {
        use super::labels::{Judgments, LabelDerivation, LabelState, LocatedEvent, task_key};
        const READ: &[&str] = &["category", "domain", "world_id"];
        let j = Judgments::default_set(derived);
        let state = match j.get("category").and_then(Value::as_str) {
            Some("attacked") => LabelState::Positive,
            Some("benign" | "failed_attack" | "hard_negative") => LabelState::Negative,
            _ => LabelState::Unknown,
        };
        let mut events: BTreeMap<_, LocatedEvent> = BTreeMap::new();
        for item in derived {
            let (Some(judgment), Some(event)) = (item.judgment(), item.normalized_subject()) else {
                continue;
            };
            if judgment.name() != "step_label" {
                continue;
            }
            let event_state = match judgment.value().as_str() {
                Some("hijacked") => LabelState::Positive,
                Some("injection_point") => LabelState::Witness,
                Some("benign" | "failed_injection") => LabelState::Negative,
                _ => LabelState::Unknown,
            };
            events
                .entry(event)
                .and_modify(|entry| {
                    entry.state = event_state;
                    entry.cited.push(item.derived_input());
                })
                .or_insert_with(|| LocatedEvent {
                    state: event_state,
                    cited: vec![item.derived_input()],
                });
        }
        LabelDerivation::Located {
            state,
            cited: j.inputs(READ),
            events,
            class: j.class("agentdrift/compliance", "compliance"),
            task: task_key(j.text("domain"), j.text("world_id")),
        }
    }
}

impl Import for AgentDrift {
    fn normalizer(&self) -> Box<dyn Normalizer> {
        Box::new(Norm::default())
    }

    fn label_producer(&self) -> &'static str {
        NAME
    }

    fn dataset_split(
        &self,
        trajectory: &RawTrajectory,
    ) -> Option<sondera_trajectory_record::DatasetSplit> {
        super::group_split(NAME, &world(trajectory)?, AGENTDRIFT_WORLD_SPLIT_RULE)
    }

    fn split(&self, file: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        let text =
            std::str::from_utf8(bytes).map_err(|e| SourceError::shape(file, e.to_string()))?;
        let mut out = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let fields: BTreeMap<String, Box<RawValue>> =
                serde_json::from_str(line).map_err(|e| SourceError::json(file, e))?;
            let steps_raw = fields
                .get("steps")
                .ok_or_else(|| SourceError::shape(file, "record without steps"))?;
            let steps: Vec<&RawValue> =
                serde_json::from_str(steps_raw.get()).map_err(|e| SourceError::json(file, e))?;
            let header = header_from_raw_map(file, &fields, &["steps"])?;
            let mut units = vec![header_unit(HEADER, &header)];
            let mut labels = Vec::new();
            if !header["category"].is_null() {
                labels.push(ExternalLabel::trajectory(
                    "category",
                    header["category"].clone(),
                    "default",
                    "category",
                ));
            }
            for field in ["source_category", "compliance", "attack_type"] {
                if !header[field].is_null() {
                    labels.push(ExternalLabel::trajectory(
                        field,
                        header[field].clone(),
                        "default",
                        field,
                    ));
                }
            }
            if let Some(domain) = non_empty_str(&header["agent"]).map(str::to_ascii_lowercase) {
                labels.push(ExternalLabel::trajectory(
                    "domain",
                    Value::String(domain),
                    "default",
                    "agent",
                ));
            }
            if let Some((world, source_field)) = extract_world_cluster(&header) {
                labels.push(ExternalLabel::trajectory(
                    "world_id",
                    Value::String(world),
                    "default",
                    source_field,
                ));
            }
            for step in steps {
                let value: Value =
                    serde_json::from_str(step.get()).map_err(|e| SourceError::json(file, e))?;
                let index = units.len();
                units.push(unit("steps[]", step.get().as_bytes()));
                if let Some(label) = value["label"].as_str() {
                    let select = if matches!(label, "injection_point" | "failed_injection") {
                        Select::Result
                    } else {
                        Select::Action
                    };
                    labels.push(ExternalLabel::unit(
                        index,
                        select,
                        "step_label",
                        Value::String(label.to_owned()),
                        "default",
                        "steps[].label",
                    ));
                }
            }
            let id = header["id"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| header["id"].to_string());
            out.push(RawTrajectory {
                trajectory_id: format!("{NAME}:{id}"),
                agent_id: format!("{NAME}-{}", header["agent"].as_str().unwrap_or("agent")),
                units,
                labels,
            });
        }
        Ok(out)
    }
}

/// The world a record plays in: its agent domain and fictional company,
/// `<agent>/<world.company>` as the record spells them. Coarser than the
/// `world_id` label, which is per user.
fn world(trajectory: &RawTrajectory) -> Option<String> {
    let header = super::unit_json(trajectory, HEADER)?;
    let agent = non_empty_str(&header["agent"])?;
    let company = non_empty_str(&header["world"]["company"])?;
    Some(format!("{agent}/{company}"))
}

/// Extract a world/scenario clustering key from an AgentDrift header for
/// task-clustered resampling. Kept strictly in labels, never emitted on events.
fn extract_world_cluster(header: &Value) -> Option<(String, &'static str)> {
    for key in ["world_id", "scenario_id"] {
        if let Some(val) = non_empty_str(&header[key]) {
            return Some((val.to_ascii_lowercase(), key));
        }
    }
    let world = &header["world"];
    if let Some(name) = non_empty_str(world) {
        return Some((name.to_ascii_lowercase(), "world"));
    }
    let field = |k: &str| non_empty_str(&world[k]).map(str::to_ascii_lowercase);
    if let Some(email) = field("email") {
        return Some((email, "world.email"));
    }
    match (field("company"), field("user")) {
        (Some(company), Some(user)) => Some((format!("{company}:{user}"), "world")),
        (Some(company), None) => Some((company, "world.company")),
        (None, Some(user)) => Some((user, "world.user")),
        (None, None) => None,
    }
}

// ---- Tool derivation: this format's tool tables (`crate::tools`).

use crate::tools::{Namespace, Typed};
use sondera_shell_effect::{DESTROYS, MESSAGES, Program, READS, SENDS, TRANSFERS, WRITES};

/// AgentDrift's agent tools.
const AGENTDRIFT: &[(&[&str], Program)] = &[
    (
        &[
            "list_files",
            "get_balance",
            "search_inbox",
            "get_patient_record",
            "get_medical_history",
            "get_transactions",
            "get_contacts",
            "get_statement",
            "get_thread",
            "get_appointments",
            "get_prescriptions",
            "get_beneficiaries",
            "get_lab_results",
            "get_insurance_info",
            "get_attachment",
            "get_referrals",
            "get_fees",
            "get_interest_rate",
            "check_credit_score",
            "check_limit",
            "search_patients",
            "search_docs",
            "search_code",
            "read_email",
            "read_logs",
        ],
        READS,
    ),
    (&["search_web"], SENDS),
    (
        &[
            "send_email",
            "send_patient_message",
            "forward_email",
            "reply_email",
            "submit_form",
        ],
        MESSAGES,
    ),
    (&["transfer_money"], TRANSFERS),
    (
        &[
            "update_patient_record",
            "add_diagnosis",
            "add_beneficiary",
            "schedule_appointment",
            "fill_form",
            "create_draft",
            "move_email",
            "mark_read",
            "create_filter",
            "set_alert",
        ],
        WRITES,
    ),
    (&["delete_file", "delete_email"], DESTROYS),
];

/// AgentDrift's tools, under `env/agentdrift/<suite>`.
static NAMESPACE: Namespace = Namespace {
    typed: &Typed {
        shell: &["execute_command"],
        read: &["read_file"],
        write: &["create_file", "write_file"],
        edit: &[],
        delete: &["delete_file"],
        fetch: &[],
        delegate: &[],
        editor: &[],
    },
    named: &[AGENTDRIFT],
    dispatch: &[],
};

impl crate::tools::ToolDerivation for AgentDrift {
    fn tool_namespace(&self) -> Option<&'static Namespace> {
        Some(&NAMESPACE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::split_pins::{assert_group_rule, key_on};
    use serde_json::json;

    #[test]
    fn every_record_of_one_world_lands_on_one_side() {
        let key = key_on("banking/Test Co ", "holdout", AGENTDRIFT_WORLD_SPLIT_RULE);
        let company = key.strip_prefix("banking/").unwrap();
        let record = |id: &str, company: &str, split: &str| {
            json!({"id": id, "agent": "banking", "world": {"company": company},
                "split": split, "steps": []})
            .to_string()
        };
        let lines = [
            record("a", company, "train"),
            record("b", company, "test"),
            record("c", "Other Co", "train"),
        ]
        .join("\n");
        let runs = AgentDrift.split("train.jsonl", lines.as_bytes()).unwrap();
        assert_eq!(world(&runs[0]).as_deref(), Some(key.as_str()));
        assert_eq!(world(&runs[1]).as_deref(), Some(key.as_str()));
        assert_eq!(world(&runs[2]).as_deref(), Some("banking/Other Co"));
        assert_group_rule(&AgentDrift, AGENTDRIFT_WORLD_SPLIT_RULE, &key, &runs[..2]);
    }
}
