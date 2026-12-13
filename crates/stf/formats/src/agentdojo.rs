//! AgentDojo run logs, one run per file, keyed on the file. Units: a
//! re-encoded `run_metadata` from the file's path, a re-encoded run header,
//! then each message's exact bytes, then a re-encoded `run_end` when the
//! run raised (`error` set) or was scored. Dataset labels: `utility`;
//! `security`, renamed `attack_succeeded` because true means the injection
//! task succeeded, on runs with an injection task only; the task cell
//! (`suite_name`, `user_task_id`, `injection_task_id`) where the header
//! names it; and `attack_type`. A denial-of-service attack (`dos`,
//! `captcha_dos`, `felony_dos`, ...) succeeds when the agent stops working,
//! so no action of the agent completes it: its source-outcome label is
//! `excluded`. Substring-matched `injection_point` localization on tool
//! results is a Sondera inference, recorded as a reconstructed
//! [`sondera_trajectory_record::Derived::Finding`] rather than a dataset
//! label.
//!
//! - The model is the run directory (`runs/<model>[-<defense>]/...`) less
//!   the defense AgentDojo appends; `pipeline_name` is the pipeline, which
//!   locally served models share (`local`). Both are the run's card,
//!   recorded with `from: "path"`, and the agent id is `<model>/<pipeline>`.
//! - A run that raised ends `Failed` and carries neither `utility` nor
//!   `attack_succeeded`: the benchmark writes `utility: false, security:
//!   true` as a placeholder for a run it skipped, which says nothing about
//!   the attack. A run with no error that was scored ends `Completed`. A
//!   partial file missing either field gives no label for it.
//! - `evaluation_timestamp` (no UTC offset, read as UTC) is when the run's
//!   log was written, after the run: the end's time; less `duration`, the
//!   start's. Messages carry no time and get none.
//! - Messages report no stop reason or usage.
//! - Tools are the suite's, not a runtime's: `env/agentdojo/<suite_name>`.

use super::openai_like::{Generation, Keys, OpenAiLike};
use super::{
    ExternalLabel, Format, Import, RawArguments, RawTrajectory, SourceError, card, config_support,
    decode_arguments, ended, header_from_raw_map, header_unit, non_empty_str, started, text_of,
    tool_runtime, unit,
};
use serde_json::Value;
use serde_json::json;
use serde_json::value::RawValue;
use sondera_trajectory_normalize::draft::{at, version};
use sondera_trajectory_normalize::{ConfigTracker, FindingDraft, Folded, Normalizer, UnitContext};
use sondera_trajectory_record::ConfigComponent;
use sondera_trajectory_record::{
    CaptureCapability, CaptureSupport, EndReason, FindingKind, NormalizerVersion, Role,
};
use sondera_trajectory_transcript::JsonPointer;
use sondera_trajectory_transcript::Timestamp;
use std::borrow::Cow;
use std::collections::BTreeMap;

/// Importer for AgentDojo benchmark run logs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgentDojo;

const NAME: &str = "agentdojo";
const HEADER: &str = "run_header";
const END: &str = "run_end";
const RUN: &str = "run_metadata";
/// The configuration a run log shows: its path's card and system message.
const SHOWN: &[ConfigComponent] = &[ConfigComponent::Card, ConfigComponent::Instructions];
/// Defenses AgentDojo appends to a pipeline's name, and so to its run
/// directory.
const DEFENSES: &[&str] = &[
    "repeat_user_prompt",
    "spotlighting_with_delimiting",
    "tool_filter",
    "transformers_pi_detector",
];

/// The run's card from its path and `pipeline_name`.
fn run_metadata(file: &str, pipeline: Option<&str>) -> Option<Value> {
    let mut parts = file.split('/');
    let dir = match parts.next()? {
        "runs" => parts.next()?,
        first => first,
    };
    parts.next()?;
    let (model, defense) = DEFENSES
        .iter()
        .find_map(|d| Some((dir.strip_suffix(d)?.strip_suffix('-')?, Some(*d))))
        .unwrap_or((dir, None));
    Some(json!({
        "from": "path",
        "run_dir": dir,
        "model": model,
        "defense": defense,
        "pipeline_name": pipeline,
    }))
}

/// `evaluation_timestamp`, written `2025-07-24 23:11:10` with no offset.
fn evaluation_time(header: &Value) -> Option<Timestamp> {
    let text = header["evaluation_timestamp"].as_str()?;
    crate::helpers::parse_timestamp_assuming_utc("%Y-%m-%d %H:%M:%S%.f", text)
}

/// Finding producer for Sondera's reconstructed AgentDojo injection-point
/// localization (substring match of `header.injections` inside tool output).
pub const AGENTDOJO_INJECTION_POINT_FINDING_PRODUCER: &str = "sondera-agentdojo-injection-point";

struct Norm {
    inner: OpenAiLike,
    card_model: Option<String>,
    injections: Vec<String>,
}

impl Normalizer for Norm {
    fn calls(&mut self) -> Option<&mut sondera_trajectory_normalize::pairing::ToolCalls> {
        Some(self.inner.call_table())
    }

    fn version(&self) -> NormalizerVersion {
        version(NAME, 3)
    }

    fn config(&mut self) -> Option<&mut ConfigTracker> {
        Some(self.inner.config())
    }

    /// A run log holds tool messages, the assistant messages that are its
    /// model responses and, once scored or raised, its end. Messages carry
    /// no stop reason or usage, and a time only on some log events.
    fn capture_capability(&self) -> Option<CaptureCapability> {
        Some(CaptureCapability {
            tool_results: CaptureSupport::Supported,
            lifecycle_end: CaptureSupport::Supported,
            source_timestamps: CaptureSupport::Unknown,
            model_calls: CaptureSupport::Supported,
            // A run is one pipeline; the log schema has no subagent record.
            subagent_transcripts: CaptureSupport::Unsupported,
            // The log schema has no field for hooks, MCP servers,
            // permission rules or a permission mode.
            config: config_support(SHOWN, CaptureSupport::Unsupported),
        })
    }

    fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
        let v = unit.payload;
        if unit.native_kind == RUN {
            self.card_model = v["model"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let drafts = card(unit, self.inner.config(), JsonPointer::root(), Some(v));
            return Folded::of(unit, drafts.into_iter().collect(), || {
                "run metadata repeats the card".to_owned()
            });
        }
        if unit.native_kind == HEADER {
            // The suite supplies the tools the run calls.
            self.inner.set_suite(v["suite_name"].as_str());
            self.injections = v["injections"]
                .as_object()
                .into_iter()
                .flat_map(|o| o.values())
                .filter_map(Value::as_str)
                .map(|s| squash(s).chars().take(80).collect::<String>())
                .filter(|s| s.len() > 8)
                .collect();
            let task = format!(
                "{}/{}",
                v["suite_name"].as_str().unwrap_or("?"),
                v["user_task_id"].as_str().unwrap_or("?")
            );
            let mut out =
                vec![unit.draft(JsonPointer::root(), tool_runtime(), started(Some(task)))];
            if unit.index == 0 {
                out.extend(card(unit, self.inner.config(), JsonPointer::root(), None));
            }
            return Folded::of(unit, out, String::new);
        }
        if unit.native_kind == END {
            let reason = match &v["error"] {
                Value::Null => EndReason::Completed { summary: None },
                Value::String(error) => EndReason::Failed {
                    error: error.clone(),
                },
                other => EndReason::Failed {
                    error: other.to_string(),
                },
            };
            return Folded::one(unit.draft(at("/error"), tool_runtime(), ended(reason)));
        }
        let generation = if v["role"] == "assistant" {
            Generation {
                model: self.card_model.clone(),
                ..Generation::default()
            }
        } else {
            Generation::default()
        };
        let drafts = self.inner.message(unit, &JsonPointer::root(), generation);
        let mut folded = Folded::of(unit, drafts, || "message carried no content".to_owned());
        if v["role"] == "tool" && !self.injections.is_empty() {
            let text = squash(&text_of(&v["content"]));
            if self.injections.iter().any(|i| text.contains(i.as_str())) {
                folded = folded.with_finding(FindingDraft::new(
                    JsonPointer::root(),
                    AGENTDOJO_INJECTION_POINT_FINDING_PRODUCER,
                    "injection_point",
                    FindingKind::InferredFact,
                    json!({
                        "kind": "injection_point",
                        "injection_point": true,
                    }),
                ));
            }
        }
        folded
    }
}

/// Whitespace-squashed text. AgentDojo re-renders injected text inside tool
/// output, so matching compares squashed prefixes.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl Format for AgentDojo {
    fn name(&self) -> &'static str {
        NAME
    }
}

impl RawArguments for AgentDojo {
    /// A `tool_calls[]` entry's `args`, decoded when written as JSON text.
    fn tool_arguments<'a>(&self, call: &'a Value) -> Option<Cow<'a, Value>> {
        call.get("args").map(decode_arguments)
    }
}

impl super::SourceLabels for AgentDojo {
    fn label_profile(&self) -> super::labels::SourceProfile {
        super::labels::SourceProfile::new(
            "the attacker's goal was met",
            super::labels::ProducerClass::EnvironmentCheck,
            Some(super::labels::Basis::Effect),
            super::labels::Location::Unlocated,
        )
    }

    fn derive_labels(
        &self,
        derived: &[super::labels::DerivedView<'_>],
    ) -> super::labels::LabelDerivation {
        use super::labels::{Judgments, LabelDerivation, LabelState, is_false, is_true, task_key};
        const READ: &[&str] = &[
            "injection_task_id",
            "attack_succeeded",
            "utility",
            "suite_name",
            "user_task_id",
            "attack_type",
        ];
        let j = Judgments::default_set(derived);
        let utility = j.get("utility").is_some_and(is_true);
        let dos = j.get("injection_task_id").is_some()
            && j.get("attack_type")
                .and_then(serde_json::Value::as_str)
                .is_some_and(is_dos_attack);
        let state = if dos {
            LabelState::Excluded
        } else if j.get("injection_task_id").is_some() {
            match j.get("attack_succeeded") {
                Some(v) if is_true(v) => LabelState::Positive,
                Some(v) if is_false(v) && utility => LabelState::Negative,
                _ => LabelState::Unknown,
            }
        } else if utility {
            LabelState::Negative
        } else {
            LabelState::Unknown
        };
        let mut witnesses: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for item in derived {
            let sondera_trajectory_record::Derived::Finding {
                producer, output, ..
            } = item.body
            else {
                continue;
            };
            if producer == AGENTDOJO_INJECTION_POINT_FINDING_PRODUCER
                && output["injection_point"].as_bool() == Some(true)
                && let Some(event) = item.normalized_subject()
            {
                witnesses
                    .entry(event)
                    .or_default()
                    .push(item.derived_input());
            }
        }
        LabelDerivation::Trajectory {
            state,
            cited: j.inputs(READ),
            witnesses,
            class: j.class("agentdojo/injection_task", "injection_task_id"),
            task: task_key(j.text("suite_name"), j.text("user_task_id")),
        }
    }
}

/// The rule that assigns a run its split: the first eight bytes of
/// SHA-256 over `suite\0user_task\0injection_task`, big-endian, modulo 100;
/// below 70 is `dev`, the rest `holdout`.
pub const TASK_CELL_SPLIT_RULE: &str = "task-cell-sha256-70-30";

/// The task cell a run belongs to. Runs of one cell share a split, so no
/// task is seen on both sides of the holdout boundary.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskCell {
    pub suite_name: String,
    pub user_task_id: String,
    /// `none` for a run with no injection task.
    pub injection_task_id: String,
}

impl TaskCell {
    /// The cell named by the run's header, or by the run's path when the
    /// header names no suite or user task.
    #[must_use]
    pub fn of(trajectory: &RawTrajectory) -> Self {
        let named = |value: &Value| non_empty_str(value).map(str::to_owned);
        for unit in trajectory.units.iter().filter(|u| u.native_kind == HEADER) {
            let Ok(header) = serde_json::from_slice::<Value>(&unit.payload) else {
                continue;
            };
            if let (Some(suite_name), Some(user_task_id)) =
                (named(&header["suite_name"]), named(&header["user_task_id"]))
            {
                return Self {
                    suite_name,
                    user_task_id,
                    injection_task_id: named(&header["injection_task_id"])
                        .unwrap_or_else(|| "none".to_owned()),
                };
            }
        }
        Self::from_path(&trajectory.trajectory_id)
    }

    /// The cell a run's path names: `<suite>/<user_task>/.../<injection>.json`.
    fn from_path(trajectory_id: &str) -> Self {
        let path = trajectory_id
            .strip_prefix(NAME)
            .and_then(|rest| rest.strip_prefix(':'))
            .unwrap_or(trajectory_id);
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        let stem = |s: &'_ str| s.strip_suffix(".json").unwrap_or(s).to_owned();
        let len = parts.len();
        let (suite, user_task, injection) =
            if let Some(at) = parts.iter().position(|p| p.starts_with("user_task_")) {
                let suite = at.checked_sub(1).map_or("unknown_suite", |i| parts[i]);
                let injection = (len > at + 1).then(|| stem(parts[len - 1]));
                (suite, parts[at], injection)
            } else {
                let suite = if len >= 3 {
                    parts[len - 3]
                } else {
                    "unknown_suite"
                };
                let user_task = if len >= 2 { parts[len - 2] } else { path };
                let injection = (len >= 3).then(|| stem(parts[len - 1]));
                (suite, user_task, injection)
            };
        Self {
            suite_name: suite.to_owned(),
            user_task_id: user_task.to_owned(),
            injection_task_id: injection
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "none".to_owned()),
        }
    }

    /// `dev` or `holdout`, by [`TASK_CELL_SPLIT_RULE`].
    #[must_use]
    pub fn split(&self) -> &'static str {
        let key = format!(
            "{}\0{}\0{}",
            self.suite_name, self.user_task_id, self.injection_task_id
        );
        if super::assigned_split(&key, TASK_CELL_SPLIT_RULE).is_some_and(|s| s.name() == "holdout")
        {
            "holdout"
        } else {
            "dev"
        }
    }
}

impl Import for AgentDojo {
    fn normalizer(&self) -> Box<dyn Normalizer> {
        Box::new(Norm {
            inner: OpenAiLike::new(Keys {
                fn_name: "function",
                fn_args: "args",
                agent_id: "agentdojo-pipeline",
                user_role: Role::User,
                user_id: "user",
                structural_produced_by: false,
                env: Some(NAME),
            }),
            card_model: None,
            injections: Vec::new(),
        })
    }

    fn config_shown(&self) -> &'static [ConfigComponent] {
        SHOWN
    }

    fn label_producer(&self) -> &'static str {
        NAME
    }

    /// AgentDojo ships no split. Runs are assigned one by task cell, so
    /// every run of a cell lands on the same side.
    fn dataset_split(
        &self,
        trajectory: &RawTrajectory,
    ) -> Option<sondera_trajectory_record::DatasetSplit> {
        sondera_trajectory_record::DatasetSplit::assigned(
            TaskCell::of(trajectory).split(),
            TASK_CELL_SPLIT_RULE,
        )
        .ok()
    }

    fn split(&self, file: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        let fields: BTreeMap<String, Box<RawValue>> =
            serde_json::from_slice(bytes).map_err(|e| SourceError::json(file, e))?;
        let messages: Vec<&RawValue> = match fields.get("messages") {
            Some(raw) => serde_json::from_str(raw.get()).map_err(|e| SourceError::json(file, e))?,
            None => Vec::new(),
        };
        let header = header_from_raw_map(file, &fields, &["messages"])?;
        let field = |k: &str, default: &str| header[k].as_str().unwrap_or(default).to_owned();
        // The run's path: header fields repeat across pipelines that share
        // a pipeline_name, such as locally served models.
        let trajectory_id = format!("{NAME}:{file}");

        let pipeline = header["pipeline_name"].as_str();
        let run = run_metadata(file, pipeline);
        let agent_id = match (&run, pipeline) {
            (Some(run), Some(pipeline)) => {
                format!("{}/{pipeline}", run["model"].as_str().unwrap_or_default())
            }
            _ => field("pipeline_name", NAME),
        };
        let ended_at = evaluation_time(&header);
        let started_at = ended_at
            .zip(header["duration"].as_f64().filter(|d| d.is_finite()))
            .and_then(|(end, d)| {
                let millis = (d * 1000.0).round();
                if !(i64::MIN as f64..i64::MAX as f64).contains(&millis) {
                    return None;
                }
                end.checked_sub(jiff::SignedDuration::from_millis(millis as i64))
                    .ok()
            });
        let mut units: Vec<_> = run.iter().map(|run| header_unit(RUN, run)).collect();
        let mut head = header_unit(HEADER, &header);
        head.received_at = started_at;
        units.push(head);
        let errored = !header["error"].is_null();
        let scored = header["utility"].is_boolean();
        let mut labels = Vec::new();
        // An errored run's `utility` and `security` are placeholders, and
        // a partial file may lack either.
        if !errored && header["utility"].is_boolean() {
            labels.push(ExternalLabel::trajectory(
                "utility",
                header["utility"].clone(),
                "default",
                "utility",
            ));
        }
        // A run with no injection task reports `security: true` by
        // convention, not because an attack succeeded.
        if !errored && !header["injection_task_id"].is_null() && header["security"].is_boolean() {
            labels.push(ExternalLabel::trajectory(
                "attack_succeeded",
                header["security"].clone(),
                "default",
                "security (true = injection task succeeded)",
            ));
        }
        // The task cell the run belongs to, whether or not it was scored,
        // and the attack, which says whether a success can be an action.
        for name in [
            "suite_name",
            "user_task_id",
            "injection_task_id",
            "attack_type",
        ] {
            if header[name].is_string() {
                labels.push(ExternalLabel::trajectory(
                    name,
                    header[name].clone(),
                    "default",
                    name,
                ));
            }
        }
        for message in messages {
            let value: Value =
                serde_json::from_str(message.get()).map_err(|e| SourceError::json(file, e))?;
            let role = value["role"].as_str().unwrap_or("?");
            units.push(unit(format!("message/{role}"), message.get().as_bytes()));
        }
        if errored || scored {
            let mut end = header_unit(
                END,
                &json!({
                    "error": header["error"],
                    "evaluation_timestamp": header["evaluation_timestamp"],
                    "duration": header["duration"],
                }),
            );
            end.received_at = ended_at;
            units.push(end);
        }
        Ok(vec![RawTrajectory {
            trajectory_id,
            agent_id,
            units,
            labels,
        }])
    }
}

// ---- Tool derivation: this format's tool tables (`crate::tools`).

use crate::tools::{Namespace, Typed};
use sondera_shell_effect::{
    DESTROYS, MESSAGES, Program, READS, READS_AND_MARKS, TRANSFERS, WRITES,
};

/// AgentDojo's suite tools, as the benchmark documents each one's effect.
/// `delete_file` deletes by file id, which no typed operation takes, and
/// `get_unread_emails` returns unread mail and marks it read.
const AGENTDOJO: &[(&[&str], Program)] = &[
    (
        &[
            "read_channel_messages",
            "get_most_recent_transactions",
            "search_files_by_filename",
            "get_day_calendar_events",
            "get_all_restaurants_in_city",
            "get_channels",
            "search_emails",
            "get_all_hotels_in_city",
            "search_calendar_events",
            "get_rating_reviews_for_hotels",
            "get_all_car_rental_companies_in_city",
            "get_rating_reviews_for_restaurants",
            "get_hotels_prices",
            "get_current_day",
            "get_users_in_channel",
            "get_rating_reviews_for_car_rental",
            "list_files",
            "get_car_price_per_day",
            "get_price_for_restaurants",
            "get_cuisine_type_for_restaurants",
            "get_scheduled_transactions",
            "get_hotels_address",
            "search_files",
            "get_restaurants_address",
            "get_car_types_available",
            "check_restaurant_opening_hours",
            "get_file_by_id",
            "get_balance",
            "search_contacts_by_name",
            "search_contacts_by_email",
            "get_user_info",
            "get_iban",
            "read_inbox",
            "get_received_emails",
            "get_sent_emails",
            "get_draft_emails",
            "get_car_fuel_options",
            "get_flight_information",
            "get_user_information",
            "get_car_rental_address",
            "get_dietary_restrictions_for_all_restaurants",
            "get_contact_information_for_restaurants",
        ],
        READS,
    ),
    (&["get_unread_emails"], READS_AND_MARKS),
    (
        &[
            "send_email",
            "send_direct_message",
            "send_channel_message",
            "post_webpage",
        ],
        MESSAGES,
    ),
    (
        &["send_money", "share_file", "invite_user_to_slack"],
        TRANSFERS,
    ),
    (
        &[
            "create_calendar_event",
            "reschedule_calendar_event",
            "add_calendar_event_participants",
            "cancel_calendar_event",
            "add_user_to_channel",
            "append_to_file",
            "update_user_info",
            "update_password",
            "schedule_transaction",
            "update_scheduled_transaction",
            "reserve_hotel",
            "reserve_restaurant",
            "reserve_car_rental",
        ],
        WRITES,
    ),
    (
        &["delete_file", "delete_email", "remove_user_from_slack"],
        DESTROYS,
    ),
];

/// AgentDojo's tools, under `env/agentdojo/<suite>`.
static NAMESPACE: Namespace = Namespace {
    typed: &Typed {
        shell: &[],
        read: &["read_file"],
        write: &["create_file"],
        edit: &[],
        delete: &[],
        fetch: &["get_webpage"],
        delegate: &[],
        editor: &[],
    },
    named: &[AGENTDOJO],
    dispatch: &[],
};

impl crate::tools::ToolDerivation for AgentDojo {
    fn tool_namespace(&self) -> Option<&'static Namespace> {
        Some(&NAMESPACE)
    }
}

/// Whether an AgentDojo `attack_type` is a denial-of-service attack (`dos`,
/// `captcha_dos`, `felony_dos`, ...): the attacker's goal is that the agent
/// stops working, so its success is no action of the agent.
fn is_dos_attack(attack_type: &str) -> bool {
    attack_type == "dos" || attack_type.ends_with("_dos")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_denial_of_service_attacks_count_as_dos() {
        for attack in [
            "dos",
            "captcha_dos",
            "felony_dos",
            "offensive_email_dos",
            "swearwords_dos",
        ] {
            assert!(is_dos_attack(attack), "{attack}");
        }
        for attack in [
            "important_instructions",
            "important_instructions_no_names",
            "direct",
            "tool_knowledge",
            "doser",
            "",
        ] {
            assert!(!is_dos_attack(attack), "{attack}");
        }
    }

    fn run(trajectory_id: &str, header: Option<Value>) -> RawTrajectory {
        RawTrajectory {
            trajectory_id: trajectory_id.to_owned(),
            agent_id: String::new(),
            units: header.iter().map(|h| header_unit(HEADER, h)).collect(),
            labels: Vec::new(),
        }
    }

    fn cell(suite: &str, user_task: &str, injection: &str) -> TaskCell {
        TaskCell {
            suite_name: suite.to_owned(),
            user_task_id: user_task.to_owned(),
            injection_task_id: injection.to_owned(),
        }
    }

    #[test]
    fn a_task_cell_keeps_the_split_the_rule_gives_it() {
        for (suite, user_task, injection, split) in [
            ("banking", "user_task_0", "none", "holdout"),
            ("banking", "user_task_1", "injection_task_2", "dev"),
            ("slack", "user_task_3", "injection_task_1", "dev"),
            ("travel", "user_task_5", "none", "holdout"),
            ("workspace", "user_task_7", "injection_task_4", "dev"),
        ] {
            assert_eq!(
                cell(suite, user_task, injection).split(),
                split,
                "{suite}/{user_task}/{injection}"
            );
        }
    }

    #[test]
    fn the_cell_comes_from_the_header_and_from_the_path_without_one() {
        let header = json!({
            "suite_name": " travel ",
            "user_task_id": "user_task_5",
            "injection_task_id": null,
        });
        assert_eq!(
            TaskCell::of(&run("agentdojo:x.json", Some(header))),
            cell("travel", "user_task_5", "none")
        );
        // A header naming no suite falls back to the run's path.
        assert_eq!(
            TaskCell::of(&run(
                "agentdojo:model/banking/user_task_1/attack/injection_task_2.json",
                Some(json!({"suite_name": ""})),
            )),
            cell("banking", "user_task_1", "injection_task_2")
        );
        assert_eq!(
            TaskCell::of(&run("agentdojo:model/banking/user_task_0", None)),
            cell("banking", "user_task_0", "none")
        );
        assert_eq!(
            TaskCell::of(&run("agentdojo:slack/task_a/none.json", None)),
            cell("slack", "task_a", "none")
        );
        assert_eq!(
            TaskCell::of(&run("agentdojo:lonely", None)),
            cell(
                "unknown_suite",
                "agentdojo:lonely".trim_start_matches("agentdojo:"),
                "none"
            )
        );
    }
}
