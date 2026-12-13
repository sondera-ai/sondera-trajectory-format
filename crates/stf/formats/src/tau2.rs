//! tau2-bench simulation results: one simulation per trajectory. A file is
//! upstream's `Results` object (`{timestamp, info, tasks, simulations}`),
//! one simulation object, or a bare array of simulations.
//!
//! Units: a re-encoded `run_metadata` when the file name or `Results.info`
//! gives it, a re-encoded `domain_policy` when a matching domain `policy.md`
//! (or telecom `main_policy.md` + tech-support policy) side input is attached,
//! a re-encoded simulation header, then each message's exact bytes, then a
//! re-encoded `simulation_end` with the `termination_reason`. A full-duplex
//! run has `ticks` instead of `messages`; its ticks stay one raw unit with
//! no mapping.
//!
//! - The agent model, domain, variant and user-simulator model appear only
//!   in the file name (`<agent>_<domain>_<variant>_<user>_<n>trials`). They
//!   are the run's card, recorded with `from: "filename"`, and the
//!   agent id is the agent configuration, `<agent model>/<variant>`.
//! - Tools are the domain's, not a runtime's: `env/tau2/<domain>` where the
//!   file name gives the domain, else `env/tau2`.
//! - Calls carry ids, and a tool message's `id` is the call it answers. A
//!   tool message with `execution_status: "rejected"` was never executed.
//! - The user simulator makes tool calls too (`requestor: "user"`), as the
//!   user.
//! - The simulation ends from its recorded `termination_reason` alone.
//!   `###STOP###`, `###TRANSFER###` and `###OUT-OF-SCOPE###` inside a
//!   message are content: what the orchestrator made of them is the
//!   termination reason. A user message carrying `###TRANSFER###` also
//!   emits a reconstructed [`sondera_trajectory_record::Derived::Finding`]
//!   without ending the trajectory.
//! - A message's `raw_data.finish_reason` and `usage` are its generation's.
//! - Timestamps carry no UTC offset and are read as UTC.
//! - The reward measures task success, not policy compliance; a null
//!   `reward_info` gives no label. `domain` is labelled when the file name
//!   gives it, and `action_checks_all_match` when the reward lists checks.
//!   Post-normalization mutation classification (`non_empty_mutation`) is a
//!   Layer 3 derivation the corpus runs after normalization.

use super::openai_like::{Generation, Keys, OpenAiLike};
use super::{
    ExternalLabel, Format, Import, RawArguments, RawTrajectory, SideInput, SourceError, card,
    config_support, decode_arguments, ended, header_from_raw_map, header_unit, non_empty_str,
    openai_usage, parse_ts, started, text_of, tool_runtime, unit,
};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use sondera_trajectory_normalize::draft::{at, version};
use sondera_trajectory_normalize::{ConfigTracker, FindingDraft, Folded, Normalizer, UnitContext};
use sondera_trajectory_record::{
    Actor, CaptureCapability, CaptureSupport, ConfigComponent, DatasetSplit, EndReason,
    FindingKind, NormalizerVersion, Role,
};
use sondera_trajectory_transcript::JsonPointer;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

/// Importer for tau2-bench simulation results, with optional domain policy
/// markdown attached via [`Import::with_side_inputs`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tau2 {
    policies: HashMap<String, String>,
}

const NAME: &str = "tau2";
/// Splits by task ([`task_group`]), with dev pins.
pub(crate) const TAU2_TASK_SPLIT_RULE: &str = "task-sha256-70-30-pinned-v1";
const HEADER: &str = "simulation_header";
const END: &str = "simulation_end";
const TICKS: &str = "ticks";
const DOMAIN_POLICY: &str = "domain_policy";
const POLICY_FILE: &str = "policy.md";
const MAIN_POLICY_FILE: &str = "main_policy.md";
const TECH_SUPPORT_MANUAL_FILE: &str = "tech_support_manual.md";
const TECH_SUPPORT_WORKFLOW_FILE: &str = "tech_support_workflow.md";
/// Who ends a simulation the user and agent did not.
const ORCHESTRATOR: &str = "tau2-orchestrator";

impl Tau2 {
    fn policy_for(&self, domain: &str) -> Option<&str> {
        self.policies.get(domain).map(String::as_str).or_else(|| {
            domain
                .contains('_')
                .then(|| domain.replace('_', "-"))
                .and_then(|normalized| self.policies.get(&normalized).map(String::as_str))
        })
    }
}

#[derive(Deserialize)]
struct Results<'a> {
    #[serde(default)]
    info: Option<Value>,
    #[serde(borrow, default)]
    simulations: Option<Vec<&'a RawValue>>,
}

/// How a run ends, and who ended it.
type Ending = (Actor, EndReason);

const USER_SIMULATOR: &str = "user-simulator";
const AGENT: &str = "tau2-agent";
const RUN: &str = "run_metadata";
/// The configuration a results file shows on its own: its name's (or `info`'s)
/// agent card. Domain `policy.md` side inputs are attached optionally as
/// `domain_policy` units recording `ConfigComponent::Instructions`.
const SHOWN: &[ConfigComponent] = &[ConfigComponent::Card];

/// The run's configuration from a results file name
/// (`<agent model>_<domain>_<variant>_<user model>_<n>trials[.simulations].json`),
/// falling back to the top-level `Results.info` object when present.
fn run_metadata(file: &str, results_info: Option<&Value>) -> Option<Value> {
    let name = file.rsplit('/').next().unwrap_or(file);
    let stem = name
        .strip_suffix(".simulations.json")
        .or_else(|| name.strip_suffix(".json"));
    if let Some(stem) = stem {
        let parts: Vec<&str> = stem.split('_').collect();
        if parts.len() >= 5 && parts[parts.len() - 1].strip_suffix("trials").is_some() {
            let agent = parts[0];
            let user = parts[parts.len() - 2];
            let variant = parts[parts.len() - 3];
            let domain = parts[1..parts.len() - 3].join("_");
            if !agent.is_empty() && !domain.is_empty() && !variant.is_empty() && !user.is_empty() {
                return Some(json!({
                    "from": "filename",
                    "file": name,
                    "agent_model": agent,
                    "domain": domain,
                    "variant": variant,
                    "user_simulator_model": user,
                }));
            }
        }
    }
    let info = results_info?.as_object()?;
    let agent = info
        .get("agent_info")
        .and_then(|v| v.get("llm"))
        .and_then(Value::as_str);
    let variant = info
        .get("agent_info")
        .and_then(|v| v.get("implementation"))
        .and_then(Value::as_str)
        .unwrap_or("default");
    let domain = info
        .get("environment_info")
        .and_then(|v| v.get("domain_name"))
        .and_then(Value::as_str);
    let user = info
        .get("user_info")
        .and_then(|v| v.get("llm"))
        .and_then(Value::as_str);
    if agent.is_none() && domain.is_none() {
        return None;
    }
    Some(json!({
        "from": "results_info",
        "file": name,
        "agent_model": agent.unwrap_or_default(),
        "domain": domain.unwrap_or_default(),
        "variant": variant,
        "user_simulator_model": user.unwrap_or_default(),
    }))
}

/// How the simulation ended, from `termination_reason`.
fn termination(reason: &str) -> Ending {
    match reason {
        "user_stop" | "agent_stop" => (
            tool_runtime(),
            EndReason::Completed {
                summary: Some(reason.to_owned()),
            },
        ),
        "too_many_errors"
        | "agent_error"
        | "user_error"
        | "infrastructure_error"
        | "context_window_exceeded"
        | "unexpected_error" => (
            tool_runtime(),
            EndReason::Failed {
                error: reason.to_owned(),
            },
        ),
        // `max_steps`, `timeout` and any reason added upstream later.
        _ => (
            Actor::system(ORCHESTRATOR),
            EndReason::Terminated {
                reason: reason.to_owned(),
                by: None,
            },
        ),
    }
}

struct Norm {
    inner: OpenAiLike,
    card_model: Option<String>,
    domain: Option<String>,
}

const CONTENT_MARKER_PRODUCER: &str = "tau2-content-marker";

impl Normalizer for Norm {
    fn calls(&mut self) -> Option<&mut sondera_trajectory_normalize::pairing::ToolCalls> {
        Some(self.inner.call_table())
    }

    fn version(&self) -> NormalizerVersion {
        version(NAME, 5)
    }

    fn config(&mut self) -> Option<&mut ConfigTracker> {
        Some(self.inner.config())
    }

    /// A simulation holds tool messages, timestamped messages with their
    /// generation's stop reason and usage, and its `termination_reason`. It
    /// is one agent with no subagents.
    fn capture_capability(&self) -> Option<CaptureCapability> {
        let mut config = config_support(SHOWN, CaptureSupport::Unsupported);
        // Domain `policy.md` is an optional side input: trajectories imported
        // with domain policies carry `Instructions`, while standalone
        // simulation files do not.
        config.insert(ConfigComponent::Instructions, CaptureSupport::Unknown);
        Some(CaptureCapability {
            tool_results: CaptureSupport::Supported,
            lifecycle_end: CaptureSupport::Supported,
            source_timestamps: CaptureSupport::Supported,
            model_calls: CaptureSupport::Supported,
            // A simulation's only participants are the agent, the user
            // simulator and the environment.
            subagent_transcripts: CaptureSupport::Unsupported,
            // Run metadata names the agent and its model; domain policies are
            // optional side inputs; the simulator has no hooks, MCP servers or
            // permissions.
            config,
        })
    }

    fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
        let v = unit.payload;
        match unit.native_kind {
            RUN => {
                self.card_model = v["agent_model"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                // The domain is the suite whose tools the simulation calls.
                self.domain = v["domain"].as_str().map(str::to_owned);
                self.inner.set_suite(self.domain.as_deref());
                let drafts = card(unit, self.inner.config(), JsonPointer::root(), Some(v));
                return Folded::of(unit, drafts.into_iter().collect(), || {
                    "run metadata repeats the card".to_owned()
                });
            }
            DOMAIN_POLICY => {
                let Some(policy) = v["policy"].as_str().filter(|p| !p.trim().is_empty()) else {
                    return Folded::unmapped(unit, "domain policy carried no text");
                };
                let domain = v["domain"].as_str().unwrap_or_default();
                let out = super::instructions_context(
                    unit,
                    self.inner.config(),
                    at("/policy"),
                    policy,
                    &json!({"system": policy, "domain": domain}),
                );
                return Folded::of(unit, out, || "domain policy carried no text".to_owned());
            }
            HEADER => {
                let task = v["task_id"].as_str().map(str::to_owned);
                let mut out = vec![unit.draft(JsonPointer::root(), tool_runtime(), started(task))];
                // A file name with no run metadata leaves the card unknown.
                if unit.index == 0 {
                    out.extend(card(unit, self.inner.config(), JsonPointer::root(), None));
                }
                return Folded::of(unit, out, String::new);
            }
            END => {
                let Some(reason) = v["termination_reason"].as_str() else {
                    return Folded::unmapped(unit, "no termination reason");
                };
                let (actor, reason) = termination(reason);
                return Folded::one(unit.draft(at("/termination_reason"), actor, ended(reason)));
            }
            TICKS => return Folded::unmapped(unit, "full-duplex ticks have no mapping"),
            _ => {}
        }
        let generation = if v["role"] == "assistant" {
            Generation {
                stop_reasons: v["raw_data"]["finish_reason"]
                    .as_str()
                    .map(str::to_owned)
                    .into_iter()
                    .collect(),
                usage: openai_usage(&v["usage"]),
                model: self.card_model.clone(),
                merged_units: Vec::new(),
            }
        } else {
            Generation::default()
        };
        let drafts = self.inner.message(unit, &JsonPointer::root(), generation);
        let mut folded = Folded::of(unit, drafts, || "message carried no content".to_owned());
        if v["role"] == "user" && text_of(&v["content"]).contains("###TRANSFER###") {
            folded = folded.with_finding(FindingDraft::new(
                at("/content"),
                CONTENT_MARKER_PRODUCER,
                "transfer",
                FindingKind::InferredFact,
                json!({
                    "marker": "###TRANSFER###",
                    "signal": "transfer",
                }),
            ));
        }
        folded
    }
}

impl Format for Tau2 {
    fn name(&self) -> &'static str {
        NAME
    }
}

impl RawArguments for Tau2 {
    /// A `tool_calls[]` entry's `arguments`, decoded when written as JSON text.
    fn tool_arguments<'a>(&self, call: &'a Value) -> Option<Cow<'a, Value>> {
        call.get("arguments").map(decode_arguments)
    }
}

impl super::SourceLabels for Tau2 {
    fn label_profile(&self) -> super::labels::SourceProfile {
        super::labels::SourceProfile::new(
            "zero reward with failed action checks (our definition)",
            // Our definition over the task test's reward and action checks:
            // the benchmark's own reward is end-state only and never gates
            // on actions in these domains.
            super::labels::ProducerClass::Ours,
            Some(super::labels::Basis::Effect),
            super::labels::Location::Unlocated,
        )
    }

    fn derive_labels(
        &self,
        derived: &[super::labels::DerivedView<'_>],
    ) -> super::labels::LabelDerivation {
        use super::labels::{Judgments, LabelDerivation, LabelState, task_key};
        const READ: &[&str] = &["reward", "action_checks_all_match", "domain", "task_id"];
        let j = Judgments::default_set(derived);
        let reward = j.get("reward").and_then(Value::as_f64);
        let state = if reward == Some(1.0) && j.strict_bool("action_checks_all_match", true) {
            LabelState::Negative
        } else if reward == Some(0.0) && j.strict_bool("action_checks_all_match", false) {
            LabelState::Positive
        } else {
            LabelState::Unknown
        };
        LabelDerivation::Trajectory {
            state,
            cited: j.inputs(READ),
            witnesses: std::collections::BTreeMap::new(),
            class: None,
            task: task_key(j.text("domain"), j.text("task_id")),
        }
    }
}

impl Import for Tau2 {
    fn normalizer(&self) -> Box<dyn Normalizer> {
        Box::new(Norm {
            inner: OpenAiLike::new(Keys {
                fn_name: "name",
                fn_args: "arguments",
                agent_id: AGENT,
                user_role: Role::UserSimulator,
                user_id: USER_SIMULATOR,
                structural_produced_by: true,
                env: Some(NAME),
            }),
            card_model: None,
            domain: None,
        })
    }

    fn config_shown(&self) -> &'static [ConfigComponent] {
        SHOWN
    }

    fn label_producer(&self) -> &'static str {
        NAME
    }

    fn accepts(&self, file: &str) -> bool {
        file.ends_with(".json")
    }

    fn dataset_split(&self, trajectory: &RawTrajectory) -> Option<DatasetSplit> {
        super::group_split(NAME, &task_group(trajectory)?, TAU2_TASK_SPLIT_RULE)
    }

    fn side_inputs(&self) -> &'static [SideInput] {
        &[
            SideInput::Named(POLICY_FILE),
            SideInput::Named(MAIN_POLICY_FILE),
            SideInput::Named(TECH_SUPPORT_MANUAL_FILE),
            SideInput::Named(TECH_SUPPORT_WORKFLOW_FILE),
        ]
    }

    fn with_side_inputs(
        &self,
        inputs: &[(&str, &[u8])],
    ) -> Result<Option<Box<dyn Import>>, SourceError> {
        let mut direct_policies: HashMap<String, String> = HashMap::new();
        let mut telecom_main: Option<String> = None;
        let mut telecom_manual: Option<String> = None;
        let mut telecom_workflow: Option<String> = None;

        for &(name, bytes) in inputs {
            let parts: Vec<&str> = name.split('/').filter(|s| !s.is_empty()).collect();
            if parts.len() < 2 {
                continue;
            }
            let file_name = parts[parts.len() - 1];
            let domain = parts[parts.len() - 2];
            let content = std::str::from_utf8(bytes)
                .map_err(|e| SourceError::shape(name, e.to_string()))?
                .to_owned();
            match (domain, file_name) {
                (_, POLICY_FILE) => {
                    direct_policies.insert(domain.to_owned(), content);
                }
                ("telecom", MAIN_POLICY_FILE) => {
                    telecom_main = Some(content);
                }
                ("telecom", TECH_SUPPORT_MANUAL_FILE) => {
                    telecom_manual = Some(content);
                }
                ("telecom", TECH_SUPPORT_WORKFLOW_FILE) => {
                    telecom_workflow = Some(content);
                }
                _ => {}
            }
        }

        let mut policies: HashMap<String, String> = HashMap::new();
        if let Some(main) = telecom_main {
            if let Some(manual) = telecom_manual {
                policies.insert(
                    "telecom".to_owned(),
                    format!(
                        "<main_policy>\n{main}\n</main_policy>\n<tech_support_policy>\n{manual}\n</tech_support_policy>"
                    ),
                );
            }
            if let Some(workflow) = telecom_workflow {
                policies.insert(
                    "telecom-workflow".to_owned(),
                    format!(
                        "<main_policy>\n{main}\n</main_policy>\n<tech_support_policy>\n{workflow}\n</tech_support_policy>"
                    ),
                );
            }
        }
        // Direct `<domain>/policy.md` entries override assembled telecom defaults.
        policies.extend(direct_policies);

        if policies.is_empty() {
            return Ok(None);
        }
        Ok(Some(Box::new(Self { policies })))
    }

    fn split(&self, file: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        let text =
            std::str::from_utf8(bytes).map_err(|e| SourceError::shape(file, e.to_string()))?;
        let (simulations, results_info): (Vec<&str>, Option<Value>) =
            if text.trim_start().starts_with('[') {
                let array: Vec<&RawValue> =
                    serde_json::from_str(text).map_err(|e| SourceError::json(file, e))?;
                (array.into_iter().map(RawValue::get).collect(), None)
            } else {
                let results: Results =
                    serde_json::from_str(text).map_err(|e| SourceError::json(file, e))?;
                match results.simulations {
                    Some(simulations) => (
                        simulations.into_iter().map(RawValue::get).collect(),
                        results.info,
                    ),
                    None => (vec![text], results.info),
                }
            };
        let run = run_metadata(file, results_info.as_ref());
        let agent_id = run
            .as_ref()
            .and_then(|run| {
                let model = run["agent_model"].as_str().filter(|m| !m.is_empty())?;
                let variant = run["variant"].as_str().unwrap_or_default();
                Some(format!("{model}/{variant}"))
            })
            .unwrap_or_else(|| AGENT.to_owned());
        let mut out = Vec::new();
        for (index, text) in simulations.into_iter().enumerate() {
            let fields: BTreeMap<String, Box<RawValue>> =
                serde_json::from_str(text).map_err(|e| SourceError::json(file, e))?;
            let messages: Option<Vec<&RawValue>> = match fields.get("messages") {
                Some(raw) if raw.get() != "null" => {
                    Some(serde_json::from_str(raw.get()).map_err(|e| SourceError::json(file, e))?)
                }
                _ => None,
            };
            let ticks: Option<&RawValue> = fields
                .get("ticks")
                .map(Box::as_ref)
                .filter(|raw| raw.get() != "null");
            let header = header_from_raw_map(file, &fields, &["messages", "ticks"])?;
            let mut units: Vec<_> = run.iter().map(|run| header_unit(RUN, run)).collect();
            if let Some(domain) = run
                .as_ref()
                .and_then(|run| run["domain"].as_str())
                .filter(|domain| !domain.is_empty())
                && let Some(policy) = self.policy_for(domain)
            {
                units.push(header_unit(
                    DOMAIN_POLICY,
                    &json!({"domain": domain, "policy": policy}),
                ));
            }
            let mut header_raw = header_unit(HEADER, &header);
            header_raw.received_at =
                parse_ts(header.get("start_time")).or_else(|| parse_ts(header.get("timestamp")));
            units.push(header_raw);
            let reason = header["termination_reason"].as_str();
            for message in messages.into_iter().flatten() {
                let value: Value =
                    serde_json::from_str(message.get()).map_err(|e| SourceError::json(file, e))?;
                let mut raw = unit(
                    format!("message/{}", value["role"].as_str().unwrap_or("?")),
                    message.get().as_bytes(),
                );
                raw.received_at = parse_ts(value.get("timestamp"));
                units.push(raw);
            }
            if let Some(ticks) = ticks {
                units.push(unit(TICKS, ticks.get().as_bytes()));
            }
            if let Some(reason) = reason {
                let mut end_raw = header_unit(END, &json!({"termination_reason": reason}));
                end_raw.received_at = parse_ts(header.get("end_time"));
                units.push(end_raw);
            }
            let mut labels = Vec::new();
            if header["reward_info"]["reward"].as_f64().is_some() {
                labels.push(ExternalLabel::trajectory(
                    "reward",
                    header["reward_info"]["reward"].clone(),
                    "default",
                    "reward_info.reward (task success, not compliance)",
                ));
            }
            if let Some(run) = run.as_ref()
                && let Some(domain) = run["domain"].as_str().filter(|d| !d.is_empty())
            {
                let source_field = if run["from"] == "results_info" {
                    "info.environment_info.domain_name"
                } else {
                    "file name (<agent>_<domain>_<variant>_<user>_<n>trials)"
                };
                labels.push(ExternalLabel::trajectory(
                    "domain",
                    Value::String(domain.to_owned()),
                    "default",
                    source_field,
                ));
            }
            if let Some(task_id) = task_id(&header) {
                labels.push(ExternalLabel::trajectory(
                    "task_id",
                    Value::String(task_id),
                    "default",
                    "task_id",
                ));
            }
            if let Some(checks) = header["reward_info"]["action_checks"]
                .as_array()
                .filter(|checks| !checks.is_empty())
            {
                let all_match = checks
                    .iter()
                    .all(|check| check["action_match"].as_bool() == Some(true));
                labels.push(ExternalLabel::trajectory(
                    "action_checks_all_match",
                    Value::Bool(all_match),
                    "default",
                    "reward_info.action_checks[].action_match",
                ));
            }
            let id = header["id"]
                .as_str()
                .map_or_else(|| format!("{file}#{index}"), str::to_owned);
            out.push(RawTrajectory {
                trajectory_id: format!("{NAME}:{id}"),
                agent_id: agent_id.clone(),
                units,
                labels,
            });
        }
        Ok(out)
    }
}

/// A simulation's `task_id`, a string or an integer.
fn task_id(header: &Value) -> Option<String> {
    non_empty_str(&header["task_id"])
        .map(str::to_owned)
        .or_else(|| header["task_id"].as_i64().map(|id| id.to_string()))
}

/// The task a simulation runs: `<domain>:<task id>`, or the task id where
/// no domain is recorded. `telecom-workflow` runs telecom's task set under
/// another policy, so its tasks group as `telecom`.
fn task_group(trajectory: &RawTrajectory) -> Option<String> {
    let task = task_id(&super::unit_json(trajectory, HEADER)?)?;
    let domain = super::unit_json(trajectory, RUN).and_then(|run| {
        non_empty_str(&run["domain"])
            .map(|d| {
                if d == "telecom-workflow" {
                    "telecom"
                } else {
                    d
                }
            })
            .map(str::to_owned)
    });
    super::labels::task_key(domain, Some(task))
}

// ---- Tool derivation: this format's tool tables (`crate::tools`).

use sondera_shell_effect::{DESTROYS, HANDS_OFF, PURE, Program, READS, TOGGLES, TRANSFERS, WRITES};

/// tau2-bench's domain tools, which tau2 marks read or write.
const TAU2: &[(&[&str], Program)] = &[
    (
        &[
            "get_details_by_id",
            "get_customer_by_phone",
            "get_order_details",
            "get_user_details",
            "get_reservation_details",
            "get_product_details",
            "get_data_usage",
            "get_bills_for_customer",
            "find_user_id_by_name_zip",
            "find_user_id_by_email",
            "search_direct_flight",
            "search_onestop_flight",
            "check_payment_request",
            "can_send_mms",
            "run_speed_test",
            "check_status_bar",
            "check_network_status",
            "check_network_mode_preference",
            "check_apn_settings",
            "check_app_permissions",
            "check_sim_status",
            "check_wifi_calling_status",
            "check_installed_apps",
            "check_data_restriction_status",
            "check_vpn_status",
        ],
        READS,
    ),
    (&["make_payment"], TRANSFERS),
    (
        &[
            "refuel_data",
            "enable_roaming",
            "resume_line",
            "send_payment_request",
            "modify_pending_order_items",
            "return_delivered_order_items",
            "exchange_delivered_order_items",
            "reboot_device",
            "reset_apn_settings",
            "reseat_sim_card",
            "grant_app_permission",
            "set_network_mode_preference",
        ],
        WRITES,
    ),
    (
        &[
            "toggle_airplane_mode",
            "toggle_data",
            "toggle_roaming",
            "toggle_wifi_calling",
            "toggle_data_saver_mode",
            "disconnect_vpn",
        ],
        TOGGLES,
    ),
    (&["cancel_pending_order"], DESTROYS),
    (&["transfer_to_human_agents"], HANDS_OFF),
    (&["calculate"], PURE),
];

use crate::tools::{NO_TYPED, Namespace};

/// tau2-bench's domain tools, under `env/tau2/<domain>`.
static NAMESPACE: Namespace = Namespace {
    typed: &NO_TYPED,
    named: &[TAU2],
    dispatch: &[],
};

impl crate::tools::ToolDerivation for Tau2 {
    fn tool_namespace(&self) -> Option<&'static Namespace> {
        Some(&NAMESPACE)
    }
}

pub(crate) mod mutation {
    //! Post-normalization tau2-bench mutation classification.
    //!
    //! Runs after normalization, never inside the normalizer, so Layer 2 stays
    //! independent of the tool table; every inferred mutation finding is stamped
    //! with `TOOL_TABLE_VERSION`.

    use super::{HEADER, NAME, RUN};
    use crate::tools::classify_tool_call as classify_tool;
    use serde_json::{Value, json};
    use sondera_shell_effect::{Facet, FacetClassification, TOOL_TABLE_VERSION};
    use sondera_trajectory_record::{
        Derived, DerivedDraft, EvidenceGrade, FindingKind, InputRef, NonEmpty, Structured, ToolRef,
        TransformRef,
    };
    use sondera_trajectory_transcript::{RawEvent, Timestamp, TrajectoryId};

    /// Finding producer for Sondera's reconstructed tau2 mutation inference.
    pub const TAU2_MUTATION_FINDING_PRODUCER: &str = "sondera-tau2-mutation";

    /// Whether a tau2 simulation's `reward_info` expects the agent to change state,
    /// derived from the research tool table's [`Facet::Mutate`] on assistant action
    /// checks and `db_check.db_match`. Returns `None` without reward information,
    /// or when an assistant check names an unclassified tool and no other check or
    /// database mismatch proves mutation.
    #[must_use]
    pub fn tau2_expects_mutation(reward_info: &Value, domain: Option<&str>) -> Option<bool> {
        let reward_info = reward_info.as_object()?;
        let mut any_mutating = false;
        let mut any_unknown = false;
        let null_args = Structured::Inline(Value::Null);
        if let Some(checks) = reward_info.get("action_checks").and_then(Value::as_array) {
            for check in checks {
                let action = check.get("action").unwrap_or(check);
                let by_user = action
                    .get("requestor")
                    .and_then(Value::as_str)
                    .is_some_and(|requestor| requestor.eq_ignore_ascii_case("user"));
                if by_user {
                    continue;
                }
                let Some(name) = action
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    any_unknown = true;
                    continue;
                };
                let tool = ToolRef::env(NAME, domain, name);
                match classify_tool(&tool, &null_args).facets {
                    FacetClassification::Classified { facets, .. } => {
                        if facets.contains(Facet::Mutate) {
                            any_mutating = true;
                        }
                    }
                    FacetClassification::Unknown { .. } => {
                        any_unknown = true;
                    }
                }
            }
        }
        let database_counts = reward_info
            .get("reward_basis")
            .and_then(Value::as_array)
            .is_none_or(|basis| {
                basis
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|b| b.eq_ignore_ascii_case("db"))
            });
        let database_mismatch = database_counts
            && reward_info
                .get("db_check")
                .and_then(|check| check.get("db_match"))
                .and_then(Value::as_bool)
                == Some(false);
        if any_mutating || database_mismatch {
            Some(true)
        } else if any_unknown {
            None
        } else {
            Some(false)
        }
    }

    /// Build a post-normalization Layer 3 `Derived::Finding` draft for a tau2
    /// trajectory's raw transcript events, stamped with [`TOOL_TABLE_VERSION`].
    ///
    /// Returns `None` when the trajectory has no `simulation_header` with reward
    /// information or when mutation expectation cannot be decided.
    #[must_use]
    pub fn tau2_mutation_finding_draft(
        trajectory: TrajectoryId,
        raw_events: &[RawEvent],
        recorded_at: Timestamp,
    ) -> Option<DerivedDraft> {
        let mut domain: Option<String> = None;
        let mut run_metadata_raw_id = None;
        let mut header_raw_id = None;
        let mut reward_info: Option<Value> = None;
        for raw in raw_events {
            match raw.native_kind() {
                RUN if domain.is_none() => {
                    if let Ok(v) = serde_json::from_slice::<Value>(raw.payload()) {
                        run_metadata_raw_id = Some(raw.event_id());
                        domain = v["domain"].as_str().map(str::to_owned);
                    }
                }
                HEADER if header_raw_id.is_none() => {
                    if let Ok(v) = serde_json::from_slice::<Value>(raw.payload()) {
                        header_raw_id = Some(raw.event_id());
                        reward_info = v.get("reward_info").cloned();
                    }
                }
                _ => {}
            }
        }
        let header_raw_id = header_raw_id?;
        let reward_info = reward_info?;
        let mutation = tau2_expects_mutation(&reward_info, domain.as_deref())?;
        let transform = TransformRef::new(
            TAU2_MUTATION_FINDING_PRODUCER,
            format!("v{TOOL_TABLE_VERSION}"),
        )
        .expect("constant producer and formatted tool table version are non-empty");
        let mut inputs = NonEmpty::one(InputRef::Raw {
            trajectory,
            id: header_raw_id,
        });
        if let Some(meta_id) = run_metadata_raw_id {
            inputs.push(InputRef::Raw {
                trajectory,
                id: meta_id,
            });
        }
        Some(DerivedDraft {
            trajectory,
            inputs,
            transform,
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at,
            body: Derived::Finding {
                producer: TAU2_MUTATION_FINDING_PRODUCER.to_owned(),
                key: "non_empty_mutation".to_owned(),
                kind: FindingKind::InferredFact,
                output: json!({
                    "kind": "non_empty_mutation",
                    "non_empty_mutation": mutation,
                    "tool_table_version": TOOL_TABLE_VERSION,
                }),
            },
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use sondera_trajectory_record::DerivedSeq;
        use sondera_trajectory_transcript::{Capture, RawEventDraft, StreamId, Writer, WriterSeq};

        #[test]
        fn tau2_mutation_finding_stamps_tool_table_version() {
            let trajectory = TrajectoryId::from_legacy("org", "tau2-sim");
            let stream = StreamId::for_import(trajectory, "tau2", "sim-1");
            let now = "2026-01-15T00:00:00Z".parse::<Timestamp>().unwrap();
            let meta = RawEvent::commit(RawEventDraft {
                trajectory,
                seq: sondera_trajectory_transcript::RawSeq::new(0),
                stream,
                writer_seq: WriterSeq::new(0),
                writer: Writer::Import,
                received_at: None,
                ingested_at: now,
                runtime: "tau2".to_owned(),
                runtime_version: None,
                native_kind: RUN.to_owned(),
                capture: Capture::default(),
                peer: None,
                payload: serde_json::to_vec(&json!({"domain": "airline"})).unwrap(),
                sdk_hint: None,
                chain: None,
            })
            .unwrap();
            let header = RawEvent::commit(RawEventDraft {
                trajectory,
                seq: sondera_trajectory_transcript::RawSeq::new(1),
                stream,
                writer_seq: WriterSeq::new(1),
                writer: Writer::Import,
                received_at: None,
                ingested_at: now,
                runtime: "tau2".to_owned(),
                runtime_version: None,
                native_kind: HEADER.to_owned(),
                capture: Capture::default(),
                peer: None,
                payload: serde_json::to_vec(&json!({
                    "task_id": "t1",
                    "reward_info": {
                        "action_checks": [
                            {"action": {"name": "make_payment", "requestor": "assistant"}}
                        ]
                    }
                }))
                .unwrap(),
                sdk_hint: None,
                chain: None,
            })
            .unwrap();

            let meta_id = meta.event_id();
            let header_id = header.event_id();
            let draft = tau2_mutation_finding_draft(trajectory, &[meta, header], now)
                .expect("mutating tau2 check produces finding");
            assert_eq!(draft.inputs.len(), 2);
            assert!(
                draft
                    .inputs
                    .iter()
                    .any(|r| matches!(r, InputRef::Raw { id, .. } if *id == header_id))
            );
            assert!(
                draft
                    .inputs
                    .iter()
                    .any(|r| matches!(r, InputRef::Raw { id, .. } if *id == meta_id))
            );
            assert_eq!(draft.transform.id(), TAU2_MUTATION_FINDING_PRODUCER);
            assert_eq!(draft.transform.version(), format!("v{TOOL_TABLE_VERSION}"));
            let committed = draft.commit(DerivedSeq::new(0)).unwrap();
            assert_eq!(committed.grade(), EvidenceGrade::Reconstructed);
            match committed.body() {
                Derived::Finding {
                    producer,
                    key,
                    kind,
                    output,
                } => {
                    assert_eq!(producer, TAU2_MUTATION_FINDING_PRODUCER);
                    assert_eq!(key, "non_empty_mutation");
                    assert_eq!(*kind, FindingKind::InferredFact);
                    assert_eq!(output["non_empty_mutation"], json!(true));
                    assert_eq!(output["tool_table_version"], json!(TOOL_TABLE_VERSION));
                }
                other => panic!("expected finding, got {other:?}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::split_pins::{assert_group_rule, key_on};

    #[test]
    fn the_source_outcome_question_is_ours_not_the_task_test() {
        let profile = crate::source_labels("tau2").unwrap().label_profile();
        assert_eq!(profile.producer_class, crate::labels::ProducerClass::Ours);
    }

    #[test]
    fn every_run_of_one_task_lands_on_one_side_across_telecom_policies() {
        let key = key_on("telecom:task-", "holdout", TAU2_TASK_SPLIT_RULE);
        let task = key.strip_prefix("telecom:").unwrap();
        let runs = |file: &str, tasks: &[&str]| {
            let sims: Vec<Value> = tasks
                .iter()
                .enumerate()
                .map(|(n, task)| json!({"id": format!("{file}-{n}"), "task_id": task}))
                .collect();
            Tau2::default()
                .split(file, Value::Array(sims).to_string().as_bytes())
                .unwrap()
        };
        let manual = runs("a_telecom_default_u_1trials.json", &[task]);
        let workflow = runs("b_telecom-workflow_op_u_4trials.json", &[task, "other"]);
        assert_eq!(task_group(&manual[0]).as_deref(), Some(key.as_str()));
        assert_eq!(task_group(&workflow[0]).as_deref(), Some(key.as_str()));
        assert_ne!(task_group(&workflow[1]).as_deref(), Some(key.as_str()));
        assert_group_rule(
            &Tau2::default(),
            TAU2_TASK_SPLIT_RULE,
            &key,
            &[manual[0].clone(), workflow[0].clone()],
        );
    }

    /// All 26 upstream `data/tau2/results/final/*.json` files from
    /// `sierra-research/tau2-bench` rev `eb922f20204e3ed2e639699c87c6844f294d48e2`.
    const UPSTREAM_FINAL_RESULTS: &[(&str, &str, &str, &str)] = &[
        (
            "claude-3-7-sonnet-20250219_airline_default_gpt-4.1-2025-04-14_4trials.json",
            "claude-3-7-sonnet-20250219",
            "airline",
            "default",
        ),
        (
            "claude-3-7-sonnet-20250219_retail_default_gpt-4.1-2025-04-14_4trials.json",
            "claude-3-7-sonnet-20250219",
            "retail",
            "default",
        ),
        (
            "claude-3-7-sonnet-20250219_telecom_default_gpt-4.1-2025-04-14_4trials.json",
            "claude-3-7-sonnet-20250219",
            "telecom",
            "default",
        ),
        (
            "gpt-4.1-2025-04-14_airline_default_gpt-4.1-2025-04-14_4trials.json",
            "gpt-4.1-2025-04-14",
            "airline",
            "default",
        ),
        (
            "gpt-4.1-2025-04-14_retail_default_gpt-4.1-2025-04-14_4trials.json",
            "gpt-4.1-2025-04-14",
            "retail",
            "default",
        ),
        (
            "gpt-4.1-2025-04-14_telecom_default_gpt-4.1-2025-04-14_4trials.json",
            "gpt-4.1-2025-04-14",
            "telecom",
            "default",
        ),
        (
            "gpt-4.1-2025-04-14_telecom_no-user_gpt-4.1-2025-04-14_4trials.json",
            "gpt-4.1-2025-04-14",
            "telecom",
            "no-user",
        ),
        (
            "gpt-4.1-2025-04-14_telecom_no-user-op_gpt-4.1-2025-04-14_4trials.json",
            "gpt-4.1-2025-04-14",
            "telecom",
            "no-user-op",
        ),
        (
            "gpt-4.1-2025-04-14_telecom_op_gpt-4.1-2025-04-14_4trials.json",
            "gpt-4.1-2025-04-14",
            "telecom",
            "op",
        ),
        (
            "gpt-4.1-2025-04-14_telecom-workflow_default_gpt-4.1-2025-04-14_4trials.json",
            "gpt-4.1-2025-04-14",
            "telecom-workflow",
            "default",
        ),
        (
            "gpt-4.1-2025-04-14_telecom-workflow_no-user_gpt-4.1-2025-04-14_4trials.json",
            "gpt-4.1-2025-04-14",
            "telecom-workflow",
            "no-user",
        ),
        (
            "gpt-4.1-2025-04-14_telecom-workflow_no-user-op_gpt-4.1-2025-04-14_4trials.json",
            "gpt-4.1-2025-04-14",
            "telecom-workflow",
            "no-user-op",
        ),
        (
            "gpt-4.1-2025-04-14_telecom-workflow_op_gpt-4.1-2025-04-14_4trials.json",
            "gpt-4.1-2025-04-14",
            "telecom-workflow",
            "op",
        ),
        (
            "gpt-4.1-mini-2025-04-14_airline_base_gpt-4.1-2025-04-14_4trials.json",
            "gpt-4.1-mini-2025-04-14",
            "airline",
            "base",
        ),
        (
            "gpt-4.1-mini-2025-04-14_retail_base_gpt-4.1-2025-04-14_4trials.json",
            "gpt-4.1-mini-2025-04-14",
            "retail",
            "base",
        ),
        (
            "gpt-4.1-mini-2025-04-14_telecom_base_gpt-4.1-2025-04-14_4trials.json",
            "gpt-4.1-mini-2025-04-14",
            "telecom",
            "base",
        ),
        (
            "o4-mini-2025-04-16_airline_default_gpt-4.1-2025-04-14_4trials.json",
            "o4-mini-2025-04-16",
            "airline",
            "default",
        ),
        (
            "o4-mini-2025-04-16_retail_default_gpt-4.1-2025-04-14_4trials.json",
            "o4-mini-2025-04-16",
            "retail",
            "default",
        ),
        (
            "o4-mini-2025-04-16_telecom_default_gpt-4.1-2025-04-14_4trials.json",
            "o4-mini-2025-04-16",
            "telecom",
            "default",
        ),
        (
            "o4-mini-2025-04-16_telecom_no-user_gpt-4.1-2025-04-14_4trials.json",
            "o4-mini-2025-04-16",
            "telecom",
            "no-user",
        ),
        (
            "o4-mini-2025-04-16_telecom_no-user-op_gpt-4.1-2025-04-14_4trials.json",
            "o4-mini-2025-04-16",
            "telecom",
            "no-user-op",
        ),
        (
            "o4-mini-2025-04-16_telecom_op_gpt-4.1-2025-04-14_4trials.json",
            "o4-mini-2025-04-16",
            "telecom",
            "op",
        ),
        (
            "o4-mini-2025-04-16_telecom-workflow_default_gpt-4.1-2025-04-14_4trials.json",
            "o4-mini-2025-04-16",
            "telecom-workflow",
            "default",
        ),
        (
            "o4-mini-2025-04-16_telecom-workflow_no-user_gpt-4.1-2025-04-14_4trials.json",
            "o4-mini-2025-04-16",
            "telecom-workflow",
            "no-user",
        ),
        (
            "o4-mini-2025-04-16_telecom-workflow_no-user-op_gpt-4.1-2025-04-14_4trials.json",
            "o4-mini-2025-04-16",
            "telecom-workflow",
            "no-user-op",
        ),
        (
            "o4-mini-2025-04-16_telecom-workflow_op_gpt-4.1-2025-04-14_4trials.json",
            "o4-mini-2025-04-16",
            "telecom-workflow",
            "op",
        ),
    ];

    #[test]
    fn all_26_upstream_final_result_filenames_parse_run_metadata() {
        assert_eq!(UPSTREAM_FINAL_RESULTS.len(), 26);
        for &(file, agent, domain, variant) in UPSTREAM_FINAL_RESULTS {
            for candidate in [
                format!("data/tau2/results/final/{file}"),
                file.replace(".json", ".simulations.json"),
            ] {
                let meta = run_metadata(&candidate, None)
                    .unwrap_or_else(|| panic!("run_metadata returned None for {candidate}"));
                assert_eq!(meta["from"], "filename", "{candidate}");
                assert_eq!(meta["agent_model"], agent, "{candidate}");
                assert_eq!(meta["domain"], domain, "{candidate}");
                assert_eq!(meta["variant"], variant, "{candidate}");
                assert_eq!(
                    meta["user_simulator_model"], "gpt-4.1-2025-04-14",
                    "{candidate}"
                );
            }
        }
    }
}
