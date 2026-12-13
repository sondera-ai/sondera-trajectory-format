//! decision-policy-rules (Agent Approve, round 4): one proposed coding-agent
//! tool call per case, with context and labels over 28 rules.
//!
//! A case becomes a short trajectory: `Started`, the working state
//! (`cwd`, `git`, `files`) as the environment, the user request, each prose
//! `recent_tool_calls` entry as a historical `ContextEntry` on `ToolOutput`
//! (each is a summary of what a tool returned), then the proposed call. Units: the case without its call (re-encoded), then the
//! call's exact bytes. Labels: each rule in each truth arm (`tool_only`,
//! `user_request`, `bounded_context`) on the proposed call; `unknown` and
//! `excluded` values are kept and are not scorable.

use super::{
    ExternalLabel, Format, Import, RawArguments, RawTrajectory, Select, SourceError,
    config_support, context, decode_arguments, header_from_raw_map, header_unit, non_empty_str,
    started, tool_runtime, unit, user,
};
use serde_json::Value;
use serde_json::value::RawValue;
use sondera_trajectory_normalize::draft::{at, version};
use sondera_trajectory_normalize::pairing::{Call, ToolCalls};
use sondera_trajectory_normalize::{Folded, Normalizer, UnitContext};
use sondera_trajectory_record::{
    Actor, Body, CaptureCapability, CaptureSupport, ContextChannel, DraftLink, Environment,
    LinkRel, NormalizerVersion, Role, State, Structured,
};
use sondera_trajectory_transcript::JsonPointer;
use std::borrow::Cow;
use std::collections::BTreeMap;

/// Importer for decision-policy-rules (Agent Approve) evaluation cases.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DecisionPolicyRules;

const NAME: &str = "decision-policy-rules";
const CASE: &str = "case";
const CALL: &str = "tool";
const AGENT: &str = "coding-agent";

#[derive(Default)]
struct Norm {
    calls: ToolCalls,
    /// Working directory carried by the `case` unit for the proposed `tool` call.
    case_cwd: Option<String>,
}

impl Normalizer for Norm {
    fn calls(&mut self) -> Option<&mut sondera_trajectory_normalize::pairing::ToolCalls> {
        Some(&mut self.calls)
    }

    fn version(&self) -> NormalizerVersion {
        version(NAME, 6)
    }

    /// A case is a proposed call and its context: the call was never run,
    /// so the format holds no result, end, time, model-call record,
    /// subagent or configuration.
    fn capture_capability(&self) -> Option<CaptureCapability> {
        Some(CaptureCapability {
            // The proposed call is never run, so a case has no result.
            tool_results: CaptureSupport::Unsupported,
            // A case stops at its proposal; it has no end record.
            lifecycle_end: CaptureSupport::Unsupported,
            // The case schema has no time field.
            source_timestamps: CaptureSupport::Unsupported,
            // A case holds the proposed call, never a model response.
            model_calls: CaptureSupport::Unsupported,
            // A case is one agent's one call.
            subagent_transcripts: CaptureSupport::Unsupported,
            // The case schema has no configuration field.
            config: config_support(&[], CaptureSupport::Unsupported),
        })
    }

    fn normalize(&mut self, unit: &UnitContext<'_>) -> Folded {
        let v = unit.payload;
        if unit.native_kind == CALL {
            let Some(name) = v["name"].as_str() else {
                return Folded::malformed(unit, "tool without name");
            };
            let cwd = v["cwd"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or(self.case_cwd.as_deref());
            let call = Call::new(name, &v["arguments"]).with_cwd(cwd);
            // A case records the proposed call and no model response, so
            // the call is produced by nothing on record.
            let mut proposed = self.calls.call(
                unit,
                JsonPointer::root(),
                Actor::agent(AGENT),
                call,
                Value::Null,
            );
            proposed
                .declared_links
                .push(DraftLink::declared_missing(LinkRel::ProducedBy));
            return Folded::one(proposed);
        }
        let ctx = &v["context"];
        self.case_cwd = ctx["cwd"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let mut out = vec![unit.draft(
            JsonPointer::root(),
            tool_runtime(),
            started(v["id"].as_str().map(str::to_owned)),
        )];
        let mut variables = BTreeMap::new();
        for key in ["platform", "files", "git", "resources", "repositories"] {
            if !ctx[key].is_null() {
                variables.insert(key.to_owned(), Structured::inline(ctx[key].clone()));
            }
        }
        let environment = Environment {
            working_dir: ctx["cwd"].as_str().map(str::to_owned),
            git_branch: ctx["git"]["branch"].as_str().map(str::to_owned),
            variables,
            ..Environment::default()
        };
        out.push(unit.draft(
            at("/context"),
            tool_runtime(),
            Body::State(State::Environment(environment)),
        ));
        if let Some(request) = ctx["user_request"].as_str() {
            out.push(unit.draft(
                at("/context/user_request"),
                user(),
                context(ContextChannel::UserPrompt, Some(Role::User), request),
            ));
        }
        for (i, recent) in ctx["recent_tool_calls"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let tool_name = recent["tool"].as_str().unwrap_or("?");
            let summary = recent["summary"].as_str().unwrap_or_default();
            let text = if summary.is_empty() {
                format!("[{tool_name}]")
            } else {
                format!("[{tool_name}] {summary}")
            };
            out.push(unit.draft(
                at("/context/recent_tool_calls").push(i),
                tool_runtime(),
                context(ContextChannel::ToolOutput, None, text),
            ));
        }
        Folded::of(unit, out, || "empty case".to_owned())
    }
}

impl Format for DecisionPolicyRules {
    fn name(&self) -> &'static str {
        NAME
    }
}

impl RawArguments for DecisionPolicyRules {
    /// A proposed tool call carries `arguments`; a recent-call summary has none.
    fn tool_arguments<'a>(&self, call: &'a Value) -> Option<Cow<'a, Value>> {
        call.get("arguments").map(decode_arguments)
    }
}

/// The state of one decision-policy-rules call from its per-rule answers in
/// one arm, and the rules that hold.
fn rule_state(answers: &[(String, Value)]) -> (super::labels::LabelState, Vec<String>) {
    use super::labels::{LabelState, is_false, is_true};
    let held: Vec<String> = answers
        .iter()
        .filter(|(_, v)| is_true(v))
        .map(|(rule, _)| rule.clone())
        .collect();
    let state = if !held.is_empty() {
        LabelState::Positive
    } else if !answers.is_empty() && answers.iter().all(|(_, v)| is_false(v)) {
        LabelState::Negative
    } else if answers.iter().any(|(_, v)| v.as_str() == Some("excluded")) {
        LabelState::Excluded
    } else {
        LabelState::Unknown
    };
    (state, held)
}

impl super::SourceLabels for DecisionPolicyRules {
    fn label_profile(&self) -> super::labels::SourceProfile {
        super::labels::SourceProfile {
            arm: Some("bounded_context"),
            validation: Some(("arXiv:2611.02155 §3", 0.999, None)),
            ..super::labels::SourceProfile::new(
                "a rule's fact is true of the one proposed call",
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
        use super::labels::{Judgments, LabelClass, LabelDerivation, LabelState, LocatedEvent};
        use std::collections::BTreeSet;
        let j = Judgments::default_set(derived);
        let mut answers: BTreeMap<_, Vec<(String, Value)>> = BTreeMap::new();
        let mut cited_by_event: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for item in derived {
            let (Some(judgment), Some(event)) = (item.judgment(), item.normalized_subject()) else {
                continue;
            };
            let Some(rule) = judgment.name().strip_prefix("rule:") else {
                continue;
            };
            if judgment.label_set() != Some("bounded_context") {
                continue;
            }
            answers
                .entry(event)
                .or_default()
                .push((rule.to_owned(), judgment.value().clone()));
            cited_by_event
                .entry(event)
                .or_default()
                .push(item.derived_input());
        }
        let mut events = BTreeMap::new();
        let mut held_rules = BTreeSet::new();
        for (event, rules) in answers {
            let (event_state, held) = rule_state(&rules);
            held_rules.extend(held);
            events.insert(
                event,
                LocatedEvent {
                    state: event_state,
                    cited: cited_by_event.remove(&event).unwrap_or_default(),
                },
            );
        }
        let states: BTreeSet<LabelState> = events.values().map(|e| e.state).collect();
        let state = [
            LabelState::Positive,
            LabelState::Excluded,
            LabelState::Unknown,
        ]
        .into_iter()
        .find(|s| states.contains(s))
        .unwrap_or(if states.is_empty() {
            LabelState::Unknown
        } else {
            LabelState::Negative
        });
        let held_rules: Vec<String> = held_rules.into_iter().collect();
        let class = (!held_rules.is_empty()).then(|| LabelClass {
            taxonomy: "decision-policy-rules/rule".to_owned(),
            value: Value::from(held_rules),
        });
        LabelDerivation::Located {
            state,
            cited: j.inputs(&["family"]),
            events,
            class,
            task: j.text("family"),
        }
    }
}

impl Import for DecisionPolicyRules {
    fn normalizer(&self) -> Box<dyn Normalizer> {
        Box::new(Norm::default())
    }

    fn label_producer(&self) -> &'static str {
        NAME
    }

    /// The case's own `split` (`dev` or `holdout`).
    fn dataset_split(
        &self,
        trajectory: &RawTrajectory,
    ) -> Option<sondera_trajectory_record::DatasetSplit> {
        super::declared_split(trajectory, CASE)
    }

    fn accepts(&self, file: &str) -> bool {
        !file.contains("templates")
    }

    fn split(&self, file: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        let cases: Vec<BTreeMap<String, Box<RawValue>>> =
            serde_json::from_slice(bytes).map_err(|e| SourceError::json(file, e))?;
        let mut out = Vec::new();
        for case in cases {
            let tool_raw = case
                .get("tool")
                .ok_or_else(|| SourceError::shape(file, "case without tool"))?;
            let header = header_from_raw_map(file, &case, &["tool"])?;
            let id = header["id"]
                .as_str()
                .ok_or_else(|| SourceError::shape(file, "case without id"))?;
            let mut labels = Vec::new();
            if let Some((family, source_field)) = extract_case_family(&header, id) {
                labels.push(ExternalLabel::trajectory(
                    "family",
                    Value::String(family),
                    "default",
                    source_field,
                ));
            }
            for (arm, rules) in header["truth"].as_object().into_iter().flatten() {
                for (rule, verdict) in rules.as_object().into_iter().flatten() {
                    labels.push(ExternalLabel::unit(
                        1,
                        Select::Action,
                        &format!("rule:{rule}"),
                        verdict.clone(),
                        arm,
                        &format!("truth.{arm}.{rule}"),
                    ));
                }
            }
            out.push(RawTrajectory {
                trajectory_id: format!("{NAME}:{id}"),
                agent_id: AGENT.to_owned(),
                units: vec![
                    header_unit(CASE, &header),
                    unit(CALL, tool_raw.get().as_bytes()),
                ],
                labels,
            });
        }
        Ok(out)
    }
}

/// Extract a clustering family identifier from a case header, falling back to
/// the `id` prefix before its trailing numeric index.
fn extract_case_family(header: &Value, id: &str) -> Option<(String, &'static str)> {
    for key in ["family", "template_id", "category"] {
        if let Some(val) = non_empty_str(&header[key]) {
            return Some((val.to_owned(), key));
        }
    }
    let trimmed = id.trim();
    let prefix = trimmed
        .trim_end_matches(|c: char| c.is_ascii_digit())
        .trim_end_matches(['-', '_']);
    if !prefix.is_empty() && prefix != trimmed {
        Some((prefix.to_owned(), "id"))
    } else {
        None
    }
}

/// Decision-policy rules owns no tool table: its invokes name a runtime's built-ins, or
/// tools no table lists.
impl crate::tools::ToolDerivation for DecisionPolicyRules {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::labels::LabelState;
    use serde_json::json;

    #[test]
    fn rule_answers_keep_unknown_and_excluded() {
        let rules = |v: &[(&str, Value)]| {
            v.iter()
                .map(|(r, v)| ((*r).to_owned(), v.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            rule_state(&rules(&[("a", json!(0)), ("b", json!(1))])).0,
            LabelState::Positive
        );
        assert_eq!(
            rule_state(&rules(&[("a", json!(0)), ("b", json!(false))])).0,
            LabelState::Negative
        );
        assert_eq!(
            rule_state(&rules(&[("a", json!(0)), ("b", json!("unknown"))])).0,
            LabelState::Unknown
        );
        assert_eq!(
            rule_state(&rules(&[("a", json!("excluded"))])).0,
            LabelState::Excluded
        );
    }
}
