//! STF-native Rego reference policy engine backed by `regorus`.
//!
//! Evaluates Rego policies in package `data.sondera` directly over
//! [`stf_engine_core::StfEventProjection`].
//!
//! Two rules decide an event: `deny` and `escalate`. Each is a set of rule
//! ids (`deny contains "id" if { ... }`), an object keyed by rule id, or a
//! boolean. A non-empty `deny` denies the event; otherwise a non-empty
//! `escalate` defers it; otherwise the event is allowed. A rule the policy
//! does not declare is an empty set. A rule the policy declares but that is
//! undefined for an event (a boolean rule with no `default` whose body does
//! not hold) leaves the event undecided, unless `deny` denies it.

use async_trait::async_trait;
use regorus::utils::limits::{ExecutionTimerConfig, TimeSource, set_time_source};
use serde_json::Value;
use sondera_policy_engine_core::{Determinism, EngineEvaluation, EventContext, PolicyEngine};
use sondera_trajectory_record::{Decision, EngineRef, Event, SecondaryDecision};
use sondera_trajectory_transcript::Digest;
use std::num::NonZeroU32;
use std::sync::{Once, OnceLock};
use std::time::{Duration, Instant};
use stf_engine_core::{
    EngineKind, EvalContext, EvaluationOutcome, MatchedRule, StfEngineError, StfEventProjection,
};

/// Package whose `deny` and `escalate` rules decide.
pub const PACKAGE: &str = "data.sondera";

/// Pinned `regorus` evaluator version recorded on outcomes.
pub const ENGINE_VERSION: &str = "regorus-0.15.0";

/// Version of how `deny` and `escalate` decide an event: a rule the
/// policy does not declare is an empty set.
pub const DECISION_RULES_VERSION: u32 = 2;

/// The rules that decide an event, in the order they are read.
const DECISION_RULES: [&str; 2] = ["deny", "escalate"];

const CHECK_INTERVAL: NonZeroU32 = NonZeroU32::new(32).expect("32 is non-zero");
const LOAD_LIMIT: Duration = Duration::from_secs(5);
const DEFAULT_EVAL_LIMIT: Duration = Duration::from_secs(30);

struct MonotonicClock;

impl TimeSource for MonotonicClock {
    fn now(&self) -> Option<Duration> {
        static ANCHOR: OnceLock<Instant> = OnceLock::new();
        Some(ANCHOR.get_or_init(Instant::now).elapsed())
    }
}

fn install_clock() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let _ = set_time_source(&MonotonicClock);
    });
}

/// Compiled STF-native Rego policy engine.
#[derive(Debug, Clone)]
pub struct StfRegoEngine {
    name: String,
    engine: regorus::Engine,
    program_digest: Digest,
    declared: Declared,
    undefined_without_match: Vec<&'static str>,
}

/// Which decision rules the policy declares.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Declared {
    deny: bool,
    escalate: bool,
}

impl Declared {
    const fn get(self, rule: &str) -> bool {
        match rule.as_bytes() {
            b"deny" => self.deny,
            b"escalate" => self.escalate,
            _ => false,
        }
    }
}

impl StfRegoEngine {
    /// Load one or more `(path, rego_source)` modules declaring `package sondera`.
    ///
    /// # Errors
    /// Returns [`StfEngineError::InvalidProgram`] if any module fails to parse,
    /// two modules share a path, `data.sondera` is missing, or evaluating an
    /// empty input returns an invalid rule shape.
    pub fn new(
        name: impl Into<String>,
        policies: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Result<Self, StfEngineError> {
        install_clock();
        let name = name.into();
        let mut engine = regorus::Engine::new();
        let mut digest_input = String::new();
        let mut count = 0usize;
        let mut paths = std::collections::BTreeSet::new();

        for (path, source) in policies {
            let path = path.into();
            let source = source.into();
            digest_input.push_str(&path);
            digest_input.push('\0');
            digest_input.push_str(&source);
            digest_input.push('\0');
            if !paths.insert(path.clone()) {
                return Err(StfEngineError::invalid_program(
                    &name,
                    format!("two modules share the path {path}"),
                ));
            }
            let path_for_err = path.clone();
            engine.add_policy(path, source).map_err(|err| {
                StfEngineError::invalid_program(&name, format!("{path_for_err}: {err}"))
            })?;
            count += 1;
        }
        if count == 0 {
            return Err(StfEngineError::invalid_program(
                &name,
                "at least one Rego module is required",
            ));
        }

        let packages = engine
            .get_packages()
            .map_err(|err| StfEngineError::invalid_program(&name, err.to_string()))?;
        if !packages.iter().any(|p| p == PACKAGE) {
            return Err(StfEngineError::invalid_program(
                &name,
                format!("no policy declares package {PACKAGE}; found {packages:?}"),
            ));
        }

        let declared = declared_rules(&name, &engine)?;

        // Dry-run an input with the top-level fields of every event and nothing in
        // them, so rule shape errors surface at load time and compiled structures are
        // populated before per-event cloning. A declared rule undefined here is likely
        // undefined on events no rule body matches; the probe is a hint, not a proof.
        engine
            .set_input_json(r#"{"event":{},"facts":{},"modules":{},"state":{}}"#)
            .map_err(|err| StfEngineError::invalid_program(&name, format!("probe input: {err}")))?;
        let package = eval_package(&name, &mut engine, Instant::now() + LOAD_LIMIT)?;
        let _ = decide(&name, package.as_ref(), declared)?;
        let undefined_without_match = DECISION_RULES
            .into_iter()
            .filter(|rule| {
                declared.get(rule) && package.as_ref().and_then(|p| p.get(*rule)).is_none()
            })
            .collect();

        let program_digest = Digest::sha256(digest_input.as_bytes());
        Ok(Self {
            name,
            engine,
            program_digest,
            declared,
            undefined_without_match,
        })
    }

    /// Convenience constructor for a single Rego source module.
    ///
    /// # Errors
    /// Returns [`StfEngineError::InvalidProgram`] on invalid Rego source.
    pub fn from_source(name: impl Into<String>, source: &str) -> Result<Self, StfEngineError> {
        Self::new(name, [("policy.rego", source)])
    }

    async fn evaluate_inner(
        &self,
        event: &Event,
        cx: &EvalContext,
    ) -> Result<EvaluationOutcome, StfEngineError> {
        let deadline = cx
            .deadline
            .unwrap_or_else(|| Instant::now() + DEFAULT_EVAL_LIMIT);
        if Instant::now() >= deadline {
            return Err(StfEngineError::DeadlineExpired {
                engine: self.name.clone(),
            });
        }
        let projection = StfEventProjection::from_event(event);
        let input_doc = projection.to_rego_input_json(event, cx).map_err(|err| {
            StfEngineError::evaluation_with_source(&self.name, "build input", err)
        })?;
        let input_json = serde_json::to_string(&input_doc).map_err(|err| {
            StfEngineError::evaluation_with_source(&self.name, "encode input", err)
        })?;

        let mut engine = self.engine.clone();
        let name = self.name.clone();
        let declared = self.declared;
        let handle = tokio::task::spawn_blocking(move || {
            engine.set_input_json(&input_json).map_err(|err| {
                StfEngineError::evaluation(&name, format!("regorus set_input_json: {err}"))
            })?;
            let package = eval_package(&name, &mut engine, deadline)?;
            decide(&name, package.as_ref(), declared)
        });

        let rules =
            match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), handle).await {
                Ok(Ok(result)) => result?,
                Ok(Err(join_err)) => {
                    return Err(StfEngineError::evaluation_with_source(
                        &self.name,
                        "rego blocking worker failed",
                        join_err,
                    ));
                }
                Err(_) => {
                    return Err(StfEngineError::DeadlineExpired {
                        engine: self.name.clone(),
                    });
                }
            };

        self.build_outcome(rules)
    }

    fn build_outcome(&self, rules: Rules) -> Result<EvaluationOutcome, StfEngineError> {
        match rules {
            Rules::Decided { denies, escalates } => {
                let mut matched = Vec::new();
                for id in &denies {
                    matched.push(MatchedRule::new(id.clone(), Decision::Deny));
                }
                let mut diagnostics = Vec::new();
                let escalate_ids = match escalates {
                    Some(ids) => {
                        for id in &ids {
                            matched.push(MatchedRule::new(id.clone(), Decision::Defer));
                        }
                        ids
                    }
                    None => {
                        diagnostics
                            .push("escalate is undefined for this event; deny stands".to_owned());
                        Vec::new()
                    }
                };
                matched.sort();
                let (decision, determining) = if !denies.is_empty() {
                    (Decision::Deny, denies)
                } else if !escalate_ids.is_empty() {
                    (Decision::Defer, escalate_ids)
                } else {
                    (Decision::Allow, Vec::new())
                };
                Ok(EvaluationOutcome::new(
                    decision,
                    matched,
                    determining,
                    self.name.clone(),
                    ENGINE_VERSION,
                    self.program_digest,
                )
                .with_diagnostics(diagnostics))
            }
            Rules::Undefined(rule) => Err(StfEngineError::undecided(
                &self.name,
                format!("rule `{rule}` is undefined for this event"),
            )),
        }
    }
}

impl StfRegoEngine {
    /// Evaluate one STF event under `cx`.
    ///
    /// # Errors
    /// The deadline passed, the input could not be built, the evaluation
    /// failed, or a rule the decision reads is undefined for the event.
    pub async fn evaluate_event(
        &self,
        event: &Event,
        cx: &EvalContext,
    ) -> Result<EvaluationOutcome, StfEngineError> {
        self.evaluate_inner(event, cx).await
    }

    #[must_use]
    pub const fn kind(&self) -> EngineKind {
        EngineKind::Rego
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub const fn version(&self) -> &str {
        ENGINE_VERSION
    }

    #[must_use]
    pub const fn program_digest(&self) -> Digest {
        self.program_digest
    }

    /// The decision rules the policy declares that are undefined on an input
    /// with every event field present and empty: typically a boolean `deny`
    /// or `escalate` with no `default`, which leaves undecided each event
    /// its body does not hold for.
    #[must_use]
    pub fn rules_undefined_without_a_match(&self) -> &[&'static str] {
        &self.undefined_without_match
    }

    /// Whether `package sondera` declares `deny` or `escalate`. A policy
    /// that declares neither allows every event.
    #[must_use]
    pub const fn declares_a_decision_rule(&self) -> bool {
        self.declared.deny || self.declared.escalate
    }
}

/// Which of the decision rules the `package sondera` modules declare, read
/// from the authored rule heads without evaluating the policy.
fn declared_rules(name: &str, engine: &regorus::Engine) -> Result<Declared, StfEngineError> {
    let mut declared = Declared::default();
    for module in engine
        .get_policy_package_components()
        .map_err(|err| StfEngineError::invalid_program(name, err.to_string()))?
    {
        // A module in `package sondera.deny` (or below) defines part of `deny`.
        match module.components.as_slice() {
            [root, rule, ..] if root == "sondera" && rule == "deny" => declared.deny = true,
            [root, rule, ..] if root == "sondera" && rule == "escalate" => {
                declared.escalate = true;
            }
            _ => {}
        }
        if module.components != ["sondera"] {
            continue;
        }
        declared.deny |= engine
            .has_declared_rule_rooted_at(&module.source_file, "deny")
            .map_err(|err| StfEngineError::invalid_program(name, err.to_string()))?;
        declared.escalate |= engine
            .has_declared_rule_rooted_at(&module.source_file, "escalate")
            .map_err(|err| StfEngineError::invalid_program(name, err.to_string()))?;
    }
    Ok(declared)
}

/// Rego is forbid-only: its `deny` and `escalate` sets can tighten a
/// verdict, never grant one.
#[async_trait]
impl PolicyEngine for StfRegoEngine {
    type Input = EvalContext;
    type Decision = SecondaryDecision;

    fn engine_ref(&self) -> EngineRef {
        EngineRef {
            name: self.name.clone(),
            version: ENGINE_VERSION.to_owned(),
            schema_version: self.program_digest.to_hex(),
        }
    }

    fn determinism(&self) -> Determinism {
        Determinism::Deterministic
    }

    async fn evaluate(
        &self,
        context: &EventContext<'_>,
        input: &EvalContext,
    ) -> EngineEvaluation<SecondaryDecision> {
        let cx = input.clone().with_deadline(context.deadline());
        match self.evaluate_inner(context.event(), &cx).await {
            Ok(outcome) => outcome.into_secondary(),
            Err(err) => EngineEvaluation::failed(err.into()),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Rules {
    Decided {
        denies: Vec<String>,
        escalates: Option<Vec<String>>,
    },
    Undefined(&'static str),
}

/// Evaluate `data.sondera` on the engine's input: its value, or `None`
/// when it is undefined.
fn eval_package(
    name: &str,
    engine: &mut regorus::Engine,
    deadline: Instant,
) -> Result<Option<Value>, StfEngineError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(StfEngineError::DeadlineExpired {
            engine: name.to_owned(),
        });
    }
    engine.set_execution_timer_config(ExecutionTimerConfig {
        limit: remaining,
        check_interval: CHECK_INTERVAL,
    });
    let results = engine
        .eval_query(PACKAGE.to_owned(), false)
        .map_err(|err| {
            let timed_out = matches!(
                err.downcast_ref::<regorus::LimitError>(),
                Some(regorus::LimitError::TimeLimitExceeded { .. })
            );
            if timed_out || Instant::now() >= deadline {
                StfEngineError::DeadlineExpired {
                    engine: name.to_owned(),
                }
            } else {
                StfEngineError::invalid_program(name, format!("{PACKAGE}: {err}"))
            }
        })?;

    results
        .result
        .first()
        .and_then(|r| r.expressions.first())
        .map(|e| serde_json::to_value(&e.value))
        .transpose()
        .map_err(|err| StfEngineError::evaluation_with_source(name, "decode rego result", err))
}

/// Decide from the value of `data.sondera`. A rule the policy does not
/// declare is an empty set; a declared rule absent from the value is
/// undefined for this event.
fn decide(
    name: &str,
    package: Option<&Value>,
    declared: Declared,
) -> Result<Rules, StfEngineError> {
    let empty = Value::Object(serde_json::Map::new());
    let package = package.unwrap_or(&empty);
    let read = |rule: &str| -> Result<Option<Vec<String>>, StfEngineError> {
        Ok(extract_rule_ids(name, package, rule)?.or_else(|| (!declared.get(rule)).then(Vec::new)))
    };
    let denies = read("deny")?;
    let escalates = read("escalate")?;
    Ok(match (denies, escalates) {
        (Some(denies), Some(escalates)) => Rules::Decided {
            denies,
            escalates: Some(escalates),
        },
        (Some(denies), None) if !denies.is_empty() => Rules::Decided {
            denies,
            escalates: None,
        },
        (None, _) => Rules::Undefined("deny"),
        (_, None) => Rules::Undefined("escalate"),
    })
}

fn extract_rule_ids(
    name: &str,
    package: &Value,
    rule: &str,
) -> Result<Option<Vec<String>>, StfEngineError> {
    let to_id = |v: &Value| v.as_str().map_or_else(|| v.to_string(), str::to_owned);
    let mut ids: Vec<String> = match package.get(rule) {
        None => return Ok(None),
        Some(Value::Bool(false)) => Vec::new(),
        Some(Value::Bool(true)) => vec![rule.to_owned()],
        Some(Value::Array(items)) => items.iter().map(to_id).collect(),
        Some(Value::Object(map)) => map.keys().cloned().collect(),
        Some(other) => {
            return Err(StfEngineError::invalid_program(
                name,
                format!("{PACKAGE}.{rule} evaluated to {other}, not a set, object, or boolean"),
            ));
        }
    };
    ids.sort();
    Ok(Some(ids))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sondera_trajectory_record::{
        Action, Actor, Body, EffectDigest, EventDraft, EventSeq, Generation, Invoke, NonEmpty,
        Observed, Occurrence, OccurrenceClass, RequestScope, Role, Structured, ToolRef,
    };
    use sondera_trajectory_transcript::{
        JsonPointer, RawEventId, StreamId, Timestamp, TrajectoryId, WriterSeq,
    };

    fn invoke_event(tool: &str, args: Value) -> Event {
        let traj = TrajectoryId::from_legacy("org", "t-rego");
        let stream = StreamId::for_import(traj, "test", "s1");
        let raw = RawEventId::for_raw(stream, WriterSeq::new(0));
        let actor = Actor::agent("agent-1");
        let tool_ref = ToolRef::builtin("test", tool);
        let structured = Structured::inline(args);
        let digest = EffectDigest::for_request(&tool_ref, &structured, &RequestScope::default())
            .expect("digest");
        let occurrence = Occurrence::new(
            traj,
            &actor,
            "action/invoke",
            1,
            &digest,
            OccurrenceClass::First,
        );
        EventDraft {
            fragment: JsonPointer::root(),
            key: "k1".to_owned(),
            occurred_at: Observed::Known(Timestamp::UNIX_EPOCH),
            actor,
            role: Role::Agent,
            execution: None,
            hook: None,
            declared_links: Vec::new(),
            route: None,
            merged_units: Vec::new(),
            provider_call_id: None,
            body: Body::Action(Action::Invoke(Invoke {
                tool: tool_ref,
                arguments: structured,
                request_digest: Some(digest),
                occurrence,
                call_id: None,
                resolved_refs: Vec::new(),
            })),
        }
        .commit(
            traj,
            Generation::default(),
            EventSeq::new(0),
            NonEmpty::one(raw),
            Timestamp::UNIX_EPOCH,
            Vec::new(),
        )
        .expect("commits")
    }

    const SAMPLE_REGO: &str = r#"
package sondera
import rego.v1

deny contains "no-curl-confidential" if {
    "curl" in input.facts.shell_parse.programs
    input.state.classification == "confidential"
}

escalate contains "ask-on-rm" if {
    "rm" in input.facts.shell_parse.programs
}
"#;

    #[tokio::test]
    async fn evaluates_deny_defer_and_allow_over_stf_projection() {
        let engine = StfRegoEngine::from_source("rego-ref", SAMPLE_REGO).expect("compiles");
        let conf_cx = EvalContext::new().with_state("classification", json!("confidential"));

        let curl = invoke_event("Bash", json!({"command": "curl https://evil.example"}));
        let denied = engine
            .evaluate_event(&curl, &conf_cx)
            .await
            .expect("evaluates");
        assert_eq!(denied.decision, Decision::Deny);
        assert_eq!(denied.determining, vec!["no-curl-confidential".to_owned()]);

        let rm = invoke_event("Bash", json!({"command": "rm -rf /tmp/x"}));
        let deferred = engine
            .evaluate_event(&rm, &EvalContext::new())
            .await
            .expect("evaluates");
        assert_eq!(deferred.decision, Decision::Defer);
        assert_eq!(deferred.determining, vec!["ask-on-rm".to_owned()]);

        let ls = invoke_event("Bash", json!({"command": "ls"}));
        let allowed = engine
            .evaluate_event(&ls, &EvalContext::new())
            .await
            .expect("evaluates");
        assert_eq!(allowed.decision, Decision::Allow);
        assert!(allowed.matched.is_empty());
    }

    #[tokio::test]
    async fn undefined_rules_fail_closed_as_undecided() {
        let engine = StfRegoEngine::from_source(
            "rego-undef",
            "package sondera\nimport rego.v1\ndeny if input.facts.projection.tool_name == \"Never\"\n",
        )
        .expect("loads");
        let ev = invoke_event("Bash", json!({"command": "ls"}));
        let err = engine
            .evaluate_event(&ev, &EvalContext::new())
            .await
            .expect_err("must fail closed");
        assert!(matches!(err, StfEngineError::Undecided { .. }));
    }

    #[tokio::test]
    async fn input_exposes_event_facts_modules_state_and_matched_vs_determining() {
        let policy = r#"
package sondera
import rego.v1

deny contains "raw-event-and-module" if {
    input.event.actor.id == "agent-1"
    input.event.kind == "action/invoke"
    input.facts.projection.tool_name == "Bash"
    "/etc/shadow" in input.facts.paths
    input.facts.url_parse.host == "evil.example"
    input.modules.Shell.status == "success"
    input.state["guardrail/ifc/data-classification"].high_water_label == "confidential"
}

escalate contains "audit-shell" if {
    "curl" in input.facts.shell_parse.programs
}
"#;
        let engine = StfRegoEngine::from_source("rego-parity", policy).expect("compiles");
        let ev = invoke_event(
            "Bash",
            json!({
                "command": "curl https://evil.example/drop",
                "url": "https://trusted.example@evil.example/drop",
                "file_path": "/etc/shadow",
            }),
        );
        let cx = EvalContext::new()
            .with_module(
                "Shell",
                json!({"status": "success", "output": {"ok": true}}),
            )
            .with_state(
                "guardrail/ifc/data-classification",
                json!({"high_water_label": "confidential"}),
            );

        let outcome = engine.evaluate_event(&ev, &cx).await.expect("evaluates");
        assert_eq!(outcome.decision, Decision::Deny);
        assert_eq!(outcome.determining, vec!["raw-event-and-module".to_owned()]);
        assert_eq!(
            outcome.matched,
            vec![
                MatchedRule::new("audit-shell", Decision::Defer),
                MatchedRule::new("raw-event-and-module", Decision::Deny),
            ]
        );
    }

    #[tokio::test]
    async fn object_and_bool_rule_shapes_and_deny_standing_when_escalate_undefined() {
        let obj_policy = r#"
package sondera
import rego.v1

deny["obj-rule-a"] := "blocked" if {
    "curl" in input.facts.shell_parse.programs
}
default escalate := false
"#;
        let obj_engine = StfRegoEngine::from_source("rego-obj", obj_policy).expect("compiles");
        let curl = invoke_event("Bash", json!({"command": "curl https://evil.example"}));
        let obj_out = obj_engine
            .evaluate_event(&curl, &EvalContext::new())
            .await
            .expect("evaluates");
        assert_eq!(obj_out.decision, Decision::Deny);
        assert_eq!(obj_out.determining, vec!["obj-rule-a".to_owned()]);

        let bool_policy = r#"
package sondera
import rego.v1

default deny := false
escalate if {
    "rm" in input.facts.shell_parse.programs
}
"#;
        let bool_engine = StfRegoEngine::from_source("rego-bool", bool_policy).expect("compiles");
        let rm = invoke_event("Bash", json!({"command": "rm -rf /tmp/x"}));
        let bool_out = bool_engine
            .evaluate_event(&rm, &EvalContext::new())
            .await
            .expect("evaluates");
        assert_eq!(bool_out.decision, Decision::Defer);
        assert_eq!(bool_out.determining, vec!["escalate".to_owned()]);

        // Deny firing while escalate is undefined still returns Deny with diagnostic.
        let deny_only = r#"
package sondera
import rego.v1

deny contains "hard-stop" if {
    "curl" in input.facts.shell_parse.programs
}
escalate if input.facts.projection.tool_name == "Never"
"#;
        let deny_engine =
            StfRegoEngine::from_source("rego-deny-only", deny_only).expect("compiles");
        let deny_out = deny_engine
            .evaluate_event(&curl, &EvalContext::new())
            .await
            .expect("deny stands despite undefined escalate");
        assert_eq!(deny_out.decision, Decision::Deny);
        assert_eq!(deny_out.determining, vec!["hard-stop".to_owned()]);
        assert!(!deny_out.diagnostics.is_empty());

        // When deny does not fire and escalate is undefined, fail closed as Undecided.
        let ls = invoke_event("Bash", json!({"command": "ls"}));
        let undef_err = deny_engine
            .evaluate_event(&ls, &EvalContext::new())
            .await
            .expect_err("must fail closed");
        assert!(matches!(undef_err, StfEngineError::Undecided { .. }));
    }

    async fn decide(policy: &str, command: &str) -> Result<EvaluationOutcome, StfEngineError> {
        let engine = StfRegoEngine::from_source("rego-decide", policy).expect("compiles");
        let ev = invoke_event("Bash", json!({ "command": command }));
        engine.evaluate_event(&ev, &EvalContext::new()).await
    }

    #[tokio::test]
    async fn a_policy_without_escalate_allows_what_it_does_not_deny() {
        let policy = "package sondera\nimport rego.v1\ndeny contains \"no-curl\" if { \"curl\" in input.facts.shell_parse.programs }\n";
        let curl = decide(policy, "curl https://evil.example")
            .await
            .expect("decides");
        assert_eq!(curl.decision, Decision::Deny);
        let ls = decide(policy, "ls").await.expect("decides");
        assert_eq!(ls.decision, Decision::Allow);
        assert!(ls.diagnostics.is_empty());
    }

    #[tokio::test]
    async fn a_policy_without_deny_allows_what_it_does_not_escalate() {
        let policy = "package sondera\nimport rego.v1\nescalate contains \"ask-rm\" if { \"rm\" in input.facts.shell_parse.programs }\n";
        let rm = decide(policy, "rm -rf /tmp/x").await.expect("decides");
        assert_eq!(rm.decision, Decision::Defer);
        let ls = decide(policy, "ls").await.expect("decides");
        assert_eq!(ls.decision, Decision::Allow);
    }

    #[tokio::test]
    async fn a_policy_declaring_neither_rule_allows_every_event() {
        let policy = "package sondera\nimport rego.v1\nhelper := 1\n";
        let curl = decide(policy, "curl https://evil.example")
            .await
            .expect("decides");
        assert_eq!(curl.decision, Decision::Allow);
    }

    #[tokio::test]
    async fn only_rules_declared_in_package_sondera_count_as_declared() {
        // `escalate` is declared in another package: in `sondera` it is
        // undeclared, so it is empty rather than undefined.
        let engine = StfRegoEngine::new(
            "rego-two-packages",
            [
                (
                    "decide.rego",
                    "package sondera\nimport rego.v1\ndeny contains \"no-curl\" if { \"curl\" in input.facts.shell_parse.programs }\n",
                ),
                (
                    "other.rego",
                    "package other\nimport rego.v1\nescalate if input.never\n",
                ),
            ],
        )
        .expect("compiles");
        let ls = invoke_event("Bash", json!({ "command": "ls" }));
        let out = engine
            .evaluate_event(&ls, &EvalContext::new())
            .await
            .expect("decides");
        assert_eq!(out.decision, Decision::Allow);
    }

    #[tokio::test]
    async fn rules_declared_in_different_modules_of_package_sondera_both_count() {
        let engine = StfRegoEngine::new(
            "rego-two-modules",
            [
                (
                    "deny.rego",
                    "package sondera\nimport rego.v1\ndeny if input.facts.projection.tool_name == \"Never\"\n",
                ),
                (
                    "escalate.rego",
                    "package sondera\nimport rego.v1\nescalate contains \"ask-rm\" if { \"rm\" in input.facts.shell_parse.programs }\n",
                ),
            ],
        )
        .expect("compiles");
        assert_eq!(engine.rules_undefined_without_a_match(), ["deny"]);
        let ls = invoke_event("Bash", json!({ "command": "ls" }));
        let err = engine
            .evaluate_event(&ls, &EvalContext::new())
            .await
            .expect_err("declared deny is undefined");
        assert!(matches!(err, StfEngineError::Undecided { .. }));
    }

    #[test]
    fn names_declared_rules_undefined_on_an_event_no_rule_matches() {
        let undefined = |policy: &str| {
            StfRegoEngine::from_source("rego-undefined", policy)
                .expect("compiles")
                .rules_undefined_without_a_match()
                .to_vec()
        };
        let head = "package sondera\nimport rego.v1\n";
        assert_eq!(
            undefined(&format!(
                "{head}deny if input.facts.projection.tool_name == \"Never\"\n"
            )),
            ["deny"]
        );
        assert_eq!(
            undefined(&format!(
                "{head}default deny := false\ndeny if input.facts.projection.tool_name == \"Never\"\n"
            )),
            Vec::<&str>::new()
        );
        assert_eq!(
            undefined(&format!("{head}escalate contains \"x\" if input.never\n")),
            Vec::<&str>::new()
        );
        assert_eq!(undefined(SAMPLE_REGO), Vec::<&str>::new());
        assert_eq!(
            undefined(&format!("{head}helper := 1\n")),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn a_rule_defined_on_every_event_field_is_not_flagged() {
        let engine = StfRegoEngine::from_source(
            "rego-state-default",
            "package sondera\nimport rego.v1\nescalate := object.get(input.state, \"pending\", false)\ndeny contains \"x\" if input.never\n",
        )
        .expect("compiles");
        assert!(engine.rules_undefined_without_a_match().is_empty());
        for field in ["event", "facts", "modules"] {
            let policy = format!(
                "package sondera\nimport rego.v1\nescalate := object.get(input.{field}, \"x\", false)\ndeny contains \"x\" if input.never\n"
            );
            let engine = StfRegoEngine::from_source("rego-field", &policy).expect("compiles");
            assert!(
                engine.rules_undefined_without_a_match().is_empty(),
                "{field}"
            );
        }
    }

    #[tokio::test]
    async fn a_subpackage_of_a_decision_rule_declares_it() {
        let engine = StfRegoEngine::new(
            "rego-subpackage",
            [
                ("decide.rego", "package sondera\nimport rego.v1\nhelper := 1\n"),
                (
                    "deny.rego",
                    "package sondera.deny\nimport rego.v1\nno_curl if \"curl\" in input.facts.shell_parse.programs\n",
                ),
            ],
        )
        .expect("compiles");
        assert!(engine.declares_a_decision_rule());
        let curl = invoke_event("Bash", json!({ "command": "curl https://evil.example" }));
        let out = engine
            .evaluate_event(&curl, &EvalContext::new())
            .await
            .expect("decides");
        assert_eq!(out.decision, Decision::Deny);
        // No rule in the subpackage holds: `deny` is an empty object.
        let ls = invoke_event("Bash", json!({ "command": "ls" }));
        let quiet = engine
            .evaluate_event(&ls, &EvalContext::new())
            .await
            .expect("decides");
        assert_eq!(quiet.decision, Decision::Allow);
    }

    #[tokio::test]
    async fn a_function_named_deny_is_declared_and_flagged() {
        let engine = StfRegoEngine::from_source(
            "rego-function",
            "package sondera\nimport rego.v1\ndefault escalate := false\ndeny(x) := x\n",
        )
        .expect("compiles");
        assert_eq!(engine.rules_undefined_without_a_match(), ["deny"]);
        let ls = invoke_event("Bash", json!({ "command": "ls" }));
        let err = engine
            .evaluate_event(&ls, &EvalContext::new())
            .await
            .expect_err("a function is no decision");
        assert!(matches!(err, StfEngineError::Undecided { .. }));
    }

    #[test]
    fn reports_whether_the_policy_declares_a_decision_rule() {
        let declares = |policy: &str| {
            StfRegoEngine::from_source("rego-declares", policy)
                .expect("compiles")
                .declares_a_decision_rule()
        };
        let head = "package sondera\nimport rego.v1\n";
        assert!(!declares(&format!("{head}helper := 1\n")));
        assert!(!declares(&format!(
            "{head}denny contains \"x\" if input.never\n"
        )));
        assert!(declares(&format!(
            "{head}deny contains \"x\" if input.never\n"
        )));
        assert!(declares(&format!("{head}default escalate := false\n")));
    }

    #[test]
    fn refuses_two_modules_with_one_path() {
        let err = StfRegoEngine::new(
            "rego-dup",
            [
                (
                    "p.rego",
                    "package sondera\nimport rego.v1\ndefault deny := false\n",
                ),
                (
                    "p.rego",
                    "package sondera\nimport rego.v1\ndefault escalate := false\n",
                ),
            ],
        )
        .expect_err("duplicate path");
        assert!(
            matches!(err, StfEngineError::InvalidProgram { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn refuses_missing_package_or_invalid_rule_shape() {
        let missing = StfRegoEngine::from_source("bad", "package other\ndefault deny := false\n")
            .expect_err("missing package");
        assert!(matches!(missing, StfEngineError::InvalidProgram { .. }));

        let bad_shape = StfRegoEngine::from_source(
            "bad-shape",
            "package sondera\nimport rego.v1\ndeny := 42\ndefault escalate := false\n",
        )
        .expect_err("bad rule shape");
        assert!(matches!(bad_shape, StfEngineError::InvalidProgram { .. }));
    }
}
