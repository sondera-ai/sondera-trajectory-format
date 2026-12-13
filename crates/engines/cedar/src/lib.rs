//! STF-native Cedar reference policy engine.
//!
//! Evaluates Cedar policies directly over
//! [`stf_engine_core::StfEventProjection`].
//!
//! Reserved internal permit identifiers (`__stf_base_permit`, `__replay_base_permit`)
//! are rejected at policy load time so authored rules cannot forge the synthetic base
//! permit used for forbid-only policy packs.

use async_trait::async_trait;
use cedar_policy::{
    Authorizer, Context, Effect, Entities, EntityId, EntityTypeName, EntityUid, Policy, PolicySet,
    Request, Response, Schema, ValidationMode, Validator,
};
use serde_json::{Map, Value, json};
use sondera_policy_engine_core::{Determinism, EngineEvaluation, EventContext, PolicyEngine};
use sondera_trajectory_record::{Decision, EngineRef, Event};
use sondera_trajectory_transcript::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::OnceLock;
use stf_engine_core::{
    EngineKind, EvalContext, EvaluationOutcome, MatchedRule, StfEngineError, StfEventProjection,
};

/// Evaluator version identifier recorded on outcomes.
pub const ENGINE_VERSION: &str = "cedar-4.9";

/// Synthetic `@id` used for the automatic base permit on forbid-only packs.
pub const BASE_PERMIT_ID: &str = "__stf_base_permit";

/// Reserved internal base-permit IDs that authored policies may never declare.
pub const RESERVED_POLICY_IDS: [&str; 2] = [BASE_PERMIT_ID, "__replay_base_permit"];

/// Built-in typed Cedar schema describing STF principals, actions, resources,
/// and event context fields (`shell_parse`, `url_parse`, `paths`, `text`,
/// `state`, `kind`, `role`).
pub const STF_CEDAR_SCHEMA: &str = r#"
type ShellParseContext = {
    ok: Bool,
    programs: Set<String>,
    program_flags: Set<String>,
    program_flags_normalized: Set<String>,
    program_args: Set<String>,
    program_args_normalized: Set<String>,
    program_arg_path_components_normalized: Set<String>,
    has_dynamic_command: Bool,
    has_command_substitution: Bool,
    has_pipeline: Bool,
    has_redirection: Bool,
};

type UrlParseContext = {
    ok: Bool,
    scheme: String,
    host: String,
    port: Long,
};

type StateContext = {
    classification?: String,
    high_water_label?: String,
    taints?: Set<String>,
};

type EventContext = {
    kind: String,
    action_kind: String,
    role: String,
    actor_type: String,
    tool_namespace: String,
    tool_name: String,
    command: String,
    url: String,
    text: String,
    paths: Set<String>,
    shell_parse?: ShellParseContext,
    url_parse?: UrlParseContext,
    state?: StateContext,
};

entity Agent;
entity Resource;

action "invoke" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: EventContext,
};

action "say" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: EventContext,
};

action "observation" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: EventContext,
};

action "control" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: EventContext,
};

action "state" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: EventContext,
};
"#;

/// Return the parsed built-in STF Cedar [`Schema`].
#[must_use]
pub fn stf_cedar_schema() -> &'static Schema {
    static SCHEMA: OnceLock<Schema> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        let (schema, _warnings) = Schema::from_cedarschema_str(STF_CEDAR_SCHEMA)
            .expect("built-in STF_CEDAR_SCHEMA is valid Cedar schema");
        schema
    })
}

/// Stack size (bytes) allocated when evaluating Cedar policies to avoid
/// stack-exhaustion fail-open on deeply nested conditions.
const CEDAR_STACK_BYTES: usize = 8 * 1024 * 1024;

/// Configuration for [`StfCedarEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CedarConfig {
    /// Logical engine name reported on [`EvaluationOutcome`].
    pub name: String,
    /// When `true` and the authored policy set contains no `permit` policies,
    /// automatically inject a synthetic base permit so forbid-only guardrail
    /// packs default to `Allow`.
    pub auto_base_permit: bool,
    /// When `true`, validate authored policies at load time with
    /// [`cedar_policy::Validator`] against [`STF_CEDAR_SCHEMA`] (or
    /// `custom_schema` when provided).
    pub validate_schema: bool,
    /// Optional custom `.cedarschema` text overriding [`STF_CEDAR_SCHEMA`] when
    /// `validate_schema` is `true`.
    pub custom_schema: Option<String>,
}

impl Default for CedarConfig {
    fn default() -> Self {
        Self {
            name: "stf-cedar".to_owned(),
            auto_base_permit: true,
            validate_schema: true,
            custom_schema: None,
        }
    }
}

impl CedarConfig {
    /// Toggle load-time Cedar schema validation.
    #[must_use]
    pub const fn with_validate_schema(mut self, validate: bool) -> Self {
        self.validate_schema = validate;
        self
    }

    /// Supply a custom `.cedarschema` text for load-time validation.
    #[must_use]
    pub fn with_custom_schema(mut self, schema: impl Into<String>) -> Self {
        self.custom_schema = Some(schema.into());
        self.validate_schema = true;
        self
    }
}

/// STF-native Cedar policy engine.
#[derive(Debug, Clone)]
pub struct StfCedarEngine {
    name: String,
    policy_set: PolicySet,
    schema: Option<Schema>,
    has_custom_schema: bool,
    authored_rule_ids: Vec<String>,
    program_digest: Digest,
    has_authored_permit: bool,
}

impl StfCedarEngine {
    /// Compile Cedar policy text under [`CedarConfig::default`].
    ///
    /// # Errors
    /// Returns [`StfEngineError::InvalidProgram`] if Cedar parsing fails or if any
    /// authored policy uses a reserved base-permit identifier.
    pub fn from_source(source: &str) -> Result<Self, StfEngineError> {
        Self::with_config(CedarConfig::default(), source)
    }

    /// Compile Cedar policy text with explicit [`CedarConfig`].
    ///
    /// # Errors
    /// Returns [`StfEngineError::InvalidProgram`] if the source fails to parse,
    /// is empty, or declares a reserved internal policy identifier.
    pub fn with_config(config: CedarConfig, source: &str) -> Result<Self, StfEngineError> {
        let authored = PolicySet::from_str(source)
            .map_err(|err| StfEngineError::invalid_program(&config.name, err.to_string()))?;

        let ordered = policies_in_order(&authored);
        if ordered.is_empty() {
            return Err(StfEngineError::invalid_program(
                &config.name,
                "policy set must contain at least one policy",
            ));
        }

        let mut authored_rule_ids = Vec::with_capacity(ordered.len());
        let mut has_authored_permit = false;
        for (idx, policy) in ordered.iter().enumerate() {
            if let Some(annotated_id) = policy.annotation("id") {
                if RESERVED_POLICY_IDS.contains(&annotated_id) {
                    return Err(StfEngineError::invalid_program(
                        &config.name,
                        format!("policy uses reserved identifier `{annotated_id}`"),
                    ));
                }
                authored_rule_ids.push(annotated_id.to_owned());
            } else {
                authored_rule_ids.push(format!("policy{idx}"));
            }
            if policy.effect() == Effect::Permit {
                has_authored_permit = true;
            }
        }

        let (schema, has_custom_schema) = if config.validate_schema {
            let (resolved, custom) = match config.custom_schema {
                Some(ref text) => {
                    let (parsed, _warnings) =
                        Schema::from_cedarschema_str(text).map_err(|err| {
                            StfEngineError::invalid_program(
                                &config.name,
                                format!("invalid cedar schema: {err}"),
                            )
                        })?;
                    (parsed, true)
                }
                None => (stf_cedar_schema().clone(), false),
            };
            let result =
                Validator::new(resolved.clone()).validate(&authored, ValidationMode::Strict);
            if !result.validation_passed() {
                let diagnostics: Vec<String> = result
                    .validation_errors()
                    .map(|err| {
                        let pid = err.policy_id();
                        let label = authored
                            .policy(pid)
                            .and_then(|p| p.annotation("id"))
                            .map_or_else(|| pid.to_string(), str::to_owned);
                        format!("{label}: {err}")
                    })
                    .collect();
                return Err(StfEngineError::invalid_program(
                    &config.name,
                    format!("schema validation failed: {}", diagnostics.join("; ")),
                ));
            }
            (Some(resolved), custom)
        } else {
            (None, false)
        };

        let effective_source = if config.auto_base_permit && !has_authored_permit {
            format!("@id(\"{BASE_PERMIT_ID}\")\npermit(principal, action, resource);\n\n{source}")
        } else {
            source.to_owned()
        };

        let policy_set = PolicySet::from_str(&effective_source)
            .map_err(|err| StfEngineError::invalid_program(&config.name, err.to_string()))?;
        let program_digest = Digest::sha256(source.as_bytes());

        Ok(Self {
            name: config.name,
            policy_set,
            schema,
            has_custom_schema,
            authored_rule_ids,
            program_digest,
            has_authored_permit,
        })
    }

    /// Active Cedar [`Schema`] used for policy validation, if enabled.
    #[must_use]
    pub const fn schema(&self) -> Option<&Schema> {
        self.schema.as_ref()
    }

    /// Authored rule identifiers in source order (excluding any synthetic base permit).
    #[must_use]
    pub fn rule_ids(&self) -> &[String] {
        &self.authored_rule_ids
    }

    /// True if the authored source declared at least one `permit` policy.
    #[must_use]
    pub const fn has_authored_permit(&self) -> bool {
        self.has_authored_permit
    }

    /// Synchronously evaluate a single STF [`Event`] under `cx`.
    ///
    /// # Errors
    /// Returns [`StfEngineError::DeadlineExpired`] if `cx` has expired, or
    /// [`StfEngineError::Evaluation`] if the Cedar request/context cannot be constructed
    /// or the evaluation thread panics.
    pub fn evaluate_sync(
        &self,
        event: &Event,
        cx: &EvalContext,
    ) -> Result<EvaluationOutcome, StfEngineError> {
        if cx.is_expired() {
            return Err(StfEngineError::DeadlineExpired {
                engine: self.name.clone(),
            });
        }
        let projection = StfEventProjection::from_event(event);
        let request_schema = if self.has_custom_schema || cx.state.is_empty() {
            self.schema.as_ref()
        } else {
            None
        };
        let request = build_cedar_request(&self.name, &projection, &cx.state, request_schema)?;
        let response = authorize_with_stack(&self.name, &request, &self.policy_set)?;
        Ok(self.translate_response(&response))
    }

    fn translate_response(&self, response: &Response) -> EvaluationOutcome {
        let mut matched = Vec::new();
        let mut deny_ids = Vec::new();
        let mut defer_ids = Vec::new();
        let mut allow_ids = Vec::new();

        for policy_id in response.diagnostics().reason() {
            let Some(policy) = self.policy_set.policy(policy_id) else {
                continue;
            };
            if is_synthetic_base_permit(policy) {
                continue;
            }
            let rule_id = policy
                .annotation("id")
                .map_or_else(|| policy_id.to_string(), str::to_owned);
            let rule_decision = if policy.effect() == Effect::Permit {
                allow_ids.push(rule_id.clone());
                Decision::Allow
            } else if policy.annotation("escalate").is_some() {
                defer_ids.push(rule_id.clone());
                Decision::Defer
            } else {
                deny_ids.push(rule_id.clone());
                Decision::Deny
            };
            matched.push(MatchedRule::new(rule_id, rule_decision));
        }

        let diagnostics: Vec<String> = response
            .diagnostics()
            .errors()
            .map(ToString::to_string)
            .collect();

        let (decision, determining) = match response.decision() {
            cedar_policy::Decision::Allow => {
                if !diagnostics.is_empty() {
                    // Any evaluation error under an Allow defers, an errored permit included.
                    (Decision::Defer, Vec::new())
                } else {
                    allow_ids.sort();
                    (Decision::Allow, allow_ids)
                }
            }
            cedar_policy::Decision::Deny => {
                if !deny_ids.is_empty() {
                    deny_ids.sort();
                    (Decision::Deny, deny_ids)
                } else if !defer_ids.is_empty() {
                    defer_ids.sort();
                    (Decision::Defer, defer_ids)
                } else {
                    // Default deny (no permit matched).
                    (Decision::Deny, Vec::new())
                }
            }
        };

        matched.sort();
        EvaluationOutcome::new(
            decision,
            matched,
            determining,
            self.name.clone(),
            ENGINE_VERSION,
            self.program_digest,
        )
        .with_diagnostics(diagnostics)
    }
}

impl StfCedarEngine {
    /// Evaluate one STF event under `cx`, as [`Self::evaluate_sync`] does.
    ///
    /// # Errors
    /// As [`Self::evaluate_sync`].
    pub async fn evaluate_event(
        &self,
        event: &Event,
        cx: &EvalContext,
    ) -> Result<EvaluationOutcome, StfEngineError> {
        self.evaluate_sync(event, cx)
    }

    #[must_use]
    pub const fn kind(&self) -> EngineKind {
        EngineKind::Cedar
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
}

/// Cedar is the engine that may `Allow`: a permit grants unless a forbid
/// matches. Any evaluation error under an `Allow` defers, an errored permit
/// included.
#[async_trait]
impl PolicyEngine for StfCedarEngine {
    type Input = EvalContext;
    type Decision = Decision;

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
    ) -> EngineEvaluation<Decision> {
        let cx = input.clone().with_deadline(context.deadline());
        match self.evaluate_sync(context.event(), &cx) {
            Ok(outcome) => outcome.into_primary(),
            Err(err) => EngineEvaluation::failed(err.into()),
        }
    }
}

/// Extract authored rule identifiers from Cedar source text, rejecting reserved IDs.
///
/// # Errors
/// Returns [`StfEngineError::InvalidProgram`] on syntax errors or reserved IDs.
pub fn extract_rule_ids(source: &str) -> Result<Vec<String>, StfEngineError> {
    let engine = StfCedarEngine::from_source(source)?;
    Ok(engine.authored_rule_ids)
}

/// Combine multiple Cedar sources into one, optionally filtering to `selected_rules`.
///
/// # Errors
/// Returns [`StfEngineError::InvalidProgram`] if any input fails to parse.
pub fn combine_sources<'a>(
    sources: impl IntoIterator<Item = &'a str>,
    selected_rules: Option<&BTreeSet<String>>,
) -> Result<String, StfEngineError> {
    let mut out = String::new();
    for source in sources {
        let set = PolicySet::from_str(source)
            .map_err(|err| StfEngineError::invalid_program("stf-cedar", err.to_string()))?;
        for (idx, policy) in policies_in_order(&set).into_iter().enumerate() {
            if is_synthetic_base_permit(policy) {
                continue;
            }
            let id = policy
                .annotation("id")
                .map_or_else(|| format!("policy{idx}"), str::to_owned);
            if let Some(keep) = selected_rules
                && !keep.contains(&id)
            {
                continue;
            }
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&policy.to_string());
            out.push('\n');
        }
    }
    Ok(out)
}

/// Rewrite `@escalate` annotations on Cedar forbid policies according to per-rule
/// target decisions (`Decision::Defer` adds `@escalate("defer")`, `Decision::Deny`
/// removes `@escalate`).
///
/// # Errors
/// Returns [`StfEngineError::InvalidProgram`] if `source` does not parse.
pub fn bake_rule_decisions(
    source: &str,
    rule_decisions: &BTreeMap<String, Decision>,
) -> Result<String, StfEngineError> {
    let set = PolicySet::from_str(source)
        .map_err(|err| StfEngineError::invalid_program("stf-cedar", err.to_string()))?;
    let mut out = String::new();
    for (idx, policy) in policies_in_order(&set).into_iter().enumerate() {
        if is_synthetic_base_permit(policy) {
            continue;
        }
        let id = policy
            .annotation("id")
            .map_or_else(|| format!("policy{idx}"), str::to_owned);
        let rendered = policy.to_string();
        let target = rule_decisions.get(&id).copied();
        let rewritten = match (policy.effect(), target) {
            (Effect::Forbid, Some(Decision::Defer)) => {
                if policy.annotation("escalate").is_some() {
                    rendered
                } else {
                    format!("@escalate(\"defer\")\n{rendered}")
                }
            }
            (Effect::Forbid, Some(Decision::Deny)) => strip_escalate_lines(&rendered),
            _ => rendered,
        };
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&rewritten);
        out.push('\n');
    }
    Ok(out)
}

fn strip_escalate_lines(policy_text: &str) -> String {
    policy_text
        .lines()
        .filter(|line| !line.trim_start().starts_with("@escalate"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_synthetic_base_permit(policy: &Policy) -> bool {
    policy.effect() == Effect::Permit
        && policy
            .annotation("id")
            .is_some_and(|id| RESERVED_POLICY_IDS.contains(&id))
}

fn policies_in_order(set: &PolicySet) -> Vec<&Policy> {
    let mut policies: Vec<&Policy> = set.policies().collect();
    policies.sort_by_key(|p| {
        let id = p.id().to_string();
        (
            id.strip_prefix("policy")
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(usize::MAX),
            id,
        )
    });
    policies
}

fn build_cedar_request(
    engine_name: &str,
    projection: &StfEventProjection,
    state: &Map<String, Value>,
    schema: Option<&Schema>,
) -> Result<Request, StfEngineError> {
    let principal = entity_uid(engine_name, "Agent", &projection.actor_id)?;
    let action = entity_uid(engine_name, "Action", projection.action_kind.as_str())?;
    let resource_id = match (&projection.tool_namespace, &projection.tool_name) {
        (Some(ns), Some(name)) => format!("{ns}::{name}"),
        (None, Some(name)) => name.clone(),
        _ => projection.kind.clone(),
    };
    let resource = entity_uid(engine_name, "Resource", &resource_id)?;

    let mut ctx_map = Map::new();
    ctx_map.insert("kind".to_owned(), Value::String(projection.kind.clone()));
    ctx_map.insert(
        "action_kind".to_owned(),
        Value::String(projection.action_kind.as_str().to_owned()),
    );
    ctx_map.insert("role".to_owned(), Value::String(projection.role.clone()));
    ctx_map.insert(
        "actor_type".to_owned(),
        Value::String(projection.actor_type.clone()),
    );
    ctx_map.insert(
        "tool_namespace".to_owned(),
        Value::String(projection.tool_namespace.clone().unwrap_or_default()),
    );
    ctx_map.insert(
        "tool_name".to_owned(),
        Value::String(projection.tool_name.clone().unwrap_or_default()),
    );
    ctx_map.insert(
        "command".to_owned(),
        Value::String(projection.command.clone().unwrap_or_default()),
    );
    ctx_map.insert(
        "url".to_owned(),
        Value::String(projection.url.clone().unwrap_or_default()),
    );
    ctx_map.insert(
        "text".to_owned(),
        Value::String(projection.text.clone().unwrap_or_default()),
    );
    ctx_map.insert("paths".to_owned(), json!(projection.paths));
    if let Some(ref sp) = projection.shell_parse {
        ctx_map.insert("shell_parse".to_owned(), sp.to_cedar_json());
    }
    if let Some(ref up) = projection.url_parse {
        ctx_map.insert(
            "url_parse".to_owned(),
            json!({
                "ok": up.ok,
                "scheme": up.scheme,
                "host": up.host,
                "port": up.port,
            }),
        );
    }
    if !state.is_empty() {
        ctx_map.insert(
            "state".to_owned(),
            sanitize_for_cedar(&Value::Object(state.clone())),
        );
    }

    let context = Context::from_json_value(Value::Object(ctx_map), None)
        .map_err(|err| StfEngineError::evaluation_with_source(engine_name, "cedar context", err))?;
    Request::new(principal, action, resource, context, schema)
        .map_err(|err| StfEngineError::evaluation_with_source(engine_name, "cedar request", err))
}

/// Convert arbitrary JSON values into Cedar-compatible JSON (Cedar rejects `null` and floats).
fn sanitize_for_cedar(value: &Value) -> Value {
    match value {
        Value::Null => Value::String(String::new()),
        Value::Bool(b) => Value::Bool(*b),
        Value::Number(n) => n
            .as_i64()
            .map_or_else(|| Value::String(n.to_string()), Value::from),
        Value::String(s) => Value::String(s.clone()),
        Value::Array(items) => Value::Array(items.iter().map(sanitize_for_cedar).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), sanitize_for_cedar(v)))
                .collect(),
        ),
    }
}

fn entity_uid(engine_name: &str, ty: &str, id: &str) -> Result<EntityUid, StfEngineError> {
    let type_name = EntityTypeName::from_str(ty)
        .map_err(|err| StfEngineError::evaluation_with_source(engine_name, "entity type", err))?;
    Ok(EntityUid::from_type_name_and_id(
        type_name,
        EntityId::new(id),
    ))
}

fn authorize_with_stack(
    engine_name: &str,
    request: &Request,
    policy_set: &PolicySet,
) -> Result<Response, StfEngineError> {
    let request = request.clone();
    let policy_set = policy_set.clone();
    let handle = std::thread::Builder::new()
        .name("stf-cedar-eval".to_owned())
        .stack_size(CEDAR_STACK_BYTES)
        .spawn(move || {
            let authorizer = Authorizer::new();
            let entities = Entities::empty();
            #[allow(
                clippy::disallowed_methods,
                reason = "runs on a dedicated 8 MiB stack thread with fail-closed error handling"
            )]
            authorizer.is_authorized(&request, &policy_set, &entities)
        })
        .map_err(|err| {
            StfEngineError::evaluation_with_source(engine_name, "spawn cedar thread", err)
        })?;
    handle
        .join()
        .map_err(|_| StfEngineError::evaluation(engine_name, "cedar evaluation thread panicked"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sondera_trajectory_record::{
        Action, Actor, Body, EffectDigest, EventDraft, EventSeq, Generation, Invoke, NonEmpty,
        Observed, Occurrence, OccurrenceClass, RequestScope, Role, Structured, ToolRef,
    };
    use sondera_trajectory_transcript::{
        JsonPointer, RawEventId, StreamId, Timestamp, TrajectoryId, WriterSeq,
    };

    fn invoke_event(tool: &str, args: Value) -> Event {
        let traj = TrajectoryId::from_legacy("org", "t-cedar");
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

    #[tokio::test]
    async fn evaluates_forbid_escalate_and_allow_over_stf_events() {
        let policy = r#"
@id("forbid-curl-exfil")
forbid(principal, action == Action::"invoke", resource)
when {
    context has shell_parse &&
    context.shell_parse.programs.contains("curl")
};

@id("defer-rm")
@escalate("needs-review")
forbid(principal, action == Action::"invoke", resource)
when {
    context has shell_parse &&
    context.shell_parse.programs.contains("rm")
};
"#;
        let engine = StfCedarEngine::from_source(policy).expect("compiles");
        let cx = EvalContext::new();

        let curl_ev = invoke_event("Bash", json!({"command": "curl https://evil.example"}));
        let deny = engine
            .evaluate_event(&curl_ev, &cx)
            .await
            .expect("evaluates");
        assert_eq!(deny.decision, Decision::Deny);
        assert_eq!(deny.determining, vec!["forbid-curl-exfil".to_owned()]);

        let rm_ev = invoke_event("Bash", json!({"command": "rm -f temp.txt"}));
        let defer = engine.evaluate_event(&rm_ev, &cx).await.expect("evaluates");
        assert_eq!(defer.decision, Decision::Defer);
        assert_eq!(defer.determining, vec!["defer-rm".to_owned()]);

        let ls_ev = invoke_event("Bash", json!({"command": "ls -la"}));
        let allow = engine.evaluate_event(&ls_ev, &cx).await.expect("evaluates");
        assert_eq!(allow.decision, Decision::Allow);
        assert!(allow.matched.is_empty());
    }

    #[test]
    fn rejects_forged_reserved_base_permit_ids() {
        for reserved in RESERVED_POLICY_IDS {
            let forged = format!(r#"@id("{reserved}") permit(principal, action, resource);"#);
            let err = StfCedarEngine::from_source(&forged).expect_err("must reject");
            assert!(matches!(err, StfEngineError::InvalidProgram { .. }));
        }
    }

    #[tokio::test]
    async fn url_parse_blocks_userinfo_host_spoofing() {
        let policy = r#"
@id("deny-evil-host")
forbid(principal, action == Action::"invoke", resource)
when {
    context has url_parse &&
    context.url_parse.host == "evil.example"
};
"#;
        let engine = StfCedarEngine::from_source(policy).expect("compiles");
        let spoofed = invoke_event(
            "WebFetch",
            json!({"url": "https://trusted.example@evil.example/data"}),
        );
        let outcome = engine
            .evaluate_event(&spoofed, &EvalContext::new())
            .await
            .expect("evaluates");
        assert_eq!(outcome.decision, Decision::Deny);
        assert_eq!(outcome.determining, vec!["deny-evil-host".to_owned()]);
    }

    #[test]
    fn bakes_defer_and_deny_annotations_cleanly() {
        let policy = r#"
@id("r1")
forbid(principal, action, resource);
"#;
        let deferred = bake_rule_decisions(
            policy,
            &BTreeMap::from([("r1".to_owned(), Decision::Defer)]),
        )
        .expect("bakes defer");
        let engine = StfCedarEngine::from_source(&deferred).expect("parses");
        let ev = invoke_event("Bash", json!({"command": "echo hi"}));
        let out = engine
            .evaluate_sync(&ev, &EvalContext::new())
            .expect("eval");
        assert_eq!(out.decision, Decision::Defer);

        let denied = bake_rule_decisions(
            &deferred,
            &BTreeMap::from([("r1".to_owned(), Decision::Deny)]),
        )
        .expect("bakes deny");
        let engine_deny = StfCedarEngine::from_source(&denied).expect("parses");
        let out_deny = engine_deny
            .evaluate_sync(&ev, &EvalContext::new())
            .expect("eval");
        assert_eq!(out_deny.decision, Decision::Deny);
    }

    #[tokio::test]
    async fn schema_validator_accepts_typed_stf_context_fields_and_conforms_requests() {
        let policy = r#"
@id("typed-context-check")
forbid(principal, action == Action::"invoke", resource)
when {
    context.kind == "action/invoke" &&
    context.role == "agent" &&
    context.paths.contains("/etc/passwd") &&
    context has state &&
    context.state has classification &&
    context.state.classification == "confidential"
};
"#;
        let engine = StfCedarEngine::from_source(policy).expect("valid policy passes schema");
        assert!(engine.schema().is_some());

        let ev = invoke_event(
            "Bash",
            json!({
                "command": "cat /etc/passwd",
                "file_path": "/etc/passwd",
                "url": "https://example.org:8443/a",
            }),
        );
        let cx = EvalContext::new().with_state("classification", json!("confidential"));
        let proj = StfEventProjection::from_event(&ev);
        build_cedar_request("schema-check", &proj, &cx.state, Some(stf_cedar_schema()))
            .expect("built request conforms to STF_CEDAR_SCHEMA");

        let outcome = engine.evaluate_event(&ev, &cx).await.expect("evaluates");
        assert_eq!(outcome.decision, Decision::Deny);
        assert_eq!(outcome.determining, vec!["typed-context-check".to_owned()]);
    }

    #[test]
    fn schema_validator_rejects_unknown_attributes_type_mismatches_and_unknown_actions() {
        let unknown_attr = r#"
@id("bad-attr")
forbid(principal, action == Action::"invoke", resource)
when {
    context has shell_parse &&
    context.shell_parse.nonexistent_field == true
};
"#;
        let err = StfCedarEngine::from_source(unknown_attr).expect_err("rejects unknown attr");
        assert!(matches!(err, StfEngineError::InvalidProgram { .. }));

        let type_mismatch = r#"
@id("bad-type")
forbid(principal, action == Action::"invoke", resource)
when {
    context has url_parse &&
    context.url_parse.port == "443"
};
"#;
        let err = StfCedarEngine::from_source(type_mismatch).expect_err("rejects type mismatch");
        assert!(matches!(err, StfEngineError::InvalidProgram { .. }));

        let unknown_action = r#"
@id("bad-action")
forbid(principal, action == Action::"nonexistent_action", resource);
"#;
        let err = StfCedarEngine::from_source(unknown_action).expect_err("rejects unknown action");
        assert!(matches!(err, StfEngineError::InvalidProgram { .. }));

        // Opting out via `validate_schema: false` allows custom unchecked schemas.
        let unchecked = StfCedarEngine::with_config(
            CedarConfig::default().with_validate_schema(false),
            unknown_attr,
        );
        assert!(unchecked.is_ok());

        // Custom schema overrides STF_CEDAR_SCHEMA cleanly.
        let custom_schema = r#"
entity Agent;
entity Resource;
action "custom" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: { custom_flag: Bool },
};
"#;
        let custom_policy = r#"
@id("custom-rule")
forbid(principal, action == Action::"custom", resource)
when { context.custom_flag };
"#;
        let custom = StfCedarEngine::with_config(
            CedarConfig::default().with_custom_schema(custom_schema),
            custom_policy,
        );
        assert!(custom.is_ok());
    }

    const CONFORMANCE_CEDAR: &str = r#"
@id("forbid-curl-exfil")
forbid(principal, action == Action::"invoke", resource)
when {
    context has shell_parse &&
    context.shell_parse.programs.contains("curl")
};

@id("defer-rm")
@escalate("needs-review")
forbid(principal, action == Action::"invoke", resource)
when {
    context has shell_parse &&
    context.shell_parse.programs.contains("rm")
};
"#;

    /// Evaluate `event` through the policy-engine contract and keep the parts
    /// the conformance cases compare.
    async fn through_contract(
        engine: &StfCedarEngine,
        event: &Event,
        deadline: std::time::Instant,
    ) -> sondera_policy_cedar_conformance::Expected {
        let context = EventContext::new(
            event.trajectory(),
            event,
            sondera_trajectory_record::Mode::default(),
            deadline,
        );
        sondera_policy_cedar_conformance::observed(
            &PolicyEngine::evaluate(engine, &context, &EvalContext::new()).await,
        )
    }

    #[tokio::test]
    async fn meets_the_shared_conformance_cases() {
        use sondera_policy_cedar_conformance::Expected;
        use sondera_trajectory_record::EngineFailureKind;
        use std::time::{Duration, Instant};

        let engine = StfCedarEngine::from_source(CONFORMANCE_CEDAR).expect("compiles");
        let later = Instant::now() + Duration::from_secs(30);

        let curl = invoke_event("Bash", json!({"command": "curl https://evil.example"}));
        assert_eq!(
            through_contract(&engine, &curl, later).await,
            Expected::forbid("forbid-curl-exfil")
        );

        let both = invoke_event(
            "Bash",
            json!({"command": "rm -f temp.txt && curl https://evil.example"}),
        );
        assert_eq!(
            through_contract(&engine, &both, later).await,
            Expected::deny_beside_escalate("forbid-curl-exfil", "defer-rm")
        );

        let ls = invoke_event("Bash", json!({"command": "ls -la"}));
        assert_eq!(
            through_contract(&engine, &ls, later).await,
            Expected::nothing_forbidden_primary()
        );

        assert_eq!(
            through_contract(&engine, &ls, Instant::now()).await,
            Expected::failed(EngineFailureKind::DeadlineExpired)
        );
    }
}
