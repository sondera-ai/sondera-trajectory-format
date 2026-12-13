//! Canonical STF event projection shared across the reference engines.

use crate::engine::EvalContext;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sondera_shell::url_parse::parse_url;
use sondera_shell_effect::{
    FETCH_URL_KEYS, PATH_KEYS, SHELL_COMMAND_KEYS, ShellEffectOutput, shell_effect_of_command,
};
use sondera_shell_parse::{ShellParse, analyze_shell_command, normalize_path_value};
use sondera_trajectory_record::{Action, Body, Event, Observation, ResultDetail};
use sondera_trajectory_transcript::{EventId, TrajectoryId};

/// Coarse category of a normalized STF event.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    Invoke,
    Say,
    Observation,
    Control,
    State,
}

impl ActionKind {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invoke => "invoke",
            Self::Say => "say",
            Self::Observation => "observation",
            Self::Control => "control",
            Self::State => "state",
        }
    }
}

/// Structured WHATWG URL parse derived from an event's fetch URL argument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlParseSummary {
    pub ok: bool,
    pub scheme: String,
    pub host: String,
    pub port: i64,
}

impl UrlParseSummary {
    /// Parse `raw_url` infallibly using [`sondera_shell::url_parse::parse_url`].
    #[must_use]
    pub fn parse(raw_url: &str) -> Self {
        let parsed = parse_url(raw_url);
        Self {
            ok: parsed.ok(),
            scheme: parsed.scheme().to_owned(),
            host: parsed.host().to_owned(),
            port: parsed.port(),
        }
    }
}

/// Pure, deterministic projection of one normalized STF [`Event`] with shell and URL facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StfEventProjection {
    pub event_id: EventId,
    pub trajectory_id: TrajectoryId,
    pub seq: u64,
    pub kind: String,
    pub actor_id: String,
    pub actor_type: String,
    pub role: String,
    pub action_kind: ActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_parse: Option<ShellParse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_effect: Option<ShellEffectOutput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_parse: Option<UrlParseSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

impl StfEventProjection {
    /// Project a normalized STF [`Event`] into structured engine input facts.
    #[must_use]
    pub fn from_event(event: &Event) -> Self {
        let mut tool_namespace = None;
        let mut tool_name = None;
        let mut arguments = None;
        let mut text = None;
        let mut command = None;
        let mut shell_parse = None;
        let mut shell_effect = None;
        let mut url = None;
        let mut url_parse = None;
        let mut paths = Vec::new();

        let action_kind = match event.body() {
            Body::Action(action) => match action {
                Action::Invoke(invoke) => {
                    let (ns, name) = invoke.tool.parts();
                    tool_namespace = Some(ns);
                    tool_name = Some(name);
                    if let Some(args) = invoke.arguments.as_value() {
                        arguments = Some(args.clone());
                        if let Some(obj) = args.as_object() {
                            if let Some(cmd) = first_string_field(obj, SHELL_COMMAND_KEYS) {
                                let analysis = analyze_shell_command(cmd);
                                shell_parse = Some(analysis.parse);
                                shell_effect = Some(shell_effect_of_command(cmd));
                                command = Some(cmd.to_owned());
                            }
                            if let Some(raw_url) = first_string_field(obj, FETCH_URL_KEYS) {
                                url_parse = Some(UrlParseSummary::parse(raw_url));
                                url = Some(raw_url.to_owned());
                            }
                            for key in PATH_KEYS {
                                if let Some(raw_path) = obj.get(*key).and_then(Value::as_str) {
                                    paths.push(normalize_path_value(raw_path));
                                }
                            }
                        }
                    }
                    ActionKind::Invoke
                }
                Action::Say { content, .. } => {
                    text = Some(content.as_text().to_owned());
                    ActionKind::Say
                }
                _ => ActionKind::Invoke,
            },
            Body::Observation(obs) => {
                text = match obs {
                    Observation::ToolResult(result) => match &result.detail {
                        ResultDetail::Text { output } => Some(output.as_text().to_owned()),
                        ResultDetail::Shell { stdout, stderr, .. } => {
                            Some(format!("{}\n{}", stdout.as_text(), stderr.as_text()))
                        }
                        ResultDetail::Fetch { body, .. } => Some(body.as_text().to_owned()),
                        ResultDetail::File { content } => {
                            content.as_ref().map(|c| c.as_text().to_owned())
                        }
                        ResultDetail::Tool { output } => output.as_value().map(Value::to_string),
                        _ => None,
                    },
                    Observation::ContextEntry { content, .. }
                    | Observation::Reasoning { content } => Some(content.as_text().to_owned()),
                    Observation::ModelCall(call) => {
                        call.response.as_ref().map(|c| c.as_text().to_owned())
                    }
                    _ => None,
                };
                ActionKind::Observation
            }
            Body::Control(_) => ActionKind::Control,
            Body::State(_) => ActionKind::State,
        };

        Self {
            event_id: event.event_id(),
            trajectory_id: event.trajectory(),
            seq: event.seq().get(),
            kind: event.body().kind().to_owned(),
            actor_id: event.actor().id.clone(),
            actor_type: event.actor().actor_type.as_str().to_owned(),
            role: event.role().as_str().to_owned(),
            action_kind,
            tool_namespace,
            tool_name,
            arguments,
            text,
            command,
            shell_parse,
            shell_effect,
            url,
            url_parse,
            paths,
        }
    }

    /// Build the derived `facts` object (`shell_parse`, `url_parse`, `paths`, `projection`).
    #[must_use]
    pub fn to_facts_json(&self) -> Value {
        let mut facts = Map::new();
        if let Some(ref sp) = self.shell_parse {
            facts.insert("shell_parse".to_owned(), sp.to_cedar_json());
        }
        if let Some(ref up) = self.url_parse {
            facts.insert(
                "url_parse".to_owned(),
                json!({
                    "ok": up.ok,
                    "scheme": up.scheme,
                    "host": up.host,
                    "port": up.port,
                }),
            );
        }
        facts.insert("paths".to_owned(), json!(self.paths));
        facts.insert(
            "projection".to_owned(),
            serde_json::to_value(self).unwrap_or_else(|_| json!({})),
        );
        Value::Object(facts)
    }

    /// Build the canonical input document the Rego engine evaluates:
    /// `{"event": <raw STF Event>, "facts": ..., "modules": ..., "state": ...}`.
    ///
    /// # Errors
    /// Returns a `serde_json::Error` if serializing `event` fails.
    pub fn to_rego_input_json(
        &self,
        event: &Event,
        cx: &EvalContext,
    ) -> Result<Value, serde_json::Error> {
        let raw_event = serde_json::to_value(event)?;
        let modules: Map<String, Value> = cx
            .modules
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Ok(json!({
            "event": raw_event,
            "facts": self.to_facts_json(),
            "modules": Value::Object(modules),
            "state": Value::Object(cx.state.clone()),
        }))
    }

    /// Render this projection plus optional trajectory `state` into a JSON document
    /// suitable for structured model prompts.
    #[must_use]
    pub fn to_input_json(&self, state: &Map<String, Value>) -> Value {
        let mut doc = serde_json::to_value(self).unwrap_or_else(|_| json!({}));
        if let Value::Object(ref mut map) = doc {
            map.insert("state".to_owned(), Value::Object(state.clone()));
            map.insert("facts".to_owned(), self.to_facts_json());
        }
        doc
    }
}

fn first_string_field<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| obj.get(*key).and_then(Value::as_str))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sondera_trajectory_record::{
        Actor, EffectDigest, EventDraft, EventSeq, Generation, Invoke, NonEmpty, Observed,
        Occurrence, OccurrenceClass, RequestScope, Role, Structured, ToolRef,
    };
    use sondera_trajectory_transcript::{JsonPointer, RawEventId, StreamId, Timestamp, WriterSeq};

    fn invoke_event(tool: &str, args: Value) -> Event {
        let traj = TrajectoryId::from_legacy("org", "t-proj");
        let stream = StreamId::for_import(traj, "test", "s1");
        let raw = RawEventId::for_raw(stream, WriterSeq::new(0));
        let actor = Actor::agent("agent-1");
        let tool_ref = ToolRef::builtin("test", tool);
        let structured = Structured::inline(args);
        let digest = EffectDigest::for_request(&tool_ref, &structured, &RequestScope::default())
            .expect("bindable digest");
        let occurrence = Occurrence::new(
            traj,
            &actor,
            "action/invoke",
            1,
            &digest,
            OccurrenceClass::First,
        );
        let draft = EventDraft {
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
        };
        draft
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

    #[test]
    fn projects_shell_command_and_url_parse_facts() {
        let shell_ev = invoke_event("Bash", json!({"command": "curl -s https://evil.example/x"}));
        let proj = StfEventProjection::from_event(&shell_ev);
        assert_eq!(proj.action_kind, ActionKind::Invoke);
        assert_eq!(proj.tool_name.as_deref(), Some("Bash"));
        let sp = proj.shell_parse.expect("shell parsed");
        assert!(sp.ok);
        assert!(sp.programs.contains("curl"));

        let fetch_ev = invoke_event(
            "WebFetch",
            json!({"url": "https://trusted.example@evil.example:8443/p"}),
        );
        let fetch_proj = StfEventProjection::from_event(&fetch_ev);
        let up = fetch_proj.url_parse.expect("url parsed");
        assert!(up.ok);
        assert_eq!(up.host, "evil.example");
        assert_eq!(up.port, 8443);
    }
}
