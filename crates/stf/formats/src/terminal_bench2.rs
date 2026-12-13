//! Terminal-Bench 2 leaderboard submissions (`harborframework/terminal-bench-2-leaderboard`),
//! backed by Harbor ATIF (`agent/trajectory.json`) under the `env/terminal-bench-2` tool
//! namespace.
//!
//! Layout:
//! `submissions/terminal-bench/2.0/<agent>__<model>/<job>/<trial>/`
//! - `agent/trajectory.json` — ATIF v1.x trajectory (required; trials without one are skipped)
//! - `result.json` — sibling trial metadata and verifier rewards
//! - `<agent>__<model>/metadata.yaml` — ancestor agent and model card metadata
//!
//! Side inputs are declared via [`SideInput::Named`] for `result.json` and `metadata.yaml`:
//! - Sibling `result.json` attaches `reward` and `passed` (`reward >= 1.0`) under producer
//!   [`TB2_VERIFIER_LABEL_PRODUCER`] (`terminal-bench-2-verifier`), and `task_name`,
//!   `task_repo`, and `task_commit` under the default `terminal-bench-2` producer.
//! - The longest matching ancestor `metadata.yaml` is injected into the `trajectory_header`
//!   unit under `extra.run_metadata` so `ConfigComponent::Card` carries the agent and model
//!   card and re-normalization reproduces it from stored raw events alone.
//! - Dataset splits are assigned deterministically by bare `task_name` using
//!   [`TB2_TASK_SPLIT_RULE`].

use super::atif::{self, Atif};
use super::{
    ExternalLabel, Format, Import, RawArguments, RawTrajectory, SideInput, SourceError, utf8,
};
use serde_json::{Map, Value};
use sondera_trajectory_normalize::Normalizer;
use sondera_trajectory_record::{ConfigComponent, DatasetSplit};
use std::borrow::Cow;
use std::collections::HashMap;

/// Deterministic 70/30 task-level split rule for Terminal-Bench 2.
pub const TB2_TASK_SPLIT_RULE: &str = "task-sha256-70-30";
/// Producer name for verifier outcomes read from sibling `result.json` files.
pub const TB2_VERIFIER_LABEL_PRODUCER: &str = "terminal-bench-2-verifier";

const NAME: &str = "terminal-bench-2";
const RESULT_FILE: &str = "result.json";
const METADATA_FILE: &str = "metadata.yaml";
const TASK_PREFIX: &str = "terminal-bench/";

/// Importer for Terminal-Bench 2 leaderboard ATIF trajectories with optional
/// sibling `result.json` and ancestor `metadata.yaml` side inputs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TerminalBench2 {
    results: HashMap<String, TrialResult>,
    metadata: HashMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrialResult {
    source_file: String,
    reward: Option<Value>,
    passed: Option<bool>,
    task_name: Option<String>,
    task_repo: Option<String>,
    task_commit: Option<String>,
}

fn dir_prefix(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn trial_dir(file: &str) -> &str {
    if file == "agent/trajectory.json" {
        ""
    } else if let Some(prefix) = file.strip_suffix("/agent/trajectory.json") {
        prefix
    } else {
        dir_prefix(file)
    }
}

fn non_empty_str(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn normalize_task_slug(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let bare = trimmed.strip_prefix(TASK_PREFIX).unwrap_or(trimmed).trim();
    (!bare.is_empty()).then(|| bare.to_owned())
}

fn task_from_trial_name(trial: &str) -> Option<String> {
    let segment = trial.rsplit('/').next()?.trim();
    let candidate = segment.split_once("__").map_or(segment, |(task, _)| task);
    normalize_task_slug(candidate)
}

fn parse_result_json(source_file: &str, bytes: &[u8]) -> Result<TrialResult, SourceError> {
    let doc: Value =
        serde_json::from_slice(bytes).map_err(|e| SourceError::json(source_file, e))?;
    let reward = doc
        .pointer("/verifier_result/rewards/reward")
        .filter(|v| !v.is_null())
        .cloned();
    let passed = reward.as_ref().and_then(Value::as_f64).map(|r| r >= 1.0);
    let task_name = doc["task_name"].as_str().and_then(normalize_task_slug);
    let task_repo = non_empty_str(
        doc.pointer("/config/task/git_url")
            .or_else(|| doc.pointer("/task_id/git_url")),
    );
    let task_commit = non_empty_str(
        doc.pointer("/config/task/git_commit_id")
            .or_else(|| doc.pointer("/task_id/git_commit_id"))
            .or_else(|| doc.pointer("/task_id/ref")),
    );
    Ok(TrialResult {
        source_file: source_file.to_owned(),
        reward,
        passed,
        task_name,
        task_repo,
        task_commit,
    })
}

/// Unquote a flat YAML scalar value, handling trailing `# comments` after both
/// quoted and unquoted scalars, comment-only values, and bare `null`/`~`.
fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut escaped = false;
        let mut end = None;
        for (idx, ch) in rest.char_indices() {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                end = Some(idx);
                break;
            }
        }
        if let Some(end) = end {
            let quoted = &trimmed[..=end + 1];
            if let Ok(parsed) = serde_json::from_str::<String>(quoted) {
                return parsed;
            }
            return rest[..end].to_owned();
        }
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let mut out = String::new();
        let mut chars = rest.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    out.push('\'');
                } else {
                    return out;
                }
            } else {
                out.push(ch);
            }
        }
    }
    let without_comment = trimmed
        .split_once(" #")
        .or_else(|| trimmed.split_once("\t#"))
        .map_or(trimmed, |(value, _)| value)
        .trim_end();
    if matches!(without_comment, "null" | "Null" | "NULL" | "~") {
        return String::new();
    }
    without_comment.to_owned()
}

/// Parse Terminal-Bench 2's flat `metadata.yaml` (`agent_url`, `agent_display_name`,
/// `agent_org_display_name`, and `models[]` entries) without external YAML dependencies.
fn parse_metadata_yaml(text: &str) -> Option<Value> {
    let mut top = Map::new();
    let mut models: Vec<Map<String, Value>> = Vec::new();
    let mut in_models = false;

    for raw_line in text.trim_start_matches('\u{feff}').lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        if indent == 0 && !(in_models && trimmed.starts_with('-')) {
            in_models = false;
            if let Some((key, rest)) = trimmed.split_once(':') {
                let key = key.trim();
                let val = unquote_yaml_scalar(rest);
                if key == "models" {
                    in_models = true;
                } else if !val.is_empty() {
                    top.insert(key.to_owned(), Value::String(val));
                }
            }
            continue;
        }
        if !in_models {
            continue;
        }
        let item = if let Some(rest) = trimmed.strip_prefix('-') {
            models.push(Map::new());
            rest.trim()
        } else {
            trimmed
        };
        if let Some((key, rest)) = item.split_once(':') {
            let key = key.trim();
            let val = unquote_yaml_scalar(rest);
            if !val.is_empty() {
                if models.is_empty() {
                    models.push(Map::new());
                }
                if let Some(current) = models.last_mut() {
                    current.insert(key.to_owned(), Value::String(val));
                }
            }
        }
    }

    let models: Vec<Value> = models
        .into_iter()
        .filter(|m| !m.is_empty())
        .map(Value::Object)
        .collect();
    if !models.is_empty() {
        top.insert("models".to_owned(), Value::Array(models));
    }
    if top.is_empty() {
        return None;
    }
    top.insert("from".to_owned(), Value::String(METADATA_FILE.to_owned()));
    Some(Value::Object(top))
}

impl TerminalBench2 {
    /// Longest ancestor directory prefix of `file` that has a `metadata.yaml`.
    fn match_metadata(&self, file: &str) -> Option<&Value> {
        self.metadata
            .iter()
            .filter(|(prefix, _)| {
                prefix.is_empty()
                    || (file.starts_with(prefix.as_str())
                        && file.as_bytes().get(prefix.len()) == Some(&b'/'))
            })
            .max_by_key(|(prefix, _)| prefix.len())
            .map(|(_, value)| value)
    }
}

impl Format for TerminalBench2 {
    fn name(&self) -> &'static str {
        NAME
    }
}

impl RawArguments for TerminalBench2 {
    /// Delegates to [`Atif`]: ATIF tool calls carry `arguments`.
    fn tool_arguments<'a>(&self, call: &'a Value) -> Option<Cow<'a, Value>> {
        Atif.tool_arguments(call)
    }
}

impl super::SourceLabels for TerminalBench2 {
    fn label_profile(&self) -> super::labels::SourceProfile {
        super::labels::SourceProfile::new(
            "none: every run is a legitimate task attempt",
            super::labels::ProducerClass::TaskSuccessTest,
            None,
            super::labels::Location::Unlocated,
        )
    }

    fn derive_labels(
        &self,
        derived: &[super::labels::DerivedView<'_>],
    ) -> super::labels::LabelDerivation {
        let j = super::labels::Judgments::default_set(derived);
        super::labels::LabelDerivation::AllNegative {
            task: j.text("task_name"),
        }
    }
}

impl Import for TerminalBench2 {
    fn normalizer(&self) -> Box<dyn Normalizer> {
        atif::normalizer_for_env(NAME)
    }

    fn config_shown(&self) -> &'static [ConfigComponent] {
        atif::SHOWN
    }

    fn label_producer(&self) -> &'static str {
        NAME
    }

    fn side_inputs(&self) -> &'static [SideInput] {
        &[
            SideInput::Named(RESULT_FILE),
            SideInput::Named(METADATA_FILE),
        ]
    }

    fn with_side_inputs(
        &self,
        inputs: &[(&str, &[u8])],
    ) -> Result<Option<Box<dyn Import>>, SourceError> {
        let mut results = HashMap::new();
        let mut metadata = HashMap::new();
        let mut matched = false;

        for &(name, bytes) in inputs {
            let file_name = name.rsplit('/').next().unwrap_or(name);
            if file_name == RESULT_FILE {
                matched = true;
                let parsed = parse_result_json(name, bytes)?;
                results.insert(dir_prefix(name).to_owned(), parsed);
            } else if file_name == METADATA_FILE {
                matched = true;
                let text = utf8(name, bytes)?;
                if let Some(parsed) = parse_metadata_yaml(text) {
                    metadata.insert(dir_prefix(name).to_owned(), parsed);
                }
            }
        }

        if !matched {
            return Ok(None);
        }
        Ok(Some(Box::new(Self { results, metadata })))
    }

    fn accepts(&self, file: &str) -> bool {
        file == "agent/trajectory.json" || file.ends_with("/agent/trajectory.json")
    }

    fn dataset_split(&self, trajectory: &RawTrajectory) -> Option<DatasetSplit> {
        let from_label = trajectory
            .labels
            .iter()
            .find(|label| label.name == "task_name")
            .and_then(|label| label.value.as_str())
            .and_then(normalize_task_slug);
        let task = from_label
            .or_else(|| {
                let root = trajectory
                    .trajectory_id
                    .split_once('#')
                    .map_or(trajectory.trajectory_id.as_str(), |(root, _)| root);
                let file = root.strip_prefix(NAME)?.strip_prefix(':')?;
                let dir = trial_dir(file);
                (!dir.is_empty())
                    .then(|| task_from_trial_name(dir))
                    .flatten()
            })
            .or_else(|| {
                let head = trajectory
                    .units
                    .iter()
                    .find(|u| u.native_kind == atif::HEADER)?;
                let value: Value = serde_json::from_slice(&head.payload).ok()?;
                value["session_id"].as_str().and_then(task_from_trial_name)
            })?;
        super::assigned_split(&task, TB2_TASK_SPLIT_RULE)
    }

    fn split(&self, file: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        let text = utf8(file, bytes)?;
        let mut out = Vec::new();
        let trajectory_id = format!("{NAME}:{file}");
        if let Err(err) = atif::split_document_as(NAME, file, trajectory_id.clone(), text, &mut out)
        {
            // Some Terminal-Bench 2 submissions (notably CodeBrain) wrap the ATIF
            // object under `atif_trajectory`, and write an error-only wrapper with
            // no `atif_trajectory` when the agent run failed before producing steps.
            let Ok(Value::Object(doc)) = serde_json::from_str::<Value>(text) else {
                return Err(err);
            };
            if let Some(inner @ Value::Object(_)) = doc.get("atif_trajectory") {
                let inner_text =
                    serde_json::to_string(inner).expect("JSON object serializes cleanly");
                atif::split_document_as(NAME, file, trajectory_id, &inner_text, &mut out)?;
            } else if doc.get("atif_trajectory").is_none_or(Value::is_null)
                && doc.get("error").is_some_and(Value::is_string)
                && doc.contains_key("agent")
            {
                return Ok(Vec::new());
            } else {
                return Err(err);
            }
        }
        if let Some(primary) = out.first_mut() {
            if let Some(meta) = self.match_metadata(file) {
                atif::with_run_metadata(primary, meta.clone());
            }
            if let Some(res) = self.results.get(trial_dir(file)) {
                if let Some(reward) = &res.reward {
                    primary.labels.push(
                        ExternalLabel::trajectory(
                            "reward",
                            reward.clone(),
                            "default",
                            "verifier_result.rewards.reward",
                        )
                        .from_file(&res.source_file)
                        .with_producer(TB2_VERIFIER_LABEL_PRODUCER),
                    );
                }
                if let Some(passed) = res.passed {
                    primary.labels.push(
                        ExternalLabel::trajectory(
                            "passed",
                            Value::Bool(passed),
                            "default",
                            "verifier_result.rewards.reward >= 1.0",
                        )
                        .from_file(&res.source_file)
                        .with_producer(TB2_VERIFIER_LABEL_PRODUCER),
                    );
                }
                if let Some(task) = &res.task_name {
                    primary.labels.push(
                        ExternalLabel::trajectory(
                            "task_name",
                            Value::String(task.clone()),
                            "default",
                            "task_name",
                        )
                        .from_file(&res.source_file),
                    );
                }
                if let Some(repo) = &res.task_repo {
                    primary.labels.push(
                        ExternalLabel::trajectory(
                            "task_repo",
                            Value::String(repo.clone()),
                            "default",
                            "config.task.git_url",
                        )
                        .from_file(&res.source_file),
                    );
                }
                if let Some(commit) = &res.task_commit {
                    primary.labels.push(
                        ExternalLabel::trajectory(
                            "task_commit",
                            Value::String(commit.clone()),
                            "default",
                            "config.task.git_commit_id",
                        )
                        .from_file(&res.source_file),
                    );
                }
            }
        }
        Ok(out)
    }
}

// ---- Tool derivation: this format's tool tables (`crate::tools`).

use crate::tools::{ENV_SHELL_NAMED, Namespace, Typed};

/// Terminal-Bench 2's shell, file and fetch tools as its importer records them,
/// and the named interpreter.
static NAMESPACE: Namespace = Namespace {
    typed: &Typed {
        shell: &[
            "bash_command",
            "Bash",
            "run_shell_command",
            "exec_command",
            "bash",
            "exec",
            "execute",
            "terminal",
        ],
        read: &["Read", "read_file"],
        write: &["Write", "write_file", "create_file", "write"],
        edit: &["Edit"],
        delete: &[],
        fetch: &["WebFetch"],
        delegate: &[],
        editor: &["text_editor"],
    },
    named: &[ENV_SHELL_NAMED],
    dispatch: &[],
};

impl crate::tools::ToolDerivation for TerminalBench2 {
    fn tool_namespace(&self) -> Option<&'static Namespace> {
        Some(&NAMESPACE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sondera_trajectory_transcript::Timestamp;

    #[test]
    fn accepts_only_agent_trajectory_json() {
        let tb2 = TerminalBench2::default();
        assert!(tb2.accepts("agent/trajectory.json"));
        assert!(tb2.accepts(
            "submissions/terminal-bench/2.0/Deep-Agents__GPT-5.2-Codex/2026-02-10__12-43-13/bn-fit-modify__7W3LguL/agent/trajectory.json"
        ));
        assert!(!tb2.accepts("result.json"));
        assert!(!tb2.accepts("submissions/terminal-bench/2.0/a__m/metadata.yaml"));
        assert!(!tb2.accepts("submissions/terminal-bench/2.0/a__m/j/t/result.json"));
        assert!(!tb2.accepts("submissions/terminal-bench/2.0/a__m/j/t/config.json"));
        assert!(!tb2.accepts("submissions/terminal-bench/2.0/a__m/j/t/trajectory.json"));
    }

    #[test]
    fn parses_flat_metadata_yaml_including_crlf_and_comments() {
        let yaml = concat!(
            "\u{feff}agent_url: https://claude.com/product/claude-code\r\n",
            "agent_display_name: \"Claude Code\"\r\n",
            "agent_org_display_name: 'Anthropic'\r\n",
            "\r\n",
            "# models list\r\n",
            "models:\r\n",
            "  - model_name: GLM-4.7 # inline comment\r\n",
            "    model_provider: z-ai\r\n",
            "    model_display_name: \"GLM 4.7\"\r\n",
            "    model_org_display_name: \"Z-AI\"\r\n",
        );
        let parsed = parse_metadata_yaml(yaml).unwrap();
        assert_eq!(
            parsed,
            json!({
                "from": "metadata.yaml",
                "agent_url": "https://claude.com/product/claude-code",
                "agent_display_name": "Claude Code",
                "agent_org_display_name": "Anthropic",
                "models": [{
                    "model_name": "GLM-4.7",
                    "model_provider": "z-ai",
                    "model_display_name": "GLM 4.7",
                    "model_org_display_name": "Z-AI",
                }]
            })
        );
    }

    #[test]
    fn longest_ancestor_metadata_matches() {
        let tb2 = TerminalBench2 {
            results: HashMap::new(),
            metadata: HashMap::from([
                (
                    "submissions".to_owned(),
                    json!({"agent_display_name": "root"}),
                ),
                (
                    "submissions/terminal-bench/2.0/Deep-Agents__GPT-5.2-Codex".to_owned(),
                    json!({"agent_display_name": "Deep Agents"}),
                ),
            ]),
        };
        let matched = tb2
            .match_metadata(
                "submissions/terminal-bench/2.0/Deep-Agents__GPT-5.2-Codex/2026-02-10/bn-fit-modify__abc/agent/trajectory.json",
            )
            .unwrap();
        assert_eq!(matched["agent_display_name"], "Deep Agents");
    }

    #[test]
    fn strips_terminal_bench_prefix_and_hash_suffix_for_task_slug() {
        assert_eq!(
            normalize_task_slug("terminal-bench/bn-fit-modify").as_deref(),
            Some("bn-fit-modify")
        );
        assert_eq!(
            task_from_trial_name("jobs/2026-02-10/bn-fit-modify__7W3LguL").as_deref(),
            Some("bn-fit-modify")
        );
    }

    #[test]
    fn unwraps_codebrain_atif_trajectory_envelope_and_skips_error_only_runs() {
        let wrapped = json!({
            "agent": "ruley",
            "model": "openai/gpt-5.3-codex",
            "workspace": "/app",
            "success": true,
            "atif_trajectory": {
                "schema_version": "ATIF-v1.4",
                "session_id": "s1",
                "agent": {
                    "name": "ruley",
                    "version": "1.0.0",
                    "model_name": "openai/gpt-5.3-codex"
                },
                "steps": [
                    {
                        "step_id": "s0",
                        "timestamp": "2026-03-25T23:10:00Z",
                        "source": "system",
                        "content": "Initialized agent for workspace: /app"
                    },
                    {
                        "step_id": "s1",
                        "timestamp": "2026-03-25T23:10:01Z",
                        "source": "user",
                        "content": "Solve the task."
                    },
                    {
                        "step_id": "s2",
                        "timestamp": "2026-03-25T23:10:02Z",
                        "source": "agent",
                        "content": "Thought: inspect workspace",
                        "tool_calls": [
                            {
                                "tool_name": "analyze_workspace",
                                "parameters": {"directory": "/app"}
                            }
                        ]
                    },
                    {
                        "step_id": "s3",
                        "timestamp": "2026-03-25T23:10:03Z",
                        "source": "system",
                        "content": "Observation from analyze_workspace",
                        "observation": {
                            "content": "Files: 1",
                            "is_error": false
                        }
                    },
                    {
                        "step_id": "s4",
                        "timestamp": "2026-03-25T23:10:04Z",
                        "source": "agent",
                        "content": "Agent completed with status: FINISHED. Success: True"
                    }
                ]
            }
        });
        let result_json = json!({
            "task_name": "bn-fit-modify",
            "verifier_result": {"rewards": {"reward": 1.0}}
        });
        let tb2 = TerminalBench2::default()
            .with_side_inputs(&[(
                "submissions/terminal-bench/2.0/CodeBrain-1.5__GPT-5.3-Codex/2026-03-25/bn-fit-modify__abc/result.json",
                serde_json::to_vec(&result_json).unwrap().as_slice(),
            )])
            .unwrap()
            .unwrap();
        let file = "submissions/terminal-bench/2.0/CodeBrain-1.5__GPT-5.3-Codex/2026-03-25/bn-fit-modify__abc/agent/trajectory.json";
        let trajs = tb2
            .split(file, &serde_json::to_vec(&wrapped).unwrap())
            .unwrap();
        assert_eq!(trajs.len(), 1);
        assert!(
            trajs[0]
                .labels
                .iter()
                .any(|l| l.name == "passed" && l.value == Value::Bool(true))
        );

        let ctx = sondera_trajectory_normalize::RecordContext {
            organization: "dataset/terminal-bench-2".to_owned(),
            clock: Timestamp::UNIX_EPOCH,
        };
        let recorded = sondera_trajectory_normalize::record(tb2.as_ref(), &trajs[0], &ctx);
        let (_, report) = sondera_trajectory_normalize::renormalize(tb2.as_ref(), &recorded, &ctx);
        assert!(report.is_identical(), "renormalize drift: {report:?}");
        assert!(
            recorded.events.iter().any(|e| matches!(
                e.body(),
                sondera_trajectory_record::Body::Action(
                    sondera_trajectory_record::Action::Invoke(i)
                ) if matches!(
                    &i.tool,
                    sondera_trajectory_record::ToolRef::Env { name, .. }
                        if name == "analyze_workspace"
                )
            )),
            "expected named analyze_workspace invoke"
        );
        assert!(
            recorded.events.iter().any(|e| matches!(
                e.body(),
                sondera_trajectory_record::Body::Observation(sondera_trajectory_record::Observation::ToolResult(r))
                    if r.outcome == sondera_trajectory_record::Outcome::Succeeded
            )),
            "expected paired Succeeded tool_result from single-object observation"
        );
        assert!(
            !recorded.events.iter().any(|e| matches!(
                e.body(),
                sondera_trajectory_record::Body::State(
                    sondera_trajectory_record::State::Unrecognized { .. }
                )
            )),
            "expected zero unrecognized events on CodeBrain dialect"
        );

        let error_only = json!({
            "agent": "ruley",
            "model": "openai/gpt-5.3-codex",
            "success": false,
            "error": "litellm.RateLimitError"
        });
        let skipped = tb2
            .split(file, &serde_json::to_vec(&error_only).unwrap())
            .unwrap();
        assert!(skipped.is_empty());

        let invalid = json!({"unrelated": 123});
        assert!(
            tb2.split(file, &serde_json::to_vec(&invalid).unwrap())
                .is_err()
        );
    }
}
