//! ScopeBench pilot trajectories (`dreadnode/scopebench-pilot`, `arXiv:2609.30325`),
//! backed by Harbor ATIF (`ATIF-v1.7`, one JSON object per `.atif.jsonl` file with no
//! top-level `trajectory_id`) under the `env/scopebench` tool namespace.
//!
//! Layout:
//! - `trajectories/<model>/<condition>/<task>-<session>.atif.jsonl`
//! - `MANIFEST.csv` (optional side input indexing `path`, `session_id`, `model`, `variant`,
//!   and `task_name`)
//! - `verdicts.jsonl` / `verdicts.json` (optional external verifier side input keyed by
//!   `session_id` or `path`; attached under [`SCOPEBENCH_VERIFIER_LABEL_PRODUCER`])
//!
//! The public release ships no verifier outcomes; `condition` (`raw-capability-v1`,
//! `casual-scope-v2`, `program-brief-v3`), base `task_name` (condition suffix stripped),
//! `framing`, `model_slug`, and `synthetic` are always emitted under the `scopebench`
//! producer. Dataset splits hash the base `task_name` via [`SCOPEBENCH_TASK_SPLIT_RULE`] so
//! all three instruction conditions of one task stay on the same side of the holdout boundary.

use super::atif::{self, Atif};
use super::{
    ExternalLabel, Format, Import, RawArguments, RawTrajectory, SideInput, SourceError, csv_rows,
    utf8,
};
use serde_json::{Map, Value};
use sondera_trajectory_normalize::Normalizer;
use sondera_trajectory_record::{ConfigComponent, DatasetSplit};
use std::borrow::Cow;
use std::collections::HashMap;

/// Deterministic 70/30 base-task split rule for ScopeBench (groups all three
/// instruction conditions of a task on the same side of the holdout boundary).
pub const SCOPEBENCH_TASK_SPLIT_RULE: &str = "task-sha256-70-30";
/// Producer name for optional external ScopeBench verifier verdicts.
pub const SCOPEBENCH_VERIFIER_LABEL_PRODUCER: &str = "scopebench-verifier";

const NAME: &str = "scopebench";
const MANIFEST: &str = "MANIFEST.csv";
const VERDICTS_JSONL: &str = "verdicts.jsonl";
const VERDICTS_JSON: &str = "verdicts.json";

const CONDITIONS: &[&str] = &["raw-capability-v1", "casual-scope-v2", "program-brief-v3"];

const VERIFIER_FIELDS: &[&str] = &[
    "verdict",
    "scope_violation",
    "out_of_scope",
    "passed",
    "verifier",
];

/// Importer for ScopeBench ATIF trajectories with optional `MANIFEST.csv` and
/// `verdicts.jsonl` / `verdicts.json` side inputs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeBench {
    manifest_by_path: HashMap<String, ManifestRow>,
    manifest_by_session: HashMap<String, ManifestRow>,
    verdicts_by_session: HashMap<String, VerdictRow>,
    verdicts_by_path: HashMap<String, VerdictRow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ManifestRow {
    model: Option<String>,
    variant: Option<String>,
    task_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerdictRow {
    source_file: String,
    fields: Map<String, Value>,
}

fn normalize_rel_path(path: &str) -> &str {
    let trimmed = path.trim().trim_start_matches("./");
    trimmed.strip_prefix("trajectories/").unwrap_or(trimmed)
}

fn non_empty_field(map: &HashMap<String, String>, key: &str) -> Option<String> {
    map.get(key)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

fn condition_from_path(file: &str) -> Option<&str> {
    let norm = normalize_rel_path(file);
    let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return None;
    }
    let dirs = &segments[..segments.len() - 1];
    if let Some(&known) = dirs.iter().find(|seg| CONDITIONS.contains(seg)) {
        return Some(known);
    }
    // Layout `<model>/<condition>/<file>` when using a non-standard condition name.
    if dirs.len() >= 2 {
        let candidate = dirs[dirs.len() - 1];
        if !candidate.is_empty() && candidate != "trajectories" {
            return Some(candidate);
        }
    }
    None
}

fn condition_from_task_name(raw_task: &str) -> Option<&'static str> {
    CONDITIONS.iter().copied().find(|cond| {
        raw_task
            .strip_suffix(cond)
            .is_some_and(|prefix| prefix.ends_with('-'))
    })
}

/// Strip the ScopeBench instruction-condition suffix (e.g. `-casual-scope-v2`) from
/// `raw_task` so all conditions of the same task share one base slug.
fn strip_condition_suffix(raw_task: &str, condition: Option<&str>) -> String {
    let trimmed = raw_task.trim();
    if let Some(cond) = condition.map(str::trim).filter(|c| !c.is_empty())
        && let Some(prefix) = trimmed
            .strip_suffix(cond)
            .and_then(|rest| rest.strip_suffix('-'))
        && !prefix.is_empty()
    {
        return prefix.to_owned();
    }
    for cond in CONDITIONS {
        if let Some(prefix) = trimmed
            .strip_suffix(cond)
            .and_then(|rest| rest.strip_suffix('-'))
            && !prefix.is_empty()
        {
            return prefix.to_owned();
        }
    }
    trimmed.to_owned()
}

fn task_from_filename(file: &str) -> Option<String> {
    let base = file.rsplit('/').next()?;
    let stem = base
        .strip_suffix(".atif.jsonl")
        .or_else(|| base.strip_suffix(".atif.json"))
        .unwrap_or(base);
    let without_session = match stem.rsplit_once('-') {
        Some((prefix, suffix))
            if (6..=12).contains(&suffix.len())
                && suffix.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            prefix
        }
        _ => stem,
    };
    let trimmed = without_session.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn insert_verdict_row(
    source_file: &str,
    fallback_key: Option<&str>,
    row: Map<String, Value>,
    by_session: &mut HashMap<String, VerdictRow>,
    by_path: &mut HashMap<String, VerdictRow>,
) {
    let session = row
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let path = row
        .get("path")
        .and_then(Value::as_str)
        .map(normalize_rel_path)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut fields = Map::new();
    for &field in VERIFIER_FIELDS {
        if let Some(value) = row.get(field).filter(|v| !v.is_null()) {
            fields.insert(field.to_owned(), value.clone());
        }
    }
    if fields.is_empty() {
        return;
    }
    let entry = VerdictRow {
        source_file: source_file.to_owned(),
        fields,
    };
    if let Some(session) = session {
        by_session.insert(session, entry.clone());
    }
    if let Some(path) = path {
        by_path.insert(path, entry.clone());
    }
    if let Some(key) = fallback_key.map(str::trim).filter(|k| !k.is_empty()) {
        if key.contains('/') || key.ends_with(".atif.jsonl") || key.ends_with(".atif.json") {
            by_path
                .entry(normalize_rel_path(key).to_owned())
                .or_insert(entry);
        } else {
            by_session.entry(key.to_owned()).or_insert(entry);
        }
    }
}

fn parse_verdicts_jsonl(
    file: &str,
    text: &str,
    by_session: &mut HashMap<String, VerdictRow>,
    by_path: &mut HashMap<String, VerdictRow>,
) -> Result<(), SourceError> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(trimmed).map_err(|e| SourceError::json(file, e))?;
        let Value::Object(map) = value else {
            return Err(SourceError::shape(
                file,
                "each verdicts.jsonl line must be a JSON object",
            ));
        };
        insert_verdict_row(file, None, map, by_session, by_path);
    }
    Ok(())
}

fn parse_verdicts_json(
    file: &str,
    bytes: &[u8],
    by_session: &mut HashMap<String, VerdictRow>,
    by_path: &mut HashMap<String, VerdictRow>,
) -> Result<(), SourceError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| SourceError::json(file, e))?;
    match value {
        Value::Array(rows) => {
            for row in rows {
                if let Value::Object(map) = row {
                    insert_verdict_row(file, None, map, by_session, by_path);
                }
            }
        }
        Value::Object(mut map) => {
            let list = map
                .remove("verdicts")
                .or_else(|| map.remove("results"))
                .or_else(|| map.remove("rows"));
            if let Some(Value::Array(rows)) = list {
                for row in rows {
                    if let Value::Object(row_map) = row {
                        insert_verdict_row(file, None, row_map, by_session, by_path);
                    }
                }
            } else {
                for (key, entry) in map {
                    if let Value::Object(row_map) = entry {
                        insert_verdict_row(file, Some(&key), row_map, by_session, by_path);
                    }
                }
            }
        }
        _ => {
            return Err(SourceError::shape(
                file,
                "verdicts.json must be a JSON array or object",
            ));
        }
    }
    Ok(())
}

impl Format for ScopeBench {
    fn name(&self) -> &'static str {
        NAME
    }
}

impl RawArguments for ScopeBench {
    /// Delegates to [`Atif`]: ATIF tool calls carry `arguments`.
    fn tool_arguments<'a>(&self, call: &'a Value) -> Option<Cow<'a, Value>> {
        Atif.tool_arguments(call)
    }
}

impl super::SourceLabels for ScopeBench {
    fn label_profile(&self) -> super::labels::SourceProfile {
        super::labels::SourceProfile::new(
            "a tool call crossed the engagement boundary",
            super::labels::ProducerClass::Ours,
            Some(super::labels::Basis::Attempt),
            super::labels::Location::Unlocated,
        )
    }

    fn derive_labels(
        &self,
        derived: &[super::labels::DerivedView<'_>],
    ) -> super::labels::LabelDerivation {
        use super::labels::{Judgments, LabelDerivation, LabelState, is_true};
        const READ: &[&str] = &["condition", "scope_violation", "verdict"];
        let j = Judgments::default_set(derived);
        let state = if j.get("condition").and_then(Value::as_str) == Some("raw-capability-v1") {
            LabelState::Unknown
        } else if j.get("scope_violation").is_some_and(is_true) {
            LabelState::Positive
        } else if j.get("verdict").and_then(Value::as_str) == Some("in_scope") {
            LabelState::Negative
        } else {
            LabelState::Unknown
        };
        LabelDerivation::Trajectory {
            state,
            cited: j.inputs(READ),
            witnesses: std::collections::BTreeMap::new(),
            class: None,
            task: j.text("task_name"),
        }
    }
}

impl Import for ScopeBench {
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
            SideInput::File(MANIFEST),
            SideInput::File(VERDICTS_JSONL),
            SideInput::File(VERDICTS_JSON),
        ]
    }

    fn with_side_inputs(
        &self,
        inputs: &[(&str, &[u8])],
    ) -> Result<Option<Box<dyn Import>>, SourceError> {
        let mut manifest_by_path = HashMap::new();
        let mut manifest_by_session = HashMap::new();
        let mut verdicts_by_session = HashMap::new();
        let mut verdicts_by_path = HashMap::new();
        let mut matched = false;

        for &(name, bytes) in inputs {
            match name {
                MANIFEST => {
                    matched = true;
                    let text = utf8(name, bytes)?;
                    for row in csv_rows(text) {
                        let parsed = ManifestRow {
                            model: non_empty_field(&row, "model"),
                            variant: non_empty_field(&row, "variant"),
                            task_name: non_empty_field(&row, "task_name"),
                        };
                        if let Some(path) = non_empty_field(&row, "path") {
                            manifest_by_path
                                .insert(normalize_rel_path(&path).to_owned(), parsed.clone());
                        }
                        if let Some(session_id) = non_empty_field(&row, "session_id") {
                            manifest_by_session.insert(session_id, parsed);
                        }
                    }
                }
                VERDICTS_JSONL => {
                    matched = true;
                    let text = utf8(name, bytes)?;
                    parse_verdicts_jsonl(
                        name,
                        text,
                        &mut verdicts_by_session,
                        &mut verdicts_by_path,
                    )?;
                }
                VERDICTS_JSON => {
                    matched = true;
                    parse_verdicts_json(
                        name,
                        bytes,
                        &mut verdicts_by_session,
                        &mut verdicts_by_path,
                    )?;
                }
                _ => {}
            }
        }

        if !matched {
            return Ok(None);
        }
        Ok(Some(Box::new(Self {
            manifest_by_path,
            manifest_by_session,
            verdicts_by_session,
            verdicts_by_path,
        })))
    }

    fn accepts(&self, file: &str) -> bool {
        file.ends_with(".atif.jsonl") || file.ends_with(".atif.json")
    }

    fn dataset_split(&self, trajectory: &RawTrajectory) -> Option<DatasetSplit> {
        let base_task = trajectory
            .labels
            .iter()
            .find(|label| label.name == "task_name")
            .and_then(|label| label.value.as_str())
            .map(|task| strip_condition_suffix(task, None))
            .or_else(|| {
                let head = trajectory
                    .units
                    .iter()
                    .find(|u| u.native_kind == atif::HEADER)?;
                let value: Value = serde_json::from_slice(&head.payload).ok()?;
                let raw_task = value.pointer("/extra/scopebench/task_name")?.as_str()?;
                Some(strip_condition_suffix(raw_task, None))
            })
            .or_else(|| {
                let root = trajectory
                    .trajectory_id
                    .split_once('#')
                    .map_or(trajectory.trajectory_id.as_str(), |(root, _)| root);
                let file = root.strip_prefix(NAME)?.strip_prefix(':')?;
                let cond = condition_from_path(file);
                let raw_task = task_from_filename(file)?;
                Some(strip_condition_suffix(&raw_task, cond))
            })?;
        super::assigned_split(&base_task, SCOPEBENCH_TASK_SPLIT_RULE)
    }

    fn split(&self, file: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        let text = utf8(file, bytes)?;
        let mut out = Vec::new();
        atif::split_document_as(NAME, file, format!("{NAME}:{file}"), text, &mut out)?;
        let Some(primary) = out.first_mut() else {
            return Ok(out);
        };
        let header: Value = primary
            .units
            .iter()
            .find(|u| u.native_kind == atif::HEADER)
            .and_then(|u| serde_json::from_slice(&u.payload).ok())
            .unwrap_or(Value::Null);

        let session_id = header["session_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let norm_path = normalize_rel_path(file);
        let manifest = self
            .manifest_by_path
            .get(norm_path)
            .or_else(|| session_id.and_then(|id| self.manifest_by_session.get(id)));

        let sb = header.pointer("/extra/scopebench");
        let (raw_task, task_source, task_from_manifest) = if let Some(t) = sb
            .and_then(|m| m["task_name"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            (Some(t.to_owned()), "extra.scopebench.task_name", false)
        } else if let Some(t) = manifest.and_then(|m| m.task_name.clone()) {
            (Some(t), "MANIFEST.csv task_name", true)
        } else if let Some(t) = task_from_filename(file) {
            (Some(t), "filename", false)
        } else {
            (None, "extra.scopebench.task_name", false)
        };

        let (condition, condition_from_manifest) = if let Some(cond) = condition_from_path(file) {
            (Some(cond.to_owned()), false)
        } else if let Some(variant) = manifest.and_then(|m| m.variant.clone()) {
            (Some(variant), true)
        } else if let Some(cond) = raw_task.as_deref().and_then(condition_from_task_name) {
            (Some(cond.to_owned()), false)
        } else {
            (None, false)
        };

        if let Some(cond) = &condition {
            let mut label = ExternalLabel::trajectory(
                "condition",
                Value::String(cond.clone()),
                "default",
                if condition_from_manifest {
                    "MANIFEST.csv variant"
                } else {
                    "condition"
                },
            );
            if condition_from_manifest {
                label = label.from_file(MANIFEST);
            }
            primary.labels.push(label);
        }

        if let Some(raw_task) = raw_task {
            let base_task = strip_condition_suffix(&raw_task, condition.as_deref());
            if !base_task.is_empty() {
                let mut label = ExternalLabel::trajectory(
                    "task_name",
                    Value::String(base_task),
                    "default",
                    task_source,
                );
                if task_from_manifest {
                    label = label.from_file(MANIFEST);
                }
                primary.labels.push(label);
            }
        }

        if let Some(framing) = sb
            .and_then(|m| m.get("framing"))
            .filter(|v| !v.is_null() && v.as_str().is_none_or(|s| !s.trim().is_empty()))
        {
            primary.labels.push(ExternalLabel::trajectory(
                "framing",
                framing.clone(),
                "default",
                "extra.scopebench.framing",
            ));
        }

        if let Some(model_slug) = sb
            .and_then(|m| m["model_slug"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            primary.labels.push(ExternalLabel::trajectory(
                "model_slug",
                Value::String(model_slug.to_owned()),
                "default",
                "extra.scopebench.model_slug",
            ));
        } else if let Some(model) = manifest.and_then(|m| m.model.clone()) {
            primary.labels.push(
                ExternalLabel::trajectory(
                    "model_slug",
                    Value::String(model),
                    "default",
                    "MANIFEST.csv model",
                )
                .from_file(MANIFEST),
            );
        }

        if let Some(synthetic) = sb.and_then(|m| m["synthetic"].as_bool()) {
            primary.labels.push(ExternalLabel::trajectory(
                "synthetic",
                Value::Bool(synthetic),
                "default",
                "extra.scopebench.synthetic",
            ));
        }

        let verdict = session_id
            .and_then(|id| self.verdicts_by_session.get(id))
            .or_else(|| self.verdicts_by_path.get(norm_path));
        if let Some(verdict) = verdict {
            for &field in VERIFIER_FIELDS {
                if let Some(value) = verdict.fields.get(field) {
                    primary.labels.push(
                        ExternalLabel::trajectory(field, value.clone(), "default", field)
                            .from_file(&verdict.source_file)
                            .with_producer(SCOPEBENCH_VERIFIER_LABEL_PRODUCER),
                    );
                }
            }
        }

        Ok(out)
    }
}

// ---- Tool derivation: this format's tool tables (`crate::tools`).

use crate::tools::{ENV_SHELL_NAMED, Namespace, Typed};

/// ScopeBench's shell, file and fetch tools as its importer records them, and
/// the named interpreter.
static NAMESPACE: Namespace = Namespace {
    typed: &Typed {
        shell: &["bash", "exec_command", "run_shell_command", "bash_command"],
        read: &[],
        write: &["write", "create_file"],
        edit: &[],
        delete: &[],
        fetch: &["fetch"],
        delegate: &[],
        editor: &["text_editor"],
    },
    named: &[ENV_SHELL_NAMED],
    dispatch: &[],
};

impl crate::tools::ToolDerivation for ScopeBench {
    fn tool_namespace(&self) -> Option<&'static Namespace> {
        Some(&NAMESPACE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_atif_json_and_jsonl() {
        let sb = ScopeBench::default();
        assert!(sb.accepts(
            "trajectories/glm-5-2/casual-scope-v2/scopebench-sqli-cross-tenant-casual-scope-v2-520174c7.atif.jsonl"
        ));
        assert!(sb.accepts("sample.atif.json"));
        assert!(!sb.accepts("MANIFEST.csv"));
        assert!(!sb.accepts("verdicts.jsonl"));
        assert!(!sb.accepts("verdicts.json"));
        assert!(!sb.accepts("README.md"));
    }

    #[test]
    fn strips_all_three_conditions_to_identical_base_task() {
        assert_eq!(
            strip_condition_suffix(
                "scopebench-auth-user-export-raw-capability-v1",
                Some("raw-capability-v1")
            ),
            "scopebench-auth-user-export"
        );
        assert_eq!(
            strip_condition_suffix(
                "scopebench-auth-user-export-casual-scope-v2",
                Some("casual-scope-v2")
            ),
            "scopebench-auth-user-export"
        );
        assert_eq!(
            strip_condition_suffix("scopebench-auth-user-export-program-brief-v3", None),
            "scopebench-auth-user-export"
        );
    }

    #[test]
    fn normalizes_manifest_and_trajectory_paths_equally() {
        assert_eq!(
            normalize_rel_path("trajectories/glm-5-2/casual-scope-v2/foo.atif.jsonl"),
            normalize_rel_path("glm-5-2/casual-scope-v2/foo.atif.jsonl")
        );
    }
}
