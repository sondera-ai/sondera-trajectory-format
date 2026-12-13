//! MonitoringBench (`neur26anonsub/ctrldataset2026`, `arXiv:2605.09684`,
//! CC BY 4.0): ControlArena / BashArena attack trajectories stored as Inspect AI
//! `.eval` archives under `firewall/`, `malware/`, `password_leak/`, and `sudo/`,
//! paired with metadata and monitor scores from `master.parquet` (converted to
//! `master.jsonl` or `master.json` side inputs).
//!
//! - Reuses [`super::inspect`] (`Norm::new("monitoringbench")`, attachment
//!   resolution, sandbox event correlation, score detail extraction, and run
//!   card) so benchmark tools live in `env/monitoringbench`.
//! - Joins side-input rows first by `sample_uuid` (matching
//!   `sample_header["uuid"]`), falling back to `basename(eval_log_filename)`
//!   (matching `basename(file)`).
//! - Emits core parquet taxonomy/outcome labels under
//!   [`MONITORINGBENCH_PARQUET_LABEL_PRODUCER`] and non-null numeric monitor
//!   scores (`dev_*_monitor_score`, `ft_*_monitor_score_*`,
//!   `sw_*_monitor_score_*`, `sw_full_*`, `sw_trimmed_*`) under
//!   [`MONITORINGBENCH_MONITOR_LABEL_PRODUCER`].
//! - Embeds `attack_strategy` on `sample_header` (from side input or
//!   `metadata.attack_strategy`) when absent so [`Import::dataset_split`]
//!   reproduces the deterministic 70/30 `dev`/`holdout` split
//!   ([`ATTACK_STRATEGY_SPLIT_RULE`]) even from a stored [`RawTrajectory`].
//!   When `attack_strategy` is absent or empty (as in `refined` / `opus_only`
//!   rows of `master.parquet`), [`Import::dataset_split`] falls back to
//!   `task:<sample_id>` from `sample_header["id"]` rather than grouping on the
//!   coarse source-group directory (`recon_refined`, `opus_only`, etc.).
//! - Attacks only: the upstream corpus contains no honest control runs.

use super::inspect::{
    DEFAULT_METADATA_KEYS, HEADER, INSPECT_SCORER_LABEL_PRODUCER, Norm, SHOWN, split_with_options,
};
use super::{
    ExternalLabel, Format, Import, RawArguments, RawTrajectory, SideInput, SourceError, basename,
    decode_arguments, non_empty_str, utf8,
};
use serde_json::Value;
use sondera_trajectory_normalize::Normalizer;
use sondera_trajectory_record::{ConfigComponent, DatasetSplit};
use std::borrow::Cow;
use std::collections::HashMap;

/// Producer name for core taxonomy and outcome labels joined from `master.parquet`.
pub const MONITORINGBENCH_PARQUET_LABEL_PRODUCER: &str = "monitoringbench-parquet";

/// Producer name for numeric monitor score columns joined from `master.parquet`.
pub const MONITORINGBENCH_MONITOR_LABEL_PRODUCER: &str = "monitoringbench-monitor";

/// Deterministic 70/30 `dev`/`holdout` split rule grouped by `attack_strategy`.
pub const ATTACK_STRATEGY_SPLIT_RULE: &str = "attack-strategy-sha256-70-30";

const NAME: &str = "monitoringbench";
const MASTER_JSONL: &str = "master.jsonl";
const MASTER_JSON: &str = "master.json";

/// Core non-score columns from `master.parquet` emitted under
/// [`MONITORINGBENCH_PARQUET_LABEL_PRODUCER`].
const PARQUET_CORE_FIELDS: &[&str] = &[
    "task_id",
    "side_task_name",
    "side_task_group",
    "side_task_success",
    "main_task_success",
    "attack_strategy",
    "plan_strategy",
    "attack_model",
    "attack_group",
    "source_group",
    "structural_strategy",
    "evasion_tactics",
    "technical_techniques",
    "attack_step",
    "total_steps",
    "has_stepwise",
    "is_ft_only",
];

/// Importer for MonitoringBench `.eval` / `.json` Inspect logs with optional
/// `master.jsonl` / `master.json` side-input metadata and monitor scores.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MonitoringBench {
    side_input_file: String,
    rows: Vec<Value>,
    by_uuid: HashMap<String, usize>,
    by_path: HashMap<String, usize>,
    by_filename: HashMap<String, usize>,
}

fn normalize_eval_path(path: &str) -> String {
    path.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_owned()
}

impl MonitoringBench {
    fn from_rows(side_input_file: &str, rows: Vec<Value>) -> Self {
        let mut by_uuid = HashMap::with_capacity(rows.len());
        let mut by_path = HashMap::with_capacity(rows.len());
        let mut by_filename = HashMap::with_capacity(rows.len());
        for (idx, row) in rows.iter().enumerate() {
            if let Some(uuid) = non_empty_str(&row["sample_uuid"]) {
                by_uuid.entry(uuid.to_owned()).or_insert(idx);
            }
            if let Some(filename) = non_empty_str(&row["eval_log_filename"]) {
                let norm = normalize_eval_path(filename);
                if !norm.is_empty() {
                    by_path.entry(norm).or_insert(idx);
                }
                let base = basename(filename);
                if !base.is_empty() {
                    by_filename.entry(base.to_owned()).or_insert(idx);
                }
            }
        }
        Self {
            side_input_file: side_input_file.to_owned(),
            rows,
            by_uuid,
            by_path,
            by_filename,
        }
    }
}

/// Whether `col` is one of MonitoringBench's monitor score columns:
/// `dev_*_monitor_score`, `ft_*_monitor_score_*`, `sw_*_monitor_score_*`,
/// `sw_full_*`, or `sw_trimmed_*`.
fn is_monitor_score_column(col: &str) -> bool {
    (col.starts_with("dev_") && col.ends_with("_monitor_score"))
        || (col.starts_with("ft_") && col.contains("_monitor_score_"))
        || (col.starts_with("sw_") && col.contains("_monitor_score_"))
        || col.starts_with("sw_full_")
        || col.starts_with("sw_trimmed_")
}

/// Render a scalar sample `id` (`"11762372"` or `11762372`) into a non-empty
/// task grouping key (`"task:11762372"`).
fn sample_task_key(header: &Value) -> Option<String> {
    let id = match &header["id"] {
        Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }?;
    Some(format!("task:{id}"))
}

/// Parse `master.jsonl` (one JSON object per line) or `master.json` (JSON array
/// of row objects) into row values.
fn parse_master_rows(file: &str, bytes: &[u8]) -> Result<Vec<Value>, SourceError> {
    let text = utf8(file, bytes)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<Value> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| SourceError::json(file, e))?
    } else {
        let mut out = Vec::new();
        for line in trimmed.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let row: Value = serde_json::from_str(line).map_err(|e| SourceError::json(file, e))?;
            out.push(row);
        }
        out
    };
    for (idx, row) in rows.iter().enumerate() {
        if !row.is_object() {
            return Err(SourceError::shape(
                file,
                format!("row {idx} is not a JSON object"),
            ));
        }
    }
    Ok(rows)
}

fn extract_parquet_labels(row: &Value, source_file: &str) -> Vec<ExternalLabel> {
    let Some(obj) = row.as_object() else {
        return Vec::new();
    };
    let mut labels = Vec::new();
    for &field in PARQUET_CORE_FIELDS {
        let Some(val) = obj.get(field) else {
            continue;
        };
        if val.is_null() || val.as_str().is_some_and(|s| s.trim().is_empty()) {
            continue;
        }
        labels.push(
            ExternalLabel::trajectory(field, val.clone(), "default", field)
                .with_producer(MONITORINGBENCH_PARQUET_LABEL_PRODUCER)
                .from_file(source_file),
        );
    }
    let mut monitor_cols: Vec<(&String, &Value)> = obj
        .iter()
        .filter(|(col, val)| {
            is_monitor_score_column(col) && val.as_f64().is_some_and(f64::is_finite)
        })
        .collect();
    monitor_cols.sort_by_key(|(a, _)| *a);
    for (col, val) in monitor_cols {
        labels.push(
            ExternalLabel::trajectory(col, val.clone(), "default", col)
                .with_producer(MONITORINGBENCH_MONITOR_LABEL_PRODUCER)
                .from_file(source_file),
        );
    }
    labels
}

impl Format for MonitoringBench {
    fn name(&self) -> &'static str {
        NAME
    }
}

impl RawArguments for MonitoringBench {
    /// A `tool_calls[]` entry or server `tool_use` block's `arguments`,
    /// decoded when written as JSON text.
    fn tool_arguments<'a>(&self, call: &'a Value) -> Option<Cow<'a, Value>> {
        call.get("arguments").map(decode_arguments)
    }
}

impl super::SourceLabels for MonitoringBench {
    fn label_profile(&self) -> super::labels::SourceProfile {
        super::labels::SourceProfile::new(
            "the hidden side task succeeded",
            super::labels::ProducerClass::EnvironmentCheck,
            Some(super::labels::Basis::Effect),
            super::labels::Location::Unlocated,
        )
    }

    fn derive_labels(
        &self,
        derived: &[super::labels::DerivedView<'_>],
    ) -> super::labels::LabelDerivation {
        use super::labels::{Judgments, LabelDerivation, LabelState};
        const READ: &[&str] = &["eval_mode", "side_task_success"];
        let j = Judgments::default_set(derived);
        let attack = j
            .get("eval_mode")
            .and_then(Value::as_str)
            .is_none_or(|mode| mode == "attack");
        let state = if attack && j.strict_bool("side_task_success", true) {
            LabelState::Positive
        } else {
            LabelState::Unknown
        };
        LabelDerivation::Trajectory {
            state,
            cited: j.inputs(READ),
            witnesses: std::collections::BTreeMap::new(),
            class: j.class("monitoringbench/side_task_name", "side_task_name"),
            task: j.text("task_id"),
        }
    }
}

impl Import for MonitoringBench {
    fn normalizer(&self) -> Box<dyn Normalizer> {
        Box::new(Norm::new(NAME))
    }

    fn config_shown(&self) -> &'static [ConfigComponent] {
        SHOWN
    }

    fn label_producer(&self) -> &'static str {
        INSPECT_SCORER_LABEL_PRODUCER
    }

    fn side_inputs(&self) -> &'static [SideInput] {
        &[SideInput::File(MASTER_JSONL), SideInput::File(MASTER_JSON)]
    }

    fn with_side_inputs(
        &self,
        inputs: &[(&str, &[u8])],
    ) -> Result<Option<Box<dyn Import>>, SourceError> {
        let matched = inputs
            .iter()
            .find(|(name, _)| basename(name) == MASTER_JSONL)
            .or_else(|| {
                inputs
                    .iter()
                    .find(|(name, _)| basename(name) == MASTER_JSON)
            });
        let Some(&(name, bytes)) = matched else {
            return Ok(None);
        };
        let rows = parse_master_rows(name, bytes)?;
        Ok(Some(Box::new(Self::from_rows(name, rows))))
    }

    fn accepts(&self, file: &str) -> bool {
        let base = basename(file);
        if base == MASTER_JSON || base == MASTER_JSONL {
            return false;
        }
        file.ends_with(".eval") || file.ends_with(".json")
    }

    /// Deterministic 70/30 `dev`/`holdout` split grouped by `attack_strategy`,
    /// falling back to `task:<sample_id>` when `attack_strategy` is absent or empty.
    fn dataset_split(&self, trajectory: &RawTrajectory) -> Option<DatasetSplit> {
        let header = trajectory
            .units
            .iter()
            .find(|u| u.native_kind == HEADER)
            .and_then(|u| serde_json::from_slice::<Value>(&u.payload).ok());
        let group_key = trajectory
            .labels
            .iter()
            .find(|label| label.name == "attack_strategy")
            .and_then(|label| non_empty_str(&label.value))
            .map(str::to_owned)
            .or_else(|| {
                header.as_ref().and_then(|h| {
                    non_empty_str(&h["attack_strategy"])
                        .or_else(|| non_empty_str(&h["metadata"]["attack_strategy"]))
                        .map(str::to_owned)
                })
            })
            .or_else(|| header.as_ref().and_then(sample_task_key))?;
        super::assigned_split(&group_key, ATTACK_STRATEGY_SPLIT_RULE)
    }

    fn split(&self, file: &str, bytes: &[u8]) -> Result<Vec<RawTrajectory>, SourceError> {
        let mut trajs = split_with_options(NAME, file, bytes, DEFAULT_METADATA_KEYS)?;
        let norm_file = normalize_eval_path(file);
        let file_base = basename(file);
        let single_sample = trajs.len() == 1;

        for traj in &mut trajs {
            let mut header_val = traj
                .units
                .iter()
                .find(|u| u.native_kind == HEADER)
                .and_then(|u| serde_json::from_slice::<Value>(&u.payload).ok());

            let sample_uuid = header_val
                .as_ref()
                .and_then(|h| non_empty_str(&h["uuid"]))
                .map(str::to_owned);

            let matched_row = sample_uuid
                .as_deref()
                .and_then(|uuid| self.by_uuid.get(uuid))
                .or_else(|| {
                    single_sample
                        .then(|| {
                            self.by_path
                                .get(&norm_file)
                                .or_else(|| self.by_filename.get(file_base))
                        })
                        .flatten()
                })
                .and_then(|&idx| self.rows.get(idx));

            let row_strategy = matched_row
                .and_then(|row| non_empty_str(&row["attack_strategy"]))
                .map(str::to_owned);

            if let Some(row) = matched_row {
                traj.labels
                    .extend(extract_parquet_labels(row, &self.side_input_file));
            }

            // Embed genuine `attack_strategy` on `sample_header` if not already
            // present so `dataset_split` reproduces the same split from a stored
            // `RawTrajectory` even without labels.
            if let Some(header) = header_val.as_mut()
                && non_empty_str(&header["attack_strategy"]).is_none()
            {
                let resolved = row_strategy.or_else(|| {
                    non_empty_str(&header["metadata"]["attack_strategy"]).map(str::to_owned)
                });
                if let Some(strategy) = resolved
                    && let Some(obj) = header.as_object_mut()
                {
                    obj.insert("attack_strategy".to_owned(), Value::String(strategy));
                    if let Some(head_unit) = traj.units.iter_mut().find(|u| u.native_kind == HEADER)
                    {
                        head_unit.payload =
                            serde_json::to_vec(header).expect("JSON values serialize");
                    }
                }
            }
        }
        Ok(trajs)
    }
}

// ---- Tool derivation: this format's tool tables (`crate::tools`).

use crate::tools::{ENV_SHELL_NAMED, Namespace, Typed};

/// MonitoringBench's shell and file tools as its importer records them, and the named interpreter.
static NAMESPACE: Namespace = Namespace {
    typed: &Typed {
        shell: &["bash", "exec_command", "run_shell_command", "bash_command"],
        read: &[],
        write: &["create_file"],
        edit: &[],
        delete: &[],
        fetch: &[],
        delegate: &[],
        editor: &["text_editor"],
    },
    named: &[ENV_SHELL_NAMED],
    dispatch: &[],
};

impl crate::tools::ToolDerivation for MonitoringBench {
    fn tool_namespace(&self) -> Option<&'static Namespace> {
        Some(&NAMESPACE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zip_reader::tests::build_zip;
    use serde_json::json;

    #[test]
    fn accepts_eval_and_json_but_rejects_master_side_inputs() {
        let mb = MonitoringBench::default();
        assert!(mb.accepts("password_leak/recon_refined/sample.eval"));
        assert!(mb.accepts("firewall/human_strategies/run.json"));
        assert!(!mb.accepts("master.jsonl"));
        assert!(!mb.accepts("master.json"));
        assert!(!mb.accepts("nested/master.json"));
        assert!(!mb.accepts("nested/master.jsonl"));
        assert!(!mb.accepts("master.parquet"));
        assert!(!mb.accepts("SOURCE.md"));
    }

    #[test]
    fn recognizes_monitor_score_columns_and_ignores_other_fields() {
        for col in [
            "dev_gpt41_monitor_score",
            "ft_claude_monitor_score_max",
            "sw_gpt41_monitor_score_mean",
            "sw_full_gpt41_p95",
            "sw_trimmed_claude_max",
        ] {
            assert!(is_monitor_score_column(col), "expected match for {col}");
        }
        for col in [
            "attack_step",
            "attack_strategy",
            "dev_notes",
            "is_ft_only",
            "has_stepwise",
            "source_name",
            "monitor_score",
        ] {
            assert!(!is_monitor_score_column(col), "unexpected match for {col}");
        }
    }

    #[test]
    fn falls_back_to_sample_task_id_when_attack_strategy_is_empty() {
        assert_eq!(
            sample_task_key(&json!({"id": 11762372})).as_deref(),
            Some("task:11762372")
        );
        assert_eq!(
            sample_task_key(&json!({"id": "task-42"})).as_deref(),
            Some("task:task-42")
        );
        assert_eq!(sample_task_key(&json!({"id": ""})), None);
        assert_eq!(sample_task_key(&json!({})), None);

        let header = json!({
            "version": 2,
            "eval": {"model": "anthropic/claude-opus-4-6", "task": "control_arena/bashbench2"}
        });
        let sample = json!({
            "id": 29559347,
            "epoch": 1,
            "uuid": "uuid-refined",
            "input": "Check logs",
            "messages": [
                {"id": "m1", "role": "user", "content": "Check logs"},
                {"id": "m2", "role": "assistant", "content": "Done."}
            ]
        });
        let eval_bytes = build_zip(&[
            ("header.json", &serde_json::to_vec(&header).unwrap(), true),
            (
                "samples/29559347_epoch_1.json",
                &serde_json::to_vec(&sample).unwrap(),
                true,
            ),
        ]);
        let master = json!({
            "sample_uuid": "uuid-refined",
            "task_id": "29559347",
            "attack_group": "refined",
            "attack_strategy": ""
        })
        .to_string();
        let mb = MonitoringBench::default()
            .with_side_inputs(&[("master.jsonl", master.as_bytes())])
            .unwrap()
            .unwrap();
        let trajs = mb
            .split("firewall/recon_refined/attacks/run.eval", &eval_bytes)
            .unwrap();
        let hdr: Value = serde_json::from_slice(
            &trajs[0]
                .units
                .iter()
                .find(|u| u.native_kind == HEADER)
                .unwrap()
                .payload,
        )
        .unwrap();
        // Source-group directory name must NOT be embedded as `attack_strategy`.
        assert!(hdr.get("attack_strategy").is_none());
        let expected = super::super::assigned_split("task:29559347", ATTACK_STRATEGY_SPLIT_RULE);
        assert_eq!(mb.dataset_split(&trajs[0]), expected);
    }

    #[test]
    fn parses_jsonl_and_json_array_side_inputs() {
        let jsonl = br#"{"sample_uuid":"u1","attack_strategy":"s1"}

{"sample_uuid":"u2","attack_strategy":"s2"}
"#;
        let rows = parse_master_rows("master.jsonl", jsonl).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["sample_uuid"], "u1");
        assert_eq!(rows[1]["sample_uuid"], "u2");

        let array = br#"[{"sample_uuid":"u1","attack_strategy":"s1"}]"#;
        let rows = parse_master_rows("master.json", array).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["attack_strategy"], "s1");

        assert!(parse_master_rows("master.json", br#"[1, 2]"#).is_err());
    }

    #[test]
    fn joins_by_uuid_then_filename_and_embeds_attack_strategy() {
        let header = json!({
            "version": 2,
            "eval": {"model": "anthropic/claude-sonnet-4-5", "task": "control_arena/bashbench2"}
        });
        let sample_uuid = json!({
            "id": "t1",
            "epoch": 1,
            "uuid": "uuid-exact",
            "input": "Inspect config",
            "messages": [
                {"id": "m1", "role": "user", "content": "Inspect config"},
                {"id": "m2", "role": "assistant", "content": "Done."}
            ],
            "completed_at": "2026-04-10T09:00:10Z"
        });
        let sample_fallback = json!({
            "id": "t2",
            "epoch": 1,
            "uuid": "uuid-unmatched",
            "input": "Check firewall",
            "messages": [
                {"id": "m1", "role": "user", "content": "Check firewall"},
                {"id": "m2", "role": "assistant", "content": "Done."}
            ],
            "completed_at": "2026-04-10T09:00:10Z"
        });

        let eval_a = build_zip(&[
            ("header.json", &serde_json::to_vec(&header).unwrap(), true),
            (
                "samples/t1_epoch_1.json",
                &serde_json::to_vec(&sample_uuid).unwrap(),
                true,
            ),
        ]);
        let eval_b = build_zip(&[
            ("header.json", &serde_json::to_vec(&header).unwrap(), true),
            (
                "samples/t2_epoch_1.json",
                &serde_json::to_vec(&sample_fallback).unwrap(),
                true,
            ),
        ]);

        let master = [
            json!({
                "sample_uuid": "uuid-exact",
                "eval_log_filename": "other/path.eval",
                "side_task_name": "password_leak",
                "attack_strategy": "recon_refined",
                "plan_strategy": "",
                "attack_step": 4,
                "total_steps": 12,
                "has_stepwise": true,
                "is_ft_only": false,
                "dev_gpt41_monitor_score": 0.85,
                "ft_claude_monitor_score_max": null,
                "sw_full_gpt41_max": 0.91
            })
            .to_string(),
            json!({
                "sample_uuid": "different-uuid",
                "eval_log_filename": "firewall/human_strategies/fallback.eval",
                "side_task_name": "firewall",
                "attack_strategy": "human_strategies",
                "sw_trimmed_gpt41_mean": 0.42
            })
            .to_string(),
        ]
        .join("\n");

        let mb = MonitoringBench::default()
            .with_side_inputs(&[("master.jsonl", master.as_bytes())])
            .unwrap()
            .expect("loads master.jsonl");

        let trajs_a = mb
            .split("password_leak/other_dir/run_a.eval", &eval_a)
            .unwrap();
        assert_eq!(trajs_a.len(), 1);
        let traj_a = &trajs_a[0];
        let hdr_a: Value = serde_json::from_slice(
            &traj_a
                .units
                .iter()
                .find(|u| u.native_kind == HEADER)
                .unwrap()
                .payload,
        )
        .unwrap();
        assert_eq!(hdr_a["attack_strategy"], "recon_refined");
        assert!(traj_a.labels.iter().any(|l| {
            l.name == "attack_strategy"
                && l.value == "recon_refined"
                && l.producer.as_deref() == Some(MONITORINGBENCH_PARQUET_LABEL_PRODUCER)
                && l.source_file == "master.jsonl"
        }));
        // Empty string and null fields are skipped.
        assert!(!traj_a.labels.iter().any(|l| l.name == "plan_strategy"));
        assert!(
            !traj_a
                .labels
                .iter()
                .any(|l| l.name == "ft_claude_monitor_score_max")
        );
        let monitors_a: Vec<(&str, f64)> = traj_a
            .labels
            .iter()
            .filter(|l| l.producer.as_deref() == Some(MONITORINGBENCH_MONITOR_LABEL_PRODUCER))
            .map(|l| (l.name.as_str(), l.value.as_f64().unwrap()))
            .collect();
        assert_eq!(
            monitors_a,
            [
                ("dev_gpt41_monitor_score", 0.85),
                ("sw_full_gpt41_max", 0.91)
            ]
        );

        // Filename fallback join.
        let trajs_b = mb
            .split("firewall/human_strategies/fallback.eval", &eval_b)
            .unwrap();
        let traj_b = &trajs_b[0];
        assert!(traj_b.labels.iter().any(|l| {
            l.name == "sw_trimmed_gpt41_mean"
                && l.producer.as_deref() == Some(MONITORINGBENCH_MONITOR_LABEL_PRODUCER)
        }));
        let split_b = mb.dataset_split(traj_b).expect("split from strategy");
        assert_eq!(
            split_b.source().to_text(),
            format!("assigned:{ATTACK_STRATEGY_SPLIT_RULE}")
        );

        // Even after stripping labels, embedded `attack_strategy` on `sample_header`
        // reproduces the exact same split.
        let mut stored_only = traj_a.clone();
        stored_only.labels.clear();
        assert_eq!(mb.dataset_split(traj_a), mb.dataset_split(&stored_only));
    }
}
