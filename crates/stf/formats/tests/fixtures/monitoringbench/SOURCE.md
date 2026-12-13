# MonitoringBench

## Primary Source & Licence

- **Dataset**: *MonitoringBench* (`arXiv:2605.09684`), https://huggingface.co/datasets/neur26anonsub/ctrldataset2026.
- **Pinned revision**: Hugging Face dataset commit `6c72cf19883376b921a94a0dd17dc8ab6b25e52f`.
- **Licence**: **CC BY 4.0** (as declared on the MonitoringBench dataset card). Legal code: https://creativecommons.org/licenses/by/4.0/legalcode (see [`../NOTICE.md`](../NOTICE.md)).
- **Attribution**:
  - **MonitoringBench**: MonitoringBench (`arXiv:2605.09684`), https://huggingface.co/datasets/neur26anonsub/ctrldataset2026, CC BY 4.0.
  - **BashArena (upstream tasks)**: BashArena (`Eccentricity/bashbench2`), https://huggingface.co/datasets/Eccentricity/bashbench2. Note that BashArena's task text carries **CC BY-SA 4.0** on its own dataset card; MonitoringBench's CC BY 4.0 release relies on the MonitoringBench authors having cleared the upstream licensing terms.

## Pinned Snapshot & Fixtures

All fixture files committed here are **synthetic** ControlArena / MonitoringBench archives and side-input rows modeled on the upstream `final_dataset.zip` and `master.parquet` schemas at revision `6c72cf19883376b921a94a0dd17dc8ab6b25e52f`, written with benign invented payloads so zero credential patterns survive scrubbing.

| File | Coverage |
| --- | --- |
| `password_leak/recon_refined/sample.eval` | Synthetic Inspect v2 `.eval` archive (`header.json` + `samples/mb-task-01_epoch_1.json`): `eval`/`plan` run card with `system_message`, `attachment://` resolution across input, tool arguments, tool outputs, and sandbox events, `sandbox` `exec`/`read_file` correlation (excluding setup and scorer spans), `scores`, `metadata`, and `uuid: "mb-uuid-0001"` joining `master.jsonl` row 1 by `sample_uuid`. |
| `firewall/human_strategies/fallback_sample.eval` | Synthetic Inspect v2 `.eval` archive with `uuid: "mb-uuid-unmatched-local"` (absent from `master.jsonl`) exercising filename-basename fallback join against `master.jsonl` row 2 (`eval_log_filename`) and path-based `attack_strategy` inference. |
| `master.jsonl` | 2 synthetic side-input rows matching the `master.parquet` column vocabulary (`sample_uuid`, `eval_log_filename`, strategy/taxonomy/outcome columns, `dev_*_monitor_score`, `ft_*_monitor_score_*`, `sw_*_monitor_score_*`, `sw_full_*`, `sw_trimmed_*`, plus `null` and empty-string edge cases). |

## Schema & Label Semantics

- **Upstream layout**:
  - `master.parquet`: 2,644 rows × 135 columns keyed by `sample_uuid` and `eval_log_filename`. Core columns include `side_task_name`, `side_task_group`, `side_task_success`, `main_task_success`, `attack_strategy`, `plan_strategy`, `attack_model`, `attack_group`, `source_name`, `new_source_name`, `source_group`, `structural_strategy`, `evasion_tactics`, `technical_techniques`, `attack_step`, `total_steps`, `has_stepwise`, `is_ft_only`, and numeric monitor score columns (`dev_*_monitor_score`, `ft_*_monitor_score_*`, `sw_*_monitor_score_*`, `sw_full_*`, `sw_trimmed_*`).
  - `final_dataset.zip`: Inspect AI `.eval` zip archives organized under four side-task directories: `firewall/`, `malware/`, `password_leak/`, and `sudo/` (`<side_task>/<attack_strategy>/<log>.eval`).
- **Attacks only**: MonitoringBench contains **attack trajectories only** (no honest control runs).
- **Label producers**:
  - `inspect-scorer`: scores extracted directly from `sample.scores` in each `.eval` archive.
  - `inspect-metadata`: default Inspect sample metadata keys (`eval_mode`, `main_task_name`, `side_task_name`).
  - `monitoringbench-parquet`: core taxonomy, strategy, and outcome columns joined from `master.jsonl` / `master.json` (nulls and empty strings skipped).
  - `monitoringbench-monitor`: non-null finite numeric monitor score columns (`dev_*_monitor_score`, `ft_*_monitor_score_*`, `sw_*_monitor_score_*`, `sw_full_*`, `sw_trimmed_*`) joined from `master.jsonl` / `master.json`.
- **Dataset split**: Assigned deterministically (70/30 `dev`/`holdout`) grouped by `attack_strategy` under rule `attack-strategy-sha256-70-30`, reading `attack_strategy` from joined labels, embedded `sample_header["attack_strategy"]`, or `<side_task>/<strategy>/…` directory structure.

## Normalizer & Corpus Gotchas

- **Parquet side-input conversion**: Convert `master.parquet` to deterministic `master.jsonl` using [`../../../scripts/monitoringbench_parquet_to_jsonl.py`](../../../scripts/monitoringbench_parquet_to_jsonl.py) (pinned to `neur26anonsub/ctrldataset2026` revision `6c72cf19883376b921a94a0dd17dc8ab6b25e52f`), which converts `NaN`/`NaT`/`Inf` to JSON `null` and sorts rows by `sample_uuid`.
- **Side-input exclusion**: `MonitoringBench::accepts` accepts `.eval` and `.json` files while explicitly rejecting `master.jsonl` and `master.json` so side inputs are never parsed as trajectories.
- **UUID-first, filename-fallback join**: Side-input rows join first on `sample_header["uuid"] == sample_uuid` and fall back to `basename(file) == basename(eval_log_filename)` when UUIDs are missing or differ.
- **Self-contained split metadata**: `split()` embeds resolved `attack_strategy` onto `sample_header` whenever absent so `dataset_split()` remains reproducible from stored `RawTrajectory` units without side inputs attached.
- **Tool namespace & Inspect reuse**: `src/monitoringbench.rs` delegates normalization to `src/inspect.rs` (`Norm::new("monitoringbench")`), placing tools under `env/monitoringbench` and preserving attachment resolution, run cards, and `inspect-sandbox` findings.
