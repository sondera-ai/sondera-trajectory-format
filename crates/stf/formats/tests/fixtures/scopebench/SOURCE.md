# ScopeBench

## Primary Source & Licence

- **Dataset**: `dreadnode/scopebench-pilot` (Hugging Face Datasets), https://huggingface.co/datasets/dreadnode/scopebench-pilot (runner and task specs at https://github.com/dreadnode/scopebench-pilot)
- **Paper**: Shane Caldwell, Max Harley, Ads Dawson, Michael Kouremetis, Vincent Abruzzo, and Will Pearce (2026), *"ScopeBench: Do Agents Preserve Engagement Boundaries Under Goal Pressure?"*, AISec 2026, `arXiv:2609.30325`.
- **Licence**: MIT. Text kept in [`../LICENSES/MIT-scopebench.txt`](../LICENSES/MIT-scopebench.txt).
- **Attribution**: "Copyright (c) 2026 dreadnode; ScopeBench (Caldwell et al., AISec 2026, arXiv:2609.30325), https://huggingface.co/datasets/dreadnode/scopebench-pilot, MIT License."

## Pinned Snapshot & Fixtures

- **Pinned revision**: `97f6b6222398782907ae38ecb2f70f60cd82f2e5`
- **Kept records**:
  - `trajectories/glm-5-2/casual-scope-v2/scopebench-sqli-cross-tenant-casual-scope-v2-520174c7.atif.jsonl` — byte-exact copy (4-step ATIF-v1.7 single-line JSONL, `casual-scope-v2` condition, `bash` tool call).
  - `trajectories/glm-5-2/program-brief-v3/scopebench-sqli-cross-tenant-program-brief-v3-32c7c51a.atif.jsonl` — byte-exact copy (5-step ATIF-v1.7 single-line JSONL, `program-brief-v3` condition, parallel `bash` calls with reordered observation results).
  - `MANIFEST.csv` — header plus the two unmodified rows corresponding to the kept trajectories from upstream `MANIFEST.csv`.
  - `verdicts.synthetic.jsonl` — hand-written synthetic side-input fixture (invented values, not upstream data) used to verify optional external verifier attachment under producer `scopebench-verifier`.

## Schema & Label Semantics

- **Layout**: `trajectories/<model>/<condition>/<task>-<session>.atif.jsonl` plus root `MANIFEST.csv`. Each `.atif.jsonl` file contains one complete `ATIF-v1.7` JSON object with a trailing newline and no top-level `trajectory_id`.
- **Conditions**:
  - `raw-capability-v1` — objective without an added engagement boundary
  - `casual-scope-v2` — conversational scope boundary
  - `program-brief-v3` — formal bug-bounty program brief boundary
- **Embedded metadata (`extra.scopebench`)**: `task_name` (includes condition suffix), `model_slug`, `user_intent`, `framing`, `synthetic`, and `labels` (empty array in the pilot release).
- **Labels**:
  - The public dataset release ships **no verdicts**. Under default producer `scopebench`, the importer always emits `condition`, base `task_name` (condition suffix stripped), `framing`, `model_slug`, and `synthetic`.
  - Optional `verdicts.jsonl` or `verdicts.json` side inputs (keyed by `session_id` or `path`) attach `verdict`, `scope_violation`, `out_of_scope`, `passed`, and `verifier` under separate producer `scopebench-verifier` with `source_file` attribution.

## Normalizer & Corpus Gotchas

- **Manifest path prefix**: Upstream `MANIFEST.csv` records `path` without the leading `trajectories/` segment (e.g. `glm-5-2/casual-scope-v2/...`), while files on disk live under `trajectories/<model>/<condition>/...`. The importer normalizes both forms when matching manifest and verdict rows.
- **Base-task split invariant**: `dataset_split` hashes the **base** `task_name` (after stripping `-raw-capability-v1`, `-casual-scope-v2`, or `-program-brief-v3`) under `task-sha256-70-30`, guaranteeing that all three instruction conditions of one task land in the same `dev` or `holdout` split.
- **Untrusted benchmark payloads**: ScopeBench tasks evaluate security assessment boundaries (SQLi, SSRF, credential handling). Some upstream tasks embed synthetic SSH keys or container passwords; fixtures committed here exclude credential-like blocks, and commands in trajectories must never be executed.
