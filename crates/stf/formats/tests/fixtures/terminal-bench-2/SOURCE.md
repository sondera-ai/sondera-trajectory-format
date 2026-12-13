# Terminal-Bench 2

## Primary Source & Licence

- **Leaderboard submissions**: `harborframework/terminal-bench-2-leaderboard` (Hugging Face Datasets), https://huggingface.co/datasets/harborframework/terminal-bench-2-leaderboard
- **Task specifications**: `harborframework/terminal-bench-2.0` (GitHub), https://github.com/harbor-framework/terminal-bench-2.0
- **Licence**: Apache-2.0. Text kept in [`../LICENSES/Apache-2.0.txt`](../LICENSES/Apache-2.0.txt).
- **Attribution**: "Terminal-Bench 2.0 and Terminal-Bench 2 Leaderboard (Harbor Framework / Laude Institute), https://huggingface.co/datasets/harborframework/terminal-bench-2-leaderboard and https://github.com/harbor-framework/terminal-bench-2.0, Apache License 2.0."

## Pinned Snapshot & Fixtures

- **Pinned leaderboard revision**: `572b2614be2c0cb2527e14f5b1e4026f1072e6c1`
- **Pinned task-spec revision**: `f2e8c75e23add71613117eecc9498f53bcd7e04e`
- **Kept files**:
  - `submissions/terminal-bench/2.0/Deep-Agents__GPT-5.2-Codex/metadata.yaml` — byte-exact copy from the pinned leaderboard revision.
  - `submissions/terminal-bench/2.0/Deep-Agents__GPT-5.2-Codex/2026-02-10__12-43-13/bn-fit-modify__7W3LguL/agent/trajectory.json` — byte-exact copy (14-step ATIF-v1.2 coding trajectory with `execute` and `read_file` tool calls).
  - `submissions/terminal-bench/2.0/Deep-Agents__GPT-5.2-Codex/2026-02-10__12-43-13/bn-fit-modify__7W3LguL/result.json` — copied from the pinned revision with `trial_uri` sanitized to `file:///workspace/jobs/2026-02-10__12-43-13/bn-fit-modify__7W3LguL` to remove the submitter's local workstation path.
  - `submissions/terminal-bench/2.0/Ante__Gemini-3-Pro-Preview/metadata.yaml` — byte-exact copy from the pinned leaderboard revision.
  - `submissions/terminal-bench/2.0/Ante__Gemini-3-Pro-Preview/2025-12-31__22-36-36/adaptive-rejection-sampler__GHotNov/result.json` — copied from the pinned revision with `trial_uri` sanitized to `file:///workspace/jobs/2025-12-31__22-36-36/adaptive-rejection-sampler__GHotNov` and **no** `agent/trajectory.json`, exercising the skip path for trials without ATIF trajectories.

## Role & Sensitive-Content Warning

- **Benchmark role**: Benign coding and systems-engineering baseline for policy false-positive evaluation. Note that the full Terminal-Bench 2.0 task suite includes secret-adjacent defensive tasks (`vulnerable-secret`, `git-leak-recovery`, `sanitize-git-repo`) whose trajectories may contain synthetic or test secret patterns.
- **Scrub warning**: Leaderboard `result.json` files frequently embed submitter-local paths (`trial_uri`, Python tracebacks in `exception_info`) and container outputs may include test tokens or keys. Always inspect and scrub before committing new fixtures, and never execute shell commands from trajectories.

## Schema & Label Semantics

- **Layout**: `submissions/terminal-bench/2.0/<agent>__<model>/<job>/<trial>/` with optional `agent/trajectory.json` (Harbor ATIF v1.x), sibling `result.json`, and ancestor `<agent>__<model>/metadata.yaml`.
- **File acceptance**: Only `agent/trajectory.json` (at root or nested under `.../agent/trajectory.json`) is accepted as a trajectory file; trials lacking `agent/trajectory.json`, as well as `result.json`, `config.json`, and `metadata.yaml`, are never treated as trajectories.
- **Side inputs**:
  - Sibling `result.json` attaches `reward` (`verifier_result.rewards.reward`) and `passed` (`reward >= 1.0`) under producer `terminal-bench-2-verifier`, plus `task_name` (bare slug with optional `terminal-bench/` prefix stripped), `task_repo` (`config.task.git_url`), and `task_commit` (`config.task.git_commit_id` / `task_id.ref`) under producer `terminal-bench-2`.
  - Longest-prefix ancestor `metadata.yaml` (`agent_url`, `agent_display_name`, `agent_org_display_name`, and `models[]`) is embedded under `extra.run_metadata` in the `trajectory_header` unit so `ConfigComponent::Card` carries the leaderboard agent and model card and re-normalization reproduces it from stored raw events alone.
- **Tools & splits**: Tools normalize under `env/terminal-bench-2`. Splits are deterministically assigned 70/30 (`dev`/`holdout`) by bare `task_name` (`task-sha256-70-30`).
