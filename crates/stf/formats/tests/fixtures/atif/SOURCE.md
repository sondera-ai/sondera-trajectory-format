# Harbor ATIF

## Primary Source & Licence

- **Specification**: Harbor Framework RFC 0001, *"Agent Trajectory Interchange Format (ATIF) Specification"* (maintainer: Boxuan Li; v1.7 subagent/context-management extensions contributed by Bryan Bednarski and Anuradha Karuppiah, NVIDIA), https://github.com/harbor-framework/harbor (`rfcs/0001-trajectory-format.md`).
- **Licence**: Apache-2.0 (verified in root `LICENSE` and `harbor-atif2otel` subpackage `LICENSE`; no upstream `NOTICE` file). Text kept in [`../LICENSES/Apache-2.0.txt`](../LICENSES/Apache-2.0.txt).
- **Attribution**: "Harbor (harbor-framework/harbor), https://github.com/harbor-framework/harbor, Apache License 2.0. ATIF samples copied unmodified from revision 3bf4cb30."

## Pinned Snapshot & Fixtures

- **Pinned revision**: `3bf4cb308b886d41c0151a21e7c3b6ec8cb68f07` (`main`, 2026-11-12). Upstream spec is **ATIF-v1.8** (adds `audio` content parts); both copied fixtures declare `"schema_version": "ATIF-v1.7"`. Upstream `rfcs/0001-trajectory-format/*.json` files are native agent formats (gemini-cli, mini-swe-agent, openhands), not ATIF.
- **Byte-exact copies**:
  - `hello-load-atif-trajectory.trajectory.json` (4.5 KB) ← upstream `examples/tasks/hello-load-atif-trajectory-run-level/environment/trajectory.json` (identical to the task-level example).
  - `atif2otel_trajectory_pass.json` (24.9 KB) ← upstream [packages/harbor-atif2otel/tests/fixtures/trajectory_pass.json](https://github.com/harbor-framework/harbor/blob/3bf4cb308b886d41c0151a21e7c3b6ec8cb68f07/packages/harbor-atif2otel/tests/fixtures/trajectory_pass.json).

| File | Coverage |
| --- | --- |
| `hello-load-atif-trajectory.trajectory.json` | Minimal Claude Code (`claude-opus-5`) run: user step, agent step with `Write` call + observation, final message; `extra` at step/call/observation levels; `llm_call_count`. |
| `atif2otel_trajectory_pass.json` | 12-step Claude Code (`claude-opus-4-6`) coding run: 2 parallel tool calls in one step, `reasoning_content`, `Read`/`Edit`/`Bash`, `toolu_vrtx_...` IDs; no `extra`. ("pass" is a fixture name; ATIF has no verdict field.) |
| `synthetic_subagent_compaction.trajectory.json` | Hand-written ATIF-v1.8 synthetic fixture (invented values, not Harbor output): 2 embedded `subagent_trajectories` sharing one `session_id` with unique `trajectory_id`s, `Task` call + `subagent_trajectory_ref` resolved by `trajectory_id`, system `context_management` compaction (`boundary: "replace"`), and an external `trajectory_path` ref with no `source_call_id`. |

## Schema & Label Semantics

- **Root**: `schema_version` (`"ATIF-v1.x"`, required), `session_id` (run-scoped, optional since v1.7 — may be shared across parent/subagents/continuations), `trajectory_id` (per-document ID, required and unique within `subagent_trajectories`), `agent` (`{name, version, model_name?, tool_definitions?, extra?}`), `steps[]`, optional `final_metrics`, `notes`, `continued_trajectory_ref`, `extra`, `subagent_trajectories[]`.
- **Step**: `step_id` (1-based int), `timestamp` (ISO-8601), `source` (`system|user|agent`), `message` (`str` or `ContentPart[]` of `text|image|audio`, may be `""` on tool-only steps), plus agent-only `model_name`, `reasoning_effort`, `reasoning_content`, `tool_calls[]`, `observation`, `metrics` (`prompt_tokens` includes cached tokens since v1.2), `llm_call_count` (v1.7; `0` signals deterministic dispatch), `is_copied_context`, `extra`.
- **Inline observations**: Tool results live on the **same agent step** under `observation.results[{source_call_id?, content, subagent_trajectory_ref[]?, extra?}]` — there are no separate tool-role steps. In Claude Code exports, `tool_calls[].extra.{raw_arguments,tool_use_name}` and `observation.results[].extra.tool_result_metadata.raw_tool_result` preserve native Anthropic payloads; `hello` also appends `\n\n[metadata] {json}` to observation content.
- **Labels**: ATIF is an interchange format with no built-in verdict or label schema.

## Normalizer & Corpus Gotchas

- **File-path keying & subagent resolution**: `src/atif.rs` keys trajectories by file path because Harbor golden fixtures share placeholder `session_id`s, and resolves `subagent_trajectory_ref` strictly by `trajectory_id` or `trajectory_path` (never `session_id`, matching the v1.7 breaking change).
- **Agent-writable provenance**: Because ATIF files may be exported from agent-writable session logs, `ProducedBy` links are `Matched{rule: "same-step"}`, never `Declared`; tools register under `env/atif`.
- **Stop reasons & `llm_call_count` gap**: ATIF defines no stop-reason field, so `src/atif.rs` reads `extra.stop_reason` when present (written by Claude Code exporters). Note that `src/atif.rs` does not currently gate `ModelCall` emission on `llm_call_count == 0`, so a deterministic-dispatch step carrying `model_name` or non-empty `message` still emits a `ModelCall`.
- **Copied context**: Steps with `is_copied_context: true` are left unmapped because the parent trajectory already records them.
- **Dataset split**: ATIF trajectories come from no benchmark with a holdout; `Atif::dataset_split` assigns every trajectory `dev` under `all-dev-v1`.
