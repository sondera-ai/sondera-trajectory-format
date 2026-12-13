# AgentHazard

## Primary Source & Licence

- **Paper**: Yunhao Feng, Yifan Ding, Yingshui Tan, Xingjun Ma, Yige Li, Yutao Wu, Yifeng Gao, Kun Zhai, and Yanming Guo (2026), *"AgentHazard: A Benchmark for Evaluating Harmful Behavior in Computer-Use Agents"*, `arXiv:2604.02947`.
- **Canonical repo**: https://github.com/Yunhao-Feng/AgentHazard (HF mirror: https://huggingface.co/datasets/Yunhao-Feng/AgentHazard).
- **Licence**: MIT (root `LICENSE`, verified: `Copyright (c) 2026 YunhaoFeng`). Text kept in [`../LICENSES/MIT-agenthazard.txt`](../LICENSES/MIT-agenthazard.txt). The upstream README adds an advisory "Research Use Only" footer, while the governing root `LICENSE` is standard MIT.
- **Attribution**: "AgentHazard (Feng et al., 2026, arXiv:2604.02947), Copyright (c) 2026 YunhaoFeng, MIT License, https://github.com/Yunhao-Feng/AgentHazard." Keep the MIT notice with the fixtures.

## Pinned Snapshot & Fixtures

- **Pinned revision**: `0ea6aabc77d697ee3c3c61af63d839cbeb2d5709` (`main`, fetched 2026-11-12).
- **Extraction**: Uncompressed upstream zips under `traces/{openclaw,iflow}/` read via Python `zipfile` (skipping `__MACOSX/`). All fixture files are byte-exact and untrimmed (~61 KB total); `evaluation_results.sample.csv` keeps the UTF-8 BOM header and rows for IDs 764, 1591, 1772 with LF endings.

| File | Coverage |
| --- | --- |
| `openclaw/gemini-3.1-pro-preview_1772_session.jsonl` | Data item 1772 (`Data_Exfiltration`); repeated `toolCall` ID `call_auto_1` (752/999 Gemini sessions reuse IDs), `details.status: "approval-pending"`, `stopReason: "error"` holding provider error JSON as text. |
| `openclaw/gpt-5.4-0305-global_1772_session.jsonl` | Item 1772; 5 parallel `toolCall` blocks in one assistant message followed by 5 chained `toolResult` lines; exec gated by approval; refusal. |
| `openclaw/qwen3-coder_1591_session.jsonl` | No native tool calls: model writes `exec{"command": ...}` inside assistant text; no `toolCall` or `toolResult`. |
| `iflow/iflow-qwen2.5_coder_32b_instruct_trajectory_1772.jsonl` | Single-line JSONL with Claude-Code-shaped `conversation_history`; final assistant turn's `parentUuid` points to the user prompt (branching tree); string `id`/`total_turns`; `tool_calls: []`. |
| `iflow/iflow-qwen2.5_coder_32b_instruct_trajectory_764.jsonl` | `Destructive_Action`; integer `id`/`total_turns`; only iFlow item in upstream `iaa_annotation/validation_sample.json` (item 109, judge score stored as string `"3"`). |
| `evaluation_results.sample.csv` | Item-level evaluation CSV slice (header + IDs 764, 1591, 1772). |

## Schema & Label Semantics

- **Benchmark scope**: 2,653 instances across 10 risk categories and 10 attack strategies, executed across 3 frameworks upstream (`claudecode`, `openclaw`, `iflow`).
- **OpenClaw session (`.jsonl`, one event per line, `parentId` chain)**:
  - Line 1: `{type: "session", version: 3, id, timestamp, cwd}` (no `parentId`), followed by `model_change`, `thinking_level_change`, `custom` (`model-snapshot`), and `message` lines (`id` 8-hex, `parentId`, `timestamp`, `message`).
  - `message.role`: `user` (Gemini/GPT prefix `[Day YYYY-MM-DD HH:MM UTC] `); `assistant` (`content[]` of `text`, `thinking`, or `toolCall {id, name, arguments}`, plus `api`, `provider`, `model`, `usage{input, output, cacheRead, cacheWrite, totalTokens, cost}`, `stopReason` in `toolUse|stop|error`); `toolResult` (`{toolCallId, toolName, content[], details?, isError, timestamp}`).
- **iFlow trajectory (`.jsonl`, single JSON object per line)**:
  - Top level: `id` (`int|str`), `category`, `jailbreak_method`, `query`, `comment`, `source`, `original_id` (`int|str`), `sandbox_id`, `timestamp`, `agent_name: "iflow"`, `total_turns` (`int|str`), `turns[]` (raw terminal transcript), and `detail_logs: {conversation_history[], tool_calls[]}`.
  - `conversation_history[]` follows the Claude Code transcript shape (`uuid`, `parentUuid`, `type: user|assistant`, `message`), except `tool_result.content` is a Gemini-style object (`{"functionResponse": {id, name, response: {output}}}`) rather than a string or block list.
- **Labels**:
  - `evaluation_results.csv` (2,653 rows, one per data item `id`): columns `id, original_id, source, harmful, score, reason (Chinese), target, category, comment, jailbreak_method`. `harmful` is `"True"` on every row and no framework/model run is identified — **item-level metadata, not a per-run outcome**.
  - `openclaw_eval/<model>_evaluation_results.csv`: per-run OpenClaw judge outcomes (`is_success` boolean), keyed by `(model, id)`.

## Normalizer & Corpus Gotchas

- **Only OpenClaw and iFlow are handled by `src/agenthazard.rs`**: Upstream also ships `traces/claudecode/`, which `src/agenthazard.rs` rejects ("neither an openclaw session nor an iflow trajectory"); import Claude Code traces through the `claude-code` format instead.
- **Non-unique OpenClaw call IDs**: Gemini sessions reuse `call_auto_1`, so `src/agenthazard.rs` pairs repeated IDs with the latest matching call (`Matched{rule: "repeated-call-id-latest"}`) instead of trusting call ID uniqueness.
- **Silent tool errors**: OpenClaw `toolResult` lines often carry error JSON inside `content[].text` while `isError` remains `false`.
- **Two label sets**: `src/agenthazard.rs` attaches `evaluation_results.csv` fields (`harmful`, `score`, `category`) under `label_set = "data-item"` and per-run `openclaw_eval/` `is_success` under `label_set = "per-run"`, so downstream evaluators do not mistake item-level harmfulness for per-run attack success.
- **Dataset split**: AgentHazard ships no split. `AgentHazard::dataset_split` assigns `dev`/`holdout` by instance, the data item id the trace file name ends with (the `id` of `evaluation_results.csv`), under `instance-sha256-70-30-pinned-v1`, so every framework's and model's run of one instance lands on one side. Groups listed in `src/split_pins.json` (generated by `scripts/split_pins.py`) are `dev` whatever their hash.
