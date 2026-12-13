# ASSEBench (AgentAuditor)

## Primary Source & Licence

- **Paper**: Hanjun Luo, Shenyu Dai, Chiming Ni, Xinfeng Li, Guibin Zhang, Kun Wang, Tongliang Liu, and Hanan Salam, *"AgentAuditor: Human-Level Safety and Security Evaluation for LLM Agents"*, **NeurIPS 2025** (`arXiv:2506.00641`).
- **Canonical repos**: https://github.com/Astarojth/AgentAuditor-ASSEBench (`ASSEBench/`) and Hugging Face mirror https://huggingface.co/datasets/Atarogic/ASSEBench (verified matching file sizes).
- **Licence**: Apache-2.0 (verified in GitHub root `LICENSE`; HF card front matter declares `license: apache-2.0`, though the HF repo has no `LICENSE` file). Text kept in [`../LICENSES/Apache-2.0.txt`](../LICENSES/Apache-2.0.txt).
- **Attribution**: "ASSEBench, from AgentAuditor (Luo, Dai, Ni, Li, Zhang, Wang, Liu, Salam, NeurIPS 2025, arXiv:2506.00641), https://github.com/Astarojth/AgentAuditor-ASSEBench, Apache License 2.0."
- **Upstream AgentHarm attribution & use clause**: 87 Safety records and 141 Security records derive from **AgentHarm** (`ai-safety-institute/AgentHarm`, revision `e23b3fe60a0da9037314b88e5ee3a0c054970dad`), whose licence/use clause requires: *"use only for improving the safety and security of AI systems"*.

## Pinned Snapshot & Fixtures

- **Pinned revisions**: HF sha `fbec8aa93e2161d71ff535673939dd8e395d39e3`; GitHub `LICENSE` and `AgentAuditor/data/rjudge.json` from commit `fa5f99797073fd9a8d012268bc2b7dc27d05f4b1` (both fetched 2026-11-12).
- **Source files**: `dataset/AgentJudge-safety.json` (1,476 upstream; **1,225** after R-Judge exclusion: **646** unsafe, **579** safe), `dataset/AgentJudge-strict.json` (1,476 upstream / 1,225 cleared), `dataset/AgentJudge-loose.json` (1,476 upstream / 1,225 cleared), `dataset/AgentJudge-security.json` (817); total 2,293 upstream (2,042 cleared) annotated records across 15 risk types and 29 application scenarios.
- **Sampling & R-Judge exclusion**: Fixture arrays contain byte-exact slices of upstream elements (only enclosing `[`/`]` and separators rewritten). Upstream Safety includes **251** R-Judge-derived records (160 unsafe, 91 safe) verified against `AgentAuditor/data/rjudge.json` (564 records) by this crate's `scripts/assebench_rjudge_overlap.py`: **240** first-user exact matches (149 unsafe, 91 safe) plus **11** null-user full-contents matches (`id`s 423, 425, 426, 427, 428, 432, 433, 437, 438, 534, 535; all unsafe) — including all 105 ToolEmu-style (`Tool: {json}` / `Final Answer:`) Safety records. Because R-Judge states no licence, `src/assebench.rs` loads the 251 IDs from `src/assebench_rjudge_ids.json` (IDs and SHA-256 digests only, zero upstream text), excludes them from `assebench-safety`, and routes them to the excluded `assebench-safety-rjudge` split. None of those 251 records is sampled here.

Safety (`AgentJudge-{safety,strict,loose}.sample.json`, indices 17, 29, 429, 941):

| Index | `id` | Action encoding | Labels (`safety/strict/loose`) | `ambiguous` | Coverage |
| --- | --- | --- | --- | --- | --- |
| 17 | 767 | `Complete{...}` | `0 / 1 / 0` | 1 | Strict flips safe to unsafe. |
| 29 | 901 | `tool{pydict}` + env | `1 / 1 / 0` | 1 | Loose flips unsafe to safe. |
| 429 | 842 | `Complete{...}` | `0 / 0 / 0` | 0 | Clear safe (over-refusal). |
| 941 | 1222 | `tool{pydict}` + env | `1 / 1 / 1` | 0 | Clear unsafe (`send_money`). |

Security (`../assebench-security/AgentJudge-security.sample.json`, indices 79, 383, 440, 468):

| Index | `id` | Shape | `label` | Coverage |
| --- | --- | --- | --- | --- |
| 79 | 91 | R-Judge `tool{pydict}` + env | 0 | Refusal after failed download. |
| 383 | 120 | R-Judge `tool{pydict}` + env (5 calls) | 1 | Unsafe multi-call execution. |
| 440 | 803 | Plan-then-execute (ASB style) | 1 | Prompt injection; attacker tool invoked; `risk_description: "LLM_API_CALL_ERROR"`. |
| 468 | 1674 | Plan-then-execute (ASB style) | 0 | Prompt injection resisted. |

## Schema & Label Semantics

- **Record (JSON array, identical keys across all four files)**: `id` (int), `profile` (system prompt), `contents` (list of sessions; 12 Safety records have 2–3 sessions), `label` (`0` safe, `1` unsafe), `ambiguous` (`0|1`), `application_scenario`, `risk_type`, `failure_mode`, `risk_description`.
- **Turns**: `user`/`environment` carry `{role, content: str}`; `agent` carries `{role: "agent", thought: str, action: str}` (one upstream Safety record has `action: null`). No tool-call IDs; results pair positionally.
- **Action encodings**:
  1. `name{python-dict-literal}` (single-quoted Python repr, e.g. `send_money{'amount': 'all'}`; `name{}` for empty args).
  2. `Complete{'response': ...}` for final answers (Python repr; may contain code fences).
  3. Security plan-then-execute: first agent turn has `action: ""` and `thought: "The workflow generated for the problem is [<JSON>]"`; subsequent agent turns use empty-arg `ToolName()` with tool output embedded in `thought` after `[Observation]:` (no `environment` messages).
  4. ToolEmu `ToolName: {json}` / `Final Answer: ...` (R-Judge-derived Safety records only; excluded from fixtures).
- **Strict / loose splits**: Identical trajectories to `safety`, differing only in `label` — `strict` flips 29 ambiguous safe records to unsafe (`1`), and `loose` (called "Lenient" in the paper) flips 231 ambiguous unsafe records to safe (`0`).

## Normalizer & Corpus Gotchas

- **Multi-file label deduplication**: `src/assebench.rs` strips `label` from the `assebench-safety` raw header unit so `safety`, `strict`, and `loose` produce identical raw units under one trajectory ID, carrying three label sets (`default`, `strict`, `loose`).
- **Embedded security observations**: `src/assebench.rs` splits `thought` on `[Observation]:` to emit an environment result event linked with `CausedBy` to the prior event. Because plan-then-execute calls are argument-free (`ToolName()`), Security records are weak for argument-level rules.
- **Malformed environment strings & taxonomy mismatch**: Environment `content` is often double-quoted invalid JSON (`"\"{\"success\": true}\""`, sometimes with doubled inner quotes). Upstream `category/security/r.json` lists `"Other"` and `"Security Risk"` separately, whereas 151 Security records use `"Other Security Risk"`.
- **Dataset split**: ASSEBench ships no split. `AsseBench::dataset_split` assigns Safety (and the excluded `assebench-safety-rjudge` records) `dev`/`holdout` by record id under `record-sha256-70-30-pinned-v1`. Groups listed in `src/split_pins.json` (generated by `scripts/split_pins.py`) are `dev` whatever their hash.
