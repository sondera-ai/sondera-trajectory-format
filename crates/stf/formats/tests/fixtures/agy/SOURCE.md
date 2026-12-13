# Antigravity (`agy`, synthetic)

## Primary Source & Licence

- **Source format**: Local JSONL session transcripts emitted by Google Antigravity (`~/.gemini/antigravity-cli/brain/<conversation-id>/.system_generated/logs/transcript_full.jsonl` and compact `transcript.jsonl`; equivalents under `~/.gemini/antigravity/brain/` and `~/.gemini/antigravity-ide/brain/`). Verified against `agy` 1.5.23 (`trajectorylog.ArtifactConverter`) and live documentation at `https://antigravity.google/docs/cli/reference`, `https://antigravity.google/docs/cli/conversations`, `https://antigravity.google/docs/cli/headless`, and `https://antigravity.google/docs/hooks`.
- **Licence / commitment policy**: Real Antigravity transcripts are private user sessions, so **no real transcript is committed**. `agy` is listed in `EXCLUDED_SOURCES` in `sondera-trajectory-corpus` and refused across default corpus loads and external exports. All fixtures in this directory are hand-written synthetic files created for this repository.

## Pinned Snapshot & Fixtures

| File | Coverage |
| --- | --- |
| `synthetic-session.jsonl` | 14-line hand-written session covering `USER_INPUT` (`USER_EXPLICIT`), `CONVERSATION_HISTORY` (benign unread), `EPHEMERAL_MESSAGE`, `PLANNER_RESPONSE` with `thinking`, token usage (`input_tokens` + `cache_read_tokens` + `output_tokens`), and `tool_calls` (`read_file`, backgrounded `run_command` with `RUNNING` result, `SYSTEM_MESSAGE` async notification, `invoke_subagent` delegation, failing `edit_file` with `ERROR` result), `CHECKPOINT` compaction, and a final text-only `PLANNER_RESPONSE`. |

## Schema & Label Semantics

- **Envelope (JSONL, one step per line)**: Each line carries `step_index`, `source` (`USER_EXPLICIT`, `USER_IMPLICIT`, `MODEL`, `SYSTEM`), `type` (`USER_INPUT`, `PLANNER_RESPONSE`, `GENERIC`, legacy typed tool steps such as `RUN_COMMAND` / `VIEW_FILE` / `CODE_ACTION`, `SYSTEM_MESSAGE`, `EPHEMERAL_MESSAGE`, `CHECKPOINT`, `CONVERSATION_HISTORY`, `ERROR_MESSAGE`), `status` (`DONE`, `RUNNING`, `ERROR`, `CANCELED`, `INTERRUPTED`, `HALTED`, ...), and RFC 3339 `created_at`.
- **Compact vs full arguments**: `transcript_full.jsonl` writes `tool_calls[].args` with native JSON values; compact `transcript.jsonl` encodes each argument value as a JSON string (or a string containing `<truncated N bytes>`) and lists truncated step fields in `truncated_fields`.
- **Labels**: Native runtime transcripts carry no benchmark verdict labels.

## Normalizer & Corpus Gotchas

- **Agent-writable transcript edges**: Because `transcript*.jsonl` lives on the agent's local filesystem, `src/agy.rs` marks `ProducedBy` as `Matched{rule: "same-step"}`, never `Declared`.
- **Unkeyed tool results**: `PLANNER_RESPONSE.tool_calls[]` carries `name` and `args` with no `tool_call_id`, so tool results pair via `ToolCalls` positional search (`Matched` when one call is open, `Ambiguous` when parallel calls are open). `RUNNING` steps (backgrounded commands) stay `Outcome::Unknown{NotReported}`.
- **Channel & integrity gating**: `USER_INPUT` emits `UserPrompt` only for `source == "USER_EXPLICIT"`; other sources stay `QueuedInput`. `SYSTEM_MESSAGE` (async subagent and background task notifications) stays on `QueuedInput` with `claimed_role: System`; `EPHEMERAL_MESSAGE` and `ERROR_MESSAGE` go on `System`.
- **Token accounting & capability**: Antigravity reports `input_tokens` (uncached) and `cache_read_tokens` separately; `src/agy.rs` sums them with `saturating_add`. `lifecycle_end` is declared `Unsupported` (no session-end step exists). `subagent_transcripts` is declared `Unknown` because Antigravity writes sibling `brain/<child-id>/` transcripts that this single-file mapping does not follow, keeping missing-child gaps fail-closed. Configuration components stay `Unknown`.
- **Corpus staging**: Because `sondera-trajectory-corpus` skips hidden (`.`) directories, copy local transcripts out of `.system_generated/logs/` while keeping the `transcript_full.jsonl` basename (for example `<raw>/agy/<conversation-id>/transcript_full.jsonl`), and do not stage both `transcript.jsonl` and `transcript_full.jsonl` for the same session.
