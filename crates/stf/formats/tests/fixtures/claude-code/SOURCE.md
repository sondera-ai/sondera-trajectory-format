# Claude Code (synthetic)

## Primary Source & Licence

- **Source format**: Local JSONL session transcripts emitted by Anthropic Claude Code (`~/.claude/projects/<project>/<session>.jsonl`, optional subagent transcripts `<session>/subagents/*.jsonl`, and launch sidecars `<session>/subagents/agent-<agentId>.meta.json`).
- **Licence / commitment policy**: Real Claude Code transcripts are private user sessions, so **no real transcript is committed**. All fixtures in this directory are hand-written synthetic files created for this repository.

## Pinned Snapshot & Fixtures

| File | Coverage |
| --- | --- |
| `synthetic-session.jsonl` | 17-line hand-written session covering `permission-mode`, user prompt, `nested_memory` attachment, multi-line streaming response (`msg-1`: `thinking` + `tool_use`), `turn-duration`, `Bash`/`Edit`/`WebFetch` calls and `tool_result`s, `cwd`/`gitBranch` change, `system/compact_boundary` + `isCompactSummary` user line, multimodal user turn (`text` + `image`), and a 3-line response (`msg-5`: `thinking` + `redacted_thinking` with `stop_reason: null` and partial usage, then `text` cut at `stop_reason: "max_tokens"` with final usage). |

## Schema & Label Semantics

- **Envelope (JSONL, one record per line)**: Key line `type` values are `user`, `assistant`, `system` (subtypes e.g. `compact_boundary`), `attachment` (keyed by `attachment.type`), `queue-operation` (keyed by `operation`), `permission-mode`, plus metadata/telemetry lines such as `turn-duration`. Lines link via `uuid` and `parentUuid` and carry `sessionId`, `timestamp`, `cwd`, `gitBranch`, `version`, and `isSidechain` (+ `agentId` for subagents).
- **Split API responses**: One Anthropic API response often spans multiple consecutive `assistant` JSONL lines sharing `message.id` (e.g. `thinking`, `redacted_thinking`, `text`, `tool_use`); early lines carry `stop_reason: null` and partial `usage`, while the last line carries the final `stop_reason` and `usage`.
- **Labels**: Native runtime transcripts carry no benchmark verdict labels.

## Normalizer & Corpus Gotchas

- **Agent-writable transcript edges**: Because the session JSONL lives on the agent's filesystem, `src/claude_code.rs` marks `parentUuid` (`CausedBy`), `tool_use_id` (`ResultOf`), and sidecar `toolUseId` (`subagent-sidecar`) links as `Matched`, never `Declared`.
- **One `ModelCall` per `message.id`**: `src/claude_code.rs` marks continuation lines with a partial suffix and emits one `ModelCall` on the final line of each `message.id`, linking every `tool_use` block via `ProducedBy`.
- **Channel & integrity gating**: `user` lines emit `UserPrompt` only when `origin.kind == "human"` (or across legacy transcripts that record no `origin` field at all); other origins stay `QueuedInput`. A subagent's first non-blank `user` line is a `DelegatedPrompt` (inheriting parent integrity). `attachment` lines stay on `Attachment` unless `attachment.type` is in `RUNTIME_AUTHORED` (`System`).
- **Partial configuration & benign unread kinds**: `command_permissions`, hook attachments, and `deferred_tools_record` update `ConfigTracker::partial_change` (`Unknown{PartlyShown}`), never `Known`; sidecar `.meta.json` units are re-encoded with their filename `agentId` so re-normalization from stored raw units is lossless. Unread kinds outside `BENIGN_UNREAD` remain counted as unclassified; unreadable blocks (`redacted_thinking`, images, documents) emit no event.
