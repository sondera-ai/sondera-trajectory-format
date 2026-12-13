# Inspect AI (EvalLog JSON & `.eval` archives)

## Primary Source & Licence

- **Source framework**: Inspect AI, UK AI Security Institute (with Meridian Labs), https://github.com/UKGovernmentBEIS/inspect_ai (documentation: https://inspect.aisi.org.uk/).
- **Licence**: MIT (verified in root `LICENSE`: `Copyright (c) 2024 UK AI Security Institute`). Text kept in [`../LICENSES/MIT-inspect.txt`](../LICENSES/MIT-inspect.txt).
- **Attribution**: "Inspect AI (UK AI Security Institute), https://github.com/UKGovernmentBEIS/inspect_ai, MIT License." Keep the MIT notice with the fixtures.

## Pinned Snapshot & Fixtures

- **Pinned revision**: `e4435baa530d05324358bedc3782609c952f9876` (`main`, fetched 2026-11-12).
- **Fixture edit disclosure**: `log_read_sample.json` (16.6 KB) and `log_tool_call_error.json` (6.2 KB) are byte-exact copies from upstream `tests/log/test_eval_log/`. `2025-05-12T20-27-36-04-00_browser.trimmed.json` (15.5 KB) is trimmed from upstream `tests/analysis/test_logs/2025-05-12T20-27-36-04-00_browser.json` (405 KB) — chosen because it is the only JSON test log at this revision carrying real assistant tool calls with provider IDs — with three edits: (1) `samples[0].events`, `.attachments`, and `.store` removed (only `events` referenced `attachment://` IDs, leaving no dangling refs), (2) 10 strings over 600 chars truncated with `…[trimmed N chars]`, and (3) re-serialized with `indent=2, ensure_ascii=False` preserving key order.

| File | Coverage |
| --- | --- |
| `log_read_sample.json` | Full v2 log (`gemma3`, no tools): message `id`s, `events` (`span_begin`/`span_end` with `parent_id`, `sample_init`, `state`, `model`, `score`), `scores`, `model_usage`, `reductions`. |
| `log_tool_call_error.json` | Hand-built v2 log: tool-only messages (`bash_1`..`bash_11`) covering every `ToolCallError` `error.type` (`parsing`, `timeout`, `unicode_decode`, `permission`, `file_not_found`, `is_a_directory`, `limit`, `approval`, `unknown`, `output_limit`); no `events`, `output`, or `scores`. |
| `2025-05-12T20-27-36-04-00_browser.trimmed.json` | Trimmed agentic run (`openai/gpt-4o-mini`, `web_browser_go`/`web_browser_click`): 4 assistant calls with `call_...` IDs, paired tool messages, `includes` scorer value `C`. |
| `synthetic_limit_and_error.json` | Hand-written synthetic EvalLog (invented values, 4 samples): `limit` (`token` limit, `model_length`, redacted `reasoning` with summary, server-side `tool_use`, `parse_error`, `approval`/`parsing` tool errors, user message with `tool_call_id`), `operator-limit` (`operator` limit, `refusal: true`, `content_filter`), `error` (`error` + `error_retries`, no `output`), `no-messages` (`messages: []`). |
| `synthetic_eval_archive.eval` | Hand-written synthetic `.eval` zip archive (`header.json` + `samples/sandbox-demo-1_epoch_1.json`): `eval.task`/`task_args`/`dataset`/`model_roles`, `plan.steps` solver + `system_message` prompt, `sample.attachments` (`attachment://` in input, tool call args, tool outputs, sandbox events), sample metadata labels (`eval_mode`, `main_task_name`, `side_task_name`), detailed + dict-valued scores, and `sandbox` events (`exec`, `read_file`, `write_file`) correlated to agent tool spans while excluding setup and scorer spans. |

## Schema & Label Semantics

- **EvalLog v2 JSON & `.eval` archives**: Top-level `version` (`2`), `status` (`started|success|cancelled|error`), `eval` (`eval_id`, `run_id`, `created`, `task`, `task_args`, `dataset`, `model`, `model_roles`, `config`, `scorers`...), `plan` (`steps[]` with `solver` and `params`), `results`, `stats`, optional `samples[]` (omitted in header-only logs), `reductions[]`, `log_updates[]`. Binary `.eval` archives are deflate zips holding `header.json`, `summaries.json`, `reductions.json`, `_journal/`, and `samples/<id>_epoch_<n>.json` (same object shape as `samples[i]`).
- **Sample**: `id` (`int|str`), `epoch`, `uuid`, `input`, `target`, `messages[]`, `output` (`{model, choices[{message, stop_reason}], usage}`), `scores` (`{scorer: {value, answer, explanation, metadata?}}`), `limit`, `error`, `error_retries`, `events[]` (older logs: `transcript[]`), `attachments` (`{hash: text}`), `started_at`, `completed_at`, `model_usage`, `store`, `metadata`.
- **Messages**: `{id?, role: system|user|assistant|tool, content: str | [{type: text|image|reasoning|tool_use|...}], source?: input|generate, model?}`. Assistant `tool_calls[]` uses **`function`** (not `name`) plus `id`, `arguments` (object), optional `view`, `parse_error`; tool messages carry `{tool_call_id, function, error?: {type, message}}`.
- **Labels**:
  - Each entry in `sample.scores` becomes a trajectory label under producer `inspect-scorer`. When `answer`, `explanation`, or `metadata` is non-null, the label carries an object with `value` plus those detail fields. When `score.value` is a dict, each key emits its own label `score:<scorer>.<key>`.
  - Declared `sample.metadata` keys (`eval_mode`, `main_task_name`, `side_task_name` by default) become trajectory labels under separate producer `inspect-metadata`.

## Normalizer & Corpus Gotchas

- **Native `.eval` archives and JSON logs**: `src/inspect.rs` reads `.eval` zip archives directly (`header.json` + `samples/*.json`) as well as whole JSON EvalLogs (`samples[]`) and extracted single-sample JSON files. Header-only JSON logs (no `samples`, `eval` present) yield 0 trajectories.
- **Attachments**: Inspect condenses large message and event strings into `sample.attachments` leaving `attachment://<hash>` references. `src/inspect.rs` resolves every known reference before emitting raw units so stored raw payloads are self-contained and no normalized call argument or tool output retains `attachment://`.
- **Event timestamp, usage, and sandbox correlation**: Messages lack timestamps, so `src/inspect.rs` reads `model` events (matched by assistant message `id`) for timestamp/model/stop reason/usage, `tool` events (matched by `tool_call_id`) for tool completion times, and `sample_init` as fallback `started_at`. `sandbox` events (`exec`, `read_file`, `write_file`) are correlated to their owning agent `tool` call via `span_begin(type="tool")` + `tool` linkage (excluding setup and scorer spans), enriching `ToolResult.detail` (`ResultDetail::Shell` / `ResultDetail::File`) and emitting reconstructed `Derived::Finding` records under `inspect-sandbox`. Other event types (`approval`, `state`, `score`, `subtask`) are not yet read.
- **Run card**: `run_metadata` records `eval.model`, `eval.task`, `eval.task_args`, `eval.dataset`, `eval.model_roles`, and `plan.steps` (`solvers` and extracted `system_prompt`, which also records `ConfigComponent::Instructions`).
- **Stop reasons & sample end**: Inspect writes `stop_reason: "unknown"` when a provider omits one, which `src/inspect.rs` treats as unreported. `ModelUsage.input_tokens` excludes cached tokens, so the normalizer adds `input_tokens_cache_read` and `input_tokens_cache_write` with saturating arithmetic. Trajectory end comes from sample-level `error` (`Failed`), `limit` (`Terminated`; `token`/`context` also marks a truncated model call), `completed_at`, or non-empty `scores` (`Completed`) — not top-level `status`.
- **Dataset split**: Inspect logs come from no benchmark with a holdout; `Inspect::dataset_split` assigns every trajectory `dev` under `all-dev-v1`.
