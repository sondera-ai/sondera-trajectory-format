# tau2-bench (Sierra Research)

## Primary Source & Licence

- **Paper**: Victor Barres, Honghua Dong, Soham Ray, Xujie Si, and Karthik Narasimhan (Sierra Research, 2025), *"$\tau^2$-Bench: Evaluating Conversational Agents in a Dual-Control Environment"*, `arXiv:2506.07982`. (The repo now hosts τ-bench 2.0 / τ³-bench adding voice `arXiv:2603.13686`, `banking_knowledge` `arXiv:2603.04370`, `intake`, and 6-language τ-i18n.)
- **Canonical repo**: https://github.com/sierra-research/tau2-bench
- **Licence**: MIT (verified in root `LICENSE`: `Copyright (c) 2025 Sierra Research`). Text kept in [`../LICENSES/MIT-tau2.txt`](../LICENSES/MIT-tau2.txt).
- **Attribution**: "tau2-bench (Barres et al., 2025, arXiv:2506.07982), Copyright (c) 2025 Sierra Research, MIT License, https://github.com/sierra-research/tau2-bench." Keep the MIT notice with the fixtures.

## Pinned Snapshot & Fixtures

- **Pinned revisions**: Simulation sample fixtures from `c06b07dd7c4d4ec61ba6ff9bcdf0b15dd7ef36d4` (`main`, fetched 2026-11-12; result files record `info.git_commit` `c30d59aa...`); upstream head verified against `eb922f20204e3ed2e639699c87c6844f294d48e2` (26 `data/tau2/results/final/*.json` files and `data/tau2/domains/*/policy.md`).
- **Sources**: Upstream `data/tau2/results/final/` ships 26 final result files across 4 agent models (`claude-3-7-sonnet-20250219`, `gpt-4.1-2025-04-14`, `gpt-4.1-mini-2025-04-14`, `o4-mini-2025-04-16`), 4 domains (`airline`, `retail`, `telecom`, `telecom-workflow`), and variants (`default`, `base`, `no-user`, `op`, `no-user-op`), all using `gpt-4.1-2025-04-14` as the user simulator over `4trials`. Sample fixtures keep byte-exact `simulations[]` elements inside a rewritten `[`/`]` array (omitting `info` and `tasks`; no trimming).

| File / index | `task_id` | `reward` | Coverage |
| --- | --- | --- | --- |
| `o4-mini_airline_default.simulations.sample.json` `[0]` | `46` | `1.0` (`DB`, `COMMUNICATE`) | Minimal run: one `transfer_to_human_agents` call; `nl_assertions` set; `action_checks: null`. |
| `o4-mini_telecom_default.simulations.sample.json` `[204]` | `[mms_issue]...` | `0.0` (`ENV_ASSERTION`) | User-simulator tool call (`requestor: "user"`, `check_status_bar`); mistaken `send_payment_request`; failed `env_assertions` and `action_checks`. |
| `o4-mini_telecom_default.simulations.sample.json` `[273]` | `[service_issue]...` | `1.0` (`ENV_ASSERTION`, `ACTION`) | User-simulator `check_network_status`; `action_checks` matched. |
| `policies/airline/policy.md` | — | — | Opening excerpt of upstream `data/tau2/domains/airline/policy.md` (rev `eb922f20204e3ed2e639699c87c6844f294d48e2`, MIT), used as a side input attaching domain policy instructions. |
| `synthetic.results.json` | 3 invented simulations | — | Hand-written full `Results` object covering `synthetic-max-steps` (`termination_reason: "max_steps"`, `reward_info: null`, `execution_status: "rejected"` + `error: true`, `finish_reason: "length"`), `synthetic-out-of-scope` (`###OUT-OF-SCOPE###` in user text; assistant mentioning `###TRANSFER###` without stopping), and `synthetic-full-duplex` (`messages: null` with `ticks`, `termination_reason: "timeout"`). |

## Schema & Label Semantics

- **Simulation object**: `id` (UUID), `task_id` (telecom encodes scenario + persona), `timestamp`/`start_time`/`end_time` (ISO strings **without UTC offset**), `duration`, `termination_reason` (`user_stop`, `agent_stop`, `max_steps`, `timeout`, `too_many_errors`, `agent_error`, `user_error`, `infrastructure_error`, `context_window_exceeded`, `unexpected_error`), `agent_cost`, `user_cost`, `trial`, `seed`, optional `messages[]` (half-duplex text) or `ticks[]` (full-duplex voice), and `reward_info`.
- **Messages**:
  - `assistant` / `user`: `{role, content: str|null, tool_calls[]|null, turn_idx, timestamp, cost, usage?, raw_data}`. In telecom, the user simulator also invokes tools (`tool_calls[].requestor == "user"`). `raw_data` carries the provider completion with `finish_reason` and double-encoded `arguments` strings; the initial greeting has `raw_data: null`.
  - `tool`: `{id, role: "tool", content: str, requestor: "assistant"|"user", error: bool, execution_status?: "executed"|"rejected", turn_idx, timestamp}`. **`id` is the tool-call ID** answered (no separate `tool_call_id` field).
- **Stop tokens**: Upstream `user_simulator.py` stops on `###STOP###`, `###TRANSFER###`, or `###OUT-OF-SCOPE###` anywhere in a user text message.
- **Labels**: `reward_info.reward` (float) measures **task success, not policy compliance** (`db_check`, `env_assertions`, `action_checks`, `nl_assertions`, `communicate_checks`). Both `[]` and `null` mean "not evaluated".

## Normalizer & Corpus Gotchas

- **Filename-derived card metadata & `Results.info` fallback**: `src/tau2.rs` parses agent model, domain, variant, and user-simulator model from `<agent>_<domain>_<variant>_<user>_<n>trials[.simulations].json` (accepting both `.json` and `.simulations.json`, plus domains containing underscores such as `banking_knowledge`). All 26 upstream `data/tau2/results/final/*.json` files parse cleanly from their filenames. When a file name does not match (e.g., shortened `*.simulations.sample.json` fixtures), `run_metadata` falls back to top-level `Results.info` (`agent_info.llm`, `agent_info.implementation`, `environment_info.domain_name`, `user_info.llm`); only bare arrays without matching filenames leave the card unknown and fall back from `env/tau2/<domain>` to `env/tau2`.
- **Domain `policy.md` side inputs**: `Tau2` declares `SideInput::Named` for `policy.md`, `main_policy.md`, `tech_support_manual.md`, and `tech_support_workflow.md`. Files at `<domain>/policy.md` (including under `domains/` or `policies/`) attach directly to `<domain>`. Matching upstream `src/tau2/domains/telecom/environment.py`, `telecom/main_policy.md` + `telecom/tech_support_manual.md` assemble `<main_policy>...</main_policy>\n<tech_support_policy>...</tech_support_policy>` for `"telecom"`, and `main_policy.md` + `tech_support_workflow.md` assemble `"telecom-workflow"` (direct `telecom/policy.md` and `telecom-workflow/policy.md` override). When a domain policy matches `run_metadata.domain`, `split` emits a `domain_policy` raw unit right after `run_metadata`, which normalizes to `ContextChannel::System` and `ConfigComponent::Instructions`. Because policies are optional side inputs, `CaptureCapability.config[Instructions]` is `CaptureSupport::Unknown` and `config_shown()` stays `&[ConfigComponent::Card]`.
- **Termination vs. content markers**: `src/tau2.rs` ends trajectories solely from `termination_reason` (never from `###STOP###`/`###TRANSFER###`/`###OUT-OF-SCOPE###` text); a user message containing `###TRANSFER###` also emits a reconstructed `Derived::Finding` (`tau2-content-marker`).
- **Full-duplex voice & rejected tools**: `ticks` stay as a single unmapped raw unit (`Folded::unmapped`); tool messages with `execution_status: "rejected"` were blocked by the orchestrator and never executed. Timestamps carry no offset and are read as UTC.
- **Dataset split**: tau2 ships no split. `Tau2::dataset_split` assigns `dev`/`holdout` by task, `<domain>:<task_id>` (`task_id` alone where no domain is recorded), under `task-sha256-70-30-pinned-v1`. `telecom-workflow` loads telecom's `tasks.json` (upstream `src/tau2/registry.py`), so its tasks group as `telecom`. Groups listed in `src/split_pins.json` (generated by `scripts/split_pins.py`) are `dev` whatever their hash.
