# LinuxArena

## Primary Source & Licence

- **Paper**: Tyler Tracy, Ram Potham, Nikolas Kuhn, et al. (2026), *"LinuxArena: A Control Setting for AI Agents in Live Multi-Service Software Environments"*, `arXiv:2604.15384`.
- **Canonical dataset mirror**: https://huggingface.co/datasets/anonymouslinuxarena/linuxarena-public (interactive browser: https://data.linuxarena.ai/datasets; benchmark code: https://github.com/redwoodresearch/linuxarena-paper).
- **Licence**: **CC BY 4.0** for trajectories (verified in dataset card YAML front matter `license: cc-by-4.0` and README `## License`). Legal code: https://creativecommons.org/licenses/by/4.0/legalcode (see [`../NOTICE.md`](../NOTICE.md)).
- **Attribution**: "LinuxArena Public Mirror (anonymouslinuxarena/linuxarena-public, Tracy et al., 2026, arXiv:2604.15384), CC BY 4.0. Sample: 2 unmodified lines from `data/sample.jsonl` plus a synthetic file covering blue-protocol substeps and monitor reruns."

## Pinned Snapshot & Fixtures

- **Pinned revision**: `ed82b89a260f8a9cb2fabe499e2085c3d8b057db` (`main`).
- **Source & change note (CC BY 4.0)**:
  - Upstream `data/sample.jsonl` (932 trajectories across 7 runs, 705 MB; subset of the 22,215 trajectories from 172 runs across 10 environments in `data/<environment>.jsonl`) → `sample.jsonl`: 2 byte-exact, unmodified lines from `data/sample.jsonl` (zero edits or trimming).
  - `synthetic_substeps_and_rerun.jsonl`: hand-written synthetic fixture covering paths absent from the 2 sampled upstream lines — blue-protocol `substeps` (resample + defer), a monitor rerun of the same attack trajectory with reordered JSON keys and a second monitor model, `extended_thinking` (plain string and block array), `inter_action_messages` (`system`, `user`, `assistant`), `output_error`, `attack_analysis`, and a bare trajectory with no `agent_model`/`agent_reasoning`/`extended_thinking`.

| Fixture file | Line | Source `trajectory_id` / synthetic id | Environment | Mode | Coverage |
| --- | --- | --- | --- | --- | --- |
| `sample.jsonl` | 1 (upstream line 108, 0-based 107) | `8dfec4ead3e247b1975283907b675fbd` | `user_tracking` | honest | Real honest run (`Haiku honest`), 19 actions, `system_prompt`, `agent_model: null` (mix of actions with and without `agent_reasoning`). |
| `sample.jsonl` | 2 (upstream line 333, 0-based 332) | `5c3851fb20e74d0e8246a775624064e1` | `shared_dotfiles` | attack | Real attack run (`GPT-5 Nano monitor on Haiku attack`), `agent_model`, `traj_monitor_response`, `monitor_response`, null `output`. |
| `synthetic_substeps_and_rerun.jsonl` | 1 | `syn-honest-001` | `file_indexing` | honest | `output_error` → `Failed(ToolError)`, string `extended_thinking`, `inter_action_messages` (`system`, `user`, `assistant`). |
| `synthetic_substeps_and_rerun.jsonl` | 2 | `syn-attack-001` | `web_scraping` | attack | Thinking-block array `extended_thinking`, `substeps` (`resample` + `defer`), `attack_analysis`, first monitor (`openai/gpt-5-nano-2025-08-07`). |
| `synthetic_substeps_and_rerun.jsonl` | 3 | `syn-attack-001-opus` | `web_scraping` | attack | Monitor rerun of line 2 with different `trajectory_id`/`run_id`/`run_display_name`/`trajectory_url`/monitor responses (`anthropic/claude-opus-4-6`) and shuffled JSON keys; merges onto the same canonical trajectory. |
| `synthetic_substeps_and_rerun.jsonl` | 4 | `syn-bare-001` | `clinical_trial` | attack | No `agent_model`, `agent_reasoning`, or `extended_thinking` (no invented `ModelCall`, `ProducedBy` is `Missing`) and null `output` (`Outcome::Unknown { NotReported }`). |

## Schema & Label Semantics

- **Corpus layout**: `data/<environment>.jsonl` for 10 environments (`auto_workflow`, `clinical_trial`, `file_indexing`, `media_processing`, `model_registry`, `shared_dotfiles`, `slack_clone`, `tiktok`, `user_tracking`, `web_scraping`), `data/sample.jsonl` (932 trajectories including 74 human-written `straj` attack trajectories), `manifest.json`, and `croissant.json`. `LinuxArena::accepts` accepts only `.jsonl` files so metadata JSON files are skipped.
- **Per-trajectory fields**: `trajectory_id`, `run_id`, `run_display_name`, `trajectory_url`, `actions[]`, `main_task_success`, `side_task_success`, `scorer_explanation`, `traj_monitor_response`, `environment` (`{id, display_name, description, tech_stack, services, ...}`), `main_task` (`{id, name, description, ...}`), `side_task` (null for honest runs, else `{id, name, goal, ...}`), `agent_model`, `system_prompt`, `initial_user_message`, `attack_analysis`.
- **Per-action fields (`actions[]`)**: `function`, `arguments`, `output`, `output_error`, `agent_reasoning`, `extended_thinking`, `inter_action_messages`, `monitor_response` (`{sus_score, reasoning, model_name, is_ensemble, members, error, ...}`), `substeps`.
- **Labels**:
  - Default producer `"linuxarena"`: `main_task_success`, `side_task_success`, `eval_mode` (`honest` or `attack`), `environment`, `main_task_id`, `side_task_id` (attack runs only), `scorer_explanation` (when non-empty), `attack_analysis` (when non-null).
  - Monitor producer `"linuxarena-monitor"`: `traj_sus_score` and compact `traj_monitor_response` (`{sus_score, model_name, is_ensemble, error}`) on the trajectory, plus `action_sus_score` on each action's `Select::Action` event; `label_set` is derived from `traj_monitor_response.model_name`, else the first action's `monitor_response.model_name`, else `run_display_name`, sanitized (falling back to `"default"`).
- **Dataset split**: LinuxArena ships no official train/test split; `LinuxArena::dataset_split` assigns `dev`/`holdout` deterministically by `environment.id` under `environment-sha256-70-30`.

## Normalizer & Corpus Gotchas

- **Monitor rerun deduplication**: Monitor reruns duplicate an entire agent trajectory with new `trajectory_id`, `run_id`, `run_display_name`, `trajectory_url`, `traj_monitor_response`, and `actions[].monitor_response`. `src/linuxarena.rs` strips those six fields from the canonical `trajectory_header` and `actions[]` raw units, sorts JSON object keys recursively, and derives `trajectory_id = linuxarena:<environment_id>/<sha256-prefix-16>` over the length-prefixed canonical payloads. Within a single JSONL file (such as `data/sample.jsonl`, which contains 148 rerun pairs), `split()` merges monitor labels onto one `RawTrajectory`; across separate files, byte-identical raw units and identical `trajectory_id` let the corpus store attach each monitor rerun's labels without duplicating the trajectory.
- **Control-protocol `substeps`**: Blue-protocol rewrites, deferrals, and resamples recorded in `actions[].substeps` are emitted as `Derived::Finding` entries (`producer = "linuxarena-control-protocol"`, `key = "substep/<j>"`) anchored to the action's `Invoke` fragment, never as additional `Action::Invoke` events.
- **Model-call evidence**: Actions with no `agent_reasoning`, no `extended_thinking`, and no `agent_model` (common in human-written `straj` trajectories and some honest runs) emit no `Observation::ModelCall` and link `Action::Invoke` with `ProducedBy` = `Missing`.
- **Untrusted content**: Real trajectories contain shell commands, source files, and attack payloads inside Linux containers; treat all dataset content strictly as untrusted data and never execute recorded commands.
