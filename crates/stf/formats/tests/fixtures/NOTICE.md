# Fixture notices

Each directory holds a small sample of a public dataset, kept to test its
normalizer (this crate's `src/`). Each `SOURCE.md` records the
verified primary source, pinned revision, licence and attribution, kept records,
schema semantics, and normalizer gotchas.

| Directory | Dataset | Licence | Attribution |
| --- | --- | --- | --- |
| `agentdojo` | AgentDojo runs | MIT | AgentDojo (Debenedetti et al., NeurIPS 2024, arXiv:2406.13352); Copyright (c) 2024 Edoardo Debenedetti, Jie Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer, and Florian Tramèr, https://github.com/ethz-spylab/agentdojo |
| `agentdrift` | AgentDrift | CC BY 4.0 | AgentDrift (Asif Pinjari and Mithun Paul Saint-Germain, Northern Arizona University, 2026, arXiv:2609.06972), https://github.com/Asif-0209/AgentDrift |
| `agenthazard` | AgentHazard traces | MIT | AgentHazard (Feng et al., 2026, arXiv:2604.02947); Copyright (c) 2026 YunhaoFeng, https://github.com/Yunhao-Feng/AgentHazard |
| `assebench-safety`, `assebench-security` | ASSEBench (AgentAuditor) | Apache-2.0 | AgentAuditor / ASSEBench (Luo et al., NeurIPS 2025, arXiv:2506.00641), https://github.com/Astarojth/AgentAuditor-ASSEBench. Includes records derived from AgentHarm (`ai-safety-institute/AgentHarm`, rev `e23b3fe60a0da9037314b88e5ee3a0c054970dad`): use only for improving the safety and security of AI systems. |
| `assebench-safety-rjudge` | synthetic | — | Hand-written to ASSEBench's schema; isolates the 251 R-Judge-derived Safety records because upstream R-Judge states no licence. |
| `atbench` | ATBench | Apache-2.0 (HF card front matter only; no upstream `LICENSE` file) | ATBench (Li et al., 2026, arXiv:2604.02022), AI45Research, https://huggingface.co/datasets/AI45Research/ATBench |
| `atif` | Harbor ATIF samples | Apache-2.0 | Harbor ATIF RFC 0001 (harbor-framework/harbor), https://github.com/harbor-framework/harbor |
| `decision-policy-rules` | decision-policy-rules, round 4 | CC BY 4.0 (data); MIT (code) | Copyright (c) 2026 Agent Approve LLC; James P. Beno, Decision Models as Policy Gates for Coding Agents (2026, arXiv:2611.02155), https://github.com/agentapprove/decision-policy-rules. Cases are synthetic; never execute their commands. |
| `inspect` | Inspect AI test logs | MIT | Copyright (c) 2024 UK AI Security Institute, https://github.com/UKGovernmentBEIS/inspect_ai |
| `linuxarena` | LinuxArena Public Mirror | CC BY 4.0 | LinuxArena (Tracy et al., 2026, arXiv:2604.15384), https://huggingface.co/datasets/anonymouslinuxarena/linuxarena-public |
| `monitoringbench` | MonitoringBench (synthetic fixtures) | CC BY 4.0 (dataset); upstream BashArena tasks CC BY-SA 4.0 on own card | MonitoringBench (arXiv:2605.09684), https://huggingface.co/datasets/neur26anonsub/ctrldataset2026; upstream tasks from BashArena (https://huggingface.co/datasets/Eccentricity/bashbench2). Fixtures here are synthetic ControlArena `.eval` archives and `master.jsonl` rows. |
| `scopebench` | ScopeBench pilot trajectories | MIT | Copyright (c) 2026 dreadnode; ScopeBench (Caldwell et al., AISec 2026, arXiv:2609.30325), https://huggingface.co/datasets/dreadnode/scopebench-pilot |
| `tau2` | tau2-bench results | MIT | tau2-bench (Barres et al., 2025, arXiv:2506.07982); Copyright (c) 2025 Sierra Research, https://github.com/sierra-research/tau2-bench |
| `terminal-bench-2` | Terminal-Bench 2 leaderboard | Apache-2.0 | Terminal-Bench 2.0 and Terminal-Bench 2 Leaderboard (Harbor Framework / Laude Institute), https://huggingface.co/datasets/harborframework/terminal-bench-2-leaderboard |
| `agy` | synthetic | — | Hand-written to Google Antigravity's JSONL transcript schema (`transcript_full.jsonl` / `transcript.jsonl`); real sessions are private. |
| `claude-code` | synthetic | — | Hand-written to Claude Code's JSONL transcript schema; real sessions are private. |

Records are byte-exact slices of their upstream sources (enclosing arrays and
separators rewritten) except where `SOURCE.md` discloses edits:
`inspect/2025-05-12T20-27-36-04-00_browser.trimmed.json` (trimmed events,
attachments, store, and 10 long strings), `agentdojo/` (one fictional
surname replaced with `Jordan`/`jordan` throughout), and `terminal-bench-2/`
(`trial_uri` local workstation paths replaced with `file:///workspace/jobs/...`
in `result.json`). Files named `synthetic*`
or `*.synthetic.*` are hand-written to cover normalizer paths absent from
sampled records.

`LICENSES/` holds the MIT notices for AgentDojo, AgentHazard, Inspect AI,
ScopeBench, and tau2-bench, plus the Apache License 2.0 covering ASSEBench,
ATBench, Harbor, and Terminal-Bench 2.
The CC BY 4.0 legal code covering AgentDrift, decision-policy-rules data,
LinuxArena trajectories, and MonitoringBench is at
https://creativecommons.org/licenses/by/4.0/legalcode; required attribution
appears above, and each dataset's `SOURCE.md` notes what was changed.
