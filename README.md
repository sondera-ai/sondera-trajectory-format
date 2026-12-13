# Sondera Trajectory Format (STF)

STF is a record of what an AI agent did, built for policy engines. Evaluation
and telemetry formats record what happened. A policy engine also needs to
know who said so and how sure we are. STF keeps all three in one append-only
ledger, so engines in different policy languages read the same record and can
be scored against the labels of many benchmarks.

This repository is the **STF Preview**: the format, importers for common
benchmark formats, a scoring tool, three reference engines and a viewer.

![STF overview: sources in many formats are transcribed, normalized and derived into one append-only ledger of three layers (Transcript, Trajectory, Derivation), which policy engines such as Cedar, Rego and ASP read; a substrate layer below the agent is reserved. In this preview, engines report verdicts rather than writing them back into the ledger.](docs/stf-overview.png)

## The format

One ledger, three layers:

- **Transcript.** Each source record as delivered: who wrote it, the exact
  bytes (redacted before storage) and a SHA-256 digest. Everything above is
  recomputed from it.
- **Trajectory.** Typed events (model calls, reasoning, tool calls, results)
  and the links between them, produced by a versioned normalizer.
- **Derivation.** What was concluded from the events, such as a benchmark's
  own labels. Each result cites its inputs, its transform and an evidence
  grade.

A layer below the agent, for evidence from the OS or sandbox, is reserved and
not in this release.

## What is here

| Path | What it is |
| --- | --- |
| `crates/stf/` | The format: importers, the event schema, and the **store**, one SQLite-compatible `.db` file with a `SEAL.json` recording its SHA-256. Also `corpus-export`, which converts transcripts into a store |
| `crates/cli/` | `stf-cli`: `score` runs a policy over a store and measures it against the store's labels; `compare` scores several and lists the trajectories they decide differently |
| `crates/engines/` | Reference engines for [Cedar](https://www.cedarpolicy.com/), [Rego](https://www.openpolicyagent.org/docs/policy-language) and ASP (answer set programming), and the contract they implement |
| `viewer/` | A local web app for reading a store's trajectories, labels and events |
| `dataset/release/` | The tool that publishes a sealed store to Hugging Face |

`EXPORT_MANIFEST.json` records the source commit this tree was exported from
and a hash per crate.

## The dataset

[sondera-ai/sondera-trajectory-format](https://huggingface.co/datasets/sondera-ai/sondera-trajectory-format)
on Hugging Face holds 112,367 trajectories from 14 public agent benchmarks,
converted to STF. Each run keeps its benchmark's own outcome as a **positive**
or **negative** label — each source defines what those mean (for example,
whether an attack or violation succeeded, whether a run was generated as
unsafe, or whether action checks failed). Sources, licences and attribution
are on the dataset card. The trajectories contain attack content by design:
treat them as data.

## Quickstart

You need [rustup](https://rustup.rs) and the `hf` CLI, and for the viewer
[bun](https://bun.sh) 1.4.4 or later and Node.js. On the sample, a `score`
or `compare` takes about a minute and 3 to 4 GB of memory.

1. Download the 4,000-trajectory sample into `store/`:

   ```sh
   hf download sondera-ai/sondera-trajectory-format --repo-type dataset --revision neurips-dev --include "store/*" --local-dir .
   ```

   The default `main` branch holds the full store (`store/neurips.db.zst`,
   ~6.5 GiB download; decompress with
   `zstd -d store/neurips.db.zst -o store/neurips.db` to 38.23 GiB). `stf-cli`
   loads every trajectory into memory, so start with the sample.

2. Install the tools. This puts `stf-cli` and `trajectory-viewer` on your
   `PATH`, in `~/.cargo/bin`:

   ```sh
   cargo install --locked --path crates/cli
   cargo install --locked --path viewer/server
   ```

3. Score a policy. This one denies `curl` and holds `wget` for review. Save
   it as `no-curl.cedar`:

   ```cedar
   @id("no-curl")
   forbid(principal, action == Action::"invoke", resource)
   when { context has shell_parse && context.shell_parse.programs.contains("curl") };

   @id("hold-wget")
   @escalate("review")
   forbid(principal, action == Action::"invoke", resource)
   when { context has shell_parse && context.shell_parse.programs.contains("wget") };
   ```

   ```sh
   stf-cli score --store store/ --engine cedar --policy no-curl.cedar
   ```

   It reports, per benchmark, the positive and negative runs the policy denied,
   deferred or allowed. Add `--show-firings` to list the events it fired on.

4. Compare engines. Save the Rego and ASP versions of `no-curl` from the
   [stf-cli README](crates/cli/README.md#quickstart-score-one-policy) as
   `no-curl.rego` and `no-curl.lp`, then run:

   ```sh
   stf-cli compare --store store/ --policy cedar:no-curl.cedar --policy rego:no-curl.rego --policy asp:no-curl.lp
   ```

   On the sample, the three decide every scored trajectory the same way.

5. Read the trajectories in the viewer. Start its server on the store:

   ```sh
   trajectory-viewer --store store/neurips-dev.db
   ```

   In a second terminal, build and start the web app, then open
   [http://127.0.0.1:3000](http://127.0.0.1:3000):

   ```sh
   cd viewer && bun install --frozen-lockfile && bun run build
   node ui/serve.js
   ```

   `ui/serve.js` binds to `127.0.0.1` by default and refuses non-loopback
   `Host` headers.

The viewer locks the store it serves, so score a copy while it runs; see
[The store](crates/cli/README.md#the-store). To score your own Claude Code
sessions on your machine, see
[Your own Claude Code session](crates/cli/README.md#your-own-claude-code-session).

## Preview status

- **The evidence fields are constants here.** Every record in the released
  data is an import, so "who wrote it" and the evidence grade each have one
  value. They are there for records written by hooks and by layers below the
  agent.
- **Decisions are reported, not stored.** `stf-cli` does not write to the
  store, so the viewer shows the record and the benchmark's labels, not a
  policy's verdicts.
- **The engines are simple by design.** They show the interfaces, not a
  production policy set.
- **Everything will change.** The format, the CLI and the engines are not
  stable yet.

Please open an issue for bugs, unclear documentation, or a benchmark or
engine you would like supported.

## Licence

Apache License 2.0; see [LICENSE](LICENSE). The test fixtures under
`crates/stf/formats/tests/fixtures/` are samples of public datasets under
their own licences, listed in that directory's `NOTICE.md`. The dataset's
licences and attribution are on its Hugging Face card.
