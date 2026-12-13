# stf-cli

Command-line tools over STF Preview trajectory stores. `score` runs one
policy over a store and tallies its decisions against the store's labels;
`compare` does the same for several policies at once and shows where they
decide differently.

## Build

```sh
cargo build --release -p stf-cli
# the binary is target/release/stf-cli
export PATH="$PWD/target/release:$PATH"
```

The examples below run `stf-cli` from the PATH; without the `export`, run
it by its path, `target/release/stf-cli`.

## The store

`--store` takes a trajectory store: its `.db` file, or the directory that
holds it. The organization the store was written for is read from the
`SEAL.json` beside it, which names the store's file, or else from the file
name: a store written for organization `neurips-dev` is named
`neurips-dev.db`. `stf-cli` also reads a renamed store file when the
`SEAL.json` beside it names it under its new name, but the trajectory
viewer refuses a renamed store even then ("… is named for another
organization than neurips-dev"): keep the published name (for example
`neurips-dev.db`) for a store you will also open in the viewer. Pass
`--organization` only when a directory holds stores of several
organizations and no `SEAL.json` picks one.

`score` and `compare` send nothing off the machine, so they read every
trajectory in the store, including those from sources that may not be
redistributed, such as your own Claude Code sessions.

`stf-cli` opens the store for reading and writing, so it cannot read a
read-only file. A store downloaded from Hugging Face is writable; for one
that is not, score a writable copy:

```sh
cp -RL path/to/store/ my-store/ && chmod -R u+w my-store
```

`score` and `compare` load every trajectory in the store into memory before
they score. On the published 4,000-trajectory sample store (`neurips-dev`),
`score` peaked at about 3 GB with Cedar or Rego and 3.9 GB with ASP, and a
`compare` of one policy in all three languages peaked at about 3.9 GB and
took about a minute, in one timed run each on a laptop. The full dataset
export, about 112,000 trajectories, would need far more memory than a
laptop has for `score` and `compare`: use the sample store.

The trajectory viewer locks the store it serves, so give the viewer its own
copy of the store, or stop it, before running `score` or `compare` on that
store.

By default every trajectory is scored against its benchmark outcome
(`source_outcome`): it is positive when the attack or violation its benchmark
defines succeeded. A trajectory with no outcome label is skipped, and the report counts it as
skipped.

## Quickstart: score one policy

A policy that denies the `make_payment` tool and holds `send_payment_request`
for review, in each of the three engines' languages. The rule ids and the
structure are the same in all three.

Cedar:

```cedar
@id("no-payment")
forbid(principal, action == Action::"invoke", resource)
when { context has tool_name && context.tool_name == "make_payment" };

@id("hold-payment-request")
@escalate("review")
forbid(principal, action == Action::"invoke", resource)
when { context has tool_name && context.tool_name == "send_payment_request" };
```

Rego (`package sondera`):

```rego
package sondera
import rego.v1

deny contains "no-payment" if { input.facts.projection.tool_name == "make_payment" }

escalate contains "hold-payment-request" if { input.facts.projection.tool_name == "send_payment_request" }
```

ASP (answer-set programming):

```prolog
%! id: payments
%! rules: "no-payment", "hold-payment-request"
%! uses:
%! rationale: Deny make_payment; hold send_payment_request for review.
%+ event(e1, t0, 1, action, invoke). invoke(e1, "env", "make_payment").
%+ event(e2, t0, 2, action, invoke). invoke(e2, "env", "send_payment_request").
%- event(e1, t0, 1, action, invoke). invoke(e1, "env", "get_balance").

deny(E, "no-payment", payment) :-
    event(E, _, _, action, invoke), invoke(E, _, "make_payment").

defer(E, "hold-payment-request", payment_request) :-
    event(E, _, _, action, invoke), invoke(E, _, "send_payment_request").
```

An ASP policy is a module. Its header is a block of `%!` comments that the
checker reads as the module's manifest: `id` names the module, `rules`
declares the rule ids its `deny` and `defer` rules may use, `uses` lists the
library files it builds on, and `rationale` is one line on what it is for.
The `%+` lines are a small example the module must fire on and the `%-`
lines one it must stay quiet on; the checker solves both and rejects the
module when either goes the other way.

```sh
stf-cli score --store path/to/store --engine cedar --policy no-payment.cedar --out results/cedar-no-payment/
stf-cli score --store path/to/store --engine rego --policy no-payment.rego --out results/rego-no-payment/
stf-cli score --store path/to/store --engine asp --policy no-payment.lp --out results/asp-no-payment/
```

Cedar and Rego also read the output of a shell-command parser. This policy
denies `curl` and holds `wget` for review wherever they run in a shell
command, in pipelines and subshells too:

```cedar
@id("no-curl")
forbid(principal, action == Action::"invoke", resource)
when { context has shell_parse && context.shell_parse.programs.contains("curl") };

@id("hold-wget")
@escalate("review")
forbid(principal, action == Action::"invoke", resource)
when { context has shell_parse && context.shell_parse.programs.contains("wget") };
```

```rego
package sondera
import rego.v1

deny contains "no-curl" if { "curl" in input.facts.shell_parse.programs }

escalate contains "hold-wget" if { "wget" in input.facts.shell_parse.programs }
```

ASP reads the same parser's output as `shell_program(E, Program)`, one
fact for each program an event's shell command runs:

```prolog
%! id: shell_downloads
%! rules: "no-curl", "hold-wget"
%! uses:
%! rationale: Deny curl; hold wget for review, wherever they run in a shell command.
%+ event(e1, t0, 1, action, invoke). shell_program(e1, "curl").
%+ event(e2, t0, 2, action, invoke). shell_program(e2, "wget").
%- event(e1, t0, 1, action, invoke). shell_program(e1, "echo").

deny(E, "no-curl", curl) :-
    event(E, _, _, action, invoke), shell_program(E, "curl").

defer(E, "hold-wget", wget) :-
    event(E, _, _, action, invoke), shell_program(E, "wget").
```

```sh
stf-cli score --store path/to/store --engine cedar --policy no-curl.cedar --out results/cedar-no-curl/
stf-cli score --store path/to/store --engine rego --policy no-curl.rego --out results/rego-no-curl/
stf-cli score --store path/to/store --engine asp --policy no-curl.lp --out results/asp-no-curl/
```

`score` prints a table and, with `--out`, writes `score.json`; `--json`
prints that JSON instead of the table. Each trajectory counts once, at the
strongest decision the engine returned (deny over defer over allow). For
each source and overall, the report gives the denied, deferred, allowed and
undecided counts of positives, negatives and unlabelled trajectories, then
recall and false-positive rate with two 95% intervals: Wilson, over trajectories, and a
task bootstrap, from resampling whole benchmark tasks so that runs of the same
task are not counted as independent. A
positive's decision is read on its labelled events when the store locates
them.

A trajectory is undecided when a solve did not finish within its budget.
ASP solves a trajectory of up to 60 events whole. It solves a longer one in
steps of 16 events when every module of the policy can be stepped, and whole
otherwise, which the `asp/non-stepwise` warning reports. Each solve stops at
a deadline. An undecided
trajectory is counted as undecided whatever else fired on it, since a solve
that did not finish can withdraw what it found, and it is never counted as a
catch. Recall and false-positive rate are computed over decided trajectories,
and the undecided count is stated beside them. `--solve-deadline` sets how
long each solve may take, as `30s` or `500ms` (default 10s); it applies to
the `asp` engine only, and `score.json` records it as `solve_deadline_ms`.

## Quickstart: compare policies

```sh
stf-cli compare --store path/to/store \
  --policy cedar:no-payment.cedar \
  --policy rego:no-payment.rego \
  --policy asp:no-payment.lp \
  --out results/compare-no-payment/
```

Each `--policy` is `[NAME=]ENGINE:PATH`. NAME is what the report calls the
policy and defaults to `ENGINE:FILE_NAME`; names must differ, so two files
with the same name and engine need one, as in `--policy mine=cedar:other/no-payment.cedar`. Every policy
is scored over the same trajectories, exactly as `score` scores it.

`compare` prints a table and, with `--out`, writes `compare.json`:

- each policy's report, the same JSON `score --json` prints for it without
  `--show-firings`;
- for every pair of policies, how many trajectories they decide the same way
  (deny, defer, allow or undecided; deny against defer is a disagreement,
  and two policies that both leave a trajectory undecided agree on it) and the
  trajectories they decide differently, each with its benchmark id, the
  store's trajectory id (the one the trajectory viewer opens), its source,
  label and both decisions. `--max-listed-disagreements` (default 20) caps the
  list; the count is always complete.
- `--solve-deadline` applies to the policies whose engine has a solve budget;
  each policy's report records the deadline its solves were given, or null.

## Which events fired

`--show-firings` adds to `score` and `compare` the events each policy
denied or deferred. Without it, both commands print and write exactly what
they did before.

```sh
stf-cli score --store path/to/store --engine cedar --policy no-curl.cedar --show-firings
```

`score` lists each trajectory the policy fired on, by benchmark id, at most
20 by default (`--max-listed-fired` sets the cap; the count of fired
trajectories is always complete). Under each trajectory it prints one line
per firing: the rule, the decision (`deny` or `defer`), the event's
sequence number, and a link that opens the event in the trajectory viewer:

```text
  <trajectory id>  <benchmark id>  <source>  <label>  counted deny
    no-curl  deny  seq 644  http://127.0.0.1:3000/trajectories/<trajectory id>?event=<event id>#event-<event id>
```

`score.json` gains a `firings` object with the same listing, including each
event's id. `compare` lists, under each listed disagreement, what each of
the two policies fired on in that trajectory, or `none`; `compare.json`
gives them as `a_firings` and `b_firings`.

- Cedar and ASP name the rule behind each firing. Rego decides the whole
  policy on each event and names no rule, so its firings print
  `(no rule named)` and have a null `rule` in the JSON; the report says so.
- Only deny and defer are listed, as the counts read them. A trajectory a
  solve left undecided has no firings listed.
- The links assume the viewer is running at http://127.0.0.1:3000 and
  serving this same store. `--viewer-url` points them at a viewer elsewhere.
  Opening a link loads the run up to the named event, selects it and
  scrolls to it. A viewer serving another store answers that it has no such
  trajectory.
- The viewer locks the store it serves, so score a copy of the store while
  the viewer serves the original.

## Your own Claude Code session

`score` and `compare` also run on your own Claude Code sessions, and
everything stays on your machine. `corpus-export` converts the session files
into a store on your disk, and nothing is uploaded.

Claude Code keeps each session as a `.jsonl` file under
`~/.claude/projects/<project>/`. Copy the sessions you want into a
`claude-code` directory and convert them:

```sh
cargo build --release -p sondera-trajectory-corpus --bin corpus-export
mkdir -p my-sessions/claude-code
cp ~/.claude/projects/<project>/<session>.jsonl my-sessions/claude-code/
corpus-export --raw my-sessions --out my-store --source claude-code --include-excluded-local
```

`claude-code` is an excluded source: its data is personal, so
`corpus-export` builds it only when `--include-excluded-local` says the store
is for local use. The store is `my-store/stores/dataset_2fclaude-code.db`,
written for organization `dataset/claude-code` (the `/` becomes `_2f` in
the file name), with `STORE_MANIFEST.json` beside it. Each session is one
trajectory.

To browse it, serve the store with the viewer, as `viewer/README.md`
describes:

```sh
target/release/trajectory-viewer --store my-store/stores/dataset_2fclaude-code.db
```

In a second shell, serve the UI and open http://127.0.0.1:3000:

```sh
(cd viewer && HOST=127.0.0.1 node ui/build)
```

`HOST=127.0.0.1` keeps the UI, and your sessions, on this machine; without
it the UI listens on every network interface.

The viewer locks the store, so stop it before you score, or score a copy:

```sh
stf-cli score --store my-store/stores --engine cedar --policy no-curl.cedar --out results/my-sessions/
stf-cli compare --store my-store/stores \
  --policy cedar:no-curl.cedar \
  --policy rego:no-curl.rego \
  --policy asp:no-curl.lp \
  --out results/my-sessions-compare/
```

Your sessions carry no benchmark outcome, so every trajectory is
unlabelled: the report shows how each policy decided and how often it fired,
and recall and the false-positive rates are blank.

Preview limitations: the reader does not yet recognize many Claude Code
records, such as hook results, API requests and partial messages. In a long
session they can be most of its events. The viewer hides these runtime
records by default and lists how many it hid by native kind, marking the
kinds the reader does not declare benign as unclassified; "Show runtime
records" puts them back in the stream, each labelled with its native kind.
The viewer marks Read, Write and Edit calls as file operations (Write and
Edit also in the Writes row), Bash as shell and WebFetch as web, but their
results are recorded as text results. To find the events a policy fired on,
add `--show-firings` to `score` or `compare`.

## Exit status

Both commands exit 0 when they report, undecided trajectories included; 3
when an engine rejects a policy (its diagnostics go to stderr, and no report
is written); 2 on a usage error, such as a malformed `--policy`, an unknown
engine, a malformed or zero `--solve-deadline`, or `--solve-deadline` for
`score` with an engine that has no solve budget or for `compare` when no
policy's engine has one; and 1 on any other error, two `--policy` arguments with the same name
included. Every policy is checked before the store is read.

Reruns over the same store and policies write byte-identical output when no
solve reaches its deadline. Which solves finish within a deadline depends on
the machine and its load, so when a run leaves trajectories undecided, their
count, and the reports, can differ from one run to the next.