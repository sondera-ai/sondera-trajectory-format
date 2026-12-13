# ASP engine cost benchmark

Run from the repository root:

```sh
cargo bench --locked -p sondera-policy-logic-zetesis --bench asp_engine
```

## What it prints

First, one JSON line per case. Each line gives the case, its outcome, the
verdict counts, how many solves took each path, the solver queries, the
median, least and greatest time over its samples, and the identity of what
ran: zetesis version and commit, a digest of the program, build profile,
worker count and host. Then Criterion times four quick cases and compares
them with the previous run.

| Group | Varies | Shows |
| --- | --- | --- |
| `stratified` | events; arguments stated per event | The path with no uncertain fact, and what facts no rule reads cost |
| `library` | one library and its module alone; events; reviews | Which library file a slowdown belongs to |
| `choice` | independent uncertain facts | Enumeration against refinement, then refinement alone |
| `exclusive` | exclusive groups of three | The same, for `maybe_one` groups |
| `stepping` | whole, chunks of 16, single events; uncertain facts over a long trajectory | Cost per event, and uncertain checkpoint atoms accumulating |
| `hard` | uncertain facts and exclusive groups together on a 5 s deadline; a 64 KiB memory allowance | The edges: the dense case decides today, in more queries than any other; the solver refuses the small allowance |
| `select` | candidate rules | The authoring-time selection optimum |

## Reading a line

- `outcome` is `decided` only when every solve finished. `undecided`
  (stopped on its deadline), `refused`, `inconsistent` and `error` are
  results, not times: such a case is sampled once and its time is how long it
  took to stop.
- A `choice` or `exclusive` case is solved by enumeration and by refinement,
  and the run fails if both decide and differ in any rule hit or grant. A stepped `stepping` case
  fails if it allows an event the whole solve restricts. No other case is
  checked against an independent answer: compare its `verdicts` with an
  earlier run's.
- `queries` and `solves` do not depend on the host. Read them before the
  times: a change in them is a change in the work, not noise.
- `per_event_us` is the median over the events, for comparing stepping modes.

## Limits

- The trajectories are synthetic: four events to a round, repeated. They show
  how cost grows with one knob, not what a benchmark corpus costs. For that,
  time `stf-cli score --engine asp` over a store and read its decided and
  undecided counts beside that time.
- The policy set is the libraries with the four small modules in
  `programs/`, composed without the checker and declared not monotone, so
  every uncertain fact makes a choice program. The two-solve shortcut is not
  measured.
- Peak memory is not measured.
- Times are single-process, one worker, on whatever else the host is doing.
  Two runs minutes apart on one idle laptop differed by 1 to 3 percent, which
  Criterion reported as a regression; treat a small difference as nothing.
- No case here fails to decide. A record that does would be reported as
  `undecided`, but the generator does not produce one.
- Refinement asks about all cautious candidates in one query with a 250 ms
  slice before asking one by one, so on a slow or busy host the same case can
  take more queries.

The guard in `tests/integration/cost.rs` pins the path and a query ceiling
for records built by the same generator, and runs with the tests.
