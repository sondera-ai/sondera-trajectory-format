# demo

Five steps that build the lethal trifecta up over one synthetic trajectory
([`trajectory.lp`](trajectory.lp)): a fetch from an external host, a config
read and upload, a credential read, its upload to an external host, and the
same upload to localhost. Steps 2 and 3 share the rule in
[`exfil.lp`](exfil.lp). Step 3 comes in two forms: the exception as
default negation, then as a policy module writes it, with `lift/3`.
[`vocabulary.lp`](vocabulary.lp) declares the three module predicates
the demo reads; it is an example, not part of the STF spec.
These are standalone programs for the `zetesis` command line, not policy
modules; the checker would refuse their `#show`, `#include` and `#project`.
[`expected.txt`](expected.txt) lists each step's verdicts, counts and route,
and a test in `crates/engines/asp-zetesis` holds them to it.

Run each from this directory with the pinned `zetesis` (0.8.0, the rev in
`crates/engines/asp-zetesis/Cargo.toml`):

```sh
cargo install --locked --no-default-features zetesis-cli \
  --git https://github.com/GregoryGelfond/zetesis --rev 50a32b6a98a4679fb799d4069438a6c01940820c

zetesis solve 1-facts.lp --stats      # rule over facts, no search
zetesis solve 2-state.lp --stats      # lib/fluents: stratified certificate
zetesis solve 3-exception.lp --stats  # not granted: e7's deny is never derived
zetesis solve 3-lift.lp --stats       # lift/3: e7's deny holds and is lifted
zetesis solve 4-choice.lp --all       # 2 verdict readings of 8
zetesis solve 4-choice.lp --count     # 8: --count ignores #project
zetesis solve 5-select.lp --all       # every tied optimum
```

Add `--json` for the machine-readable document the test reads.
