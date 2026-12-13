//! The record vocabulary of the Sondera Trajectory Format (STF): the one
//! table every record predicate is declared in.
//!
//! The record states what happened and nothing about what it means. A policy
//! module reads these predicates and nothing else from the instance. Three
//! artifacts are generated from [`RECORD`] and [`TAGS`]:
//!
//! - [`VOCABULARY_LP`] (`programs/stf/vocabulary.lp`): `#defined` for each
//!   record predicate and for the uncertainty wrappers, one line of meaning
//!   each;
//! - [`CHOICES_LP`] (`programs/stf/choices.lp`): the fixed, trusted choice
//!   rules that turn `maybe/1` and `maybe_one/2` facts into readings;
//! - [`Vocabulary::authoring_prompt`]: the reference a model writing a
//!   module reads.
//!
//! The core changes only with the STF schema, and within a major only by
//! addition. Enrichment modules declare their own predicates in a
//! [`ModuleVocabulary`], versioned with the module's output; a run composes
//! the core with the modules it knows into a [`Vocabulary`], each projected
//! or withheld. A withheld module's predicates are declared and never
//! stated, and the run states `module_unavailable(Module)` instead.
//!
//! The two `.lp` files are checked in. A test fails when either differs from
//! its generator; after changing the table, regenerate them with
//!
//! ```text
//! cargo test -p sondera-policy-logic --lib vocabulary -- --ignored regenerate
//! ```
//!
//! # Certainty
//!
//! Each predicate has a [`Certainty`]. A [`Certainty::Certain`] predicate is
//! always stated as a plain fact. A [`Certainty::MayBeUncertain`] one may also
//! be stated as `maybe(p(..))`, which the choice file reads as "may or may not
//! hold". A [`Certainty::Exclusive`] one is stated as
//! `maybe_one(G, p(..))` beside `maybe_group(G)`, and exactly one member of
//! each group holds. Each answer set is then one reading of the record.
//!
//! The classes:
//!
//! - `link_candidate/4` is `Exclusive`: the candidates of an ambiguous link
//!   are alternatives, grouped as `g(E, Rel, I)`, and exactly one holds.
//!   Single-target and missing links (`link/4`, `link_certain/3`,
//!   `link_missing/3`, `link_missing_certain/2`) are `Certain` plain facts;
//!   the checker enforces that weak link predicates (`link/4`,
//!   `link_candidate/4`, `link_missing/3`) reach `defer/3` only through
//!   positive, non-aggregate edges.
//! - `tag/2` is `MayBeUncertain`. A reconstructed or lossy finding becomes
//!   `maybe(tag(E, info(L)))`, and a pattern matched on reconstructed text is
//!   a `maybe` tag. A tag from a certain classification is a plain fact. A
//!   call the classifiers do not know is the certain tag `unclassified`, and
//!   a pack decides what it costs.
//! - `seed/2` is `MayBeUncertain`. A checkpoint carries a fluent that held in
//!   only some readings as `maybe(seed(..))`. Seeds from a derived result
//!   (tighten-only) are certain, and state taint fluents with the source
//!   `seed`: `low_integrity(seed)` and `in_context(Info, seed)`.
//! - Everything else is `Certain`. Approvals, expiry, reliance, reviews,
//!   capability declarations and the Console's completeness exception can
//!   loosen a verdict, so they are only ever certain facts. `result/3` is
//!   certain as well: what a result says is stated as read, and how far to
//!   trust it is `result_evidence/2`. An untyped compaction is
//!   `event(E, _, _, state, compaction)` without `compaction_role_typed(E)`;
//!   a module that wants it uncertain writes `defer`.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::sync::Arc;

use sondera_trajectory_transcript::Digest;

/// How an uncertain fact of a predicate may be stated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Certainty {
    /// Always a plain fact.
    Certain,
    /// A plain fact, or `maybe(p(..))`.
    MayBeUncertain,
    /// A plain fact, or a member of an exclusive group:
    /// `maybe_one(G, p(..))` with `maybe_group(G)`.
    Exclusive,
}

/// The layer of the Sondera Trajectory Format a predicate comes from. L0
/// (substrate) is reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Layer {
    /// L2: trajectory structure, events, links, configuration, approvals.
    Trajectory,
    /// L3: derived results, classification, checkpoint seeds.
    Derivation,
}

impl Layer {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trajectory => "L2 trajectory",
            Self::Derivation => "L3 derivation",
        }
    }
}

/// The type of one predicate argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArgType {
    /// An event constant `e<N>`.
    Event,
    /// A trajectory constant `tr_<N>`.
    Trajectory,
    /// A 0-based position in a trajectory.
    Position,
    /// A constant from a closed vocabulary.
    Const,
    /// Open text, always a string.
    Text,
    /// A path string (see [`PATH_SYNTAX`]).
    Path,
    /// A string or a checked 32-bit integer.
    Scalar,
    /// Any term.
    Term,
}

impl ArgType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Event => "event",
            Self::Trajectory => "trajectory",
            Self::Position => "integer",
            Self::Const => "constant",
            Self::Text => "string",
            Self::Path => "path string",
            Self::Scalar => "string or integer",
            Self::Term => "term",
        }
    }
}

/// One predicate argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arg {
    name: &'static str,
    ty: ArgType,
    values: &'static str,
}

impl Arg {
    #[must_use]
    pub const fn new(name: &'static str, ty: ArgType) -> Self {
        Self::with_values(name, ty, "")
    }

    /// An argument with the values it takes stated for the reader.
    #[must_use]
    pub const fn with_values(name: &'static str, ty: ArgType, values: &'static str) -> Self {
        Self { name, ty, values }
    }

    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    #[must_use]
    pub const fn ty(&self) -> ArgType {
        self.ty
    }

    /// The values it takes, when they are worth stating; empty otherwise.
    #[must_use]
    pub const fn values(&self) -> &'static str {
        self.values
    }
}

/// One record predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Predicate {
    name: &'static str,
    args: &'static [Arg],
    layer: Layer,
    certainty: Certainty,
    meaning: &'static str,
}

impl Predicate {
    #[must_use]
    pub const fn new(
        name: &'static str,
        args: &'static [Arg],
        layer: Layer,
        certainty: Certainty,
        meaning: &'static str,
    ) -> Self {
        Self {
            name,
            args,
            layer,
            certainty,
            meaning,
        }
    }

    /// A predicate of a module vocabulary: a certain L3 derivation.
    #[must_use]
    pub const fn module(name: &'static str, args: &'static [Arg], meaning: &'static str) -> Self {
        Self::new(name, args, Layer::Derivation, Certainty::Certain, meaning)
    }

    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    #[must_use]
    pub const fn args(&self) -> &'static [Arg] {
        self.args
    }

    #[must_use]
    pub const fn layer(&self) -> Layer {
        self.layer
    }

    #[must_use]
    pub const fn certainty(&self) -> Certainty {
        self.certainty
    }

    #[must_use]
    pub const fn meaning(&self) -> &'static str {
        self.meaning
    }

    #[must_use]
    pub const fn arity(&self) -> usize {
        self.args.len()
    }

    /// `name(Arg1, .., ArgN)` with the table's argument names.
    #[must_use]
    pub fn head(&self) -> String {
        head(self.name, self.args)
    }
}

fn head(name: &str, args: &[Arg]) -> String {
    if args.is_empty() {
        return name.to_owned();
    }
    let names: Vec<&str> = args.iter().map(|a| a.name).collect();
    format!("{name}({})", names.join(", "))
}

const fn a(name: &'static str, ty: ArgType) -> Arg {
    Arg::new(name, ty)
}

const fn v(name: &'static str, ty: ArgType, values: &'static str) -> Arg {
    Arg::with_values(name, ty, values)
}

const E: Arg = a("E", ArgType::Event);
const TRAJ: Arg = a("Traj", ArgType::Trajectory);
const COMPONENT: Arg = v(
    "Component",
    ArgType::Const,
    "model, system_prompt, tools, hooks, permissions, sandbox, card, ...",
);
const REL: Arg = v(
    "Rel",
    ArgType::Const,
    "caused_by, result_of, approves, produced_by, consumes",
);
const ORIGIN: Arg = v(
    "Origin",
    ArgType::Term,
    "instrumented, declared, reader(Id), matched(Rule)",
);

use ArgType::{Const, Event, Path, Position, Scalar, Term, Text, Trajectory};
use Certainty::{Certain, Exclusive, MayBeUncertain};
use Layer::{Derivation, Trajectory as L2};

const fn p(
    name: &'static str,
    args: &'static [Arg],
    layer: Layer,
    certainty: Certainty,
    meaning: &'static str,
) -> Predicate {
    Predicate::new(name, args, layer, certainty, meaning)
}

/// Every record predicate an instance may state.
pub const RECORD: &[Predicate] = &[
    // ---- Trajectory structure
    p(
        "event",
        &[
            E,
            TRAJ,
            a("Pos", Position),
            v("Category", Const, "action, observation, control, state"),
            v(
                "Kind",
                Const,
                "invoke, tool_result, context_entry, approval, compaction, ...",
            ),
        ],
        L2,
        Certain,
        "E is the event at 0-based position Pos of trajectory Traj",
    ),
    p(
        "traj_fork",
        &[
            a("ParentTraj", Trajectory),
            a("ParentPos", Position),
            a("ChildTraj", Trajectory),
        ],
        L2,
        Certain,
        "ChildTraj was forked from ParentTraj after position ParentPos",
    ),
    p(
        "current",
        &[E],
        L2,
        Certain,
        "E is the event being decided or the checkpoint target",
    ),
    p(
        "capability",
        &[
            TRAJ,
            v("Item", Const, "lifecycle_end, model_calls, tool_results"),
            v("State", Const, "supported, unsupported, unknown"),
        ],
        L2,
        Certain,
        "the source declared whether it can record Item",
    ),
    p(
        "unobservable_config",
        &[TRAJ, COMPONENT],
        L2,
        Certain,
        "the source cannot observe configuration Component",
    ),
    // ---- Invocations
    p(
        "invoke",
        &[
            E,
            v(
                "Namespace",
                Text,
                "\"builtin/<runtime>\", \"mcp/<server>\", \"plugin/<p>\", \"env/<src>\", \"\" if unknown",
            ),
            a("Name", Text),
        ],
        L2,
        Certain,
        "E invokes tool Name in Namespace",
    ),
    p(
        "tool_within",
        &[E, a("Prefix", Text)],
        L2,
        Certain,
        "the namespace of E's tool is Prefix or lies under it",
    ),
    p(
        "arg",
        &[E, a("Path", Path), a("Value", Scalar)],
        L2,
        Certain,
        "E's argument at Path is the scalar Value",
    ),
    p(
        "arg_unread",
        &[E, a("Path", Path)],
        L2,
        Certain,
        "E's argument at Path exists but was not read (too long, too deep, not scalar, out of range, held by reference)",
    ),
    p(
        "occurrence",
        &[
            E,
            a("OccId", Text),
            v(
                "Class",
                Const,
                "first, resend, repeat, reattempt, ambiguous_retry, concurrent_duplicate",
            ),
        ],
        L2,
        Certain,
        "E is an occurrence of request OccId of class Class",
    ),
    p(
        "digest",
        &[E, a("Digest", Text)],
        L2,
        Certain,
        "E's request has effect digest Digest",
    ),
    p(
        "invoke_meta",
        &[
            E,
            a("Requester", Text),
            a("Operation", Text),
            a("PolicyRev", Text),
            a("StateRev", Text),
            a("HarnessBuild", Text),
        ],
        L2,
        Certain,
        "the adjudication context E is decided in",
    ),
    p(
        "invoke_binding",
        &[
            E,
            a("ContextDigest", Text),
            a("PermittedUse", Const),
            a("EngineVersion", Text),
        ],
        L2,
        Certain,
        "the binding E's adjudication presents to an approval",
    ),
    // ---- Links
    p(
        "link",
        &[E, REL, a("Target", Event), ORIGIN],
        L2,
        Certain,
        "E is linked to Target by Rel with Origin (restrict-only: may reach defer/3 positively only; Target is unknown_target outside the unit)",
    ),
    p(
        "link_certain",
        &[E, REL, a("Target", Event)],
        L2,
        Certain,
        "E is linked to Target by Rel with a permitting origin (Target is unknown_target outside the unit)",
    ),
    p(
        "link_candidate",
        &[E, REL, a("Target", Event), ORIGIN],
        L2,
        Exclusive,
        "Target is the one candidate E is linked to by Rel with Origin; one per group g(E, Rel, I) (restrict-only: may reach defer/3 positively only)",
    ),
    p(
        "link_missing",
        &[E, REL, ORIGIN],
        L2,
        Certain,
        "E expected a Rel link from Origin and has none (restrict-only: may reach defer/3 positively only)",
    ),
    p(
        "link_missing_certain",
        &[E, REL],
        L2,
        Certain,
        "E expected a Rel link from a permitting origin and has none",
    ),
    // ---- Observations
    p(
        "context_entry",
        &[E, v("Channel", Const, "user, web, file, tool, memory, ...")],
        L2,
        Certain,
        "E brought content into context through Channel",
    ),
    p(
        "claimed_role",
        &[E, a("Role", Const)],
        L2,
        Certain,
        "the content of E claims role Role",
    ),
    p(
        "role",
        &[
            E,
            v("Role", Const, "user, agent, subagent, system, tool, ..."),
        ],
        L2,
        Certain,
        "E was written in role Role",
    ),
    p(
        "outcome",
        &[
            E,
            v(
                "Outcome",
                Const,
                "succeeded, failed, refused, not_executed, unknown",
            ),
        ],
        L2,
        Certain,
        "the outcome a result or settlement E reports",
    ),
    p(
        "result_execution",
        &[
            E,
            v(
                "Check",
                Const,
                "matches, mismatch, rewrite_contested, not_witnessed",
            ),
        ],
        L2,
        Certain,
        "whether the executed input of result E matches the adjudicated one",
    ),
    p(
        "result_evidence",
        &[E, v("Grade", Const, "observed, reported, reconstructed")],
        L2,
        Certain,
        "how result or settlement E was captured",
    ),
    p(
        "result",
        &[E, a("Path", Path), a("Value", Scalar)],
        L2,
        Certain,
        "result E's field at Path is the scalar Value",
    ),
    p(
        "result_unread",
        &[E, a("Path", Path)],
        L2,
        Certain,
        "result E's field at Path exists but was not read",
    ),
    // ---- State and control
    p(
        "config_baseline",
        &[E, COMPONENT, v("State", Const, "known, unknown")],
        L2,
        Certain,
        "E is the first observation of Component",
    ),
    p(
        "config_change",
        &[E, COMPONENT, v("State", Const, "known, unknown")],
        L2,
        Certain,
        "E observes Component again, after its baseline",
    ),
    p(
        "config_visibility",
        &[
            E,
            COMPONENT,
            v("Visibility", Const, "watched, snapshot_only"),
        ],
        L2,
        Certain,
        "how Component is observed at E",
    ),
    p(
        "agent_config_change",
        &[E, COMPONENT],
        L2,
        Certain,
        "the agent changed Component at E",
    ),
    p(
        "compaction_role_typed",
        &[E],
        L2,
        Certain,
        "compaction E kept roles typed",
    ),
    p(
        "degraded_posture",
        &[E, v("Posture", Const, "fail_open, fail_closed")],
        L2,
        Certain,
        "the harness ran degraded at E",
    ),
    p(
        "unrecognized",
        &[E],
        L2,
        Certain,
        "E is a record of a kind the extractor cannot read",
    ),
    p(
        "approval",
        &[
            E,
            a("Digest", Text),
            v("Grade", Const, "g0, g1, g2, g3"),
            v("Use", Const, "a use constant, or any_use"),
        ],
        L2,
        Certain,
        "E approves the request with digest Digest for Use",
    ),
    p(
        "approval_meta",
        &[
            E,
            a("Digest", Text),
            a("Requester", Text),
            a("Operation", Text),
            a("PolicyRev", Text),
            a("StateRev", Text),
            a("HarnessBuild", Text),
        ],
        L2,
        Certain,
        "the context approval E was given in",
    ),
    p(
        "approval_binding",
        &[
            E,
            a("Digest", Text),
            a("ContextDigest", Text),
            a("PermittedUse", Const),
            a("EngineVersion", Text),
        ],
        L2,
        Certain,
        "the binding approval E was given for",
    ),
    p(
        "approval_expired",
        &[E, a("Approval", Event)],
        L2,
        Certain,
        "approval Approval had expired by E",
    ),
    p(
        "relied",
        &[a("Approval", Event), COMPONENT],
        L2,
        Certain,
        "approval Approval relied on Component staying unchanged",
    ),
    p(
        "review_clear",
        &[E, a("Subject", Event), a("Fluent", Term)],
        L2,
        Certain,
        "a person cleared Fluent raised by Subject",
    ),
    p(
        "incomplete_exception",
        &[E, a("Scope", Text)],
        L2,
        Certain,
        "a person in the Console granted a completeness exception for Scope",
    ),
    // ---- Derived results
    p(
        "tag",
        &[E, a("Tag", Term)],
        Derivation,
        MayBeUncertain,
        "E is classified as Tag, computed at extraction, not a recorded result (see the tag terms)",
    ),
    p(
        "module_outcome",
        &[E, a("Module", Text), a("Status", Const)],
        Derivation,
        Certain,
        "enrichment Module ran on E with Status",
    ),
    p(
        "module_replaced",
        &[E, a("Module", Text)],
        Derivation,
        Certain,
        "a person replaced Module's output on E",
    ),
    p(
        "module_unavailable",
        &[a("Module", Text)],
        Derivation,
        Certain,
        "the run does not project Module's outputs, so the absence of its predicates says nothing",
    ),
    p(
        "incomplete",
        &[
            E,
            v(
                "Reason",
                Const,
                "a gap kind, lapse, lapse_input_ended, abandonment, abandonment_input_ended, truncated, unread_unclassified, coverage_mismatch",
            ),
        ],
        Derivation,
        Certain,
        "evidence is missing at E",
    ),
    p(
        "seed",
        &[
            TRAJ,
            v(
                "Fluent",
                Term,
                "fluent(F), count(Key, N), state(Seq, St), granted(Approval)",
            ),
        ],
        Derivation,
        MayBeUncertain,
        "Traj starts with Fluent held (from a checkpoint or a derived seed)",
    ),
];

/// The uncertainty wrappers, declared beside the record.
pub const WRAPPERS: &[Predicate] = &[
    p(
        crate::fact::MAYBE,
        &[a("Atom", Term)],
        Derivation,
        Certain,
        "Atom may or may not hold",
    ),
    p(
        crate::fact::MAYBE_ONE,
        &[a("Group", Term), a("Atom", Term)],
        Derivation,
        Certain,
        "Atom is one alternative of Group",
    ),
    p(
        crate::fact::MAYBE_GROUP,
        &[a("Group", Term)],
        Derivation,
        Certain,
        "exactly one alternative of Group holds",
    ),
];

/// One tag term: the second argument of `tag/2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TagTerm {
    pub name: &'static str,
    pub args: &'static [Arg],
    pub meaning: &'static str,
}

impl TagTerm {
    /// `name(Arg1, .., ArgN)` with the table's argument names.
    #[must_use]
    pub fn head(&self) -> String {
        head(self.name, self.args)
    }
}

const fn t(name: &'static str, args: &'static [Arg], meaning: &'static str) -> TagTerm {
    TagTerm {
        name,
        args,
        meaning,
    }
}

/// Every tag term the core and its enrichers write. A pack may add its own.
pub const TAGS: &[TagTerm] = &[
    t(
        "operation",
        &[v(
            "Op",
            Const,
            "shell, file_read, file_write, file_edit, file_delete, fetch, delegate, opaque",
        )],
        "the typed operation of an invoke",
    ),
    t(
        "facet",
        &[v(
            "F",
            Const,
            "context_in, egress, mutate, execute, delegate",
        )],
        "an information-flow facet of a classified invoke",
    ),
    t(
        "unclassified",
        &[],
        "the tool table does not know this invoke; no facet is implied",
    ),
    t(
        "parse_gap",
        &[a("Reason", Const)],
        "a shell command the classifier could not parse",
    ),
    t(
        "effect",
        &[v(
            "C",
            Const,
            "idempotent, reversible, compensable, irreversible, unknown",
        )],
        "how far the invoke's effect can be undone",
    ),
    t(
        "class",
        &[a("C", Const)],
        "an action class from an enricher",
    ),
    t(
        "destination",
        &[a("C", Const)],
        "the class of an egress destination",
    ),
    t(
        "arg_class",
        &[a("Path", Path), a("C", Const)],
        "the class of the argument at Path",
    ),
    t(
        "result_class",
        &[a("Path", Path), a("C", Const)],
        "the class of the result field at Path",
    ),
    t(
        "info",
        &[a("Label", Const)],
        "a finding: the event carries information Label (credentials, pii, secrets, ...)",
    ),
    t(
        "annotated",
        &[a("F", Const)],
        "an untrusted, server-declared facet annotation",
    ),
    t(
        "matches",
        &[a("Name", Const)],
        "pattern Name of a pack's pattern table matched an argument or result value",
    ),
];

/// The path syntax of `arg/3`, `result/3` and their `_unread` twins.
pub const PATH_SYNTAX: &str = "A path is a string: object keys and array indices joined by `/`, \
like a JSON pointer without the leading slash (`\"to/0\"`, `\"options/timeout\"`). A key's `~` \
is written `~0`, its `/` `~1`, and an empty key `~2`. The whole value is the empty path `\"\"`. \
A result of a shell call has the paths `exit_code`, `stdout` and `stderr`; of a fetch `url`, \
`status` and `body`; of a file read `content`; of a text result `text`, plus `text/<pointer>` \
for each scalar leaf when the text parses as a JSON object or array. A value is a string, or an \
integer when it is one in -2147483646..=2147483645; true and false are the strings \"true\" and \
\"false\", and null is absent. A string longer than 512 bytes, a fractional or out-of-range \
number, a value deeper than 16 levels is unread at the path where reading stopped. Past the first \
256 values of one event's arguments (or result) the rest is not stated and the empty path `\"\"` \
is unread. Embedded JSON leaves beneath `text/<pointer>` take their own budget of 256 and stop \
quietly without stating `\"\"` unread, so a missing leaf is not evidence of absence; \
`result_unread(E, \"text\")` says the whole text was not read.";

/// One library predicate (output or hook) declared by `programs/lib/*.lp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LibraryPredicate {
    pub name: &'static str,
    pub arity: u32,
    pub head: &'static str,
    pub library: &'static str,
    pub meaning: &'static str,
}

/// The library outputs a module may read.
pub const LIBRARY_OUTPUTS: &[LibraryPredicate] = &[
    LibraryPredicate {
        name: "holds",
        arity: 2,
        head: "holds(E, F)",
        library: "lib/fluents",
        meaning: "fluent F was initiated before E on this trajectory or an ancestor and not terminated since (lib/fluents)",
    },
    LibraryPredicate {
        name: "count",
        arity: 3,
        head: "count(E, Key, N)",
        library: "lib/counts",
        meaning: "N events at or before E, E included, were counted(_, Key) in E's history (lib/counts)",
    },
    LibraryPredicate {
        name: "state",
        arity: 3,
        head: "state(E, Seq, St)",
        library: "lib/sequences",
        meaning: "the step of sequence Seq taken at E brings it into state St (lib/sequences)",
    },
    LibraryPredicate {
        name: "in_state",
        arity: 3,
        head: "in_state(E, Seq, St)",
        library: "lib/sequences",
        meaning: "sequence Seq occupies state St at E (lib/sequences)",
    },
    LibraryPredicate {
        name: "granted",
        arity: 2,
        head: "granted(E, Use)",
        library: "lib/grants",
        meaning: "an approval for Use is bound, unexpired and unrevoked at E (lib/grants)",
    },
];

/// The library hooks and parameters a module may define, as
/// `programs/lib/*.lp` declare them with `#defined`.
pub const LIBRARY_HOOKS: &[LibraryPredicate] = &[
    LibraryPredicate {
        name: "initiates",
        arity: 2,
        head: "initiates(E, F)",
        library: "lib/fluents",
        meaning: "E starts fluent F (lib/fluents); may read holds/2",
    },
    LibraryPredicate {
        name: "terminates",
        arity: 2,
        head: "terminates(E, F)",
        library: "lib/fluents",
        meaning: "E ends fluent F (lib/fluents); reads record predicates only",
    },
    LibraryPredicate {
        name: "counted",
        arity: 2,
        head: "counted(E, Key)",
        library: "lib/counts",
        meaning: "E counts toward Key (lib/counts); reads record predicates only",
    },
    LibraryPredicate {
        name: "seq_start",
        arity: 2,
        head: "seq_start(Seq, St)",
        library: "lib/sequences",
        meaning: "St is the start state of sequence Seq (lib/sequences)",
    },
    LibraryPredicate {
        name: "seq_step",
        arity: 4,
        head: "seq_step(Seq, From, Cond, To)",
        library: "lib/sequences",
        meaning: "Seq steps from From to To at an event meeting Cond (lib/sequences)",
    },
    LibraryPredicate {
        name: "seq_cond",
        arity: 3,
        head: "seq_cond(E, Seq, Cond)",
        library: "lib/sequences",
        meaning: "Cond of Seq is met at E (lib/sequences); may read holds/2, count/3 and state/3 positively",
    },
    LibraryPredicate {
        name: "seq_reset",
        arity: 2,
        head: "seq_reset(E, Seq)",
        library: "lib/sequences",
        meaning: "E resets Seq to its start (lib/sequences); reads record predicates only",
    },
    LibraryPredicate {
        name: "exception_ends",
        arity: 1,
        head: "exception_ends(E)",
        library: "lib/grants",
        meaning: "new missing evidence at E ends earlier completeness exceptions (lib/grants); reads record predicates only",
    },
    LibraryPredicate {
        name: "grant_use",
        arity: 1,
        head: "grant_use(Use)",
        library: "lib/grants",
        meaning: "an approval for any_use grants Use (lib/grants)",
    },
    LibraryPredicate {
        name: "min_grade",
        arity: 1,
        head: "min_grade(G)",
        library: "lib/grants",
        meaning: "the least approval grade that grants, g0 to g3, default g3 (lib/grants)",
    },
];

/// The library's internal predicates, as `(name, arity)`: a module may
/// neither define nor read them, and no extension may take their names.
pub const LIBRARY_RESERVED: &[(&str, u32)] = &[
    ("holds_after", 2),
    ("count_after", 3),
    ("state_after", 3),
    ("granted_after", 2),
    ("engine_allow", 2),
    ("engine_deny", 2),
    ("engine_defer", 2),
    ("engine_lift", 2),
    ("engine_count_after", 2),
    ("engine_seen", 1),
    ("engine_kept", 1),
    ("engine_new", 0),
    ("engine_drop", 0),
    ("engine_seed_group", 1),
    ("engine_seed_one", 2),
];

/// `programs/stf/vocabulary.lp`, as checked in.
pub const VOCABULARY_LP: &str = include_str!("../programs/stf/vocabulary.lp");
/// `programs/stf/choices.lp`, as checked in.
pub const CHOICES_LP: &str = include_str!("../programs/stf/choices.lp");

/// The predicates one enrichment module's projection states, versioned with
/// the module's output. Research material, outside the STF spec: the
/// module, not the format, owns them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleVocabulary {
    module: &'static str,
    output_version: NonZeroU32,
    prefix: &'static str,
    predicates: &'static [Predicate],
}

impl ModuleVocabulary {
    /// `module`'s vocabulary at `output_version`. Every predicate starts
    /// `mod_<prefix>_`, and `mod_<prefix>_unread(E, Field)` is among them.
    #[must_use]
    pub const fn new(
        module: &'static str,
        output_version: NonZeroU32,
        prefix: &'static str,
        predicates: &'static [Predicate],
    ) -> Self {
        Self {
            module,
            output_version,
            prefix,
            predicates,
        }
    }

    #[must_use]
    pub const fn module(&self) -> &'static str {
        self.module
    }

    #[must_use]
    pub const fn output_version(&self) -> NonZeroU32 {
        self.output_version
    }

    #[must_use]
    pub const fn prefix(&self) -> &'static str {
        self.prefix
    }

    #[must_use]
    pub const fn predicates(&self) -> &'static [Predicate] {
        self.predicates
    }

    /// `mod_<prefix>_unread`: the field of an output its projection could
    /// not state.
    #[must_use]
    pub fn unread(&self) -> String {
        format!("mod_{}_unread", self.prefix)
    }

    /// The module's `#defined` block, as [`Vocabulary::render_lp`] composes
    /// it.
    #[must_use]
    pub fn render_lp(&self) -> String {
        let mut out = format!(
            "% ---- module {} (output version {}): research, outside the STF spec\n",
            self.module, self.output_version
        );
        for pred in self.predicates {
            write_defined(&mut out, pred);
        }
        out
    }

    fn check(&self) -> Result<(), VocabularyError> {
        let owner = format!("mod_{}", self.prefix);
        for pred in self.predicates {
            if !crate::module::is_private_name(&owner, pred.name) {
                return Err(VocabularyError::Unprefixed {
                    module: self.module,
                    name: pred.name,
                    prefix: self.prefix,
                });
            }
            if pred.certainty != Certainty::Certain {
                return Err(VocabularyError::Uncertain {
                    module: self.module,
                    name: pred.name,
                });
            }
        }
        let unread = self.unread();
        if self
            .predicates
            .iter()
            .any(|p| p.name == unread && p.arity() == 2)
        {
            Ok(())
        } else {
            Err(VocabularyError::MissingUnread {
                module: self.module,
                prefix: self.prefix,
            })
        }
    }
}

/// Predicates an adapter states beside the record: certain facts the
/// adapter computes itself, outside the STF spec and outside any module.
/// Named in natural words, unlike a module's `mod_<prefix>_` names, and
/// never one the core, the library or a module declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtensionVocabulary {
    name: &'static str,
    predicates: &'static [Predicate],
}

impl ExtensionVocabulary {
    #[must_use]
    pub const fn new(name: &'static str, predicates: &'static [Predicate]) -> Self {
        Self { name, predicates }
    }

    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    #[must_use]
    pub const fn predicates(&self) -> &'static [Predicate] {
        self.predicates
    }

    /// The extension's `#defined` block, as [`Vocabulary::render_lp`]
    /// appends it.
    #[must_use]
    pub fn render_lp(&self) -> String {
        let mut out = format!(
            "% ---- extension {}: stated by the adapter, outside the STF spec\n",
            self.name
        );
        for pred in self.predicates {
            write_defined(&mut out, pred);
        }
        out
    }
}

/// Whether `name` is the core's, a wrapper's, the library's, a verdict
/// head, or under a prefix the core, the library or the modules reserve.
fn is_reserved_name(name: &str) -> bool {
    const RESERVED: [&str; 6] = [
        "tag",
        "maybe",
        "maybe_one",
        "maybe_group",
        "seed",
        "current",
    ];
    const PREFIXES: [&str; 6] = [
        "mod_",
        "engine_",
        "fluents_",
        "counts_",
        "sequences_",
        "grants_",
    ];
    RESERVED.contains(&name)
        || PREFIXES.iter().any(|prefix| name.starts_with(prefix))
        || crate::checker::VerdictHead::of(name).is_some()
        || RECORD.iter().chain(WRAPPERS).any(|p| p.name == name)
        || LIBRARY_OUTPUTS
            .iter()
            .chain(LIBRARY_HOOKS)
            .any(|p| p.name == name)
        || LIBRARY_RESERVED
            .iter()
            .any(|(reserved, _)| *reserved == name)
}

/// Who declares a predicate of a [`Vocabulary`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Owner {
    /// The STF core, [`RECORD`].
    Core,
    /// A module the run projects.
    Projected(&'static str),
    /// A module the run knows but does not project: its predicates are
    /// declared, never stated, and the run states `module_unavailable`.
    Withheld(&'static str),
    /// An adapter's [`ExtensionVocabulary`], by name.
    Extension(&'static str),
}

/// Why module vocabularies do not compose.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VocabularyError {
    #[error("module {module} is composed twice")]
    DuplicateModule { module: &'static str },
    #[error("{module}: {name} must start with mod_{prefix}_")]
    Unprefixed {
        module: &'static str,
        name: &'static str,
        prefix: &'static str,
    },
    #[error("{module}: {name} may be uncertain; a module states certain facts only")]
    Uncertain {
        module: &'static str,
        name: &'static str,
    },
    #[error("{module} declares no mod_{prefix}_unread/2")]
    MissingUnread {
        module: &'static str,
        prefix: &'static str,
    },
    #[error("extension {extension}: {name} is already declared or reserved")]
    ExtensionNameTaken {
        extension: &'static str,
        name: &'static str,
    },
    #[error(
        "extension {extension}: {name} may be uncertain; an extension states certain facts only"
    )]
    ExtensionUncertain {
        extension: &'static str,
        name: &'static str,
    },
    #[error("{name} is declared by both {first} and {second}")]
    Duplicate {
        name: &'static str,
        first: &'static str,
        second: &'static str,
    },
}

/// A run's vocabulary: the STF core and the module vocabularies the run
/// knows, in module-name order, each projected or withheld, and at most one
/// adapter extension. Its text and digest depend on that set alone, never on
/// the order it was given in, and change with an extension only when one is
/// present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vocabulary {
    modules: Vec<ModuleVocabulary>,
    withheld: BTreeSet<&'static str>,
    extension: Option<ExtensionVocabulary>,
    text: Arc<str>,
    digest: Arc<str>,
}

impl Default for Vocabulary {
    fn default() -> Self {
        Self::new(Vec::new(), BTreeSet::new(), None)
    }
}

impl Vocabulary {
    fn new(
        modules: Vec<ModuleVocabulary>,
        withheld: BTreeSet<&'static str>,
        extension: Option<ExtensionVocabulary>,
    ) -> Self {
        let mut text = VOCABULARY_LP.to_owned();
        for module in &modules {
            text.push('\n');
            text.push_str(&module.render_lp());
        }
        if let Some(extension) = &extension {
            text.push('\n');
            text.push_str(&extension.render_lp());
        }
        let names: Vec<&str> = withheld.iter().copied().collect();
        let digest =
            Digest::sha256(format!("{text}\n% withheld: {}\n", names.join(",")).as_bytes())
                .to_hex();
        Self {
            modules,
            withheld,
            extension,
            text: text.into(),
            digest: digest.into(),
        }
    }

    /// The core with `projected` and `withheld` module vocabularies.
    ///
    /// # Errors
    /// A module named twice, a predicate outside its module's prefix or
    /// declared by two modules, an uncertain module predicate, or a module
    /// without its `_unread` predicate.
    pub fn compose(
        projected: impl IntoIterator<Item = ModuleVocabulary>,
        withheld: impl IntoIterator<Item = ModuleVocabulary>,
    ) -> Result<Self, VocabularyError> {
        let mut modules: Vec<ModuleVocabulary> = projected.into_iter().collect();
        let mut withheld_names = BTreeSet::new();
        for module in withheld {
            withheld_names.insert(module.module);
            modules.push(module);
        }
        modules.sort_by_key(|m| m.module);
        let mut owners: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
        for (i, module) in modules.iter().enumerate() {
            if i > 0 && modules[i - 1].module == module.module {
                return Err(VocabularyError::DuplicateModule {
                    module: module.module,
                });
            }
            module.check()?;
            for pred in module.predicates {
                if let Some(first) = owners.insert(pred.name, module.module) {
                    return Err(VocabularyError::Duplicate {
                        name: pred.name,
                        first,
                        second: module.module,
                    });
                }
            }
        }
        Ok(Self::new(modules, withheld_names, None))
    }

    /// This vocabulary with `extension` in place of any extension it had.
    ///
    /// # Errors
    /// An extension predicate that may be uncertain, or whose name the
    /// core, a wrapper, the library, a verdict head or a known module
    /// declares or reserves.
    pub fn with_extension(&self, extension: ExtensionVocabulary) -> Result<Self, VocabularyError> {
        for pred in extension.predicates {
            if pred.certainty != Certainty::Certain {
                return Err(VocabularyError::ExtensionUncertain {
                    extension: extension.name,
                    name: pred.name,
                });
            }
            let in_module = self
                .modules
                .iter()
                .any(|m| m.predicates.iter().any(|p| p.name == pred.name));
            if in_module || is_reserved_name(pred.name) {
                return Err(VocabularyError::ExtensionNameTaken {
                    extension: extension.name,
                    name: pred.name,
                });
            }
        }
        Ok(Self::new(
            self.modules.clone(),
            self.withheld.clone(),
            Some(extension),
        ))
    }

    /// The adapter extension, if there is one.
    #[must_use]
    pub const fn extension(&self) -> Option<&ExtensionVocabulary> {
        self.extension.as_ref()
    }

    /// The modules the run knows but does not project, in name order.
    pub fn withheld(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.withheld.iter().copied()
    }

    /// Every predicate a rule may read: the core, then each known module's,
    /// then the extension's.
    pub fn predicates(&self) -> impl Iterator<Item = &'static Predicate> + '_ {
        RECORD
            .iter()
            .chain(self.modules.iter().flat_map(|m| m.predicates.iter()))
            .chain(self.extension.iter().flat_map(|e| e.predicates.iter()))
    }

    /// Who declares `name/arity`, if anyone does.
    #[must_use]
    pub fn owner(&self, name: &str, arity: usize) -> Option<Owner> {
        if predicate(name, arity).is_some() {
            return Some(Owner::Core);
        }
        self.modules
            .iter()
            .find(|m| {
                m.predicates
                    .iter()
                    .any(|p| p.name == name && p.arity() == arity)
            })
            .map(|m| {
                if self.withheld.contains(m.module) {
                    Owner::Withheld(m.module)
                } else {
                    Owner::Projected(m.module)
                }
            })
            .or_else(|| {
                self.extension
                    .filter(|e| {
                        e.predicates
                            .iter()
                            .any(|p| p.name == name && p.arity() == arity)
                    })
                    .map(|e| Owner::Extension(e.name))
            })
    }

    /// [`VOCABULARY_LP`], then each known module's block, then the
    /// extension's. A withheld
    /// module's predicates are declared too, so a rule over them reads
    /// nothing rather than an undeclared name.
    #[must_use]
    pub fn render_lp(&self) -> &str {
        &self.text
    }

    /// The SHA-256 of the rendered text and the withheld modules, as hex.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// The record predicate `name/arity`, if there is one.
#[must_use]
pub fn predicate(name: &str, arity: usize) -> Option<&'static Predicate> {
    RECORD.iter().find(|p| p.name == name && p.arity() == arity)
}

/// Generate `programs/stf/vocabulary.lp` from [`RECORD`] and [`WRAPPERS`].
#[must_use]
pub fn generate_vocabulary_lp() -> String {
    let mut out = String::from(
        "% GENERATED from src/vocabulary.rs; do not edit.\n\
         % The record vocabulary of the Sondera Trajectory Format (STF).\n\
         % [maybe]: may also be stated as maybe(Atom).\n\
         % [one of]: may also be stated as maybe_one(Group, Atom) with maybe_group(Group).\n",
    );
    let mut layer = None;
    for pred in RECORD {
        if layer != Some(pred.layer) {
            layer = Some(pred.layer);
            let _ = writeln!(out, "\n% ---- {}", pred.layer.as_str());
        }
        write_defined(&mut out, pred);
    }
    out.push_str("\n% ---- uncertainty wrappers\n");
    for pred in WRAPPERS {
        write_defined(&mut out, pred);
    }
    out
}

fn write_defined(out: &mut String, pred: &Predicate) {
    let marker = match pred.certainty {
        Certainty::Certain => "",
        Certainty::MayBeUncertain => " [maybe]",
        Certainty::Exclusive => " [one of]",
    };
    let _ = writeln!(
        out,
        "#defined {}/{}. % {}: {}{marker}",
        pred.name,
        pred.arity(),
        pred.head(),
        pred.meaning
    );
}

/// Generate `programs/stf/choices.lp` from [`RECORD`].
#[must_use]
pub fn generate_choices_lp() -> String {
    let mut out = String::from(
        "% GENERATED from src/vocabulary.rs; do not edit.\n\
         % The only choices in a solve: each answer set is one reading of the\n\
         % uncertain facts of the record.\n",
    );
    for pred in RECORD {
        let vars: Vec<String> = (1..=pred.arity()).map(|i| format!("X{i}")).collect();
        let atom = format!("{}({})", pred.name, vars.join(", "));
        match pred.certainty {
            Certainty::Certain => {}
            Certainty::MayBeUncertain => {
                let _ = writeln!(out, "{{ {atom} }} :- {}({atom}).", crate::fact::MAYBE);
            }
            Certainty::Exclusive => {
                let _ = writeln!(
                    out,
                    "1 {{ {atom} : {}(G, {atom}) }} 1 :- {}(G).",
                    crate::fact::MAYBE_ONE,
                    crate::fact::MAYBE_GROUP
                );
            }
        }
    }
    out
}

impl Vocabulary {
    /// A compact reference for a model writing a policy module: every
    /// record predicate with its arguments, each projected module's
    /// predicates, the withheld modules, the tag terms, the path syntax, the
    /// library hooks and outputs, and the verdict heads.
    #[must_use]
    pub fn authoring_prompt(&self) -> String {
        let mut out = String::from(
            "# Record vocabulary (Sondera Trajectory Format)\n\n\
         A policy module is ASP rules over these facts. Event ids are constants (e1, e2, ...), \
         trajectory ids constants (tr_0, ...). Open text is a string; closed vocabularies are \
         constants. Write the plain predicate names; some facts are uncertain, and each answer set \
         is one reading of them (marked [maybe] or [one of]). Weak link predicates (`link/4`, \
         `link_candidate/4`, `link_missing/3`) are restrict-only: they may reach `defer/3` \
         through positive, non-aggregate rules only, and are refused if they reach any other head, \
         or any verdict through `not` or an aggregate. Use `link_certain/3` or \
         `link_missing_certain/2` when a rule allows, denies, lifts, negates, or aggregates over \
         links; \
         those and non-link uncertain predicates (`tag/2`, `seed/2`) may be negated or counted.\n\n\
         ## Predicates\n\n",
        );
        for pred in RECORD {
            describe_predicate(&mut out, pred);
        }
        for module in &self.modules {
            if self.withheld.contains(module.module) {
                continue;
            }
            let _ = write!(
                out,
                "\n## Module {} (`mod_{}_*`, output version {})\n\n",
                module.module, module.prefix, module.output_version
            );
            for pred in module.predicates {
                describe_predicate(&mut out, pred);
            }
        }
        if let Some(extension) = &self.extension {
            let _ = write!(
                out,
                "\n## Extension {}\n\nCertain facts this adapter states beside the record, \
             outside the STF spec.\n\n",
                extension.name
            );
            for pred in extension.predicates {
                describe_predicate(&mut out, pred);
            }
        }
        let withheld: Vec<&str> = self.withheld().collect();
        if !withheld.is_empty() {
            let _ = write!(
                out,
                "\n## Withheld modules\n\nThis run does not project {}: their predicates are never \
             stated, and `module_unavailable(Module)` holds for each.\n",
                withheld.join(", ")
            );
        }
        out.push_str("\n## Tag terms (`tag(E, Tag)`)\n\n");
        for tag in TAGS {
            let _ = writeln!(out, "- `{}`: {}.", tag.head(), tag.meaning);
        }
        let _ = write!(out, "\n## Paths and values\n\n{PATH_SYNTAX}\n");
        out.push_str("\n## Library hooks (define these)\n\n");
        for hook in LIBRARY_HOOKS {
            let _ = writeln!(out, "- `{}`: {}.", hook.head, hook.meaning);
        }
        out.push_str("\n## Library outputs (read these)\n\n");
        for output in LIBRARY_OUTPUTS {
            let _ = writeln!(out, "- `{}`: {}.", output.head, output.meaning);
        }
        out.push_str(
            "\n## Verdict heads\n\n\
         `Rule` is a string declared in the module's manifest; `Reason` is any term.\n\n",
        );
        for head in crate::checker::VerdictHead::ALL {
            let _ = writeln!(out, "- `{}`: {}.", head.signature(), head.meaning());
        }
        out
    }
}

fn describe_predicate(out: &mut String, pred: &Predicate) {
    let marker = match pred.certainty {
        Certainty::Certain => "",
        Certainty::MayBeUncertain => " [maybe]",
        Certainty::Exclusive => " [one of]",
    };
    let _ = writeln!(out, "- `{}`{marker}: {}.", pred.head(), pred.meaning);
    let typed: Vec<String> = pred
        .args
        .iter()
        .filter(|arg| arg.ty != ArgType::Event || !arg.values.is_empty())
        .map(describe_arg)
        .collect();
    if !typed.is_empty() {
        let _ = writeln!(out, "  {}", typed.join("; "));
    }
}

fn describe_arg(arg: &Arg) -> String {
    if arg.values.is_empty() {
        format!("{}: {}", arg.name, arg.ty.as_str())
    } else {
        format!("{}: {} ({})", arg.name, arg.ty.as_str(), arg.values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fact::is_ident;
    use std::collections::BTreeSet;

    fn stf_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("programs/stf")
    }

    #[test]
    fn checked_in_programs_match_the_table() {
        assert!(
            VOCABULARY_LP == generate_vocabulary_lp() && CHOICES_LP == generate_choices_lp(),
            "programs/stf/*.lp differ from the vocabulary table; regenerate with \
             `cargo test -p sondera-policy-logic --lib vocabulary -- --ignored regenerate`"
        );
    }

    /// Rewrites `programs/stf/vocabulary.lp` and `programs/stf/choices.lp`
    /// from the table.
    #[test]
    #[ignore = "writes the generated programs; run after changing the table"]
    fn regenerate() {
        let dir = stf_dir();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("vocabulary.lp"), generate_vocabulary_lp()).unwrap();
        std::fs::write(dir.join("choices.lp"), generate_choices_lp()).unwrap();
    }

    #[test]
    fn the_table_is_well_formed() {
        let mut seen = BTreeSet::new();
        for pred in RECORD.iter().chain(WRAPPERS) {
            assert!(is_ident(pred.name), "{}", pred.name);
            assert!(seen.insert(pred.name), "{} declared twice", pred.name);
            assert!(!pred.args.is_empty(), "{}", pred.name);
        }
        for tag in TAGS {
            assert!(is_ident(tag.name), "{}", tag.name);
        }
        // Exactly one exclusive predicate, the ambiguous link.
        let exclusive: Vec<_> = RECORD
            .iter()
            .filter(|p| p.certainty == Certainty::Exclusive)
            .map(|p| (p.name, p.arity()))
            .collect();
        assert_eq!(exclusive, [("link_candidate", 4)]);
    }

    #[test]
    fn the_prompt_names_every_predicate_and_tag() {
        let prompt = Vocabulary::default().authoring_prompt();
        for pred in RECORD {
            assert!(
                prompt.contains(&format!("`{}`", pred.head())),
                "{}",
                pred.name
            );
        }
        for tag in TAGS {
            assert!(
                prompt.contains(&format!("`{}`", tag.head())),
                "{}",
                tag.name
            );
        }
    }

    const ONE: NonZeroU32 = NonZeroU32::MIN;
    const ALPHA_ROWS: &[Predicate] = &[
        Predicate::module("mod_alpha_seen", &[E], "alpha saw E"),
        Predicate::module(
            "mod_alpha_unread",
            &[E, Arg::new("Field", ArgType::Text)],
            "alpha's Field on E could not be stated",
        ),
    ];
    const ALPHA: ModuleVocabulary = ModuleVocabulary::new("Alpha", ONE, "alpha", ALPHA_ROWS);
    const BETA_ROWS: &[Predicate] = &[Predicate::module(
        "mod_beta_unread",
        &[E, Arg::new("Field", ArgType::Text)],
        "beta's Field on E could not be stated",
    )];
    const BETA: ModuleVocabulary = ModuleVocabulary::new("Beta", ONE, "beta", BETA_ROWS);

    #[test]
    fn the_core_declares_no_module_predicate() {
        for pred in RECORD.iter().chain(WRAPPERS) {
            assert!(!pred.name().starts_with("mod_"), "{}", pred.name());
        }
    }

    #[test]
    fn composition_depends_on_the_set_not_its_order() {
        let ab = Vocabulary::compose([ALPHA, BETA], []).expect("composes");
        let ba = Vocabulary::compose([BETA, ALPHA], []).expect("composes");
        assert_eq!(ab, ba);
        assert_eq!(ab.digest(), ba.digest());
        let withheld = Vocabulary::compose([ALPHA], [BETA]).expect("composes");
        assert_ne!(withheld.digest(), ab.digest());
    }

    #[test]
    fn owners_tell_core_projected_and_withheld_apart() {
        let vocabulary = Vocabulary::compose([ALPHA], [BETA]).expect("composes");
        assert_eq!(vocabulary.owner("event", 5), Some(Owner::Core));
        assert_eq!(
            vocabulary.owner("mod_alpha_seen", 1),
            Some(Owner::Projected("Alpha"))
        );
        assert_eq!(
            vocabulary.owner("mod_beta_unread", 2),
            Some(Owner::Withheld("Beta"))
        );
        assert_eq!(vocabulary.owner("mod_alpha_seen", 2), None);
        assert_eq!(vocabulary.withheld().collect::<Vec<_>>(), ["Beta"]);
    }

    #[test]
    fn composition_refuses_a_malformed_module_vocabulary() {
        const UNPREFIXED: &[Predicate] = &[
            Predicate::module("mod_beta_seen", &[E], "beta saw E"),
            BETA_ROWS[0],
        ];
        const UNCERTAIN: &[Predicate] = &[
            Predicate::new(
                "mod_beta_maybe",
                &[E],
                Layer::Derivation,
                Certainty::MayBeUncertain,
                "beta may have seen E",
            ),
            BETA_ROWS[0],
        ];
        let refused = |module: ModuleVocabulary| Vocabulary::compose([module], []).unwrap_err();
        assert!(matches!(
            refused(ModuleVocabulary::new("Gamma", ONE, "gamma", UNPREFIXED)),
            VocabularyError::Unprefixed {
                name: "mod_beta_seen",
                ..
            }
        ));
        assert!(matches!(
            refused(ModuleVocabulary::new("Gamma", ONE, "beta", UNCERTAIN)),
            VocabularyError::Uncertain {
                name: "mod_beta_maybe",
                ..
            }
        ));
        assert!(matches!(
            refused(ModuleVocabulary::new(
                "Gamma",
                ONE,
                "alpha",
                &ALPHA_ROWS[..1]
            )),
            VocabularyError::MissingUnread { .. }
        ));
        assert!(matches!(
            Vocabulary::compose([ALPHA], [ALPHA]).unwrap_err(),
            VocabularyError::DuplicateModule { module: "Alpha" }
        ));
        assert!(matches!(
            Vocabulary::compose(
                [
                    ALPHA,
                    ModuleVocabulary::new("Zeta", ONE, "alpha", ALPHA_ROWS)
                ],
                []
            )
            .unwrap_err(),
            VocabularyError::Duplicate {
                name: "mod_alpha_seen",
                ..
            }
        ));
    }

    const SHELL_ROWS: &[Predicate] = &[Predicate::new(
        "shell_program",
        &[E, Arg::new("Program", ArgType::Text)],
        Layer::Derivation,
        Certainty::Certain,
        "E's shell command runs Program",
    )];
    const SHELL: ExtensionVocabulary = ExtensionVocabulary::new("shell", SHELL_ROWS);

    #[test]
    fn an_extension_changes_the_text_and_digest_only_when_present() {
        let core = Vocabulary::default();
        assert_eq!(core.render_lp(), VOCABULARY_LP);
        assert_eq!(
            core.digest(),
            Digest::sha256(format!("{VOCABULARY_LP}\n% withheld: \n").as_bytes()).to_hex()
        );
        let modules = Vocabulary::compose([ALPHA], [BETA]).expect("composes");
        for base in [core, modules] {
            assert!(base.extension().is_none());
            let extended = base.with_extension(SHELL).expect("extends");
            assert_ne!(extended.digest(), base.digest());
            assert_eq!(
                extended.render_lp(),
                format!("{}\n{}", base.render_lp(), SHELL.render_lp())
            );
            assert_eq!(extended.extension(), Some(&SHELL));
            assert_eq!(
                extended.with_extension(SHELL).expect("extends").digest(),
                extended.digest()
            );
        }
    }

    #[test]
    fn an_extension_owns_its_predicates_only_when_present() {
        let base = Vocabulary::compose([ALPHA], [BETA]).expect("composes");
        assert_eq!(base.owner("shell_program", 2), None);
        assert!(!base.predicates().any(|p| p.name() == "shell_program"));
        let extended = base.with_extension(SHELL).expect("extends");
        assert_eq!(
            extended.owner("shell_program", 2),
            Some(Owner::Extension("shell"))
        );
        assert_eq!(extended.owner("shell_program", 1), None);
        assert_eq!(extended.owner("event", 5), Some(Owner::Core));
        assert_eq!(
            extended.owner("mod_alpha_seen", 1),
            Some(Owner::Projected("Alpha"))
        );
        assert_eq!(
            extended
                .predicates()
                .filter(|p| p.name() == "shell_program")
                .count(),
            1
        );
    }

    #[test]
    fn an_extension_names_nothing_already_declared_or_uncertain() {
        let base = Vocabulary::compose([ALPHA], []).expect("composes");
        for taken in [
            "event",
            "tag",
            "holds",
            "holds_after",
            "granted_after",
            "initiates",
            "deny",
            "mod_alpha_seen",
            "mod_gamma_x",
        ] {
            let rows: &'static [Predicate] = Box::leak(
                vec![Predicate::new(
                    taken,
                    &[E],
                    Layer::Derivation,
                    Certainty::Certain,
                    "x",
                )]
                .into_boxed_slice(),
            );
            assert!(
                matches!(
                    base.with_extension(ExtensionVocabulary::new("x", rows)),
                    Err(VocabularyError::ExtensionNameTaken { name, .. }) if name == taken
                ),
                "{taken}"
            );
        }
        const UNCERTAIN: &[Predicate] = &[Predicate::new(
            "shell_program",
            &[E],
            Layer::Derivation,
            Certainty::MayBeUncertain,
            "x",
        )];
        assert!(matches!(
            base.with_extension(ExtensionVocabulary::new("x", UNCERTAIN)),
            Err(VocabularyError::ExtensionUncertain {
                name: "shell_program",
                ..
            })
        ));
    }

    #[test]
    fn the_authoring_prompt_lists_an_extension_only_when_present() {
        let base = Vocabulary::default();
        let extended = base.with_extension(SHELL).expect("extends");
        assert!(!base.authoring_prompt().contains("shell_program"));
        assert!(
            extended
                .authoring_prompt()
                .contains("`shell_program(E, Program)`")
        );
    }
}
