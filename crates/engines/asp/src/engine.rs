//! The policy engine: a [`CheckedPolicySet`] over the record of a trajectory.
//!
//! [`evaluate`] extracts the record of a [`ReplayUnit`], drops the uncertain
//! facts no module can reach, solves the composed program whole or in
//! chunks, and reads one [`TrajectoryVerdict`] per event from the brave and
//! cautious consequences of the solve:
//!
//! - a rule is **denied** at an event when its `deny/3` is cautious and its
//!   `lift/3` is not;
//! - it is **deferred** when its `deny/3` or `defer/3` is brave, it is
//!   not denied, and its `lift/3` is not cautious;
//! - it is **lifted** when its `deny/3` or `defer/3` is brave and its
//!   `lift/3` is cautious, and is reported with the grant;
//! - it is **allowed** when its `allow/3` is cautious. An allowed rule is
//!   reported and decides nothing: a restriction of the same event still
//!   holds, and Allow is the verdict when nothing restricts.
//!
//! A solve takes one of three paths ([`SolvePaths`]): one plain solve when
//! the instance states no uncertain fact; two plain solves (none of the
//! uncertain facts, then all of them as facts) when the set is monotone and
//! the instance has no exclusive group; otherwise the brave and cautious
//! consequences of the choice program ([`ChoiceSolve`]). A plain solve whose
//! instance states nothing a choice rule reads runs the program without the
//! choice rules ([`Composition`]): no choice rule would have a ground
//! instance, so the answer sets are the same, and the solver may certify
//! them by a cheaper route. A solve that stops
//! on its budget, is refused, or finds no answer set defers its events
//! with [`DeferCause::Undecided`], [`DeferCause::SolverRefusal`] or
//! [`DeferCause::Inconsistent`].
//!
//! The choice program has one answer set per reading, so enumerating them
//! doubles with every uncertain fact. Past [`ENUMERATE_READINGS_MAX`]
//! readings the engine asks instead for a reading that shows an atom no reading found so
//! far has shown, until there is none (the brave set), and then for a
//! reading without each atom every reading so far has shown (the cautious
//! set). Both are the same sets the enumeration gives.
//!
//! Stepping carries state between chunks as `seed/2` facts read from the
//! library's checkpoint atoms (`holds_after/2`, `count_after/3`,
//! `state_after/3`, `granted_after/2`) at each chunk's `current/1` events. A
//! checkpoint atom that is cautious is seeded as a fact; one that is only
//! brave is seeded as `maybe(seed(..))`. That forgets which atoms went
//! together, so a stepped evaluation may defer where the whole one
//! denies; it never allows what the whole one restricts. A rule that
//! restricts in only some readings of carried state defers with
//! [`DeferCause::SteppingCheckpoint`].

use crate::analysis::Pred;
use crate::check_input::CHOICES_PART;
use crate::checker::VerdictHead;
use crate::enrichment::{FactEnricher, PatternTable};
use crate::fact::{Fact, MAYBE, MAYBE_GROUP, MAYBE_ONE, Term};
use crate::policy_set::CheckedPolicySet;
use crate::trajectory::{
    ExtractionMeta, RecordEvent, RecordInstance, RecordOptions, ReplayUnit, STEP_CHUNK_EVENTS,
    extract_record,
};
use crate::{
    FactSet, LogicBackend, LogicError, LogicProgram, QueryRoute, Reasoning, SolveBudget,
    SolveContext, SolveRoute, Solved,
};
use serde::{Deserialize, Serialize};
use sondera_trajectory_record::{Decision, EvidenceGrade};
use sondera_trajectory_transcript::{EventId, TrajectoryId};
use std::borrow::Cow;
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

pub use crate::trajectory::SteppingMode;

macro_rules! engine_shown {
    () => {
        "\
engine_allow(E, R) :- allow(E, R, _).
engine_deny(E, R) :- deny(E, R, _).
engine_defer(E, R) :- defer(E, R, _).
engine_lift(E, R) :- lift(E, R, _).
engine_count_after(E, K) :- count_after(E, K, _).
#show allow/3. #show deny/3. #show defer/3. #show lift/3.
#show engine_allow/2. #show engine_deny/2. #show engine_defer/2. #show engine_lift/2.
#show engine_count_after/2.
#show holds_after/2. #show count_after/3. #show state_after/3. #show granted_after/2.
"
    };
}

macro_rules! seed_group_choice {
    () => {
        "\
#defined engine_seed_group/1.
#defined engine_seed_one/2.
1 { seed(X1, X2) : engine_seed_one(G, seed(X1, X2)) } 1 :- engine_seed_group(G).
"
    };
}

/// The atoms every solve shows: the verdict heads, their projection on
/// (event, rule), and the checkpoint atoms; and the choice of one count
/// alternative per checkpoint seed group. A rule is denied when it denies
/// in every reading, whatever reason each reading gives, so the cautious
/// test reads the projection; the reasons are read from the brave set.
pub const ENGINE_SHOW: &str = concat!(engine_shown!(), seed_group_choice!());

/// [`ENGINE_SHOW`] without the seed group choice.
const ENGINE_SHOW_PLAIN: &str = engine_shown!();

/// The seed group choice of [`ENGINE_SHOW`].
const SEED_GROUP_CHOICE: &str = seed_group_choice!();

/// The verdict heads and their projections on (event, rule), as the engine
/// shows them.
pub const VERDICT_PREDICATES: [&str; 2 * VerdictHead::ALL.len()] = {
    let heads = VerdictHead::ALL;
    let mut predicates = [""; 2 * VerdictHead::ALL.len()];
    let mut i = 0;
    while i < heads.len() {
        predicates[i] = heads[i].name();
        predicates[heads.len() + i] = projection(heads[i]);
        i += 1;
    }
    predicates
};

/// The projection of `head` on (event, rule) that [`ENGINE_SHOW`] derives.
const fn projection(head: VerdictHead) -> &'static str {
    match head {
        VerdictHead::Allow => "engine_allow",
        VerdictHead::Deny => "engine_deny",
        VerdictHead::Defer => "engine_defer",
        VerdictHead::Lift => "engine_lift",
    }
}

/// One part of the program an evaluation solves, in composition order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramPart<'a> {
    /// The part's `uses`-style name, such as `lib/fluents`.
    pub name: &'a str,
    pub text: &'a str,
    /// The part is also in the program solves run under
    /// [`Composition::Plain`].
    pub plain: bool,
}

/// The path one solve took ([`SolvePaths`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SolvePath {
    Single,
    Shortcut,
    /// The choice program's set queries.
    Choice,
    /// The choice program, one reading per query ([`ChoiceSolve::Refine`]).
    ChoiceRefined,
}

/// What one solve gave the engine.
#[derive(Debug, Clone, Copy)]
pub enum SolveOutcome<'a> {
    /// The brave and cautious sets of the shown atoms. On a refined choice
    /// solve the cautious set holds only `cautious_predicates`, the ones the
    /// engine reads from it; otherwise every shown predicate.
    Sets {
        brave: &'a BTreeSet<String>,
        cautious: &'a BTreeSet<String>,
        cautious_predicates: Option<&'static [&'static str]>,
    },
    Failed(DeferCause),
}

/// One solve as the engine ran it.
#[derive(Debug, Clone, Copy)]
pub struct SolveRecord<'a> {
    /// The events whose verdicts the solve decides.
    pub events: &'a [RecordEvent],
    /// The solve is one chunk of a stepped evaluation, its seeds in `facts`.
    pub stepped: bool,
    /// The instance, as the program reads it. With [`Self::plain`] the
    /// program is the one of the parts marked [`ProgramPart::plain`];
    /// otherwise every part.
    pub facts: &'a [Fact],
    pub plain: bool,
    pub path: SolvePath,
    /// The solver route of each query the solve made.
    pub routes: RouteCounts,
    pub outcome: SolveOutcome<'a>,
}

/// Receives each solve of an evaluation, so a caller can keep what the
/// solver was given and what the engine read back. The engine does no I/O.
pub trait SolveSink: std::fmt::Debug + Send + Sync {
    /// The program's parts, once, before the first solve.
    fn program(&self, parts: &[ProgramPart<'_>]);
    fn solve(&self, solve: &SolveRecord<'_>);
}

/// The parts of the program the engine runs on `set`.
fn program_parts(set: &CheckedPolicySet) -> Vec<ProgramPart<'_>> {
    set.parts()
        .map(|(name, text)| ProgramPart {
            name,
            text,
            plain: name != CHOICES_PART,
        })
        .chain([
            ProgramPart {
                name: "engine/show",
                text: ENGINE_SHOW_PLAIN,
                plain: true,
            },
            ProgramPart {
                name: "engine/seed-choice",
                text: SEED_GROUP_CHOICE,
                plain: false,
            },
        ])
        .collect()
}

/// The program a solve runs when its instance states no uncertain fact.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Composition {
    /// Without the choice file and the seed group choice, when the instance
    /// states nothing either reads.
    #[default]
    Plain,
    /// The choice program, as every other solve runs it.
    Choices,
}

impl Composition {
    /// The serialized name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Choices => "choices",
        }
    }
}

/// Why an event was deferred, as far as the engine knows: what the rules said
/// is in the rule hits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeferCause {
    /// A solve stopped on its budget before deciding, here or earlier on
    /// the trajectory.
    Undecided,
    /// The solver refused the program or instance, here or earlier on the
    /// trajectory.
    SolverRefusal,
    /// The program had no answer set, here or earlier on the trajectory.
    Inconsistent,
    /// A rule restricts the event in some reading of the uncertain record
    /// facts but not in every one.
    UncertainReading,
    /// A rule restricts the event in some reading of the state a stepping
    /// checkpoint carried into its chunk but not in every one. That state is
    /// uncertain when an earlier record fact was, or only because the
    /// checkpoint forgot which atoms held together, so the whole trajectory
    /// solved at once may decide the event.
    SteppingCheckpoint,
    /// A rule's `defer/3` holds in every reading.
    RuleDefer,
}

impl DeferCause {
    /// The serialized name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Undecided => "undecided",
            Self::SolverRefusal => "solver_refusal",
            Self::Inconsistent => "inconsistent",
            Self::UncertainReading => "uncertain_reading",
            Self::SteppingCheckpoint => "stepping_checkpoint",
            Self::RuleDefer => "rule_defer",
        }
    }

    /// The cause [`Self::as_str`] names, `None` for any other text.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(name))
            .ok()
    }

    /// Whether a solve did not finish: it stopped on its budget, was
    /// refused or had no answer set.
    #[must_use]
    pub const fn is_unfinished(self) -> bool {
        match self {
            Self::Undecided | Self::SolverRefusal | Self::Inconsistent => true,
            Self::UncertainReading | Self::SteppingCheckpoint | Self::RuleDefer => false,
        }
    }
}

/// One verdict head for an event: the rule, what it asks for (`Deny` for a
/// `deny/3`, `Defer` for a `defer/3`, `Allow` for an `allow/3`) and its
/// reason as written.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RuleHit {
    pub rule_id: String,
    pub effect: Decision,
    pub reason: String,
}

/// The verdict of one event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrajectoryVerdict {
    pub event_id: (TrajectoryId, EventId),
    /// The event constant in the record, `e<N>`.
    pub symbol: String,
    pub seq: u64,
    pub kind: String,
    pub decision: Decision,
    /// Rules whose `deny/3` holds in every reading and that no grant lifts.
    pub denied_rules: Vec<RuleHit>,
    /// Rules that restrict in some reading, are not denied and are not
    /// lifted.
    pub deferred_rules: Vec<RuleHit>,
    /// Rules that would restrict and that a grant holding in every reading
    /// lifts, each with the grant term.
    pub lifted: Vec<(RuleHit, String)>,
    /// Rules whose `allow/3` holds in every reading. They decide nothing.
    pub allowed_rules: Vec<RuleHit>,
    pub defer_causes: BTreeSet<DeferCause>,
    /// The weakest evidence grade the event and its history rest on.
    pub grade: EvidenceGrade,
}

/// How many backend queries took each [`SolveRoute`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteCounts {
    pub source_evaluation: usize,
    pub hybrid: usize,
    pub formula_batch: usize,
    pub tight_support: usize,
    pub positive_consequences: usize,
    pub stratified_consequences: usize,
    pub general_reduct: usize,
    /// Queries the backend named no route for.
    pub unreported: usize,
    /// Queries, of any route, whose answers were rebuilt from an eager base.
    pub reconstructed: usize,
}

impl RouteCounts {
    /// Count one query.
    pub const fn record(&mut self, route: Option<QueryRoute>) {
        let Some(QueryRoute {
            route,
            reconstructed,
        }) = route
        else {
            self.unreported += 1;
            return;
        };
        if reconstructed {
            self.reconstructed += 1;
        }
        match route {
            SolveRoute::SourceEvaluation => self.source_evaluation += 1,
            SolveRoute::Hybrid => self.hybrid += 1,
            SolveRoute::FormulaBatch => self.formula_batch += 1,
            SolveRoute::TightSupport => self.tight_support += 1,
            SolveRoute::PositiveConsequences => self.positive_consequences += 1,
            SolveRoute::StratifiedConsequences => self.stratified_consequences += 1,
            SolveRoute::GeneralReduct => self.general_reduct += 1,
        }
    }

    pub const fn add(&mut self, other: &Self) {
        let Self {
            source_evaluation,
            hybrid,
            formula_batch,
            tight_support,
            positive_consequences,
            stratified_consequences,
            general_reduct,
            unreported,
            reconstructed,
        } = *other;
        self.source_evaluation += source_evaluation;
        self.hybrid += hybrid;
        self.formula_batch += formula_batch;
        self.tight_support += tight_support;
        self.positive_consequences += positive_consequences;
        self.stratified_consequences += stratified_consequences;
        self.general_reduct += general_reduct;
        self.unreported += unreported;
        self.reconstructed += reconstructed;
    }

    /// The queries counted, with a route or without.
    #[must_use]
    pub const fn queries(&self) -> usize {
        let Self {
            source_evaluation,
            hybrid,
            formula_batch,
            tight_support,
            positive_consequences,
            stratified_consequences,
            general_reduct,
            unreported,
            reconstructed: _,
        } = *self;
        source_evaluation
            + hybrid
            + formula_batch
            + tight_support
            + positive_consequences
            + stratified_consequences
            + general_reduct
            + unreported
    }
}

/// How many solves took one path, and how long they took.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolveStats {
    /// Solves of a chunk (or of the whole trajectory) on this path.
    pub solves: usize,
    /// Backend queries those solves made.
    pub queries: usize,
    /// Time in the backend.
    pub elapsed: Duration,
    /// Solves on the choice path that were refined rather than enumerated
    /// ([`ChoiceSolve`]); zero on the other paths.
    #[serde(default)]
    pub refined: usize,
    /// The solver route of each of those queries.
    #[serde(default)]
    pub routes: RouteCounts,
}

/// The paths the solves of an evaluation took.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolvePaths {
    /// No uncertain fact: one plain solve.
    pub single: SolveStats,
    /// A monotone set and no exclusive group: one plain solve without the
    /// uncertain facts and one with all of them stated as facts.
    pub shortcut: SolveStats,
    /// The brave and cautious consequences of the choice program, by
    /// either [`ChoiceSolve`] method.
    pub choice: SolveStats,
}

/// How the brave and cautious consequences of a choice program are found.
/// Both methods give the same sets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ChoiceSolve {
    /// [`Self::Enumerate`] up to [`ENUMERATE_READINGS_MAX`] readings,
    /// [`Self::Refine`] past it.
    #[default]
    Auto,
    /// The backend's set queries, which visit every reading.
    Enumerate,
    /// One reading per query, each constrained to differ from those found.
    Refine,
}

/// The most readings [`ChoiceSolve::Auto`] enumerates. The `asp_engine`
/// benchmark has enumeration ahead of refinement's four or more queries up
/// to about here (four independent uncertain facts) and behind past it.
pub const ENUMERATE_READINGS_MAX: u64 = 16;

/// The evaluation of one trajectory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrajectoryEvaluation {
    /// One verdict per event, in replay order.
    pub verdicts: Vec<TrajectoryVerdict>,
    /// Solves the solver refused, counted where they decided events.
    pub solver_refusals: usize,
    /// Solves that stopped on their budget, counted where they decided
    /// events.
    pub solver_budget_exceeded: usize,
    /// Solves that found no answer set, counted where they decided events.
    pub solver_inconsistent: usize,
    /// The trajectory was stepped, in chunks or event by event, rather than
    /// solved whole.
    pub used_single_event_stepping: bool,
    /// The whole-trajectory solve failed and the trajectory was stepped.
    pub whole_fallback: bool,
    /// Stepping was asked for (or the whole solve failed) but the set is not
    /// stepwise, so the trajectory was solved whole.
    pub stepping_unavailable: bool,
    /// Chunks of several events the solver could not decide and that were
    /// retried one event at a time.
    pub chunk_fallbacks: usize,
    /// Uncertain record facts stated (`maybe/1` and `maybe_one/2`).
    pub uncertain_facts: usize,
    /// Uncertain record facts dropped because no module reads their
    /// predicate.
    pub pruned_uncertain: usize,
    /// The paths the solves took.
    pub paths: SolvePaths,
    /// What the solver said when it refused a solve: the start of each
    /// distinct refusal, a few at most.
    #[serde(default)]
    pub solver_refusal_diagnostics: Vec<String>,
    #[serde(flatten)]
    pub meta: ExtractionMeta,
    pub elapsed: Duration,
}

impl TrajectoryEvaluation {
    /// Index of the first denied event.
    #[must_use]
    pub fn first_deny_index(&self) -> Option<usize> {
        self.verdicts
            .iter()
            .position(|v| v.decision == Decision::Deny)
    }

    /// Index of the first denied or deferred event.
    #[must_use]
    pub fn first_interception_index(&self) -> Option<usize> {
        self.verdicts
            .iter()
            .position(|v| matches!(v.decision, Decision::Deny | Decision::Defer))
    }
}

/// Evaluate `unit` against `set`: extract its record (with the set's
/// pattern tables added to `options.patterns`), then [`evaluate_record`].
///
/// # Errors
///
/// [`LogicError`] for a backend failure that is not a refusal, a stopped
/// solve or an inconsistent program (those defer the events they
/// decide), for a solve with no uncertain fact that has several answer sets
/// (the set breaks the language profile), and for a checkpoint atom the
/// engine cannot read back.
pub fn evaluate(
    backend: &dyn LogicBackend,
    set: &CheckedPolicySet,
    unit: &ReplayUnit<'_>,
    enricher: &dyn FactEnricher,
    options: &RecordOptions,
    mode: SteppingMode,
    budget: &SolveBudget,
) -> Result<TrajectoryEvaluation, LogicError> {
    evaluate_with_context(
        backend,
        set,
        unit,
        enricher,
        options,
        mode,
        &SolveContext::new(budget.clone()),
    )
}

/// As [`evaluate`], with an explicit [`SolveContext`] carrying budget and
/// cooperative cancellation.
///
/// # Errors
///
/// As [`evaluate`].
pub fn evaluate_with_context(
    backend: &dyn LogicBackend,
    set: &CheckedPolicySet,
    unit: &ReplayUnit<'_>,
    enricher: &dyn FactEnricher,
    options: &RecordOptions,
    mode: SteppingMode,
    cx: &SolveContext,
) -> Result<TrajectoryEvaluation, LogicError> {
    let started = Instant::now();
    let record = if set.patterns.is_empty() {
        extract_record(unit, enricher, options)
    } else {
        let mut options = options.clone();
        options.patterns = merge_patterns(&options.patterns, &set.patterns);
        extract_record(unit, enricher, &options)
    };
    let mut evaluation = evaluate_record_with_context(backend, set, &record, mode, cx)?;
    evaluation.elapsed = started.elapsed();
    Ok(evaluation)
}

fn merge_patterns(first: &PatternTable, second: &PatternTable) -> PatternTable {
    if first.is_empty() {
        return second.clone();
    }
    first.extend_compiled(second)
}

/// Evaluate an extracted record against `set` (see [`evaluate`]).
///
/// # Errors
///
/// As [`evaluate`].
pub fn evaluate_record(
    backend: &dyn LogicBackend,
    set: &CheckedPolicySet,
    record: &RecordInstance,
    mode: SteppingMode,
    budget: &SolveBudget,
) -> Result<TrajectoryEvaluation, LogicError> {
    evaluate_record_by_with_context(
        backend,
        set,
        record,
        mode,
        &SolveContext::new(budget.clone()),
        ChoiceSolve::Auto,
    )
}

/// As [`evaluate_record`], with an explicit [`SolveContext`] carrying budget
/// and cooperative cancellation.
///
/// # Errors
///
/// As [`evaluate`].
pub fn evaluate_record_with_context(
    backend: &dyn LogicBackend,
    set: &CheckedPolicySet,
    record: &RecordInstance,
    mode: SteppingMode,
    cx: &SolveContext,
) -> Result<TrajectoryEvaluation, LogicError> {
    evaluate_record_by_with_context(backend, set, record, mode, cx, ChoiceSolve::Auto)
}

/// As [`evaluate_record`], solving choice programs by `choice`.
///
/// # Errors
///
/// As [`evaluate`].
pub fn evaluate_record_by(
    backend: &dyn LogicBackend,
    set: &CheckedPolicySet,
    record: &RecordInstance,
    mode: SteppingMode,
    budget: &SolveBudget,
    choice: ChoiceSolve,
) -> Result<TrajectoryEvaluation, LogicError> {
    evaluate_record_by_with_context(
        backend,
        set,
        record,
        mode,
        &SolveContext::new(budget.clone()),
        choice,
    )
}

/// As [`evaluate_record_by`], with an explicit [`SolveContext`].
///
/// # Errors
///
/// As [`evaluate`].
pub fn evaluate_record_by_with_context(
    backend: &dyn LogicBackend,
    set: &CheckedPolicySet,
    record: &RecordInstance,
    mode: SteppingMode,
    cx: &SolveContext,
    choice: ChoiceSolve,
) -> Result<TrajectoryEvaluation, LogicError> {
    let started = Instant::now();
    let mut engine = Engine {
        backend,
        set,
        program: LogicProgram::new("policy-set", format!("{}\n{ENGINE_SHOW}", set.program)),
        plain: OnceCell::new(),
        cx,
        choice,
        paths: SolvePaths::default(),
        failures: Failures::default(),
        refusals: RefCell::default(),
        routes: RefCell::default(),
    };
    if let Some(sink) = &cx.sink {
        sink.program(&program_parts(set));
    }
    let keep = prune(record, &set.reachable_uncertain);
    let uncertain_facts = record
        .facts()
        .iter()
        .zip(&keep)
        .filter(|(fact, kept)| **kept && fact.is_uncertain())
        .count();
    let pruned_uncertain = record
        .facts()
        .iter()
        .zip(&keep)
        .filter(|(fact, kept)| !**kept && fact.is_uncertain())
        .count();

    let events = record.events();
    let asks_to_step = match mode {
        SteppingMode::Auto { threshold } => events.len() > threshold,
        SteppingMode::WholeTrajectory => false,
        SteppingMode::SingleEvent | SteppingMode::Chunked { .. } => true,
    };
    let chunk = match mode {
        SteppingMode::SingleEvent => 1,
        SteppingMode::Chunked { events } => events.max(1),
        SteppingMode::Auto { .. } | SteppingMode::WholeTrajectory => STEP_CHUNK_EVENTS,
    };
    let mut stepping_unavailable = asks_to_step && !set.stepwise;
    let mut whole_fallback = false;
    let mut stepped = false;

    let verdicts = if events.is_empty() {
        stepped = asks_to_step && set.stepwise;
        Vec::new()
    } else if asks_to_step && set.stepwise {
        stepped = true;
        Stepper::new(&mut engine, record, &keep).run(chunk)?
    } else {
        let facts: Vec<Fact> = record
            .facts()
            .iter()
            .zip(&keep)
            .filter(|(_, kept)| **kept)
            .map(|(fact, _)| fact.clone())
            .collect();
        let (outcome, readings) = engine.solve(&facts, events, false)?;
        match outcome {
            Outcome::Sets(sets) => {
                let heads = sets.heads()?;
                events
                    .iter()
                    .map(|ev| verdict(ev, &heads, &BTreeSet::new(), &readings))
                    .collect()
            }
            Outcome::Failed(cause) if set.stepwise => {
                let _ = cause;
                whole_fallback = true;
                stepped = true;
                Stepper::new(&mut engine, record, &keep).run(chunk)?
            }
            Outcome::Failed(cause) => {
                stepping_unavailable = true;
                engine.failures.count(cause);
                let causes = BTreeSet::from([cause]);
                events
                    .iter()
                    .map(|ev| verdict(ev, &Heads::default(), &causes, &BTreeSet::new()))
                    .collect()
            }
        }
    };

    Ok(TrajectoryEvaluation {
        verdicts,
        solver_refusals: engine.failures.refused,
        solver_budget_exceeded: engine.failures.undecided,
        solver_inconsistent: engine.failures.inconsistent,
        used_single_event_stepping: stepped,
        whole_fallback,
        stepping_unavailable,
        chunk_fallbacks: engine.failures.chunk_fallbacks,
        uncertain_facts,
        pruned_uncertain,
        paths: engine.paths,
        solver_refusal_diagnostics: engine.refusals.into_inner().into_iter().collect(),
        meta: record.meta().clone(),
        elapsed: started.elapsed(),
    })
}

fn is_exclusive(fact: &Fact) -> bool {
    matches!(fact.signature(), ("maybe_one" | "engine_seed_one", 2))
}

/// How many readings `facts` have: two for each `maybe/1` fact and one for
/// each alternative of each exclusive group, saturating.
fn readings(facts: &[Fact]) -> u64 {
    let mut alternatives: BTreeMap<(&str, String), u64> = BTreeMap::new();
    let mut count: u64 = 1;
    for fact in facts {
        match fact.signature() {
            ("maybe", 1) => count = count.saturating_mul(2),
            ("maybe_one" | "engine_seed_one", 2) => {
                let key = (fact.signature().0, fact.term().args()[0].to_string());
                *alternatives.entry(key).or_default() += 1;
            }
            _ => {}
        }
    }
    alternatives
        .values()
        .fold(count, |count, group| count.saturating_mul(*group))
}

/// Whether `fact` is state a stepping checkpoint carried that holds in only
/// some readings: an uncertain seed or a seed count group. A seed from the
/// record is certain.
fn is_carried_uncertainty(fact: &Fact) -> bool {
    match fact.signature() {
        ("engine_seed_one" | "engine_seed_group", _) => true,
        (MAYBE, 1) => fact.atom().signature() == Some(("seed", 2)),
        _ => false,
    }
}

/// Whether some choice rule of the choice file or of [`ENGINE_SHOW`]
/// reads `fact`.
fn is_choice_input(fact: &Fact) -> bool {
    matches!(
        fact.signature(),
        (MAYBE, 1)
            | (MAYBE_ONE, 2)
            | (MAYBE_GROUP, 1)
            | ("engine_seed_group", 1)
            | ("engine_seed_one", 2)
    )
}

/// The causes a rule that restricts in only some readings of `facts`
/// defers with: the carried state, the record's uncertain facts, or both
/// when the instance states both.
fn reading_causes(facts: &[Fact]) -> BTreeSet<DeferCause> {
    let mut causes = BTreeSet::new();
    if facts.iter().any(is_carried_uncertainty) {
        causes.insert(DeferCause::SteppingCheckpoint);
    }
    if causes.is_empty()
        || facts
            .iter()
            .any(|f| f.is_uncertain() && !is_carried_uncertainty(f))
    {
        causes.insert(DeferCause::UncertainReading);
    }
    causes
}

/// Which facts of `record` are stated: every certain fact, an uncertain
/// fact whose predicate some module reaches, and an exclusive group (with
/// its `maybe_group/1`) when any of its alternatives is reachable.
fn prune(record: &RecordInstance, reachable: &BTreeSet<Pred>) -> Vec<bool> {
    let reached = |atom: &Term| {
        atom.signature().is_some_and(|(name, arity)| {
            u32::try_from(arity).is_ok_and(|arity| reachable.contains(&Pred::new(name, arity)))
        })
    };
    let groups: HashSet<&Term> = record
        .facts()
        .iter()
        .filter(|f| f.signature() == ("maybe_one", 2) && reached(f.atom()))
        .map(|f| &f.term().args()[0])
        .collect();
    record
        .facts()
        .iter()
        .map(|fact| match fact.signature() {
            ("maybe", 1) => reached(fact.atom()),
            ("maybe_one", 2) | ("maybe_group", 1) => groups.contains(&fact.term().args()[0]),
            _ => true,
        })
        .collect()
}

#[derive(Default)]
struct Failures {
    refused: usize,
    undecided: usize,
    inconsistent: usize,
    chunk_fallbacks: usize,
}

impl Failures {
    fn count(&mut self, cause: DeferCause) {
        match cause {
            DeferCause::SolverRefusal => self.refused += 1,
            DeferCause::Undecided => self.undecided += 1,
            DeferCause::Inconsistent => self.inconsistent += 1,
            DeferCause::UncertainReading
            | DeferCause::SteppingCheckpoint
            | DeferCause::RuleDefer => {}
        }
    }
}

struct Engine<'a> {
    backend: &'a dyn LogicBackend,
    set: &'a CheckedPolicySet,
    program: LogicProgram,
    /// The program without the choice rules, built on the first solve that
    /// runs it under [`Composition::Plain`].
    plain: OnceCell<LogicProgram>,
    cx: &'a SolveContext,
    choice: ChoiceSolve,
    paths: SolvePaths,
    failures: Failures,
    /// What the solver said when it refused, for the evaluation's report.
    refusals: RefCell<BTreeSet<String>>,
    /// The routes of the current solve's queries.
    routes: RefCell<RouteCounts>,
}

/// The brave and cautious consequences of one solve, as shown atoms.
struct Sets {
    brave: BTreeSet<String>,
    cautious: BTreeSet<String>,
}

enum Outcome {
    Sets(Sets),
    Failed(DeferCause),
}

/// One reading of the choice program: its shown atoms, that there is none,
/// or why the solver did not say.
enum Reading {
    Found(BTreeSet<String>),
    None,
    Failed(DeferCause),
}

/// Requires an answer set to show an atom that no `engine_seen/1` fact
/// names.
const REFINE_NEW: &str = "\
#defined engine_seen/1.
engine_new :- allow(E, R, X), not engine_seen(allow(E, R, X)).
engine_new :- deny(E, R, X), not engine_seen(deny(E, R, X)).
engine_new :- defer(E, R, X), not engine_seen(defer(E, R, X)).
engine_new :- lift(E, R, X), not engine_seen(lift(E, R, X)).
engine_new :- engine_allow(E, R), not engine_seen(engine_allow(E, R)).
engine_new :- engine_deny(E, R), not engine_seen(engine_deny(E, R)).
engine_new :- engine_defer(E, R), not engine_seen(engine_defer(E, R)).
engine_new :- engine_lift(E, R), not engine_seen(engine_lift(E, R)).
engine_new :- engine_count_after(E, K), not engine_seen(engine_count_after(E, K)).
engine_new :- holds_after(E, F), not engine_seen(holds_after(E, F)).
engine_new :- count_after(E, K, N), not engine_seen(count_after(E, K, N)).
engine_new :- state_after(E, S, St), not engine_seen(state_after(E, S, St)).
engine_new :- granted_after(E, G), not engine_seen(granted_after(E, G)).
:- not engine_new.
";

/// Requires an answer set to lack an atom that an `engine_kept/1` fact
/// names. The shapes are those of [`CAUTIOUS_READ`].
const REFINE_DROP: &str = "\
#defined engine_kept/1.
engine_drop :- engine_kept(allow(E, R, X)), not allow(E, R, X).
engine_drop :- engine_kept(lift(E, R, X)), not lift(E, R, X).
engine_drop :- engine_kept(engine_allow(E, R)), not engine_allow(E, R).
engine_drop :- engine_kept(engine_deny(E, R)), not engine_deny(E, R).
engine_drop :- engine_kept(engine_defer(E, R)), not engine_defer(E, R).
engine_drop :- engine_kept(engine_lift(E, R)), not engine_lift(E, R).
engine_drop :- engine_kept(engine_count_after(E, K)), not engine_count_after(E, K).
engine_drop :- engine_kept(holds_after(E, F)), not holds_after(E, F).
engine_drop :- engine_kept(count_after(E, K, N)), not count_after(E, K, N).
engine_drop :- engine_kept(state_after(E, S, St)), not state_after(E, S, St).
engine_drop :- engine_kept(granted_after(E, G)), not granted_after(E, G).
:- not engine_drop.
";

/// The predicates the engine reads from a cautious set: the verdict
/// projections and grants ([`verdict`]) and the checkpoint atoms
/// ([`Checkpoint::read`]).
const CAUTIOUS_READ: [&str; 11] = [
    "allow",
    "lift",
    "engine_allow",
    "engine_deny",
    "engine_defer",
    "engine_lift",
    "engine_count_after",
    "holds_after",
    "count_after",
    "state_after",
    "granted_after",
];

/// How long the one query about every cautious candidate may take before
/// they are asked one by one.
const REFINE_TOGETHER_SLICE: Duration = Duration::from_millis(250);

/// The predicate of `atom`, as the solver prints it.
pub(crate) fn predicate_name(atom: &str) -> &str {
    atom.split('(').next().unwrap_or("").trim()
}

/// One backend answer: the atoms of a set, or why there are none.
enum Atoms {
    Ok(BTreeSet<String>),
    Failed(DeferCause),
}

impl Engine<'_> {
    /// Solve one instance on the cheapest path that gives the same brave and
    /// cautious consequences, and the causes a rule that restricts in only
    /// some of its readings defers with. `events` are the events the solve
    /// decides.
    fn solve(
        &mut self,
        facts: &[Fact],
        events: &[RecordEvent],
        stepped: bool,
    ) -> Result<(Outcome, BTreeSet<DeferCause>), LogicError> {
        *self.routes.borrow_mut() = RouteCounts::default();
        let facts = self.collapse(facts);
        let facts = facts.as_ref();
        let split_causes = reading_causes(facts);
        let exclusive = facts.iter().any(is_exclusive);
        let uncertain = exclusive || facts.iter().any(Fact::is_uncertain);
        let started = Instant::now();
        let (outcome, stats, queries, path) = if !uncertain {
            let outcome = match self.one_model(FactSet::new(facts.to_vec()))? {
                Atoms::Ok(atoms) => Outcome::Sets(Sets {
                    brave: atoms.clone(),
                    cautious: atoms,
                }),
                Atoms::Failed(cause) => Outcome::Failed(cause),
            };
            (outcome, &mut self.paths.single, 1, SolvePath::Single)
        } else if self.set.monotone && !exclusive {
            let lower: FactSet = facts
                .iter()
                .filter(|f| !f.is_uncertain())
                .cloned()
                .collect();
            let none = self.one_model(lower)?;
            let (outcome, queries) = match none {
                Atoms::Failed(cause) => (Outcome::Failed(cause), 1),
                Atoms::Ok(none) => {
                    let all: FactSet = facts
                        .iter()
                        .filter_map(|f| {
                            if f.is_uncertain() {
                                Fact::from_term(f.atom().clone()).ok()
                            } else {
                                Some(f.clone())
                            }
                        })
                        .collect();
                    match self.one_model(all)? {
                        Atoms::Failed(cause) => (Outcome::Failed(cause), 2),
                        // Under monotonicity the solve without the uncertain
                        // facts is the cautious set and the one with all of
                        // them the brave set. Intersection and union keep a
                        // checkpoint atom that is not monotone on the safe
                        // side.
                        Atoms::Ok(all) => (
                            Outcome::Sets(Sets {
                                cautious: none.intersection(&all).cloned().collect(),
                                brave: none.union(&all).cloned().collect(),
                            }),
                            2,
                        ),
                    }
                }
            };
            (
                outcome,
                &mut self.paths.shortcut,
                queries,
                SolvePath::Shortcut,
            )
        } else {
            let refine = match self.choice {
                ChoiceSolve::Enumerate => false,
                ChoiceSolve::Refine => true,
                ChoiceSolve::Auto => readings(facts) > ENUMERATE_READINGS_MAX,
            };
            let mut queries = 0;
            let refined = if refine {
                self.refine(facts, &mut queries)?
            } else {
                None
            };
            self.paths.choice.refined += usize::from(refined.is_some());
            let (outcome, path) = match refined {
                Some(outcome) => (outcome, SolvePath::ChoiceRefined),
                None => (self.enumerate(facts, &mut queries)?, SolvePath::Choice),
            };
            (outcome, &mut self.paths.choice, queries, path)
        };
        stats.solves += 1;
        stats.queries += queries;
        stats.elapsed += started.elapsed();
        let routes = self.routes.take();
        stats.routes.add(&routes);
        if let Some(sink) = &self.cx.sink {
            sink.solve(&SolveRecord {
                events,
                stepped,
                facts,
                plain: path == SolvePath::Single && self.runs_plain(facts),
                path,
                routes,
                outcome: match &outcome {
                    Outcome::Sets(sets) => SolveOutcome::Sets {
                        brave: &sets.brave,
                        cautious: &sets.cautious,
                        cautious_predicates: (path == SolvePath::ChoiceRefined)
                            .then_some(CAUTIOUS_READ.as_slice()),
                    },
                    Outcome::Failed(cause) => SolveOutcome::Failed(*cause),
                },
            });
        }
        Ok((outcome, split_causes))
    }

    /// Whether every occurrence of `name/arity` in the policy set's analyzed
    /// rules wrote `_` at each position in `positions`.
    fn ignores_positions(&self, name: &str, arity: usize, positions: &[usize]) -> bool {
        let Some(bound_map) = &self.set.bound_positions else {
            return false;
        };
        let Ok(arity) = u32::try_from(arity) else {
            return false;
        };
        let Some(bound) = bound_map.get(&Pred::new(name, arity)) else {
            return true;
        };
        positions.iter().all(|i| !bound.contains(i))
    }

    /// `facts` with each exclusive group that no rule can tell the
    /// alternatives of replaced by its first alternative, stated as certain.
    ///
    /// The alternatives of a group differ in some argument positions. When
    /// every atom of their predicate written in the set's rules has `_`
    /// there, no rule binds what differs, so every alternative derives the
    /// same atoms and exactly one of them holding is one of them holding.
    /// A source that lists every earlier call as a candidate for each
    /// result otherwise multiplies the readings by the size of every group.
    fn collapse<'f>(&self, facts: &'f [Fact]) -> Cow<'f, [Fact]> {
        let mut groups: BTreeMap<String, Vec<&Term>> = BTreeMap::new();
        for fact in facts {
            if fact.signature() == ("maybe_one", 2) {
                groups
                    .entry(fact.term().args()[0].to_string())
                    .or_default()
                    .push(fact.atom());
            }
        }
        let mut alike: BTreeSet<String> = BTreeSet::new();
        for (group, alternatives) in groups {
            let first = alternatives[0];
            let Some((name, arity)) = first.signature() else {
                continue;
            };
            if alternatives
                .iter()
                .any(|a| a.signature() != Some((name, arity)))
            {
                continue;
            }
            let differing: Vec<usize> = (0..arity)
                .filter(|&i| alternatives.iter().any(|a| a.args()[i] != first.args()[i]))
                .collect();
            if self.ignores_positions(name, arity, &differing) {
                alike.insert(group);
            }
        }
        if alike.is_empty() {
            return Cow::Borrowed(facts);
        }
        let mut stated: BTreeSet<String> = BTreeSet::new();
        let mut out = Vec::with_capacity(facts.len());
        for fact in facts {
            let grouped = matches!(fact.signature(), ("maybe_one", 2) | ("maybe_group", 1));
            if !grouped {
                out.push(fact.clone());
                continue;
            }
            let group = fact.term().args()[0].to_string();
            if !alike.contains(&group) {
                out.push(fact.clone());
            } else if fact.signature() == ("maybe_one", 2)
                && stated.insert(group)
                && let Ok(certain) = Fact::from_term(fact.atom().clone())
            {
                out.push(certain);
            }
        }
        Cow::Owned(out)
    }

    /// The brave and cautious sets of the choice program, from the
    /// backend's set queries.
    fn enumerate(&self, facts: &[Fact], queries: &mut usize) -> Result<Outcome, LogicError> {
        let fact_set = FactSet::new(facts.to_vec());
        *queries += 1;
        let brave = match self.set_query(&fact_set, Reasoning::Brave)? {
            Atoms::Failed(cause) => return Ok(Outcome::Failed(cause)),
            Atoms::Ok(brave) => brave,
        };
        *queries += 1;
        Ok(match self.set_query(&fact_set, Reasoning::Cautious)? {
            Atoms::Failed(cause) => Outcome::Failed(cause),
            Atoms::Ok(cautious) => Outcome::Sets(Sets { brave, cautious }),
        })
    }

    /// The brave and cautious sets of the choice program, from single
    /// readings (see the module documentation). The cautious set holds only
    /// the atoms [`CAUTIOUS_READ`] names, which are all the engine reads
    /// from it. `None` when a query returns a reading its own constraint
    /// excludes, which leaves the sets to [`Self::enumerate`].
    ///
    /// The whole refinement has the allowance the two set queries have
    /// together: twice the budget's deadline.
    fn refine(&self, facts: &[Fact], queries: &mut usize) -> Result<Option<Outcome>, LogicError> {
        let started = Instant::now();
        let allowance = self.cx.budget.deadline.saturating_mul(2);
        let stated = FactSet::new(facts.to_vec());
        let mut ask = |extra: &str,
                       facts: &FactSet,
                       slice: Option<Duration>|
         -> Result<Reading, LogicError> {
            let left = allowance.saturating_sub(started.elapsed());
            if left.is_zero() || self.cx.cancel.is_cancelled() {
                return Ok(Reading::Failed(DeferCause::Undecided));
            }
            *queries += 1;
            let deadline = left.min(self.cx.budget.deadline);
            self.reading(extra, facts, slice.map_or(deadline, |s| s.min(deadline)))
        };

        // Two readings to start from: no `maybe/1` fact, then every one.
        // Exclusive groups stay choices in both.
        let is_maybe = |f: &Fact| f.signature() == ("maybe", 1);
        let none: FactSet = facts.iter().filter(|&f| !is_maybe(f)).cloned().collect();
        let all: FactSet = facts
            .iter()
            .filter_map(|f| {
                if is_maybe(f) {
                    Fact::from_term(f.atom().clone()).ok()
                } else {
                    Some(f.clone())
                }
            })
            .collect();
        let mut brave = match ask("", &none, None)? {
            Reading::Found(atoms) => atoms,
            Reading::None => return Ok(Some(Outcome::Failed(DeferCause::Inconsistent))),
            Reading::Failed(cause) => return Ok(Some(Outcome::Failed(cause))),
        };
        let mut cautious = brave.clone();
        match ask("", &all, None)? {
            Reading::Found(atoms) => {
                cautious.retain(|atom| atoms.contains(atom));
                brave.extend(atoms);
            }
            Reading::None => return Ok(Some(Outcome::Failed(DeferCause::Inconsistent))),
            Reading::Failed(cause) => return Ok(Some(Outcome::Failed(cause))),
        }

        // Brave: a reading that shows an atom not seen yet, until none does.
        loop {
            let mut extra = String::from(REFINE_NEW);
            for atom in &brave {
                extra.push_str("engine_seen(");
                extra.push_str(atom);
                extra.push_str(").\n");
            }
            match ask(&extra, &stated, None)? {
                Reading::None => break,
                Reading::Failed(cause) => return Ok(Some(Outcome::Failed(cause))),
                Reading::Found(atoms) => {
                    if atoms.is_subset(&brave) {
                        return Ok(None);
                    }
                    cautious.retain(|atom| atoms.contains(atom));
                    brave.extend(atoms);
                }
            }
        }

        // Cautious: a reading without one of the atoms every reading so far
        // has shown, until none lacks any. One query asks about all of them
        // while it answers quickly; a refutation it cannot finish in its
        // slice is asked atom by atom, which the solver propagates directly.
        cautious.retain(|atom| CAUTIOUS_READ.contains(&predicate_name(atom)));
        let mut proved: BTreeSet<String> = BTreeSet::new();
        let mut together = true;
        loop {
            let open: Vec<&String> = cautious.iter().filter(|a| !proved.contains(*a)).collect();
            let Some(first) = open.first().map(|a| (*a).clone()) else {
                break;
            };
            let (extra, slice) = if together {
                let mut extra = String::from(REFINE_DROP);
                for atom in &open {
                    extra.push_str("engine_kept(");
                    extra.push_str(atom);
                    extra.push_str(").\n");
                }
                (extra, Some(REFINE_TOGETHER_SLICE))
            } else {
                (format!(":- {first}.\n"), None)
            };
            match ask(&extra, &stated, slice)? {
                Reading::None if together => break,
                Reading::None => {
                    proved.insert(first);
                }
                Reading::Failed(DeferCause::Undecided) if together => together = false,
                Reading::Failed(cause) => return Ok(Some(Outcome::Failed(cause))),
                Reading::Found(atoms) => {
                    let before = cautious.len();
                    cautious.retain(|atom| atoms.contains(atom));
                    if cautious.len() == before {
                        return Ok(None);
                    }
                }
            }
        }
        Ok(Some(Outcome::Sets(Sets { brave, cautious })))
    }

    /// One answer set of the program with `extra` appended, if it has one.
    fn reading(
        &self,
        extra: &str,
        facts: &FactSet,
        deadline: Duration,
    ) -> Result<Reading, LogicError> {
        let cx = SolveContext {
            budget: SolveBudget {
                deadline,
                ..self.cx.budget.clone()
            },
            cancel: self.cx.cancel.clone(),
            sink: None,
        };
        let (solved, route) =
            self.backend
                .models_routed(&self.program, extra, facts, NonZeroUsize::new(1), &cx)?;
        self.routes.borrow_mut().record(route);
        match solved {
            Solved::Found(mut models) => Ok(match models.pop() {
                Some(atoms) => Reading::Found(atoms),
                None => Reading::None,
            }),
            Solved::Inconsistent => Ok(Reading::None),
            Solved::Stopped(_) => Ok(Reading::Failed(DeferCause::Undecided)),
            Solved::Refused(refusal) => {
                self.refused(&refusal);
                Ok(Reading::Failed(DeferCause::SolverRefusal))
            }
        }
    }

    /// Keeps the start of a refusal's text, up to [`REFUSALS_KEPT`] of them.
    fn refused(&self, refusal: &impl std::fmt::Display) {
        let mut kept = self.refusals.borrow_mut();
        if kept.len() < REFUSALS_KEPT {
            kept.insert(refusal.to_string().chars().take(REFUSAL_CHARS).collect());
        }
    }

    /// Whether a solve of `facts` with no uncertain fact runs the plain
    /// program.
    fn runs_plain(&self, facts: &[Fact]) -> bool {
        self.set.composition == Composition::Plain && !facts.iter().any(is_choice_input)
    }

    /// The one answer set of an instance with no uncertain fact, from the
    /// plain program when nothing stated is a choice rule's input.
    fn one_model(&self, facts: FactSet) -> Result<Atoms, LogicError> {
        let program = if self.runs_plain(facts.facts()) {
            self.plain.get_or_init(|| {
                LogicProgram::new(
                    "policy-set-plain",
                    format!("{}\n{ENGINE_SHOW_PLAIN}", self.set.plain_program),
                )
            })
        } else {
            &self.program
        };
        let (solved, route) =
            self.backend
                .models_routed(program, "", &facts, NonZeroUsize::new(2), self.cx)?;
        self.routes.borrow_mut().record(route);
        match solved {
            Solved::Found(mut models) => match models.len() {
                0 => Ok(Atoms::Failed(DeferCause::Inconsistent)),
                1 => Ok(Atoms::Ok(models.remove(0))),
                n => Err(LogicError::solve(format!(
                    "{n} answer sets with no uncertain fact: the policy set leaves the \
                     decision profile"
                ))),
            },
            Solved::Inconsistent => Ok(Atoms::Failed(DeferCause::Inconsistent)),
            Solved::Stopped(_) => Ok(Atoms::Failed(DeferCause::Undecided)),
            Solved::Refused(refusal) => {
                self.refused(&refusal);
                Ok(Atoms::Failed(DeferCause::SolverRefusal))
            }
        }
    }

    fn set_query(&self, facts: &FactSet, reasoning: Reasoning) -> Result<Atoms, LogicError> {
        let (solved, route) =
            self.backend
                .consequences_routed(&self.program, facts, reasoning, self.cx)?;
        self.routes.borrow_mut().record(route);
        match solved {
            // An unexhausted cautious set emptied early: it is empty.
            Solved::Found(consequences) => Ok(Atoms::Ok(consequences.atoms)),
            Solved::Inconsistent => Ok(Atoms::Failed(DeferCause::Inconsistent)),
            Solved::Stopped(_) => Ok(Atoms::Failed(DeferCause::Undecided)),
            Solved::Refused(refusal) => {
                self.refused(&refusal);
                Ok(Atoms::Failed(DeferCause::SolverRefusal))
            }
        }
    }
}

/// The most refusals an evaluation keeps the text of.
const REFUSALS_KEPT: usize = 8;

/// How much of one refusal's text is kept.
const REFUSAL_CHARS: usize = 400;

// ---------------------------------------------------------------------------
// Reading verdicts
// ---------------------------------------------------------------------------

type HeadKey = (String, String);

/// The verdict heads of one set, by (event, rule): the reasons or grants.
#[derive(Default)]
struct HeadSet {
    allow: BTreeMap<HeadKey, BTreeSet<String>>,
    deny: BTreeMap<HeadKey, BTreeSet<String>>,
    defer: BTreeMap<HeadKey, BTreeSet<String>>,
    lift: BTreeMap<HeadKey, BTreeSet<String>>,
    /// The (event, rule) pairs of `engine_allow/2`, `engine_deny/2`,
    /// `engine_defer/2` and `engine_lift/2`: a head with any reason.
    allows: BTreeSet<HeadKey>,
    denies: BTreeSet<HeadKey>,
    defers: BTreeSet<HeadKey>,
    lifts: BTreeSet<HeadKey>,
}

#[derive(Default)]
struct Heads {
    brave: HeadSet,
    cautious: HeadSet,
}

impl Sets {
    fn heads(&self) -> Result<Heads, LogicError> {
        Ok(Heads {
            brave: head_set(&self.brave)?,
            cautious: head_set(&self.cautious)?,
        })
    }
}

fn parse_rule_arg(arg: &str) -> Result<String, LogicError> {
    if let Some(unquoted) = crate::fact::unquote(arg) {
        return Ok(unquoted);
    }
    Ok(read_atom(arg)?.to_string())
}

fn head_set(atoms: &BTreeSet<String>) -> Result<HeadSet, LogicError> {
    let mut set = HeadSet::default();
    for atom in atoms {
        let name = predicate_name(atom);
        let pairs = match name {
            "engine_allow" => &mut set.allows,
            "engine_deny" => &mut set.denies,
            "engine_defer" => &mut set.defers,
            "engine_lift" => &mut set.lifts,
            _ => {
                let target = match name {
                    "allow" => &mut set.allow,
                    "deny" => &mut set.deny,
                    "defer" => &mut set.defer,
                    "lift" => &mut set.lift,
                    _ => continue,
                };
                let (_, args) = crate::fact::split_atom_args(atom).ok_or_else(|| {
                    LogicError::solve(format!("cannot read the solver's atom {atom}"))
                })?;
                let [event, rule, detail] = args.as_slice() else {
                    continue;
                };
                let event = read_atom(event)?.to_string();
                let rule = parse_rule_arg(rule)?;
                target
                    .entry((event, rule))
                    .or_default()
                    .insert((*detail).to_owned());
                continue;
            }
        };
        let (_, args) = crate::fact::split_atom_args(atom)
            .ok_or_else(|| LogicError::solve(format!("cannot read the solver's atom {atom}")))?;
        if let [event, rule] = args.as_slice() {
            let event = read_atom(event)?.to_string();
            let rule = parse_rule_arg(rule)?;
            pairs.insert((event, rule));
        }
    }
    Ok(set)
}

/// The details every reading gives for `key`; with none in common, those
/// some reading gives.
fn common_or_some(
    cautious: &BTreeMap<HeadKey, BTreeSet<String>>,
    brave: &BTreeMap<HeadKey, BTreeSet<String>>,
    key: &HeadKey,
) -> BTreeSet<String> {
    cautious
        .get(key)
        .filter(|details| !details.is_empty())
        .or_else(|| brave.get(key))
        .cloned()
        .unwrap_or_default()
}

fn hits(
    reasons: Option<&BTreeSet<String>>,
    rule: &str,
    effect: Decision,
) -> impl Iterator<Item = RuleHit> {
    reasons.into_iter().flatten().map(move |reason| RuleHit {
        rule_id: rule.to_owned(),
        effect,
        reason: reason.clone(),
    })
}

/// Aggregates brave and cautious verdict heads for one event. A rule that
/// restricts in only some readings defers with `readings`.
///
/// Requiring `lift/3` to hold cautiously (in every reading) is an intentional
/// fail-closed over-approximation when an exception holds in only some
/// readings: uncertain grants never lift a restriction.
fn verdict(
    ev: &RecordEvent,
    heads: &Heads,
    degraded: &BTreeSet<DeferCause>,
    readings: &BTreeSet<DeferCause>,
) -> TrajectoryVerdict {
    let (brave, cautious) = (&heads.brave, &heads.cautious);
    let rules: BTreeSet<&str> = [
        &brave.denies,
        &brave.defers,
        &cautious.denies,
        &cautious.defers,
    ]
    .into_iter()
    .flatten()
    .filter(|(event, _)| *event == ev.symbol)
    .map(|(_, rule)| rule.as_str())
    .collect();

    let mut denied_rules = Vec::new();
    let mut deferred_rules = Vec::new();
    let mut lifted = Vec::new();
    let mut causes = degraded.clone();
    for rule in rules {
        let key = (ev.symbol.clone(), rule.to_owned());
        // Every reason some reading gives, as the brave set has them.
        let restricting: Vec<RuleHit> = hits(brave.deny.get(&key), rule, Decision::Deny)
            .chain(hits(brave.defer.get(&key), rule, Decision::Defer))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if cautious.lifts.contains(&key) {
            let grants = common_or_some(&cautious.lift, &brave.lift, &key);
            for hit in restricting {
                lifted.extend(grants.iter().map(|grant| (hit.clone(), grant.clone())));
            }
        } else if cautious.denies.contains(&key) {
            denied_rules.extend(
                restricting
                    .into_iter()
                    .filter(|h| h.effect == Decision::Deny),
            );
        } else {
            if cautious.defers.contains(&key) {
                causes.insert(DeferCause::RuleDefer);
                if brave.denies.contains(&key) {
                    causes.extend(readings);
                }
            } else {
                causes.extend(readings);
            }
            deferred_rules.extend(restricting);
        }
    }
    let allowed_rules: Vec<RuleHit> = cautious
        .allows
        .iter()
        .filter(|(event, _)| *event == ev.symbol)
        .flat_map(|key| {
            let reasons = common_or_some(&cautious.allow, &brave.allow, key);
            hits(Some(&reasons), &key.1, Decision::Allow).collect::<Vec<_>>()
        })
        .collect();
    let decision = if !denied_rules.is_empty() {
        Decision::Deny
    } else if !deferred_rules.is_empty() || !causes.is_empty() {
        Decision::Defer
    } else {
        Decision::Allow
    };
    TrajectoryVerdict {
        event_id: ev.event_id,
        symbol: ev.symbol.clone(),
        seq: ev.seq,
        kind: ev.kind.clone(),
        decision,
        denied_rules,
        deferred_rules,
        lifted,
        allowed_rules,
        defer_causes: causes,
        grade: ev.grade,
    }
}

// ---------------------------------------------------------------------------
// Stepping
// ---------------------------------------------------------------------------

/// The state after an event: the payloads of `seed/2` (`fluent(F)`,
/// `count(K, N)`, `state(S, St)` or `granted(G)`), in every reading, in some
/// only, or as an exclusive group of exact count alternatives per key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Checkpoint {
    certain: BTreeSet<Term>,
    maybe: BTreeSet<Term>,
    /// Exclusive count alternatives per key: each entry holds `count(K, N)`
    /// payloads (plus `count_absent(K)` when `K` was absent in some reading)
    /// and exactly one holds per reading in the next chunk.
    count_groups: BTreeMap<Term, Vec<Term>>,
}

impl Checkpoint {
    /// The state after `event` in `sets`.
    fn read(event: &str, sets: &Sets) -> Result<Self, LogicError> {
        let mut certain = checkpoint_terms(event, &sets.cautious)?;
        let mut maybe: BTreeSet<Term> = checkpoint_terms(event, &sets.brave)?
            .into_iter()
            .filter(|term| !certain.contains(term))
            .collect();

        // Preserve every distinct count per key across brave readings. A
        // single certain value is a plain seed; a single uncertain value is a
        // `maybe` seed; multiple values use an exclusive choice group so
        // intermediate counts are kept with O(m) linear readings instead of
        // 2^m subsets.
        let mut count_groups: BTreeMap<Term, Vec<Term>> = BTreeMap::new();
        let count_present = count_keys_present(event, &sets.cautious)?;
        for (key, values) in count_values(event, &sets.brave)? {
            if values.is_empty() {
                continue;
            }
            let present = count_present.contains(&key);
            if values.len() == 1 {
                let n = *values.first().expect("non-empty count set");
                let payload = compound("count", vec![key, Term::Int(n)]);
                if present {
                    certain.insert(payload);
                } else {
                    maybe.insert(payload);
                }
            } else {
                let mut alts = Vec::with_capacity(values.len() + usize::from(!present));
                if !present {
                    alts.push(compound("count_absent", vec![key.clone()]));
                }
                for n in values {
                    let payload = compound("count", vec![key.clone(), Term::Int(n)]);
                    alts.push(payload);
                }
                count_groups.insert(key, alts);
            }
        }
        Ok(Self {
            certain,
            maybe,
            count_groups,
        })
    }

    /// What a forked child, or the events after a failed solve, start from:
    /// everything but the grants. Grants stay on their trajectory, and a
    /// failed solve verified no transition that could keep one.
    fn without_grants(&self) -> Self {
        let keep = |term: &&Term| term.signature() != Some(("granted", 1));
        Self {
            certain: self.certain.iter().filter(keep).cloned().collect(),
            maybe: self.maybe.iter().filter(keep).cloned().collect(),
            count_groups: self.count_groups.clone(),
        }
    }

    fn seeds(&self, trajectory: &Term) -> Vec<Fact> {
        let seed = |payload: &Term| {
            Fact::new("seed", vec![trajectory.clone(), payload.clone()])
                .expect("seed is an identifier")
        };
        let mut out: Vec<Fact> = self
            .certain
            .iter()
            .map(seed)
            .chain(self.maybe.iter().map(|p| seed(p).maybe()))
            .collect();
        for (key, alternatives) in &self.count_groups {
            let group_args = vec![trajectory.clone(), key.clone()];
            let group = compound("seed_count", group_args);
            let group_fact = Fact::new("engine_seed_group", vec![group.clone()])
                .expect("engine_seed_group is an identifier");
            out.push(group_fact);
            for payload in alternatives {
                let seed_args = vec![trajectory.clone(), payload.clone()];
                let atom = compound("seed", seed_args);
                let alt_fact = Fact::new("engine_seed_one", vec![group.clone(), atom])
                    .expect("engine_seed_one is an identifier");
                out.push(alt_fact);
            }
        }
        out
    }

    /// The approval events the grants name.
    fn approval_events(&self) -> BTreeSet<String> {
        self.certain
            .iter()
            .chain(&self.maybe)
            .filter(|term| term.signature() == Some(("granted", 1)))
            .filter_map(|term| {
                let grant = &term.args()[0];
                match grant.signature() {
                    Some(("approved", 3) | ("approved_bound", 4)) => {
                        Some(grant.args()[2].to_string())
                    }
                    _ => None,
                }
            })
            .collect()
    }
}

/// The seed payloads of the non-count checkpoint atoms about `event` in `atoms`.
fn checkpoint_terms(event: &str, atoms: &BTreeSet<String>) -> Result<BTreeSet<Term>, LogicError> {
    let mut out = BTreeSet::new();
    for atom in atoms {
        let name = predicate_name(atom);
        if !matches!(name, "holds_after" | "state_after" | "granted_after") {
            continue;
        }
        let term = read_atom(atom)?;
        let args = term.args();
        if args.first().is_none_or(|e| e.to_string() != event) {
            continue;
        }
        let payload = match (name, args) {
            ("holds_after", [_, fluent]) => compound("fluent", vec![fluent.clone()]),
            ("state_after", [_, seq, st]) => compound("state", vec![seq.clone(), st.clone()]),
            ("granted_after", [_, grant]) => compound("granted", vec![grant.clone()]),
            _ => {
                return Err(LogicError::solve(format!(
                    "checkpoint atom {atom} has the wrong arity"
                )));
            }
        };
        out.insert(payload);
    }
    Ok(out)
}

/// Count keys `K` for which `engine_count_after(event, K)` holds in `atoms`.
fn count_keys_present(event: &str, atoms: &BTreeSet<String>) -> Result<BTreeSet<Term>, LogicError> {
    let mut keys = BTreeSet::new();
    for atom in atoms {
        if predicate_name(atom) != "engine_count_after" {
            continue;
        }
        let term = read_atom(atom)?;
        let [ev, key] = term.args() else {
            return Err(LogicError::solve(format!(
                "checkpoint atom {atom} has the wrong arity"
            )));
        };
        if ev.to_string() == event {
            keys.insert(key.clone());
        }
    }
    Ok(keys)
}

/// Distinct integer values of `count_after(event, K, N)` in `atoms`, grouped by `K`.
fn count_values(
    event: &str,
    atoms: &BTreeSet<String>,
) -> Result<BTreeMap<Term, BTreeSet<i32>>, LogicError> {
    let mut out: BTreeMap<Term, BTreeSet<i32>> = BTreeMap::new();
    for atom in atoms {
        if predicate_name(atom) != "count_after" {
            continue;
        }
        let term = read_atom(atom)?;
        let [ev, key, value] = term.args() else {
            return Err(LogicError::solve(format!(
                "checkpoint atom {atom} has the wrong arity"
            )));
        };
        if ev.to_string() != event {
            continue;
        }
        let &Term::Int(n) = value else {
            return Err(LogicError::solve(format!(
                "checkpoint atom {atom} has a non-integer count"
            )));
        };
        out.entry(key.clone()).or_default().insert(n);
    }
    Ok(out)
}

fn compound(name: &str, args: Vec<Term>) -> Term {
    Term::compound(name, args).expect("checkpoint functors are identifiers")
}

fn read_atom(atom: &str) -> Result<Term, LogicError> {
    parse_term(atom)
        .ok_or_else(|| LogicError::solve(format!("cannot read the solver's atom {atom}")))
}

struct Stepper<'e, 'a, 'r> {
    engine: &'e mut Engine<'a>,
    record: &'r RecordInstance,
    keep: &'r [bool],
    /// The event index of each event constant.
    index: HashMap<&'r str, usize>,
    /// Events some trajectory was forked at.
    forks: HashSet<usize>,
    /// The latest checkpoint of each trajectory.
    latest: HashMap<usize, Checkpoint>,
    /// The checkpoint after each fork event.
    after_fork: HashMap<usize, Checkpoint>,
    /// Failure causes that carry over to later events, by trajectory and
    /// after each fork event.
    degraded: HashMap<usize, BTreeSet<DeferCause>>,
    degraded_at: HashMap<usize, BTreeSet<DeferCause>>,
    verdicts: Vec<Option<TrajectoryVerdict>>,
}

impl<'e, 'a, 'r> Stepper<'e, 'a, 'r> {
    fn new(engine: &'e mut Engine<'a>, record: &'r RecordInstance, keep: &'r [bool]) -> Self {
        let events = record.events();
        Self {
            engine,
            record,
            keep,
            index: events
                .iter()
                .enumerate()
                .map(|(i, e)| (e.symbol.as_str(), i))
                .collect(),
            forks: record
                .trajectories()
                .iter()
                .filter_map(|t| t.fork)
                .collect(),
            latest: HashMap::new(),
            after_fork: HashMap::new(),
            degraded: HashMap::new(),
            degraded_at: HashMap::new(),
            verdicts: vec![None; events.len()],
        }
    }

    /// Step through the record in chunks of at most `size` events of one
    /// trajectory each.
    fn run(mut self, size: usize) -> Result<Vec<TrajectoryVerdict>, LogicError> {
        let events = self.record.events();
        let mut start = 0;
        while start < events.len() {
            let trajectory = events[start].trajectory;
            let mut end = start + 1;
            while end < events.len() && end - start < size && events[end].trajectory == trajectory {
                end += 1;
            }
            self.chunk(start..end)?;
            start = end;
        }
        Ok(self.verdicts.into_iter().flatten().collect())
    }

    fn kept<'f>(
        &'f self,
        facts: &'f [Fact],
        range: std::ops::Range<usize>,
    ) -> impl Iterator<Item = &'f Fact> {
        facts
            .iter()
            .zip(&self.keep[range])
            .filter(|(_, kept)| **kept)
            .map(|(fact, _)| fact)
    }

    /// The checkpoint the chunk starting at `first` starts from, and the
    /// causes it inherits.
    fn base(&self, first: usize) -> (Checkpoint, BTreeSet<DeferCause>) {
        let ev = &self.record.events()[first];
        if let Some(latest) = self.latest.get(&ev.trajectory) {
            (
                latest.clone(),
                self.degraded
                    .get(&ev.trajectory)
                    .cloned()
                    .unwrap_or_default(),
            )
        } else {
            match self.record.trajectories()[ev.trajectory].fork {
                Some(fork) => (
                    self.after_fork
                        .get(&fork)
                        .map(Checkpoint::without_grants)
                        .unwrap_or_default(),
                    self.degraded_at.get(&fork).cloned().unwrap_or_default(),
                ),
                None => Default::default(),
            }
        }
    }

    /// The instance of one chunk: the heads of its trajectory and its
    /// ancestors, its events, its seeds, `current/1` at its last event and
    /// its fork events, and the facts of events outside it that it refers
    /// to (the `invoke/3` and `tool_within/2` of a linked call, the
    /// `relied/2` and `approval_expired/2` of a seeded grant's approval).
    fn instance(&self, range: &std::ops::Range<usize>, base: &Checkpoint) -> Vec<Fact> {
        let events = self.record.events();
        let trajectories = self.record.trajectories();
        let facts = self.record.facts();
        let trajectory = events[range.start].trajectory;
        let mut out: Vec<Fact> = Vec::new();

        let mut chain = Some(trajectory);
        while let Some(t) = chain {
            let head = &trajectories[t];
            out.extend(
                self.kept(&facts[head.facts.clone()], head.facts.clone())
                    .cloned(),
            );
            chain = head.fork.map(|fork| events[fork].trajectory);
        }
        let in_chunk: HashSet<&str> = events[range.clone()]
            .iter()
            .map(|e| e.symbol.as_str())
            .collect();
        let mut outside: BTreeSet<usize> = BTreeSet::new();
        for idx in range.clone() {
            let ev = &events[idx];
            for fact in self.kept(&facts[ev.facts.clone()], ev.facts.clone()) {
                out.push(fact.clone());
                let atom = fact.atom();
                if matches!(
                    atom.signature(),
                    Some(("link", 4) | ("link_certain", 3) | ("link_candidate", 4))
                ) && let Some(target) = atom.args().get(2)
                    && let Some(&target) = self.index.get(target.to_string().as_str())
                    && !in_chunk.contains(events[target].symbol.as_str())
                {
                    outside.insert(target);
                }
            }
            if idx + 1 == range.end || self.forks.contains(&idx) {
                out.push(Fact::new("current", vec![symbol_term(&ev.symbol)]).expect("current"));
            }
        }
        for target in outside {
            let ev = &events[target];
            out.extend(
                self.kept(&facts[ev.facts.clone()], ev.facts.clone())
                    .filter(|f| matches!(f.signature(), ("invoke", 3) | ("tool_within", 2)))
                    .cloned(),
            );
        }
        for approval in base.approval_events() {
            let Some(&at) = self.index.get(approval.as_str()) else {
                continue;
            };
            if in_chunk.contains(approval.as_str()) {
                continue;
            }
            let ev = &events[at];
            out.extend(
                self.kept(&facts[ev.facts.clone()], ev.facts.clone())
                    .filter(|f| match f.signature() {
                        ("relied", 2) => f.term().args()[0].to_string() == approval,
                        ("approval_expired", 2) => f.term().args()[1].to_string() == approval,
                        _ => false,
                    })
                    .cloned(),
            );
        }
        out.extend(base.seeds(&trajectories[trajectory].term));
        out
    }

    fn chunk(&mut self, range: std::ops::Range<usize>) -> Result<(), LogicError> {
        let events = self.record.events();
        let (base, inherited) = self.base(range.start);
        let instance = self.instance(&range, &base);
        let trajectory = events[range.start].trajectory;
        let (outcome, readings) = self.engine.solve(&instance, &events[range.clone()], true)?;
        match outcome {
            Outcome::Failed(_) if range.len() > 1 => {
                self.engine.failures.chunk_fallbacks += 1;
                for idx in range {
                    self.chunk(idx..idx + 1)?;
                }
            }
            Outcome::Failed(cause) => {
                self.engine.failures.count(cause);
                let idx = range.start;
                let mut causes = inherited;
                causes.insert(cause);
                let after = base.without_grants();
                self.verdicts[idx] = Some(verdict(
                    &events[idx],
                    &Heads::default(),
                    &causes,
                    &BTreeSet::new(),
                ));
                if self.forks.contains(&idx) {
                    self.after_fork.insert(idx, after.clone());
                    self.degraded_at.insert(idx, causes.clone());
                }
                self.latest.insert(trajectory, after);
                self.degraded.insert(trajectory, causes);
            }
            Outcome::Sets(sets) => {
                let heads = sets.heads()?;
                for idx in range.clone() {
                    let ev = &events[idx];
                    self.verdicts[idx] = Some(verdict(ev, &heads, &inherited, &readings));
                    if self.forks.contains(&idx) {
                        self.after_fork
                            .insert(idx, Checkpoint::read(&ev.symbol, &sets)?);
                        if !inherited.is_empty() {
                            self.degraded_at.insert(idx, inherited.clone());
                        }
                    }
                }
                let last = &events[range.end - 1];
                self.latest
                    .insert(trajectory, Checkpoint::read(&last.symbol, &sets)?);
                if !inherited.is_empty() {
                    self.degraded.insert(trajectory, inherited);
                }
            }
        }
        Ok(())
    }
}

fn symbol_term(symbol: &str) -> Term {
    Term::sym(symbol).unwrap_or_else(|_| Term::str(symbol))
}

// ---------------------------------------------------------------------------
// Reading terms the solver prints (delegating to the single ground parser)
// ---------------------------------------------------------------------------

/// A ground term as the solver prints it: a constant, a string, an integer
/// in the record's range, or a function term. `None` for anything else
/// (a tuple, `#inf`, a variable).
#[must_use]
pub fn parse_term(text: &str) -> Option<Term> {
    crate::policy_set::parse_ground_term(text).ok()
}

/// Ground facts as written in a `.lp` file (`%` comments allowed), each as
/// a [`Fact`]. `None` when any statement is not a ground fact.
#[must_use]
pub fn parse_facts(text: &str) -> Option<Vec<Fact>> {
    crate::policy_set::parse_ground_facts(text)
        .ok()
        .map(|facts| facts.into_iter().map(|g| g.fact).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terms_read_back_as_they_print() {
        for text in [
            "deny(e15,\"trifecta\",exfiltration)",
            "holds_after(e3, in_context(credentials))",
            "count_after(e2,delegation_cap,-3)",
            "granted_after(e7,approved(\"d7\",payment,e6))",
            "lift(e1,\"x\",approved(\"quote \\\" and \\\\ back\"))",
        ] {
            let term = parse_term(text).unwrap_or_else(|| panic!("{text}"));
            assert_eq!(parse_term(&term.to_string()), Some(term.clone()), "{text}");
        }
        for bad in ["(a,b)", "#inf", "X", "a(", "a(b) c", "\"open", "f()"] {
            assert_eq!(parse_term(bad), None, "{bad}");
        }
    }

    #[test]
    fn facts_parse_one_statement_each() {
        let facts = parse_facts(
            "% a comment\nevent(e1,t0,1,action,invoke). maybe(tag(e1,facet(egress))).\n",
        )
        .unwrap();
        assert_eq!(facts.len(), 2);
        assert!(facts[1].is_uncertain());
        assert!(parse_facts("a :- b.").is_none());
        assert!(parse_facts("a").is_none());
    }

    #[test]
    fn head_set_preserves_arbitrary_reason_terms() {
        let atoms: BTreeSet<String> = [
            r#"deny(e1,"r",(a,b))"#,
            r#"defer(e2,"r",#inf)"#,
            r#"lift(e3,"r",2147483647)"#,
            r#"engine_deny(e1,"r")"#,
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let parsed = head_set(&atoms).expect("valid verdict atoms");
        assert_eq!(
            parsed.deny.get(&("e1".into(), "r".into())),
            Some(&BTreeSet::from(["(a,b)".into()]))
        );
        assert_eq!(
            parsed.defer.get(&("e2".into(), "r".into())),
            Some(&BTreeSet::from(["#inf".into()]))
        );
        assert_eq!(
            parsed.lift.get(&("e3".into(), "r".into())),
            Some(&BTreeSet::from(["2147483647".into()]))
        );
        assert!(parsed.denies.contains(&("e1".into(), "r".into())));
    }

    #[test]
    fn checkpoint_reads_count_groups_and_wrapped_fluents() {
        let sets = Sets {
            brave: BTreeSet::from([
                "holds_after(e2,tainted)".to_owned(),
                "count_after(e2,fixed,2)".to_owned(),
                "count_after(e2,deleg,1)".to_owned(),
                "count_after(e2,deleg,2)".to_owned(),
                "count_after(e2,deleg,3)".to_owned(),
                "count_after(e2,opt,1)".to_owned(),
                "count_after(e2,opt_multi,1)".to_owned(),
                "count_after(e2,opt_multi,2)".to_owned(),
                "engine_count_after(e2,fixed)".to_owned(),
                "engine_count_after(e2,deleg)".to_owned(),
                "engine_count_after(e2,opt)".to_owned(),
                "engine_count_after(e2,opt_multi)".to_owned(),
            ]),
            cautious: BTreeSet::from([
                "holds_after(e2,tainted)".to_owned(),
                "engine_count_after(e2,fixed)".to_owned(),
                "engine_count_after(e2,deleg)".to_owned(),
            ]),
        };
        let cp = Checkpoint::read("e2", &sets).expect("checkpoint");
        assert_eq!(
            cp.certain,
            BTreeSet::from([
                parse_term("fluent(tainted)").unwrap(),
                parse_term("count(fixed,2)").unwrap(),
            ])
        );
        let expected_maybe = BTreeSet::from([parse_term("count(opt,1)").unwrap()]);
        assert_eq!(cp.maybe, expected_maybe);
        assert_eq!(
            cp.count_groups,
            BTreeMap::from([
                (
                    parse_term("deleg").unwrap(),
                    vec![
                        parse_term("count(deleg,1)").unwrap(),
                        parse_term("count(deleg,2)").unwrap(),
                        parse_term("count(deleg,3)").unwrap(),
                    ],
                ),
                (
                    parse_term("opt_multi").unwrap(),
                    vec![
                        parse_term("count_absent(opt_multi)").unwrap(),
                        parse_term("count(opt_multi,1)").unwrap(),
                        parse_term("count(opt_multi,2)").unwrap(),
                    ],
                ),
            ])
        );
        let seeds = cp.seeds(&parse_term("t0").unwrap());
        // 2 readings (opt) * 3 readings (deleg) * 3 readings (opt_multi) = 18.
        assert_eq!(readings(&seeds), 18);
    }
}
