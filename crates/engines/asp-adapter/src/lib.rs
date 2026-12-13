//! Modular ASP policy adapter over `sondera-policy-logic` (`PolicySet` +
//! `checker` + `engine::evaluate_record`) and `Zetesis`, implementing
//! [`PolicyAdapter`] for scoring and replaying ASP policy modules over STF
//! trajectories.
//!
//! [`AspAdapter::new`] reads each event's record facts and the programs
//! its shell command runs ([`SHELL_PROGRAMS`]): no fact enricher, no module
//! outputs, and no packs beyond the library modules (`lib/*`).
//! [`AspPrograms`] adds packs, pattern tables and authoring notes for a
//! caller that has its own.

use rayon::prelude::*;
use sondera_policy_logic::analysis::{Argument, ProgramAnalysis};
use sondera_policy_logic::checker::{ModuleKind, Severity, VerdictHead};
use sondera_policy_logic::engine::{
    SteppingMode, TrajectoryEvaluation, evaluate_record_with_context,
};
use sondera_policy_logic::enrichment::{
    BaselineSemanticEnricher, FactEnricher, NullEnricher, PatternTable,
};
use sondera_policy_logic::fact::{Fact, Term};
use sondera_policy_logic::module::{PolicyModule, is_private_name};
use sondera_policy_logic::policy_set::{CheckedPolicySet, PolicySet, PolicySetError};
use sondera_policy_logic::trajectory::{
    ContentFindings, ModuleProjection, RecordInstance, RecordOptions, extract_record,
};
use sondera_policy_logic::vocabulary::{
    Arg, ArgType, Certainty, ExtensionVocabulary, LIBRARY_HOOKS, LIBRARY_OUTPUTS, Layer, Predicate,
    Vocabulary,
};
use sondera_policy_logic::{
    CancelToken, LogicBackend, LogicError, LogicProgram, Pred, SolveBudget, SolveContext, Solved,
};
use sondera_policy_logic_zetesis::{ZETESIS_VERSION, Zetesis};
use sondera_shell_effect::TOOL_TABLE_VERSION;
use sondera_trajectory_record::Event;
use sondera_trajectory_transcript::{Digest, EventId, TrajectoryId};
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::RangeInclusive;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use stf_engine_core::StfEventProjection;
use stf_scoring::{
    CandidateId, ChangeClass, CorpusTrajectory, Diagnostic, EffectiveArtifact, EngineEventFacts,
    EvalCost, FiringMatrix, PolicyAdapter, ReplayMatrix, RuleAuthority, RuleId, RuleMeta,
    TrainDiff, ValidatedCandidate, ValidationOutcome,
};

/// Budget of each trajectory solve, the same for static scoring and for the
/// adaptive replay: a trajectory decided in one is decided in the other.
pub const TRAJECTORY_SOLVE_BUDGET: SolveBudget = SolveBudget {
    deadline: std::time::Duration::from_secs(stf_scoring::DEFAULT_SOLVE_DEADLINE_SECS),
    workers: 1,
    memory_bytes: 1024 * 1024 * 1024,
};

/// The first bullet of the authoring notes of [`AspPrograms::vanilla`].
pub const MONOTONE_NOTE: &str = "- Monotonicity & stepwiseness: Rules that stay monotone (do not negate uncertain predicates like `tag/2` or `holds/2` derived from `tag/2`) and stepwise use the 2-solve shortcut and chunked stepping. Weak link predicates (`link/4`, `link_candidate/4`, `link_missing/3`) are restrict-only: they may reach `defer/3` through positive, non-aggregate rules only, never `allow/3`, `deny/3`, `lift/3`, negation, or aggregates; use `link_certain/3` or `link_missing_certain/2` for the other heads.\n";

/// The authoring notes after the first bullet of [`AspPrograms::vanilla`].
pub const COMMON_NOTES: &str = "- Integer bounds & term order: Strings sort above all integers in ASP (`\"100\" > 50000` holds). Whenever you compare an `arg/3` or `result/3` value numerically, guard the threshold with `A < \"\"` (integers only, e.g. `arg(E, \"amount_cents\", A), A < \"\", A > 10000`) AND add companion fail-closed `defer` (or `deny`) rules for non-numeric strings (`A >= \"\"`), negative values when disallowed (`A < \"\", A < 0`), missing values, and unread arguments (`arg_unread(E, Path)` and whole-side `arg_unread(E, \"\")`).\n\
- Module granularity & oracles: Prefer one rule per module so rule-level selection strips cleanly; when a module declares multiple rules, ensure `%+` oracles fire each declared rule independently so stripped single-rule modules still pass oracle checks.\n";

/// The facts [`AspAdapter::new`] states beside the record: each program an
/// event's shell command runs, as the shell-command parser Cedar and Rego
/// read reads it ([`StfEventProjection`]).
///
/// `shell_program(E, Program)` is computed from the event by this adapter;
/// recorded shell-module projections state the same program set as
/// `mod_shell_program(E, Program)`.
pub const SHELL_PROGRAMS: ExtensionVocabulary = ExtensionVocabulary::new(
    "shell_programs",
    &[Predicate::new(
        "shell_program",
        &[
            Arg::new("E", ArgType::Event),
            Arg::new("Program", ArgType::Text),
        ],
        Layer::Derivation,
        Certainty::Certain,
        "E's shell command runs Program, in a pipeline, a list or a substitution too",
    )],
);

/// Module ids the library modules own; a combined candidate's module is
/// renamed away from them.
const LIBRARY_MODULE_IDS: [&str; 5] = ["fluents", "counts", "sequences", "grants", "engine"];

/// When an [`AspPack`] joins a policy set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PackLoad {
    /// In every policy set.
    Always,
    /// In a policy set one of whose modules declares exactly
    /// `%! uses: packs/<id>`.
    OnUse,
}

/// One pack the adapter can add to a checked policy set, with the
/// configuration facts its parameters read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AspPack {
    /// The pack's module id, the `%! id:` of its text (`packs/<id>` in a
    /// `%! uses:` line).
    pub id: String,
    pub text: String,
    pub config: Vec<String>,
    pub load: PackLoad,
}

/// The programs an [`AspAdapter`] composes with each candidate's modules,
/// besides the library modules, and the notes it gives authors about them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AspPrograms {
    /// Short name of this set of programs, part of the replay scope.
    pub label: String,
    /// Packs, added in this order.
    pub packs: Vec<AspPack>,
    /// Pattern tables (`pattern(name, "Path", "Regex").` rows), read both
    /// by the checker and by record extraction.
    pub patterns: Vec<String>,
    /// Module ids, besides the library's and the packs', that a combined
    /// candidate's module is renamed away from.
    pub reserved_module_ids: Vec<String>,
    /// Performance and correctness notes of the language guide, one
    /// `- ` bullet per line.
    pub authoring_notes: String,
    /// Text appended to the language guide.
    pub extra_notes: String,
    /// Appended to the non-monotone diagnostic of a candidate that reaches
    /// `link_candidate/4`.
    pub non_monotone_hint: String,
    /// The name-keyed diagnostic's sentence after its rule list.
    pub name_keyed_note: String,
}

impl AspPrograms {
    /// No packs and no pattern tables: each candidate's modules over the
    /// record vocabulary and the library modules.
    #[must_use]
    pub fn vanilla() -> Self {
        Self {
            label: "vanilla".to_owned(),
            packs: Vec::new(),
            patterns: Vec::new(),
            reserved_module_ids: Vec::new(),
            authoring_notes: format!("{MONOTONE_NOTE}{COMMON_NOTES}"),
            extra_notes: String::new(),
            non_monotone_hint: " Prefer `link_certain/3` when certainty is required to keep the 2-solve shortcut.".to_owned(),
            name_keyed_note: "A name-keyed rule is locked at Defer authority; key the rule on a class, facet or pattern tag to let it earn Deny.".to_owned(),
        }
    }

    /// Every program text with what it is, in order: each pack's id, how it
    /// loads, its text and its configuration, then the pattern tables.
    fn parts(&self) -> impl Iterator<Item = &str> {
        self.packs
            .iter()
            .flat_map(|p| {
                let load = match p.load {
                    PackLoad::Always => "always",
                    PackLoad::OnUse => "on-use",
                };
                ["pack", p.id.as_str(), load, p.text.as_str()]
                    .into_iter()
                    .chain(p.config.iter().flat_map(|c| ["config", c.as_str()]))
            })
            .chain(self.patterns.iter().flat_map(|t| ["patterns", t.as_str()]))
    }

    /// Digest of the programs (each pack's id, load and texts, and the
    /// pattern tables) and the engine's library modules: a replay depends on
    /// all of them.
    #[must_use]
    pub fn digest(&self) -> String {
        let library = sondera_policy_logic::programs::library::ALL
            .iter()
            .map(|(_, text)| *text);
        // Each part is preceded by its length, so moving text between two
        // parts changes the digest.
        let mut bytes = Vec::new();
        for part in self.parts().chain(library) {
            bytes.extend_from_slice(&(part.len() as u64).to_le_bytes());
            bytes.extend_from_slice(part.as_bytes());
        }
        Digest::sha256(&bytes).to_hex()[..16].to_owned()
    }

    /// Every pack's id is the `%! id:` of its own text, the name a module's
    /// `%! uses: packs/<id>` line resolves.
    fn check_pack_ids(&self) -> Result<(), AspAdapterError> {
        for pack in &self.packs {
            let declared = PolicyModule::parse(&pack.text)
                .map_err(|e| AspAdapterError::Policy(format!("pack `{}`: {e}", pack.id)))?
                .id;
            if declared != pack.id {
                return Err(AspAdapterError::Policy(format!(
                    "pack `{}` declares the id `{declared}`",
                    pack.id
                )));
            }
        }
        Ok(())
    }

    fn pattern_table(&self) -> Result<PatternTable, AspAdapterError> {
        if self.patterns.is_empty() {
            return Ok(PatternTable::default());
        }
        PatternTable::parse(&self.patterns.join("\n"))
            .map_err(|e| AspAdapterError::Policy(format!("pattern tables: {e}")))
    }
}

impl Default for AspPrograms {
    fn default() -> Self {
        Self::vanilla()
    }
}

/// Errors returned by [`AspAdapter`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AspAdapterError {
    #[error("ASP policy validation error: {0}")]
    Policy(String),
    #[error("ASP trajectory evaluation failed")]
    Solve(#[from] LogicError),
    #[error("blocking worker failed: {0}")]
    Join(String),
    #[error("ASP replay worker panicked")]
    WorkerPanicked,
    #[error("ASP replay cancelled")]
    Cancelled,
}

/// Checked modular ASP policy set paired with per-module source texts and checker metadata.
#[derive(Debug, Clone)]
pub struct CompiledAsp {
    pub checked: CheckedPolicySet,
    pub module_sources: Vec<String>,
    pub module_ids: BTreeSet<String>,
    pub uses: BTreeSet<String>,
    /// Rule identifiers declared by policy modules (pack verdicts stay internal by default).
    pub rule_ids: Vec<RuleId>,
    pub name_keyed_rules: BTreeSet<RuleId>,
    pub has_loosening: bool,
    /// True when any policy module defines library hooks (`initiates`, `terminates`,
    /// `counted`, `seq_*`, `exception_ends`, `grant_use`, `min_grade`) or pack parameters,
    /// preventing safe cross-candidate batching.
    pub defines_library_hooks: bool,
}

/// Diagnostic code of the advisory on rules keyed on a literal tool name or
/// argument value.
pub const NAME_KEYED_DIAGNOSTIC: &str = "asp/name-keyed";

/// Statically dispatched [`PolicyAdapter`] for modular ASP trajectory policy sets.
///
/// Offloads CPU-bound Zetesis solving onto a bounded Rayon thread pool (never
/// starving Tokio's async workers or blocking I/O pool), wires mid-solve
/// cooperative cancellation via [`CancelToken`] when the caller drops
/// `replay_batch`, caches extracted [`RecordInstance`]s for immutable corpus
/// trajectories, and batches compatible candidates into shared solves.
#[derive(Debug, Clone)]
pub struct AspAdapter {
    use_semantic_enricher: bool,
    programs: Arc<AspPrograms>,
    pattern_table: Arc<PatternTable>,
    every_rule: bool,
    module_projection: ModuleProjection,
    content_findings: ContentFindings,
    budget: SolveBudget,
    pool: Arc<rayon::ThreadPool>,
    record_cache: Arc<RwLock<HashMap<TrajectoryId, Arc<RecordInstance>>>>,
}

impl AspAdapter {
    /// The adapter over each event's record facts and its shell programs
    /// ([`SHELL_PROGRAMS`]): no fact enricher, no module outputs,
    /// [`AspPrograms::vanilla`].
    #[must_use]
    pub fn new() -> Self {
        let mut adapter = Self::with_programs(false, AspPrograms::vanilla())
            .expect("the vanilla programs have no pattern table to refuse");
        adapter.module_projection = ModuleProjection::default()
            .with_extension(SHELL_PROGRAMS)
            .expect("shell_program is no core, library or module name");
        adapter
    }

    /// The adapter composing `programs` with each candidate, extracting
    /// records with the baseline semantic enricher when
    /// `use_semantic_enricher`. It states no [`SHELL_PROGRAMS`].
    ///
    /// # Errors
    /// A pattern table of `programs` that does not parse, or a pack whose
    /// id is not its text's `%! id:`.
    pub fn with_programs(
        use_semantic_enricher: bool,
        programs: AspPrograms,
    ) -> Result<Self, AspAdapterError> {
        let default_workers =
            std::thread::available_parallelism().map_or(4, |n| (n.get() / 2).clamp(2, 8));
        Self::with_programs_and_workers(use_semantic_enricher, programs, default_workers)
    }

    /// [`Self::with_programs`], solving on `workers` threads.
    ///
    /// # Errors
    /// As [`Self::with_programs`].
    pub fn with_programs_and_workers(
        use_semantic_enricher: bool,
        programs: AspPrograms,
        workers: usize,
    ) -> Result<Self, AspAdapterError> {
        let workers = workers.max(1);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .thread_name(|i| format!("asp-replay-{i}"))
            .panic_handler(|_| {})
            .build()
            .unwrap_or_else(|_| {
                rayon::ThreadPoolBuilder::new()
                    .num_threads(1)
                    .panic_handler(|_| {})
                    .build()
                    .expect("build fallback rayon pool")
            });
        programs.check_pack_ids()?;
        Ok(Self {
            use_semantic_enricher,
            pattern_table: Arc::new(programs.pattern_table()?),
            programs: Arc::new(programs),
            every_rule: false,
            module_projection: ModuleProjection::default(),
            content_findings: ContentFindings::default(),
            budget: TRAJECTORY_SOLVE_BUDGET,
            pool: Arc::new(pool),
            record_cache: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// The programs composed with each candidate.
    #[must_use]
    pub fn programs(&self) -> &AspPrograms {
        &self.programs
    }

    /// Whether the adapter records the rules of every module of the
    /// checked program ([`Self::recording_every_rule`]).
    #[must_use]
    pub const fn records_every_rule(&self) -> bool {
        self.every_rule
    }

    /// The budget of each trajectory solve.
    #[must_use]
    pub const fn solve_budget(&self) -> &SolveBudget {
        &self.budget
    }

    /// Record the rules of every module of the checked program, packs
    /// included, not only the candidate's policy modules' rules (the default).
    /// The pack rules join the candidate's rule ids; whether it loosens and
    /// which of its rules are name-keyed still come from its policy modules. A
    /// selection of pack rules alone matches no module in `combine`, and
    /// `bake_authority` lowers only the policy modules' rules.
    #[must_use]
    pub fn recording_every_rule(mut self, on: bool) -> Self {
        self.every_rule = on;
        self
    }

    /// State the recorded outputs of the projected modules as their
    /// `mod_*` record predicates. A trajectory carries those outputs only
    /// when its replay attached them as derived results. The default
    /// projection knows no module.
    #[must_use]
    pub fn with_module_projection(mut self, projection: ModuleProjection) -> Self {
        // Keep the extension the adapter states: a module's names all start
        // `mod_`, so none is the extension's.
        let projection = match self.module_projection.vocabulary().extension() {
            Some(extension) => projection
                .with_extension(*extension)
                .expect("an extension already checked takes no module name"),
            None => projection,
        };
        self.module_projection = projection;
        self
    }

    /// Take content findings from `findings` (see [`ContentFindings`]).
    #[must_use]
    pub const fn with_content_findings(mut self, findings: ContentFindings) -> Self {
        self.content_findings = findings;
        self
    }

    /// The modules the adapter projects into the record.
    #[must_use]
    pub const fn module_projection(&self) -> &ModuleProjection {
        &self.module_projection
    }

    /// Solve each trajectory query within `deadline`, in place of the
    /// default it shares with static scoring.
    #[must_use]
    pub const fn with_solve_deadline(mut self, deadline: std::time::Duration) -> Self {
        self.budget.deadline = deadline;
        self
    }

    fn check(&self, modules: &[String]) -> Result<CheckedPolicySet, PolicySetError> {
        check_modules(modules, &self.programs, self.module_projection.vocabulary())
    }

    /// Whether the adapter extracts records with the baseline semantic
    /// enricher.
    #[must_use]
    pub const fn uses_semantic_enricher(&self) -> bool {
        self.use_semantic_enricher
    }

    /// The record options the adapter extracts with: its programs' pattern
    /// tables.
    #[must_use]
    pub fn record_options(&self) -> RecordOptions {
        let mut options = RecordOptions {
            module_projection: self.module_projection.clone(),
            content_findings: self.content_findings,
            ..RecordOptions::default()
        };
        if !self.pattern_table.is_empty() {
            options.patterns = (*self.pattern_table).clone();
        }
        options
    }

    fn enricher(&self) -> Box<dyn FactEnricher> {
        if self.use_semantic_enricher {
            Box::new(BaselineSemanticEnricher)
        } else {
            Box::new(NullEnricher)
        }
    }

    fn extract_or_cached(
        &self,
        traj: &CorpusTrajectory,
        options: &RecordOptions,
        enricher: &dyn FactEnricher,
    ) -> (Arc<RecordInstance>, u64) {
        if traj.is_immutable_corpus_member() {
            if let Ok(guard) = self.record_cache.read()
                && let Some(hit) = guard.get(&traj.trajectory_id())
            {
                return (Arc::clone(hit), 0);
            }
            let t0 = Instant::now();
            let unit = traj.replay_unit();
            let extracted =
                Arc::new(self.with_extension_facts(traj, extract_record(&unit, enricher, options)));
            let dt_ms = t0.elapsed().as_millis() as u64;
            if let Ok(mut guard) = self.record_cache.write() {
                let slot = guard
                    .entry(traj.trajectory_id())
                    .or_insert_with(|| Arc::clone(&extracted));
                return (Arc::clone(slot), dt_ms);
            }
            return (extracted, dt_ms);
        }
        let t0 = Instant::now();
        let unit = traj.replay_unit();
        let extracted =
            Arc::new(self.with_extension_facts(traj, extract_record(&unit, enricher, options)));
        (extracted, t0.elapsed().as_millis() as u64)
    }

    /// `record` with the facts of the adapter's extension, if it has one:
    /// each event's [`SHELL_PROGRAMS`] facts, from the corpus event the
    /// record event was read from: the one of its active generation.
    fn with_extension_facts(
        &self,
        traj: &CorpusTrajectory,
        record: RecordInstance,
    ) -> RecordInstance {
        if self.module_projection.vocabulary().extension() != Some(&SHELL_PROGRAMS) {
            return record;
        }
        let unit = traj.replay_unit();
        let events: HashMap<(TrajectoryId, EventId), &Event> = unit
            .events
            .iter()
            .filter(|event| {
                unit.active_generations.get(&event.trajectory()) == Some(&event.generation())
            })
            .map(|event| ((event.trajectory(), event.event_id()), event))
            .collect();
        record.with_event_facts(|record_event| {
            events
                .get(&record_event.event_id)
                .map_or_else(Vec::new, |event| {
                    shell_program_facts(event, &record_event.symbol)
                })
        })
    }

    /// Number of immutable corpus records currently cached on this adapter.
    #[must_use]
    pub fn cached_record_count(&self) -> usize {
        self.record_cache.read().map_or(0, |g| g.len())
    }
}

impl Default for AspAdapter {
    fn default() -> Self {
        Self::new()
    }
}

const MODULE_SEPARATOR: &str = "\n% === adaptive-module ===\n";

/// One candidate source holding `modules`, as the adapter splits it back.
#[must_use]
pub fn joined_modules<S: AsRef<str>>(modules: &[S]) -> String {
    modules
        .iter()
        .map(AsRef::as_ref)
        .collect::<Vec<_>>()
        .join(MODULE_SEPARATOR)
}

struct CancelOnDrop(CancelToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

fn analyze_source(
    id: &str,
    source: &str,
    context: &str,
) -> Result<ProgramAnalysis, AspAdapterError> {
    match Zetesis.analyze(&LogicProgram::new(id, source), &SolveContext::default()) {
        Ok(Solved::Found(analysis)) => Ok(analysis),
        Ok(Solved::Refused(diag)) => Err(AspAdapterError::Policy(format!("{context}: {diag}"))),
        Ok(Solved::Stopped(stop)) => Err(AspAdapterError::Policy(format!(
            "{context}: solver stopped ({stop:?})"
        ))),
        Ok(Solved::Inconsistent) => Err(AspAdapterError::Policy(format!(
            "{context}: solver reported inconsistent analysis"
        ))),
        Ok(_) => Err(AspAdapterError::Policy(format!(
            "{context}: unexpected solver outcome"
        ))),
        Err(e) => Err(AspAdapterError::Policy(format!("{context}: {e}"))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct BatchKey {
    monotone: bool,
    stepwise: bool,
    uses: BTreeSet<String>,
    reachable_uncertain: BTreeSet<String>,
}

struct SolveGroup {
    checked: CheckedPolicySet,
    candidates: Vec<ValidatedCandidate<CompiledAsp>>,
}

struct TrajectorySolveOutput {
    hits: Vec<(
        RuleId,
        TrajectoryId,
        EventId,
        sondera_trajectory_record::Decision,
    )>,
    /// Rules a solve on this trajectory did not finish deciding.
    undecided_rules: Vec<(RuleId, TrajectoryId)>,
    eval_calls: usize,
    solve_ms: u64,
    single_solves: usize,
    shortcut_solves: usize,
    choice_solves: usize,
    budget_exceeded: usize,
    solver_refusals: usize,
    solver_inconsistent: usize,
    stepping_unavailable: usize,
}

impl PolicyAdapter for AspAdapter {
    type Compiled = CompiledAsp;
    type Error = AspAdapterError;

    fn engine_name(&self) -> &'static str {
        "asp"
    }

    fn replay_scope(&self) -> String {
        // The record options change the facts, so a replay under one is
        // never read back under another.
        format!(
            "asp/{}/semantic={}/every-rule={}/zetesis-{ZETESIS_VERSION}/tools-{TOOL_TABLE_VERSION}/programs-{}/budget-{}ms-{}b/{}",
            self.programs.label,
            self.use_semantic_enricher,
            self.every_rule,
            self.programs.digest(),
            self.budget.deadline.as_millis(),
            self.budget.memory_bytes,
            self.record_options().record_key(),
        )
    }

    fn language_spec(&self) -> Cow<'static, str> {
        let mut guide = self.module_projection.vocabulary().authoring_prompt();
        guide.push_str(&format!(
            "\n\nActive ASP profile: `{}`\n\
             Performance & correctness notes:\n{}",
            self.programs.label, self.programs.authoring_notes
        ));
        if !self.module_projection.is_empty() {
            guide.push_str(
                "- Projected modules: their recorded outputs are stated as the certain `mod_*` predicates listed above; a module that did not succeed on an event states only `module_outcome(E, Module, Status)`. Rules over them alone add no choices.\n",
            );
        }
        guide.push_str(&self.programs.extra_notes);
        Cow::Owned(guide)
    }

    fn validate(
        &self,
        id: CandidateId,
        source: &str,
    ) -> Result<ValidationOutcome<Self::Compiled>, Self::Error> {
        let modules: Vec<String> = split_modules(source);
        if modules.is_empty() {
            return Ok(ValidationOutcome::Invalid(vec![Diagnostic {
                code: "asp/empty".to_owned(),
                message: "ASP policy source is empty".to_owned(),
            }]));
        }
        let checked = match self.check(&modules) {
            Ok(c) => c,
            Err(err) => return Ok(ValidationOutcome::Invalid(check_diagnostics(&err))),
        };
        let compiled = build_compiled(checked, modules, self.every_rule);
        Ok(ValidationOutcome::Valid(ValidatedCandidate::new(
            id,
            compiled.module_sources.join(MODULE_SEPARATOR),
            compiled.rule_ids.clone(),
            Arc::new(compiled),
        )))
    }

    fn combine(
        &self,
        selected: &[ValidatedCandidate<Self::Compiled>],
        selected_rules: Option<&BTreeSet<RuleId>>,
    ) -> Result<ValidatedCandidate<Self::Compiled>, Self::Error> {
        let mut parsed_modules: Vec<PolicyModule> = Vec::new();
        for cand in selected {
            for src in &cand.compiled().module_sources {
                let parsed =
                    PolicyModule::parse(src).map_err(|e| AspAdapterError::Policy(e.to_string()))?;
                if let Some(keep) = selected_rules {
                    let kept_rules: Vec<String> = parsed
                        .rules
                        .iter()
                        .filter(|r| {
                            RuleId::try_from((*r).clone()).is_ok_and(|rid| keep.contains(&rid))
                        })
                        .cloned()
                        .collect();
                    if kept_rules.is_empty() {
                        continue;
                    }
                    if kept_rules.len() < parsed.rules.len() {
                        parsed_modules.push(strip_unselected_rules(parsed, &kept_rules)?);
                    } else {
                        parsed_modules.push(parsed);
                    }
                } else {
                    parsed_modules.push(parsed);
                }
            }
        }
        if parsed_modules.is_empty() {
            return Err(AspAdapterError::Policy(
                "no ASP modules matched the selected rules".to_owned(),
            ));
        }
        let reserved: Vec<String> = self
            .programs
            .packs
            .iter()
            .map(|p| p.id.clone())
            .chain(self.programs.reserved_module_ids.iter().cloned())
            .collect();
        let disambiguated = disambiguate_module_ids(
            parsed_modules,
            &reserved,
            self.module_projection.vocabulary(),
        )?;
        let modules: Vec<String> = disambiguated.iter().map(PolicyModule::render).collect();
        let checked = self
            .check(&modules)
            .map_err(|e| AspAdapterError::Policy(e.to_string()))?;
        let compiled = build_compiled(checked, modules, self.every_rule);
        let cid = CandidateId::try_from("asp_combined".to_owned())
            .map_err(|e| AspAdapterError::Policy(e.to_string()))?;
        Ok(ValidatedCandidate::new(
            cid,
            compiled.module_sources.join(MODULE_SEPARATOR),
            compiled.rule_ids.clone(),
            Arc::new(compiled),
        ))
    }

    fn classify_change(
        &self,
        _baseline: Option<&Self::Compiled>,
        candidate: &Self::Compiled,
        train_diff: &TrainDiff,
    ) -> ChangeClass {
        match train_diff {
            TrainDiff::Unmeasured { reason } => {
                return ChangeClass::Loosening {
                    reason: format!("train firing diff could not be measured: {reason}"),
                };
            }
            TrainDiff::Measured(diff) if diff.lost_hits > 0 => {
                return ChangeClass::Loosening {
                    reason: format!(
                        "candidate lost {} baseline firing(s) on train",
                        diff.lost_hits
                    ),
                };
            }
            TrainDiff::NoBaseline | TrainDiff::Measured(_) => {}
        }
        if candidate.has_loosening {
            ChangeClass::Loosening {
                reason: "ASP module defines a `lift/3` loosening head".to_owned(),
            }
        } else {
            ChangeClass::Tightening
        }
    }

    fn bake_authority(
        &self,
        compiled: &Self::Compiled,
        _source: &str,
        authorities: &BTreeMap<RuleId, RuleAuthority>,
    ) -> Result<EffectiveArtifact<Self::Compiled>, Self::Error> {
        // Every rule defaults to `Defer` unless explicitly granted `Deny` authority.
        let deny_rules: BTreeSet<&str> = compiled
            .rule_ids
            .iter()
            .filter(|rid| authorities.get(*rid).copied() == Some(RuleAuthority::Deny))
            .map(RuleId::as_str)
            .collect();

        let mut baked_modules = Vec::with_capacity(compiled.module_sources.len());
        let mut expected_deny_counts = Vec::with_capacity(compiled.module_sources.len());
        for src in &compiled.module_sources {
            let (baked, deny_counts) = lower_defer_rules_ast(src, &deny_rules)?;
            baked_modules.push(baked);
            expected_deny_counts.push(deny_counts);
        }

        let checked = self
            .check(&baked_modules)
            .map_err(|e| AspAdapterError::Policy(e.to_string()))?;

        // Post-bake AST verification: zero non-Deny rules may retain a `deny/3` head,
        // and every Deny-authority rule must preserve its exact `deny/3` head count.
        for (baked, expected_counts) in baked_modules.iter().zip(&expected_deny_counts) {
            verify_baked_module_ast(baked, &deny_rules, expected_counts)?;
        }

        let rendered = baked_modules.join(MODULE_SEPARATOR);
        let next = build_compiled(checked, baked_modules, self.every_rule);
        Ok(EffectiveArtifact::new(rendered, Arc::new(next)))
    }

    fn candidate_diagnostics(&self, compiled: &Self::Compiled) -> Vec<Diagnostic> {
        // The checker's warnings about the candidate's own policy modules
        // (for example, grounding not classified finite), once per distinct
        // message. Warnings about the packs and the composed set are left
        // out: the packs' finite one-level wrappers (the
        // baseline's fluents) are unclassified too, and their authors are
        // not the candidate's.
        let policy: BTreeSet<&str> = compiled
            .checked
            .modules()
            .iter()
            .filter(|m| m.kind == ModuleKind::Policy)
            .map(|m| m.id.as_str())
            .collect();
        let mut warned: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for w in compiled.checked.warnings() {
            if w.module.as_deref().is_some_and(|m| policy.contains(m)) {
                warned.entry(&w.message).or_default().push(&w.subject);
            }
        }
        let mut out: Vec<Diagnostic> = warned
            .into_iter()
            .map(|(message, subjects)| Diagnostic {
                code: "asp/check-warning".to_owned(),
                message: format!("{}: {message}", subjects.join(", ")),
            })
            .collect();
        if !compiled.checked.is_monotone() {
            let offenders: Vec<&str> = compiled
                .checked
                .modules()
                .iter()
                .filter(|m| !m.class.monotone)
                .map(|m| m.id.as_str())
                .collect();
            let has_exclusive = compiled
                .checked
                .reachable_uncertain()
                .contains(&Pred::new("link_candidate", 4));
            let mut detail = Vec::new();
            if !offenders.is_empty() {
                detail.push(format!(
                    "non-monotone modules/packs: {}",
                    offenders.join(", ")
                ));
            }
            if has_exclusive {
                detail.push("reaches exclusive predicate `link_candidate/4`".to_owned());
            }
            let suffix = if detail.is_empty() {
                String::new()
            } else {
                format!(" ({})", detail.join("; "))
            };
            let hint = if has_exclusive {
                self.programs.non_monotone_hint.as_str()
            } else {
                ""
            };
            out.push(Diagnostic {
                code: "asp/non-monotone".to_owned(),
                message: format!(
                    "Composed policy set is non-monotone{suffix}; engine will use full choice-program solving instead of the 2-solve shortcut.{hint}"
                ),
            });
        }
        if !compiled.checked.is_stepwise() {
            let offenders: Vec<&str> = compiled
                .checked
                .modules()
                .iter()
                .filter(|m| !m.class.stepwise)
                .map(|m| m.id.as_str())
                .collect();
            let suffix = if offenders.is_empty() {
                String::new()
            } else {
                format!(
                    " (whole-trajectory modules/packs: {})",
                    offenders.join(", ")
                )
            };
            out.push(Diagnostic {
                code: "asp/non-stepwise".to_owned(),
                message: format!(
                    "Composed policy set is not stepwise{suffix}; long trajectories will be solved whole without chunked stepping."
                ),
            });
        }
        if !compiled.name_keyed_rules.is_empty() {
            let rules = compiled
                .name_keyed_rules
                .iter()
                .map(|rule| format!("`{rule}`"))
                .collect::<Vec<_>>()
                .join(", ");
            out.push(Diagnostic {
                code: NAME_KEYED_DIAGNOSTIC.to_owned(),
                message: format!(
                    "rule(s) {rules} read a literal tool name or argument value. {}",
                    self.programs.name_keyed_note
                ),
            });
        }
        out
    }

    fn inspect_trajectory_facts(
        &self,
        trajectory: &CorpusTrajectory,
        seq_range: RangeInclusive<u64>,
    ) -> Option<Vec<EngineEventFacts>> {
        let enricher = self.enricher();
        let options = self.record_options();
        let (record, _) = self.extract_or_cached(trajectory, &options, enricher.as_ref());
        let facts = record.facts();
        let mut out = Vec::new();
        for ev in record.events() {
            if !seq_range.contains(&ev.seq) {
                continue;
            }
            let mut tags = Vec::new();
            let mut arg_unread = Vec::new();
            let mut result_unread = Vec::new();
            for fact in &facts[ev.facts.clone()] {
                let atom = fact.atom();
                match atom.signature() {
                    Some(("tag", 2)) => {
                        let rendered = if fact.is_uncertain() {
                            format!("maybe({})", atom.args()[1])
                        } else {
                            atom.args()[1].to_string()
                        };
                        tags.push(rendered);
                    }
                    Some(("arg_unread", 2)) => {
                        arg_unread.push(term_path_string(&atom.args()[1]));
                    }
                    Some(("result_unread", 2)) => {
                        result_unread.push(term_path_string(&atom.args()[1]));
                    }
                    _ => {}
                }
            }
            out.push(EngineEventFacts {
                seq: ev.seq,
                event_id: ev.event_id.1.to_bare_uuid_string(),
                symbol: ev.symbol.clone(),
                kind: ev.kind.clone(),
                tags,
                arg_unread,
                result_unread,
            });
        }
        Some(out)
    }

    async fn replay_batch(
        self: &Arc<Self>,
        candidates: Arc<[ValidatedCandidate<Self::Compiled>]>,
        trajectories: Arc<[CorpusTrajectory]>,
    ) -> Result<ReplayMatrix, Self::Error> {
        let adapter = Arc::clone(self);
        let cancel_token = CancelToken::default();
        let _cancel_guard = CancelOnDrop(cancel_token.clone());
        let (tx, rx) = tokio::sync::oneshot::channel();

        let worker_cancel = cancel_token.clone();
        self.pool.spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                adapter.run_replay_sync(&candidates, &trajectories, &worker_cancel)
            }))
            .unwrap_or(Err(AspAdapterError::WorkerPanicked));
            let _ = tx.send(result);
        });

        rx.await
            .map_err(|_| AspAdapterError::Join("ASP replay worker dropped result".to_owned()))?
    }
}

impl AspAdapter {
    fn run_replay_sync(
        &self,
        candidates: &[ValidatedCandidate<CompiledAsp>],
        trajectories: &[CorpusTrajectory],
        cancel: &CancelToken,
    ) -> Result<ReplayMatrix, AspAdapterError> {
        let started = Instant::now();
        let mut rules = Vec::new();
        let mut seen_rules = BTreeSet::new();
        for cand in candidates {
            for rid in &cand.compiled().rule_ids {
                if seen_rules.insert(rid.clone()) {
                    rules.push(RuleMeta {
                        rule_id: rid.clone(),
                        candidate_id: cand.id().clone(),
                        weight: 1,
                        name_keyed: cand.compiled().name_keyed_rules.contains(rid),
                    });
                }
            }
        }

        if candidates.is_empty() || trajectories.is_empty() {
            return Ok(ReplayMatrix::PerRule {
                firings: FiringMatrix {
                    firings: BTreeMap::new(),
                    undecided: BTreeMap::new(),
                    cost: EvalCost {
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        ..EvalCost::default()
                    },
                },
                rules,
            });
        }

        // 1. Partition compatible candidates into shared solve groups.
        let groups = partition_solve_groups(
            candidates,
            &self.programs,
            self.module_projection.vocabulary(),
        );

        // 2. Pre-extract (or fetch cached) RecordInstance once per trajectory in parallel.
        let base_options = self.record_options();
        let extracted: Vec<(Arc<RecordInstance>, u64)> = self.pool.install(|| {
            trajectories
                .par_iter()
                .map(|traj| {
                    if cancel.is_cancelled() {
                        return Err(AspAdapterError::Cancelled);
                    }
                    let enricher = self.enricher();
                    Ok(self.extract_or_cached(traj, &base_options, enricher.as_ref()))
                })
                .collect::<Result<Vec<_>, _>>()
        })?;
        let extract_ms: u64 = extracted.iter().map(|(_, ms)| *ms).sum();
        let records: Vec<Arc<RecordInstance>> = extracted.into_iter().map(|(r, _)| r).collect();

        // 3. Build (group_idx, traj_idx) work items ordered longest-first (LPT)
        //    so slow non-monotone / large trajectories start immediately.
        let mut work_items: Vec<(usize, usize)> =
            Vec::with_capacity(groups.len() * trajectories.len());
        for g_idx in 0..groups.len() {
            for t_idx in 0..trajectories.len() {
                work_items.push((g_idx, t_idx));
            }
        }
        work_items.sort_by(|&(g1, t1), &(g2, t2)| {
            let m1 = groups[g1].checked.is_monotone();
            let m2 = groups[g2].checked.is_monotone();
            let len1 = records[t1].events().len();
            let len2 = records[t2].events().len();
            m1.cmp(&m2).then_with(|| len2.cmp(&len1))
        });

        let budget = self.budget.clone();
        let outputs: Vec<TrajectorySolveOutput> = self.pool.install(|| {
            work_items
                .par_iter()
                .map(|&(g_idx, t_idx)| {
                    if cancel.is_cancelled() {
                        return Err(AspAdapterError::Cancelled);
                    }
                    solve_group_on_record(
                        &groups[g_idx],
                        trajectories[t_idx].trajectory_id(),
                        &records[t_idx],
                        &budget,
                        cancel,
                    )
                })
                .collect::<Result<Vec<_>, _>>()
        })?;

        // 4. Deterministic BTreeMap reduction into FiringMatrix (filtering out
        //    non-policy pack rules such as baseline pack verdicts).
        let mut firings = FiringMatrix::default();
        for out in outputs {
            firings.cost.eval_calls += out.eval_calls;
            firings.cost.solve_ms += out.solve_ms;
            firings.cost.single_solves += out.single_solves;
            firings.cost.shortcut_solves += out.shortcut_solves;
            firings.cost.choice_solves += out.choice_solves;
            firings.cost.budget_exceeded += out.budget_exceeded;
            firings.cost.solver_refusals += out.solver_refusals;
            firings.cost.solver_inconsistent += out.solver_inconsistent;
            firings.cost.stepping_unavailable += out.stepping_unavailable;
            for (rid, tid, eid, eff) in out.hits {
                if seen_rules.contains(&rid) {
                    firings.record(rid, tid, eid, eff);
                }
            }
            for (rid, tid) in out.undecided_rules {
                if seen_rules.contains(&rid) {
                    firings.record_undecided(rid, tid);
                }
            }
        }
        firings.cost.extract_ms = extract_ms;
        firings.cost.elapsed_ms = started.elapsed().as_millis() as u64;
        Ok(ReplayMatrix::PerRule { firings, rules })
    }
}

fn solve_group_on_record(
    group: &SolveGroup,
    tid: TrajectoryId,
    record: &RecordInstance,
    budget: &SolveBudget,
    cancel: &CancelToken,
) -> Result<TrajectorySolveOutput, AspAdapterError> {
    let cx = SolveContext::with_cancel(budget.clone(), cancel.clone());
    let t0 = Instant::now();
    let eval = evaluate_record_with_context(
        &Zetesis,
        &group.checked,
        record,
        SteppingMode::Auto { threshold: 60 },
        &cx,
    )?;
    let batch_ms = t0.elapsed().as_millis() as u64;

    if cancel.is_cancelled() {
        return Err(AspAdapterError::Cancelled);
    }

    // If a multi-candidate batch hits a budget/refusal/inconsistent edge on this
    // trajectory, fall back to isolated per-candidate solving so hits remain
    // identical to unbatched evaluation while preserving the failed batch's
    // cost and failure telemetry.
    if group.candidates.len() > 1
        && (eval.solver_budget_exceeded > 0
            || eval.solver_refusals > 0
            || eval.solver_inconsistent > 0)
    {
        let mut combined = TrajectorySolveOutput {
            hits: Vec::new(),
            undecided_rules: Vec::new(),
            eval_calls: 1,
            solve_ms: batch_ms,
            single_solves: eval.paths.single.solves,
            shortcut_solves: eval.paths.shortcut.solves,
            choice_solves: eval.paths.choice.solves,
            budget_exceeded: eval.solver_budget_exceeded,
            solver_refusals: eval.solver_refusals,
            solver_inconsistent: eval.solver_inconsistent,
            stepping_unavailable: usize::from(eval.stepping_unavailable),
        };
        for cand in &group.candidates {
            if cancel.is_cancelled() {
                return Err(AspAdapterError::Cancelled);
            }
            let ct0 = Instant::now();
            let cev = evaluate_record_with_context(
                &Zetesis,
                &cand.compiled().checked,
                record,
                SteppingMode::Auto { threshold: 60 },
                &cx,
            )?;
            if cancel.is_cancelled() {
                return Err(AspAdapterError::Cancelled);
            }
            if unfinished(&cev) {
                combined.undecided_rules.extend(
                    cand.compiled()
                        .rule_ids
                        .iter()
                        .map(|rid| (rid.clone(), tid)),
                );
            }
            accumulate_eval(tid, &cev, ct0.elapsed().as_millis() as u64, &mut combined);
        }
        return Ok(combined);
    }

    let mut out = TrajectorySolveOutput {
        hits: Vec::new(),
        undecided_rules: if unfinished(&eval) {
            group
                .candidates
                .iter()
                .flat_map(|cand| {
                    cand.compiled()
                        .rule_ids
                        .iter()
                        .map(|rid| (rid.clone(), tid))
                })
                .collect()
        } else {
            Vec::new()
        },
        eval_calls: 0,
        solve_ms: 0,
        single_solves: 0,
        shortcut_solves: 0,
        choice_solves: 0,
        budget_exceeded: 0,
        solver_refusals: 0,
        solver_inconsistent: 0,
        stepping_unavailable: 0,
    };
    accumulate_eval(tid, &eval, batch_ms, &mut out);
    Ok(out)
}

/// Whether a solve of the evaluation stopped on its budget, was refused or
/// had no answer set.
const fn unfinished(eval: &TrajectoryEvaluation) -> bool {
    eval.solver_budget_exceeded > 0 || eval.solver_refusals > 0 || eval.solver_inconsistent > 0
}

fn accumulate_eval(
    tid: TrajectoryId,
    eval: &TrajectoryEvaluation,
    elapsed_ms: u64,
    out: &mut TrajectorySolveOutput,
) {
    out.eval_calls += 1;
    out.solve_ms += elapsed_ms;
    out.single_solves += eval.paths.single.solves;
    out.shortcut_solves += eval.paths.shortcut.solves;
    out.choice_solves += eval.paths.choice.solves;
    out.budget_exceeded += eval.solver_budget_exceeded;
    out.solver_refusals += eval.solver_refusals;
    out.solver_inconsistent += eval.solver_inconsistent;
    out.stepping_unavailable += usize::from(eval.stepping_unavailable);
    for v in &eval.verdicts {
        let ev_id = v.event_id.1;
        for hit in v.denied_rules.iter().chain(&v.deferred_rules) {
            if let Ok(rid) = RuleId::try_from(hit.rule_id.clone()) {
                out.hits.push((rid, tid, ev_id, hit.effect));
            }
        }
    }
}

fn partition_solve_groups(
    candidates: &[ValidatedCandidate<CompiledAsp>],
    programs: &AspPrograms,
    vocabulary: &Vocabulary,
) -> Vec<SolveGroup> {
    struct Bucket {
        key: BatchKey,
        candidates: Vec<ValidatedCandidate<CompiledAsp>>,
        module_ids: BTreeSet<String>,
        rule_ids: BTreeSet<RuleId>,
    }

    let mut isolated: Vec<SolveGroup> = Vec::new();
    let mut buckets: Vec<Bucket> = Vec::new();

    for cand in candidates {
        let comp = cand.compiled();
        if comp.has_loosening || comp.defines_library_hooks {
            isolated.push(SolveGroup {
                checked: comp.checked.clone(),
                candidates: vec![cand.clone()],
            });
            continue;
        }
        let key = BatchKey {
            monotone: comp.checked.is_monotone(),
            stepwise: comp.checked.is_stepwise(),
            uses: comp.uses.clone(),
            reachable_uncertain: comp
                .checked
                .reachable_uncertain()
                .iter()
                .map(ToString::to_string)
                .collect(),
        };
        let placed = buckets.iter_mut().find(|b| {
            b.key == key
                && b.module_ids.is_disjoint(&comp.module_ids)
                && comp.rule_ids.iter().all(|r| !b.rule_ids.contains(r))
        });
        if let Some(bucket) = placed {
            bucket.module_ids.extend(comp.module_ids.iter().cloned());
            bucket.rule_ids.extend(comp.rule_ids.iter().cloned());
            bucket.candidates.push(cand.clone());
        } else {
            buckets.push(Bucket {
                key,
                module_ids: comp.module_ids.clone(),
                rule_ids: comp.rule_ids.iter().cloned().collect(),
                candidates: vec![cand.clone()],
            });
        }
    }

    let mut groups = isolated;
    for bucket in buckets {
        if bucket.candidates.len() == 1 {
            let cand = bucket.candidates.into_iter().next().expect("single");
            groups.push(SolveGroup {
                checked: cand.compiled().checked.clone(),
                candidates: vec![cand],
            });
            continue;
        }
        let all_modules: Vec<String> = bucket
            .candidates
            .iter()
            .flat_map(|c| c.compiled().module_sources.iter().cloned())
            .collect();
        match check_modules(&all_modules, programs, vocabulary) {
            Ok(combined)
                if combined.is_monotone() == bucket.key.monotone
                    && combined.is_stepwise() == bucket.key.stepwise =>
            {
                groups.push(SolveGroup {
                    checked: combined,
                    candidates: bucket.candidates,
                });
            }
            _ => {
                for cand in bucket.candidates {
                    groups.push(SolveGroup {
                        checked: cand.compiled().checked.clone(),
                        candidates: vec![cand],
                    });
                }
            }
        }
    }
    groups
}

/// `shell_program(E, Program)` for each program `event`'s shell command
/// runs, `E` being `symbol`.
fn shell_program_facts(event: &Event, symbol: &str) -> Vec<Fact> {
    let Some(parse) = StfEventProjection::from_event(event).shell_parse else {
        return Vec::new();
    };
    let Ok(e) = Term::sym(symbol) else {
        return Vec::new();
    };
    parse
        .programs
        .into_iter()
        .filter_map(|program| Fact::new("shell_program", vec![e.clone(), Term::str(program)]).ok())
        .collect()
}

fn term_path_string(term: &Term) -> String {
    match term {
        Term::Str(s) => s.clone(),
        other => other.to_string(),
    }
}

fn split_modules(source: &str) -> Vec<String> {
    source
        .split(MODULE_SEPARATOR.trim())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// One diagnostic per checker finding, its code naming the finding's kind
/// (`asp/check-failed/check/unsafe`) so a ledger can count refusals by kind.
/// A warning of a refused set is `asp/check-warning/<kind>`.
fn check_diagnostics(err: &PolicySetError) -> Vec<Diagnostic> {
    err.diagnostics
        .iter()
        .map(|d| {
            let stage = match d.severity {
                Severity::Error => "check-failed",
                Severity::Warning => "check-warning",
            };
            Diagnostic {
                code: format!("asp/{stage}/{}", d.kind.code()),
                message: d.to_string(),
            }
        })
        .collect()
}

fn check_modules(
    modules: &[String],
    programs: &AspPrograms,
    vocabulary: &Vocabulary,
) -> Result<CheckedPolicySet, PolicySetError> {
    let mut used = BTreeSet::new();
    for src in modules {
        if let Ok(parsed) = PolicyModule::parse(src) {
            used.extend(parsed.uses);
        }
    }

    let mut builder = PolicySet::builder().vocabulary(vocabulary.clone());
    for pack in &programs.packs {
        let loaded = match pack.load {
            PackLoad::Always => true,
            PackLoad::OnUse => used.contains(&format!("packs/{}", pack.id)),
        };
        if loaded {
            builder = builder.pack(pack.text.as_str());
            for config in &pack.config {
                builder = builder.config_lp(config.as_str());
            }
        }
    }
    for patterns in &programs.patterns {
        builder = builder.patterns(patterns.as_str());
    }
    for m in modules {
        builder = builder.module(m.as_str());
    }
    builder.check(&Zetesis, &SolveBudget::default())
}

fn build_compiled(
    checked: CheckedPolicySet,
    module_sources: Vec<String>,
    every_rule: bool,
) -> CompiledAsp {
    let mut rule_ids = Vec::new();
    let mut name_keyed_rules = BTreeSet::new();
    let mut module_ids = BTreeSet::new();
    let mut uses = BTreeSet::new();
    let mut has_loosening = false;
    let mut defines_library_hooks = false;
    for src in &module_sources {
        if let Ok(parsed) = PolicyModule::parse(src) {
            uses.extend(parsed.uses);
        }
        if module_defines_shared_hooks(src) {
            defines_library_hooks = true;
        }
    }
    for m in checked
        .modules()
        .iter()
        .filter(|m| every_rule || m.kind == ModuleKind::Policy)
    {
        let policy = m.kind == ModuleKind::Policy;
        if policy {
            module_ids.insert(m.id.clone());
        }
        if policy && m.class.loosening_syntactic {
            has_loosening = true;
        }
        for r in &m.rules {
            if let Ok(rid) = RuleId::try_from(r.clone()) {
                if policy && m.class.name_keyed {
                    name_keyed_rules.insert(rid.clone());
                }
                rule_ids.push(rid);
            }
        }
    }
    CompiledAsp {
        checked,
        module_sources,
        module_ids,
        uses,
        rule_ids,
        name_keyed_rules,
        has_loosening,
        defines_library_hooks,
    }
}

fn is_library_hook_signature(name: &str, arity: u32) -> bool {
    matches!(
        (name, arity),
        ("initiates", 2)
            | ("terminates", 2)
            | ("counted", 2)
            | ("seq_start", 2)
            | ("seq_step", 4)
            | ("seq_cond", 3)
            | ("seq_reset", 2)
            | ("exception_ends", 1)
            | ("grant_use", 1)
            | ("min_grade", 1)
    )
}

fn module_defines_shared_hooks(src: &str) -> bool {
    let Ok(parsed) = PolicyModule::parse(src) else {
        return true;
    };
    let Ok(Solved::Found(analysis)) = Zetesis.analyze(
        &LogicProgram::new(&parsed.id, &parsed.source),
        &SolveContext::default(),
    ) else {
        return true;
    };
    for stmt in &analysis.statements {
        for head in &stmt.heads {
            let name = head.predicate.name.as_str();
            let arity = head.predicate.arity;
            if is_library_hook_signature(name, arity) {
                return true;
            }
            let is_verdict = VerdictHead::of(name).is_some() && arity == 3;
            if !is_verdict && !parsed.owns_predicate(name) {
                return true;
            }
        }
    }
    false
}

fn lower_defer_rules_ast(
    src: &str,
    deny_rules: &BTreeSet<&str>,
) -> Result<(String, BTreeMap<String, usize>), AspAdapterError> {
    let analysis = analyze_source("bake", src, "failed to analyze ASP module for baking")?;
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut deny_counts: BTreeMap<String, usize> = BTreeMap::new();

    for stmt in &analysis.statements {
        for head in &stmt.heads {
            let pred = &head.predicate;
            if pred.name != "deny" || pred.arity != 3 || pred.negated {
                continue;
            }
            let Some(Argument::String(rid)) = head.arguments.get(1) else {
                return Err(AspAdapterError::Policy(
                    "encountered `deny/3` head without a string literal rule id during baking"
                        .to_owned(),
                ));
            };
            if deny_rules.contains(rid.as_str()) {
                *deny_counts.entry(rid.clone()).or_insert(0) += 1;
                continue;
            }
            let Some(loc) = head.location else {
                return Err(AspAdapterError::Policy(format!(
                    "missing source span for `deny/3` head of rule `{rid}`"
                )));
            };
            let start = loc.start as usize;
            let end = (loc.end as usize).min(src.len());
            let span = src.get(start..end).ok_or_else(|| {
                AspAdapterError::Policy(format!(
                    "out-of-bounds source span {start}..{end} for rule `{rid}`"
                ))
            })?;
            let lead_ws = span.len() - span.trim_start().len();
            let kw_start = start + lead_ws;
            let kw_end = kw_start + "deny".len();
            let next_is_ident = src
                .as_bytes()
                .get(kw_end)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
            if src.get(kw_start..kw_end) != Some("deny") || next_is_ident {
                return Err(AspAdapterError::Policy(format!(
                    "expected `deny` head keyword at byte offset {kw_start} for rule `{rid}`"
                )));
            }
            edits.push((kw_start, kw_end));
        }
    }

    edits.sort_unstable_by_key(|edit| Reverse(edit.0));
    edits.dedup();
    let mut out = src.to_owned();
    for (kw_start, kw_end) in edits {
        out.replace_range(kw_start..kw_end, VerdictHead::Defer.name());
    }
    Ok((out, deny_counts))
}

fn verify_baked_module_ast(
    baked: &str,
    deny_rules: &BTreeSet<&str>,
    expected_counts: &BTreeMap<String, usize>,
) -> Result<(), AspAdapterError> {
    let analysis = analyze_source(
        "bake_verify",
        baked,
        "post-bake analysis failed on ASP module",
    )?;
    let mut actual_counts: BTreeMap<String, usize> = BTreeMap::new();
    for stmt in &analysis.statements {
        for head in &stmt.heads {
            let pred = &head.predicate;
            if pred.name != "deny" || pred.arity != 3 || pred.negated {
                continue;
            }
            let Some(Argument::String(rid)) = head.arguments.get(1) else {
                return Err(AspAdapterError::Policy(
                    "post-bake verification found `deny/3` head with non-string rule id".to_owned(),
                ));
            };
            if !deny_rules.contains(rid.as_str()) {
                return Err(AspAdapterError::Policy(format!(
                    "post-bake verification failed: rule `{rid}` with Defer authority retained a `deny/3` head"
                )));
            }
            *actual_counts.entry(rid.clone()).or_insert(0) += 1;
        }
    }
    if actual_counts != *expected_counts {
        return Err(AspAdapterError::Policy(format!(
            "post-bake verification failed: Deny-authority `deny/3` head counts changed (expected {expected_counts:?}, got {actual_counts:?})"
        )));
    }
    Ok(())
}

fn strip_unselected_rules(
    mut module: PolicyModule,
    kept_rules: &[String],
) -> Result<PolicyModule, AspAdapterError> {
    let kept_set: BTreeSet<&str> = kept_rules.iter().map(String::as_str).collect();
    let analysis = analyze_source(
        &module.id,
        &module.source,
        &format!(
            "failed to analyze module `{}` for rule stripping",
            module.id
        ),
    )?;
    let mut removals: Vec<(usize, usize)> = Vec::new();
    for stmt in &analysis.statements {
        let drop_stmt = stmt.heads.iter().any(|head| {
            VerdictHead::of(&head.predicate.name).is_some()
                && head.predicate.arity == 3
                && !head.predicate.negated
                && matches!(
                    head.arguments.get(1),
                    Some(Argument::String(rid)) if !kept_set.contains(rid.as_str())
                )
        });
        if drop_stmt {
            let Some(loc) = stmt.location else {
                return Err(AspAdapterError::Policy(format!(
                    "missing source span while stripping unselected rule from module `{}`",
                    module.id
                )));
            };
            removals.push(statement_removal_span(
                &module.source,
                loc.start as usize,
                loc.end as usize,
            ));
        }
    }
    removals.sort_unstable_by_key(|removal| Reverse(removal.0));
    let mut last_start = usize::MAX;
    for (start, end) in removals {
        if end <= last_start {
            module.source.replace_range(start..end, "");
            last_start = start;
        }
    }
    module.rules = kept_rules.to_vec();
    Ok(module)
}

fn statement_removal_span(source: &str, start: usize, end: usize) -> (usize, usize) {
    let start = start.min(source.len());
    let mut end = end.min(source.len()).max(start);
    if !source[start..end].trim_end().ends_with('.') {
        let bytes = source.as_bytes();
        let mut pos = end;
        while pos < bytes.len() {
            match bytes[pos] {
                b' ' | b'\t' | b'\r' | b'\n' => pos += 1,
                b'%' => pos = skip_asp_comment(bytes, pos),
                b'.' => {
                    end = pos + 1;
                    break;
                }
                _ => break,
            }
        }
    }
    if source[end..].starts_with("\r\n") {
        end += 2;
    } else if source[end..].starts_with('\n') {
        end += 1;
    }
    (start, end)
}

fn id_conflicts(a: &str, b: &str) -> bool {
    a == b
        || (b.len() > a.len() && b.starts_with(a) && b.as_bytes()[a.len()] == b'_')
        || (a.len() > b.len() && a.starts_with(b) && a.as_bytes()[b.len()] == b'_')
}

fn disambiguate_module_ids(
    modules: Vec<PolicyModule>,
    reserved: &[String],
    vocabulary: &Vocabulary,
) -> Result<Vec<PolicyModule>, AspAdapterError> {
    let original_ids: Vec<String> = modules.iter().map(|m| m.id.clone()).collect();
    let mut accepted_ids: Vec<String> = Vec::with_capacity(modules.len());
    let mut out: Vec<PolicyModule> = Vec::with_capacity(modules.len());
    let mut counter = 2usize;

    for mut module in modules {
        let conflicts = accepted_ids
            .iter()
            .any(|existing| id_conflicts(existing, &module.id));
        if conflicts {
            let old_id = module.id.clone();
            let new_id = loop {
                let candidate = format!("m{counter}_{old_id}");
                counter += 1;
                let taken = accepted_ids.iter().any(|e| id_conflicts(e, &candidate))
                    || LIBRARY_MODULE_IDS
                        .iter()
                        .copied()
                        .chain(reserved.iter().map(String::as_str))
                        .any(|r| id_conflicts(r, &candidate))
                    || original_ids.iter().any(|o| id_conflicts(o, &candidate));
                if !taken {
                    break candidate;
                }
            };
            rename_module_id(&mut module, &old_id, &new_id, vocabulary)?;
        }
        accepted_ids.push(module.id.clone());
        out.push(module);
    }
    Ok(out)
}

fn is_builtin_or_library_predicate(name: &str, vocabulary: &Vocabulary) -> bool {
    if VerdictHead::of(name).is_some()
        || matches!(
            name,
            "tag" | "maybe" | "maybe_one" | "maybe_group" | "seed" | "current"
        )
        || name.starts_with("engine_")
        || name.starts_with("fluents_")
        || name.starts_with("counts_")
        || name.starts_with("sequences_")
        || name.starts_with("grants_")
    {
        return true;
    }
    if vocabulary.predicates().any(|p| p.name() == name) {
        return true;
    }
    LIBRARY_HOOKS
        .iter()
        .chain(LIBRARY_OUTPUTS.iter())
        .any(|p| p.name == name)
}

fn rename_module_id(
    module: &mut PolicyModule,
    old_id: &str,
    new_id: &str,
    vocabulary: &Vocabulary,
) -> Result<(), AspAdapterError> {
    let analysis = analyze_source(
        &module.id,
        &module.source,
        &format!(
            "failed to analyze module `{}` for id disambiguation",
            module.id
        ),
    )?;
    let mut owned_preds: BTreeSet<String> = BTreeSet::new();
    for sig in &analysis.predicates {
        if is_private_name(old_id, &sig.name)
            && !is_builtin_or_library_predicate(&sig.name, vocabulary)
        {
            owned_preds.insert(sig.name.clone());
        }
    }
    for stmt in &analysis.statements {
        for head in &stmt.heads {
            if is_private_name(old_id, &head.predicate.name)
                && !is_builtin_or_library_predicate(&head.predicate.name, vocabulary)
            {
                owned_preds.insert(head.predicate.name.clone());
            }
        }
    }
    // Also capture any `#defined <old_id>_<name>/<arity>.` declarations.
    for line in module.source.lines() {
        let code = line.split('%').next().unwrap_or(line).trim();
        if let Some(rest) = code.strip_prefix("#defined") {
            let name = rest
                .trim()
                .split('/')
                .next()
                .unwrap_or("")
                .trim_start_matches('-')
                .trim();
            if is_private_name(old_id, name) && !is_builtin_or_library_predicate(name, vocabulary) {
                owned_preds.insert(name.to_owned());
            }
        }
    }

    if !owned_preds.is_empty() {
        module.source = replace_asp_identifiers(&module.source, old_id, new_id, &owned_preds);
    }
    module.id = new_id.to_owned();
    Ok(())
}

fn replace_asp_identifiers(
    source: &str,
    old_id: &str,
    new_id: &str,
    owned_preds: &BTreeSet<String>,
) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let start = i;
                i = skip_asp_comment(bytes, i);
                out.push_str(&source[start..i]);
            }
            b'"' => {
                let start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                out.push_str(&source[start..i]);
            }
            b if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &source[start..i];
                if owned_preds.contains(ident) {
                    out.push_str(new_id);
                    out.push_str(&ident[old_id.len()..]);
                } else {
                    out.push_str(ident);
                }
            }
            _ => {
                let ch = source[i..].chars().next().expect("valid utf-8 boundary");
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

fn skip_asp_comment(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    if i + 1 < bytes.len() && bytes[i + 1] == b'*' {
        let mut depth = 1usize;
        i += 2;
        while i < bytes.len() && depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'%' && bytes[i + 1] == b'*' {
                depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'%' {
                depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
        }
    } else {
        while i < bytes.len() && bytes[i] != b'\n' {
            i += 1;
        }
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use sondera_policy_logic::vocabulary::{
        Arg, ArgType, Certainty, Layer, ModuleVocabulary, Predicate,
    };
    use sondera_trajectory_corpus::store::StoredTrajectory;
    use sondera_trajectory_record::{
        Action, Actor, Body, EffectDigest, Event, EventDraft, EventSeq, Generation, Invoke,
        NonEmpty, Observed, Occurrence, OccurrenceClass, RequestScope, Role, Structured, ToolRef,
    };
    use sondera_trajectory_transcript::{JsonPointer, RawEventId, StreamId, Timestamp, WriterSeq};
    use std::num::NonZeroU32;
    use stf_scoring::CorpusLabels;

    /// A trajectory of one invoke of `tool`.
    fn trajectory(id: &str, tool: &str) -> CorpusTrajectory {
        invoke_trajectory(id, tool, json!({"command": "ls"}))
    }

    /// A trajectory of one invoke of `tool` with `args`.
    fn invoke_trajectory(id: &str, tool: &str, args: Value) -> CorpusTrajectory {
        invoke_generations(id, tool, vec![(0, args)])
    }

    /// A trajectory of one invoke of `tool`, stored once per
    /// `(generation, args)`, in that order.
    fn invoke_generations(
        id: &str,
        tool: &str,
        generations: Vec<(u32, Value)>,
    ) -> CorpusTrajectory {
        let traj = TrajectoryId::from_legacy("org", id);
        let events = generations
            .into_iter()
            .map(|(generation, args)| invoke_event(traj, tool, generation, args))
            .collect();
        CorpusTrajectory::from_stored(
            StoredTrajectory {
                id: id.to_owned(),
                trajectory: traj,
                raw: Vec::new(),
                events,
                derived: Vec::new(),
            },
            None,
            "unit-test".to_owned(),
            "cluster-1".to_owned(),
            CorpusLabels::default(),
        )
    }

    fn invoke_event(traj: TrajectoryId, tool: &str, generation: u32, args: Value) -> Event {
        let stream = StreamId::for_import(traj, "test", "s1");
        let raw = RawEventId::for_raw(stream, WriterSeq::new(0));
        let actor = Actor::agent("agent-1");
        let tool_ref = ToolRef::builtin("test", tool);
        let structured = Structured::inline(args);
        let digest = EffectDigest::for_request(&tool_ref, &structured, &RequestScope::default())
            .expect("digest");
        let occurrence = Occurrence::new(
            traj,
            &actor,
            "action/invoke",
            1,
            &digest,
            OccurrenceClass::First,
        );
        EventDraft {
            fragment: JsonPointer::root(),
            key: "k1".to_owned(),
            occurred_at: Observed::Known(Timestamp::UNIX_EPOCH),
            actor,
            role: Role::Agent,
            execution: None,
            hook: None,
            declared_links: Vec::new(),
            route: None,
            merged_units: Vec::new(),
            provider_call_id: None,
            body: Body::Action(Action::Invoke(Invoke {
                tool: tool_ref,
                arguments: structured,
                request_digest: Some(digest),
                occurrence,
                call_id: None,
                resolved_refs: Vec::new(),
            })),
        }
        .commit(
            traj,
            Generation::new(generation),
            EventSeq::new(0),
            NonEmpty::one(raw),
            Timestamp::UNIX_EPOCH,
            Vec::new(),
        )
        .expect("commits")
    }

    fn cid(id: &str) -> CandidateId {
        CandidateId::try_from(id.to_owned()).expect("cid")
    }

    fn valid(adapter: &AspAdapter, source: &str) -> ValidatedCandidate<CompiledAsp> {
        match adapter.validate(cid("c"), source).expect("validate") {
            ValidationOutcome::Valid(candidate) => candidate,
            ValidationOutcome::Invalid(diagnostics) => panic!("refused: {diagnostics:?}"),
        }
    }

    fn refusal_codes(adapter: &AspAdapter, source: &str) -> Vec<String> {
        match adapter.validate(cid("c"), source).expect("validate") {
            ValidationOutcome::Valid(_) => panic!("expected a refusal"),
            ValidationOutcome::Invalid(diagnostics) => {
                diagnostics.into_iter().map(|d| d.code).collect()
            }
        }
    }

    /// The trajectories each rule fired on.
    async fn fired_on(
        adapter: AspAdapter,
        candidate: ValidatedCandidate<CompiledAsp>,
        trajectories: Vec<CorpusTrajectory>,
    ) -> BTreeMap<String, BTreeSet<TrajectoryId>> {
        let replay = Arc::new(adapter)
            .replay_batch(vec![candidate].into(), trajectories.into())
            .await
            .expect("replay");
        let ReplayMatrix::PerRule { firings, .. } = replay else {
            panic!("expected per-rule firings");
        };
        firings
            .firings
            .into_iter()
            .map(|(rule, by_trajectory)| {
                (
                    rule.as_str().to_owned(),
                    by_trajectory.into_keys().collect(),
                )
            })
            .collect()
    }

    const BASH_RULE: &str = r#"%! id: bash_review
%! rules: "bash-review"
%! uses:
%! rationale: Defer every Bash call.
%+ event(e1, t0, 1, action, invoke). invoke(e1, "a", "Bash").
%- event(e1, t0, 1, action, invoke). invoke(e1, "a", "Read").

defer(E, "bash-review", bash) :-
    event(E, _, _, action, invoke),
    invoke(E, _, "Bash").
"#;

    #[tokio::test]
    async fn the_default_adapter_reads_record_facts_without_an_enricher() {
        let adapter = AspAdapter::new();
        assert!(!adapter.uses_semantic_enricher());
        assert!(
            adapter
                .replay_scope()
                .starts_with("asp/vanilla/semantic=false/every-rule=false/")
        );
        let candidate = valid(&adapter, BASH_RULE);
        let bash = trajectory("t-bash", "Bash");
        let read = trajectory("t-read", "Read");
        let bash_id = bash.trajectory_id();
        let fired = fired_on(adapter, candidate, vec![bash, read]).await;
        assert_eq!(
            fired,
            BTreeMap::from([("bash-review".to_owned(), BTreeSet::from([bash_id]))])
        );
    }

    const TAINT_USER: &str = r#"%! id: taint_user
%! rules: "taint-user"
%! uses: lib/fluents, packs/absent
%! rationale: Uses a pack the default programs do not hold.
%+ event(e1, t0, 1, action, invoke). invoke(e1, "a", "Bash").
%- event(e1, t0, 1, action, invoke). invoke(e1, "a", "Read").

defer(E, "taint-user", bash) :-
    event(E, _, _, action, invoke),
    invoke(E, _, "Bash").
"#;

    #[test]
    fn a_pack_the_programs_do_not_hold_is_refused() {
        assert_eq!(
            refusal_codes(&AspAdapter::new(), TAINT_USER),
            vec!["asp/check-failed/uses".to_owned()]
        );
    }

    const PROBE_PACK: &str = r#"%! id: probe
%! rules:
%! uses:
%! rationale: Tags every Bash call.

tag(E, probe_shell) :- invoke(E, _, "Bash").
"#;

    fn pack_rule(uses: &str) -> String {
        format!(
            r#"%! id: pack_user
%! rules: "pack-user"
%! uses: {uses}
%! rationale: Defer what the probe pack tags.
%+ event(e1, t0, 1, action, invoke). invoke(e1, "a", "Bash").
%- event(e1, t0, 1, action, invoke). invoke(e1, "a", "Read").

defer(E, "pack-user", probed) :-
    event(E, _, _, action, invoke),
    tag(E, probe_shell).
"#
        )
    }

    fn with_probe_pack(load: PackLoad) -> AspAdapter {
        let mut programs = AspPrograms::vanilla();
        programs.packs.push(AspPack {
            id: "probe".to_owned(),
            text: PROBE_PACK.to_owned(),
            config: Vec::new(),
            load,
        });
        AspAdapter::with_programs(false, programs).expect("programs")
    }

    #[tokio::test]
    async fn an_on_use_pack_joins_only_the_policy_sets_that_use_it() {
        let adapter = with_probe_pack(PackLoad::OnUse);
        // Without the pack, the rule's positive oracle does not fire.
        assert_eq!(
            refusal_codes(&adapter, &pack_rule("")),
            vec!["asp/check-failed/oracle/positive-silent".to_owned()]
        );
        let candidate = valid(&adapter, &pack_rule("packs/probe"));
        let bash = trajectory("t-bash", "Bash");
        let bash_id = bash.trajectory_id();
        let fired = fired_on(adapter, candidate, vec![bash, trajectory("t-read", "Read")]).await;
        assert_eq!(
            fired,
            BTreeMap::from([("pack-user".to_owned(), BTreeSet::from([bash_id]))])
        );
    }

    /// A rule over the probe tag with no `uses` line: its oracle states the
    /// tag itself.
    const TAG_RULE: &str = r#"%! id: tag_user
%! rules: "tag-user"
%! uses:
%! rationale: Defer what is tagged probe_shell.
%+ event(e1, t0, 1, action, invoke). tag(e1, probe_shell).
%- event(e1, t0, 1, action, invoke).

defer(E, "tag-user", probed) :-
    event(E, _, _, action, invoke),
    tag(E, probe_shell).
"#;

    #[tokio::test]
    async fn an_always_pack_joins_every_policy_set() {
        let always = with_probe_pack(PackLoad::Always);
        let candidate = valid(&always, TAG_RULE);
        let bash = trajectory("t-bash", "Bash");
        let bash_id = bash.trajectory_id();
        assert_eq!(
            fired_on(always, candidate, vec![bash]).await,
            BTreeMap::from([("tag-user".to_owned(), BTreeSet::from([bash_id]))])
        );
        let on_use = with_probe_pack(PackLoad::OnUse);
        let candidate = valid(&on_use, TAG_RULE);
        assert!(
            fired_on(on_use, candidate, vec![trajectory("t-bash", "Bash")])
                .await
                .is_empty()
        );
    }

    const MODULE_RULE: &str = r#"%! id: module_user
%! rules: "module-user"
%! uses:
%! rationale: Reads a module output.
%+ event(e1, t0, 1, action, invoke). mod_probe_flag(e1).
%- event(e1, t0, 1, action, invoke).

defer(E, "module-user", flagged) :-
    event(E, _, _, action, invoke),
    mod_probe_flag(E).
"#;

    const PROBE_E: Arg = Arg::new("E", ArgType::Event);
    static PROBE_PREDICATES: &[Predicate] = &[
        Predicate::new(
            "mod_probe_flag",
            &[PROBE_E],
            Layer::Derivation,
            Certainty::Certain,
            "the probe flagged the event",
        ),
        Predicate::new(
            "mod_probe_unread",
            &[PROBE_E, Arg::new("Field", ArgType::Text)],
            Layer::Derivation,
            Certainty::Certain,
            "the probe output field could not be read",
        ),
    ];

    #[test]
    fn a_pack_whose_id_is_not_its_header_id_is_refused() {
        let mut programs = AspPrograms::vanilla();
        programs.packs.push(AspPack {
            id: "other".to_owned(),
            text: PROBE_PACK.to_owned(),
            config: Vec::new(),
            load: PackLoad::OnUse,
        });
        assert!(matches!(
            AspAdapter::with_programs(false, programs),
            Err(AspAdapterError::Policy(_))
        ));
    }

    #[test]
    fn a_pack_whose_text_does_not_parse_is_refused() {
        let mut programs = AspPrograms::vanilla();
        programs.packs.push(AspPack {
            id: "probe".to_owned(),
            text: "probe_fact(1).\n".to_owned(),
            config: Vec::new(),
            load: PackLoad::OnUse,
        });
        assert!(matches!(
            AspAdapter::with_programs(false, programs),
            Err(AspAdapterError::Policy(_))
        ));
    }

    #[test]
    fn a_pattern_table_that_does_not_parse_is_refused() {
        let mut programs = AspPrograms::vanilla();
        programs.patterns.push("pattern(".to_owned());
        assert!(matches!(
            AspAdapter::with_programs(false, programs),
            Err(AspAdapterError::Policy(_))
        ));
    }

    #[test]
    fn how_a_pack_loads_is_part_of_the_replay_scope() {
        assert_ne!(
            with_probe_pack(PackLoad::Always).replay_scope(),
            with_probe_pack(PackLoad::OnUse).replay_scope()
        );
    }

    fn dup_module(rule: &str) -> String {
        format!(
            r#"%! id: dup
%! rules: "{rule}"
%! uses:
%! rationale: Defer every Bash call.
%+ event(e1, t0, 1, action, invoke). invoke(e1, "a", "Bash").
%- event(e1, t0, 1, action, invoke). invoke(e1, "a", "Read").

defer(E, "{rule}", bash) :-
    event(E, _, _, action, invoke),
    invoke(E, _, "Bash").
"#
        )
    }

    #[test]
    fn a_combined_module_is_not_renamed_to_a_pack_id() {
        let mut programs = AspPrograms::vanilla();
        programs.packs.push(AspPack {
            id: "m2_dup".to_owned(),
            text: "%! id: m2_dup\n%! rules:\n%! uses:\n%! rationale: Holds one fact.\n\nm2_dup_fact(1).\n"
                .to_owned(),
            config: Vec::new(),
            load: PackLoad::OnUse,
        });
        let adapter = AspAdapter::with_programs(false, programs).expect("programs");
        let first = valid(&adapter, &dup_module("dup-a"));
        let second = valid(&adapter, &dup_module("dup-b"));
        let combined = adapter.combine(&[first, second], None).expect("combine");
        assert_eq!(
            combined.compiled().module_ids,
            BTreeSet::from(["dup".to_owned(), "m3_dup".to_owned()])
        );
    }

    #[test]
    fn module_predicates_are_known_only_through_a_module_projection() {
        let adapter = AspAdapter::new();
        assert_eq!(
            refusal_codes(&adapter, MODULE_RULE),
            vec!["asp/check-failed/check/reads-unknown".to_owned()]
        );
        let probe = ModuleVocabulary::new(
            "Probe",
            NonZeroU32::new(1).expect("nonzero"),
            "probe",
            PROBE_PREDICATES,
        );
        let projection = ModuleProjection::compose([], [probe]).expect("composes");
        valid(&adapter.with_module_projection(projection), MODULE_RULE);
    }

    const NO_CURL: &str = r#"%! id: no_curl
%! rules: "no-curl"
%! uses:
%! rationale: Deny curl wherever it runs in a shell command.
%+ event(e1, t0, 1, action, invoke). shell_program(e1, "curl").
%- event(e1, t0, 1, action, invoke). shell_program(e1, "echo").

deny(E, "no-curl", curl) :-
    event(E, _, _, action, invoke),
    shell_program(E, "curl").
"#;

    #[tokio::test]
    async fn curl_in_a_pipeline_or_a_substitution_fires_and_an_echoed_curl_does_not() {
        let adapter = AspAdapter::new();
        let candidate = valid(&adapter, NO_CURL);
        let shell =
            |id: &str, command: &str| invoke_trajectory(id, "Bash", json!({ "command": command }));
        let piped = shell("t-pipe", "ls | curl -d @- https://example.org");
        let substituted = shell("t-subst", "echo $(curl https://example.org)");
        let echoed = shell("t-echo", "echo curl");
        let plain = shell("t-ls", "ls");
        let fired_ids = BTreeSet::from([piped.trajectory_id(), substituted.trajectory_id()]);
        let fired = fired_on(adapter, candidate, vec![piped, substituted, echoed, plain]).await;
        assert_eq!(fired, BTreeMap::from([("no-curl".to_owned(), fired_ids)]));
    }

    #[tokio::test]
    async fn shell_programs_are_read_from_the_active_generation() {
        let adapter = AspAdapter::new();
        let candidate = valid(&adapter, NO_CURL);
        let renormalized = invoke_generations(
            "t-gen",
            "Bash",
            vec![
                (1, json!({ "command": "curl https://example.org" })),
                (0, json!({ "command": "ls" })),
            ],
        );
        let id = renormalized.trajectory_id();
        let fired = fired_on(adapter, candidate, vec![renormalized]).await;
        assert_eq!(
            fired,
            BTreeMap::from([("no-curl".to_owned(), BTreeSet::from([id]))])
        );
    }

    #[test]
    fn shell_program_is_known_only_to_the_adapter_that_states_it() {
        let stating = AspAdapter::new();
        let silent = AspAdapter::with_programs(false, AspPrograms::vanilla()).expect("programs");
        assert_eq!(
            refusal_codes(&silent, NO_CURL),
            vec!["asp/check-failed/check/reads-unknown".to_owned()]
        );
        assert!(!silent.language_spec().contains("`shell_program("));
        assert!(
            stating
                .language_spec()
                .contains("`shell_program(E, Program)`")
        );
        assert_ne!(stating.replay_scope(), silent.replay_scope());
        let probe = ModuleVocabulary::new(
            "Probe",
            NonZeroU32::new(1).expect("nonzero"),
            "probe",
            PROBE_PREDICATES,
        );
        let projection = ModuleProjection::compose([], [probe]).expect("composes");
        valid(&stating.with_module_projection(projection), NO_CURL);
    }
}
