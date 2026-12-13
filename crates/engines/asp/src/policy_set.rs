//! A policy set: modules, packs, configuration facts and pattern tables,
//! checked and composed into one program.
//!
//! [`PolicySet::builder`] collects module and pack texts, configuration
//! facts and pattern tables; [`PolicySet::check`] runs the static checker
//! ([`crate::checker`]) on every module and pack, each analysed by the
//! solver together with the record vocabulary and the library files and
//! packs it `uses`, then checks the set as a whole and runs every module's
//! oracles. What passes becomes a [`CheckedPolicySet`], the contract
//! between the checker and the engine. What fails is a [`PolicySetError`]
//! that lists every diagnostic with its module, line and a message meant
//! for the author, often a model, to act on: the checker is the sound
//! external verifier of LLM-Modulo (Kambhampati et al. 2024), so its
//! feedback has to say what to change.
//!
//! **Composition.** The program is the generated vocabulary, the generated
//! choice file, each library file in use once, the packs (each after the
//! packs it uses), the policy modules, and the configuration facts, in
//! that order. A pack named `packs/a/b` in a `uses` line is the pack whose
//! id is `a_b`; `packs/a`, when no pack has the id `a`, is every pack whose
//! id starts with `a_` (`packs/baseline` is the whole baseline pack).
//!
//! **Parameters.** A private predicate a module declares with `#defined`
//! and derives in no rule is a parameter: the policy set supplies it as
//! configuration facts. Any module may read a pack's parameters; no module
//! may read another's derived predicates.
//!
//! **Oracles.** A module that restricts with a rule carries a positive (`%+`) and
//! a negative (`%-`) oracle instance of certain ground facts. Each is
//! solved with the module and what it uses, without the set's
//! configuration, so that it stays the module's own example: the positive
//! one must make one of the module's rules fire (an `allow`, `deny` or
//! `defer` in some answer set), the negative one none.

mod ground;

/// Ground fact text (configuration, oracles) read into checked [`Fact`]s.
pub use ground::{
    GroundError, GroundErrorKind, GroundFact, parse as parse_ground_facts,
    parse_term as parse_ground_term,
};

use crate::analysis::{Argument, Pred};
use crate::check_input::{CHOICES_PART, Composed, VOCABULARY_PART, check_input};
use crate::checker::{
    self, CheckContext, CheckDiagnostic, CheckInput, DiagnosticKind, LibraryInterface, ModuleClass,
    ModuleKind, Origin, Severity, SourceLocation, VerdictHead,
};
use crate::engine::Composition;
use crate::enrichment::PatternTable;
use crate::fact::{Fact, MAYBE, MAYBE_GROUP, MAYBE_ONE};
use crate::module::{ModuleErrorKind, ModuleParseError, PolicyModule, pack_id};
use crate::vocabulary::{self, Certainty, Owner};
use crate::{
    FactSet, LogicBackend, LogicProgram, Reasoning, SolveBudget, SolveContext, Solved, programs,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// One module or pack and the text it was read from. Locations in
/// diagnostics are lines of `text`.
#[derive(Clone, Debug)]
pub struct ModuleSource {
    pub module: PolicyModule,
    pub text: String,
}

impl ModuleSource {
    /// Parses a module file.
    ///
    /// # Errors
    /// The header problem [`PolicyModule::parse`] reports.
    pub fn parse(text: impl Into<String>) -> Result<Self, ModuleParseError> {
        let text = text.into();
        let module = PolicyModule::parse(&text)?;
        Ok(Self { module, text })
    }
}

impl From<PolicyModule> for ModuleSource {
    /// A module built in code; its text is its rendering.
    fn from(module: PolicyModule) -> Self {
        let text = module.render();
        Self { module, text }
    }
}

/// The parts of a policy set before checking.
#[derive(Clone, Debug, Default)]
pub struct PolicySet {
    /// Policy modules (verdict heads allowed, `tag/2` not).
    pub modules: Vec<ModuleSource>,
    /// Packs (`tag/2` allowed), including `packs/baseline/*` when chosen.
    pub packs: Vec<ModuleSource>,
    /// Ground configuration facts, such as a pack's parameter facts.
    pub config: Vec<Fact>,
    /// Pattern tables the generic enricher evaluates.
    pub patterns: PatternTable,
    /// The record vocabulary the set reads: the core and the module
    /// vocabularies of the run, each projected or withheld.
    pub vocabulary: vocabulary::Vocabulary,
}

/// Collects the texts of a policy set; [`Self::build`] parses them.
#[derive(Clone, Debug, Default)]
pub struct PolicySetBuilder {
    modules: Vec<String>,
    packs: Vec<String>,
    config: Vec<String>,
    patterns: Vec<String>,
    vocabulary: vocabulary::Vocabulary,
}

impl PolicySetBuilder {
    /// Adds a policy module file.
    #[must_use]
    pub fn module(mut self, text: impl Into<String>) -> Self {
        self.modules.push(text.into());
        self
    }

    /// Adds a pack file.
    #[must_use]
    pub fn pack(mut self, text: impl Into<String>) -> Self {
        self.packs.push(text.into());
        self
    }

    /// Adds every module of the baseline pack, `packs/baseline/*`.
    /// Their parameters come from [`Self::config_lp`].
    #[must_use]
    pub fn baseline(mut self) -> Self {
        self.packs
            .extend(programs::baseline::ALL.iter().map(|t| (*t).to_owned()));
        self
    }

    /// Adds configuration facts: ground facts only, each over a parameter
    /// some module or pack of the set declares (checked by
    /// [`PolicySet::check`]).
    #[must_use]
    pub fn config_lp(mut self, text: impl Into<String>) -> Self {
        self.config.push(text.into());
        self
    }

    /// Adds a pattern table (`pattern(name, "Path", "Regex").` rows).
    #[must_use]
    pub fn patterns(mut self, text: impl Into<String>) -> Self {
        self.patterns.push(text.into());
        self
    }

    /// Reads `vocabulary` in place of the core alone.
    #[must_use]
    pub fn vocabulary(mut self, vocabulary: vocabulary::Vocabulary) -> Self {
        self.vocabulary = vocabulary;
        self
    }

    /// Parses every text.
    ///
    /// # Errors
    /// Every header, configuration or pattern text that could not be read.
    pub fn build(self) -> Result<PolicySet, PolicySetError> {
        let mut diagnostics = Vec::new();
        let mut read = |texts: Vec<String>, what: &str| -> Vec<ModuleSource> {
            texts
                .into_iter()
                .enumerate()
                .filter_map(|(index, text)| match ModuleSource::parse(text) {
                    Ok(source) => Some(source),
                    Err(e) => {
                        diagnostics.push(SetDiagnostic::error(
                            SetDiagnosticKind::Header(e.kind.clone()),
                            None,
                            format!("{what} {} (in the order added)", index + 1),
                            Some(SourceLocation {
                                line: u32::try_from(e.line).unwrap_or(u32::MAX),
                                column: 1,
                            }),
                            format!("header: {}", e.kind),
                        ));
                        None
                    }
                })
                .collect()
        };
        let modules = read(self.modules, "module");
        let packs = read(self.packs, "pack");
        let mut config = Vec::new();
        for (index, text) in self.config.iter().enumerate() {
            match ground::parse(text) {
                Ok(facts) => config.extend(facts.into_iter().map(|f| f.fact)),
                Err(e) => diagnostics.push(SetDiagnostic::error(
                    SetDiagnosticKind::Config(ConfigProblem::Unreadable),
                    None,
                    format!("configuration {}", index + 1),
                    Some(SourceLocation {
                        line: e.line,
                        column: e.column,
                    }),
                    format!("configuration: {}", e.message),
                )),
            }
        }
        let patterns = match PatternTable::parse(&self.patterns.join("\n")) {
            Ok(table) => table,
            Err(e) => {
                diagnostics.push(SetDiagnostic::error(
                    SetDiagnosticKind::Patterns,
                    None,
                    "pattern tables".to_owned(),
                    None,
                    format!("patterns: {e}"),
                ));
                PatternTable::default()
            }
        };
        if diagnostics.is_empty() {
            Ok(PolicySet {
                modules,
                packs,
                config,
                patterns,
                vocabulary: self.vocabulary,
            })
        } else {
            Err(PolicySetError { diagnostics })
        }
    }

    /// [`Self::build`], then [`PolicySet::check`].
    ///
    /// # Errors
    /// As either.
    pub fn check(
        self,
        backend: &dyn LogicBackend,
        budget: &SolveBudget,
    ) -> Result<CheckedPolicySet, PolicySetError> {
        self.build()?.check(backend, budget)
    }
}

/// A module of a checked set, as the engine and the loop see it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedModule {
    pub id: String,
    pub kind: ModuleKind,
    /// The rule ids it declares.
    pub rules: Vec<String>,
    pub class: ModuleClass,
}

/// A policy set that passed the checker and its oracles.
///
/// Fields are private so callers cannot construct or mutate a checked set
/// without running [`PolicySet::check`].
#[derive(Clone, Debug)]
pub struct CheckedPolicySet {
    /// The whole program: vocabulary, choice file, the libraries in use,
    /// packs, modules and configuration facts, in that order.
    pub(crate) program: String,
    /// [`Self::program`] without the choice file.
    pub(crate) plain_program: String,
    /// Each composed part of [`Self::program`]: its name and byte range.
    pub(crate) parts: Vec<(String, std::ops::Range<usize>)>,
    /// Which program the engine's solves without an uncertain fact run.
    pub(crate) composition: Composition,
    /// Every rule id the modules and packs declare.
    pub(crate) rule_ids: BTreeSet<String>,
    /// No uncertain record predicate reaches a verdict head through a
    /// negative or aggregate edge, and no exclusive group is reachable:
    /// the engine may use the two-solve shortcut.
    pub(crate) monotone: bool,
    /// Every module is stepwise: an online engine may step it.
    pub(crate) stepwise: bool,
    /// Uncertain-capable record predicates some module or pack can reach;
    /// `maybe` facts over any other are dropped.
    pub(crate) reachable_uncertain: BTreeSet<Pred>,
    /// Argument positions where at least one rule in the set binds (does not
    /// write `_`) a given predicate. `None` only for test fixtures built
    /// without running the checker.
    pub(crate) bound_positions: Option<BTreeMap<Pred, BTreeSet<usize>>>,
    /// Pattern tables, passed to extraction.
    pub(crate) patterns: PatternTable,
    /// Every pack, then every module, with its class.
    pub(crate) modules: Vec<CheckedModule>,
    /// What the checker warns about but accepts.
    pub(crate) warnings: Vec<SetDiagnostic>,
}

impl CheckedPolicySet {
    /// The full assembled ASP program text.
    #[must_use]
    pub fn program(&self) -> &str {
        &self.program
    }

    /// The parts [`Self::program`] is composed of, in order: each part's
    /// `uses`-style name (`stf/vocabulary`, `lib/fluents`, `module <id>`,
    /// ...) and text.
    pub fn parts(&self) -> impl Iterator<Item = (&str, &str)> {
        self.parts
            .iter()
            .map(|(name, range)| (name.as_str(), &self.program[range.clone()]))
    }

    /// The set with the engine's solves composed by `composition`.
    #[must_use]
    pub fn with_composition(mut self, composition: Composition) -> Self {
        self.composition = composition;
        self
    }

    /// How the engine composes the program of a solve.
    #[must_use]
    pub const fn composition(&self) -> Composition {
        self.composition
    }

    /// Every rule id declared by the checked modules and packs.
    #[must_use]
    pub fn rule_ids(&self) -> &BTreeSet<String> {
        &self.rule_ids
    }

    /// Whether the engine may use the two-solve monotone shortcut.
    #[must_use]
    pub const fn is_monotone(&self) -> bool {
        self.monotone
    }

    /// Whether every module in the set is stepwise.
    #[must_use]
    pub const fn is_stepwise(&self) -> bool {
        self.stepwise
    }

    /// Uncertain-capable record predicates reachable by the checked set.
    #[must_use]
    pub fn reachable_uncertain(&self) -> &BTreeSet<Pred> {
        &self.reachable_uncertain
    }

    /// Pattern tables passed to record extraction.
    #[must_use]
    pub fn patterns(&self) -> &PatternTable {
        &self.patterns
    }

    /// Checked packs and modules with their static classifications.
    #[must_use]
    pub fn modules(&self) -> &[CheckedModule] {
        &self.modules
    }

    /// Non-fatal diagnostics produced by checking the set.
    #[must_use]
    pub fn warnings(&self) -> &[SetDiagnostic] {
        &self.warnings
    }

    /// Builds a checked set without running the checker. Available only in
    /// tests and under the `test-fixtures` feature.
    #[cfg(any(test, feature = "test-fixtures"))]
    #[doc(hidden)]
    #[must_use]
    pub fn unchecked_for_tests(
        program: String,
        rule_ids: BTreeSet<String>,
        monotone: bool,
        reachable_uncertain: BTreeSet<Pred>,
    ) -> Self {
        Self {
            plain_program: program.replacen(vocabulary::CHOICES_LP, "", 1),
            parts: vec![("program".to_owned(), 0..program.len())],
            program,
            composition: Composition::default(),
            rule_ids,
            monotone,
            stepwise: true,
            reachable_uncertain,
            bound_positions: None,
            patterns: PatternTable::default(),
            modules: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// Override `monotone` for engine-shortcut tests only.
    #[cfg(any(test, feature = "test-fixtures"))]
    #[doc(hidden)]
    pub fn set_monotone_for_tests(&mut self, monotone: bool) {
        self.monotone = monotone;
    }

    /// Override `stepwise` for engine-stepping tests only.
    #[cfg(any(test, feature = "test-fixtures"))]
    #[doc(hidden)]
    pub fn set_stepwise_for_tests(&mut self, stepwise: bool) {
        self.stepwise = stepwise;
    }

    /// Override `reachable_uncertain` for engine-pruning tests only.
    #[cfg(any(test, feature = "test-fixtures"))]
    #[doc(hidden)]
    pub fn set_reachable_uncertain_for_tests(&mut self, reachable: BTreeSet<Pred>) {
        self.reachable_uncertain = reachable;
    }
}

/// What a [`SetDiagnostic`] is about.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SetDiagnosticKind {
    /// The module header could not be read.
    Header(ModuleErrorKind),
    /// A checker rule ([`crate::checker`]).
    Check(DiagnosticKind),
    /// A `uses` entry that names no library or pack of the set, or a cycle.
    Uses,
    /// Two modules with one id, or an id that would own another's
    /// predicates.
    Id,
    /// Two modules define the same rule id.
    RuleId,
    /// A configuration fact that is not ground, not a parameter or not
    /// certain.
    Config(ConfigProblem),
    /// A pattern table that could not be read.
    Patterns,
    /// A module's oracle failed.
    Oracle(OracleFailure),
    /// The composed set as a whole: recursion across modules, or a solver
    /// refusal only the whole shows.
    Composition,
    /// The backend stopped or failed before deciding.
    Backend,
    /// A verdict rule reads `predicate` of `module`, which the run knows
    /// but does not project: the rule reads nothing there. A warning only.
    WithheldModule {
        module: &'static str,
        predicate: Pred,
    },
}

impl SetDiagnosticKind {
    /// A stable kebab-case code naming the kind and its detail, for ledgers
    /// that count refusals by kind: `check/unsafe`, `check/profile/choice`,
    /// `oracle/positive-silent`, `rule-id`.
    #[must_use]
    pub fn code(&self) -> String {
        match self {
            Self::Header(kind) => format!("header/{}", kind.as_str()),
            Self::Check(kind) => format!("check/{}", kind.as_str()),
            Self::Uses => "uses".to_owned(),
            Self::Id => "id".to_owned(),
            Self::RuleId => "rule-id".to_owned(),
            Self::Config(problem) => format!("config/{}", problem.as_str()),
            Self::Patterns => "patterns".to_owned(),
            Self::Oracle(failure) => format!("oracle/{}", failure.as_str()),
            Self::Composition => "composition".to_owned(),
            Self::Backend => "backend".to_owned(),
            Self::WithheldModule { .. } => "withheld-module".to_owned(),
        }
    }
}

/// Why configuration was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigProblem {
    /// The text is not ground facts.
    Unreadable,
    /// A fact over a predicate no module or pack of the set takes as a
    /// parameter.
    NotParameter,
    /// A `maybe`, `maybe_one` or `maybe_group` fact.
    Uncertain,
}

impl ConfigProblem {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
            Self::NotParameter => "not-parameter",
            Self::Uncertain => "uncertain",
        }
    }
}

/// How an oracle failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleFailure {
    /// A module with rules lacks `%+` or `%-` lines.
    Missing,
    /// An oracle line is not certain ground facts over the record and the
    /// parameters in scope.
    Fact,
    /// The positive instance fires none of the module's rules.
    PositiveSilent,
    /// The negative instance fires one of the module's rules.
    NegativeFires,
    /// The solve stopped before deciding.
    Undecided,
    /// The instance has no answer set.
    Inconsistent,
}

impl OracleFailure {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Fact => "fact",
            Self::PositiveSilent => "positive-silent",
            Self::NegativeFires => "negative-fires",
            Self::Undecided => "undecided",
            Self::Inconsistent => "inconsistent",
        }
    }
}

/// One finding about a policy set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetDiagnostic {
    pub kind: SetDiagnosticKind,
    pub severity: Severity,
    /// The module or pack id, when the finding is about one.
    pub module: Option<String>,
    /// What the finding is about, for the reader: ``module `trifecta` ``,
    /// `configuration 1`, `policy set`.
    pub subject: String,
    /// The rule id concerned, if any.
    pub rule: Option<String>,
    /// A line of the module's own text (or of the configuration text).
    pub location: Option<SourceLocation>,
    /// The source line concerned, on one line, when there is one.
    pub statement: Option<String>,
    pub message: String,
}

impl SetDiagnostic {
    fn error(
        kind: SetDiagnosticKind,
        module: Option<&str>,
        subject: String,
        location: Option<SourceLocation>,
        message: String,
    ) -> Self {
        Self {
            kind,
            severity: Severity::Error,
            module: module.map(str::to_owned),
            subject,
            rule: None,
            location,
            statement: None,
            message,
        }
    }
}

impl fmt::Display for SetDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let severity = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        write!(f, "{severity}: {}", self.subject)?;
        if let Some(location) = self.location {
            write!(f, ", line {}:{}", location.line, location.column)?;
        }
        write!(f, ": {}", self.message)?;
        if let Some(statement) = &self.statement {
            write!(f, "\n    in: {statement}")?;
        }
        Ok(())
    }
}

/// A policy set the checker refused, with every diagnostic it found
/// (warnings included), one per line when displayed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub struct PolicySetError {
    pub diagnostics: Vec<SetDiagnostic>,
}

impl PolicySetError {
    /// The diagnostics that refuse the set.
    pub fn errors(&self) -> impl Iterator<Item = &SetDiagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
    }
}

impl fmt::Display for PolicySetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let errors = self.errors().count();
        let warnings = self.diagnostics.len() - errors;
        write!(
            f,
            "the policy set was refused: {errors} error(s), {warnings} warning(s)"
        )?;
        for diagnostic in &self.diagnostics {
            write!(f, "\n{diagnostic}")?;
        }
        Ok(())
    }
}

/// The library files and the engine reserve these ids: a module with one of
/// them would own the library's (`fluents_...`) or engine's (`engine_...`)
/// private predicates.
const RESERVED_IDS: [&str; 5] = ["fluents", "counts", "sequences", "grants", "engine"];

/// Library parameters any configuration or oracle may state.
const LIBRARY_PARAMETERS: [(&str, u32); 2] = [("min_grade", 1), ("grant_use", 1)];

fn library_parameters() -> impl Iterator<Item = Pred> {
    LIBRARY_PARAMETERS
        .iter()
        .map(|(name, arity)| Pred::new(*name, *arity))
}

/// A member of the set: a module or a pack.
struct Member<'a> {
    source: &'a ModuleSource,
    kind: ModuleKind,
}

impl Member<'_> {
    fn id(&self) -> &str {
        &self.source.module.id
    }

    fn subject(&self) -> String {
        match self.kind {
            ModuleKind::Policy => format!("module `{}`", self.id()),
            ModuleKind::Pack => format!("pack `{}`", self.id()),
        }
    }

    fn error(&self, kind: SetDiagnosticKind, message: String) -> SetDiagnostic {
        SetDiagnostic::error(kind, Some(self.id()), self.subject(), None, message)
    }
}

/// What a member composes with: library names, and pack indices with each
/// pack after the packs it uses.
#[derive(Default, Clone)]
struct Closure {
    libraries: BTreeSet<String>,
    packs: Vec<usize>,
}

/// The record vocabulary as the checker reads it.
struct CheckVocabulary {
    record: BTreeSet<Pred>,
    uncertain: BTreeSet<Pred>,
    exclusive: BTreeSet<Pred>,
    event_positions: BTreeMap<Pred, BTreeSet<usize>>,
    library: LibraryInterface,
}

impl CheckVocabulary {
    fn new(vocabulary: &vocabulary::Vocabulary) -> Self {
        let pred = |p: &vocabulary::Predicate| {
            Pred::new(p.name(), u32::try_from(p.arity()).unwrap_or(u32::MAX))
        };
        let with = |keep: fn(&vocabulary::Predicate) -> bool| -> BTreeSet<Pred> {
            vocabulary
                .predicates()
                .filter(|p| keep(p))
                .map(pred)
                .collect()
        };
        let mut event_positions: BTreeMap<Pred, BTreeSet<usize>> = BTreeMap::new();
        for p in vocabulary.predicates() {
            let positions: BTreeSet<usize> = p
                .args()
                .iter()
                .enumerate()
                .filter_map(|(idx, arg)| (arg.ty() == vocabulary::ArgType::Event).then_some(idx))
                .collect();
            if !positions.is_empty() {
                event_positions.insert(pred(p), positions);
            }
        }
        Self {
            record: with(|_| true),
            uncertain: with(|p| p.certainty() != Certainty::Certain),
            exclusive: with(|p| p.certainty() == Certainty::Exclusive),
            event_positions,
            library: LibraryInterface::default(),
        }
    }

    fn context<'a>(&'a self, parameters: &'a BTreeSet<Pred>) -> CheckContext<'a> {
        CheckContext {
            record: &self.record,
            uncertain: &self.uncertain,
            event_positions: &self.event_positions,
            library: &self.library,
            parameters,
        }
    }
}

/// Per-member state accumulated across the passes of [`PolicySet::check`].
struct MemberCheck<'a> {
    member: Member<'a>,
    closure: Closure,
    analysed: Option<CheckInput>,
    own_params: BTreeSet<Pred>,
    report: Option<checker::CheckReport>,
}

impl PolicySet {
    #[must_use]
    pub fn builder() -> PolicySetBuilder {
        PolicySetBuilder::default()
    }

    fn members(&self) -> Vec<Member<'_>> {
        self.packs
            .iter()
            .map(|source| Member {
                source,
                kind: ModuleKind::Pack,
            })
            .chain(self.modules.iter().map(|source| Member {
                source,
                kind: ModuleKind::Policy,
            }))
            .collect()
    }

    /// Checks every module and pack, the set as a whole, and every oracle,
    /// and composes the program.
    ///
    /// # Errors
    /// [`PolicySetError`] with every diagnostic, when any is an error.
    pub fn check(
        &self,
        backend: &dyn LogicBackend,
        budget: &SolveBudget,
    ) -> Result<CheckedPolicySet, PolicySetError> {
        self.check_with_context(backend, &SolveContext::new(budget.clone()))
    }

    /// As [`Self::check`], with an explicit [`SolveContext`] carrying budget
    /// and cooperative cancellation.
    ///
    /// # Errors
    /// [`PolicySetError`] with every diagnostic, when any is an error.
    pub fn check_with_context(
        &self,
        backend: &dyn LogicBackend,
        cx: &SolveContext,
    ) -> Result<CheckedPolicySet, PolicySetError> {
        let vocabulary = CheckVocabulary::new(&self.vocabulary);
        let pack_index: BTreeMap<&str, usize> = self
            .packs
            .iter()
            .enumerate()
            .map(|(i, p)| (p.module.id.as_str(), i))
            .collect();
        let mut out = Vec::new();
        let mut states = self.prepare_members(&pack_index, &mut out);
        if has_errors(&out) {
            return Err(PolicySetError { diagnostics: out });
        }

        self.analyse_and_check_members(backend, cx, &vocabulary, &mut states, &mut out);
        out.extend(self.withheld_reads(&states));
        let owners = collect_rule_owners(&states, &mut out);
        collect_member_diagnostics(&states, &owners, &mut out);

        let all_parameters: BTreeSet<Pred> = states
            .iter()
            .flat_map(|s| s.own_params.iter().cloned())
            .chain(library_parameters())
            .collect();
        out.extend(check_config(&self.config, &all_parameters));

        self.run_member_oracles(backend, cx, &vocabulary, &states, &owners, &mut out);
        if has_errors(&out) {
            return Err(PolicySetError { diagnostics: out });
        }

        self.finalize_checked_set(backend, cx, &vocabulary, &pack_index, &states, out)
    }

    fn prepare_members<'a>(
        &'a self,
        pack_index: &BTreeMap<&str, usize>,
        out: &mut Vec<SetDiagnostic>,
    ) -> Vec<MemberCheck<'a>> {
        let members = self.members();
        out.extend(self.check_ids(&members));
        members
            .into_iter()
            .map(|member| {
                let (closure, errors) = self.closure(&member, pack_index);
                out.extend(errors);
                MemberCheck {
                    member,
                    closure,
                    analysed: None,
                    own_params: BTreeSet::new(),
                    report: None,
                }
            })
            .collect()
    }

    fn analyse_and_check_members(
        &self,
        backend: &dyn LogicBackend,
        cx: &SolveContext,
        vocabulary: &CheckVocabulary,
        states: &mut [MemberCheck<'_>],
        out: &mut Vec<SetDiagnostic>,
    ) {
        for state in states.iter_mut() {
            let composed = self.compose(&state.closure, Some(state.member.source), false, &[]);
            state.analysed = analyse(backend, cx, &state.member, &composed)
                .map_err(|d| out.push(*d))
                .ok();
            state.own_params = state
                .analysed
                .as_ref()
                .map(|input| checker::own_parameters(&state.member.source.module, input))
                .unwrap_or_default();
        }
        let pack_parameters: BTreeSet<Pred> = states
            .iter()
            .filter(|s| s.member.kind == ModuleKind::Pack)
            .flat_map(|s| s.own_params.iter().cloned())
            .collect();
        let context = vocabulary.context(&pack_parameters);
        for state in states.iter_mut() {
            state.report = state.analysed.as_ref().map(|input| {
                checker::check(
                    &state.member.source.module,
                    state.member.kind,
                    input,
                    &context,
                )
            });
        }
    }

    /// A warning for each verdict rule that reads a predicate of a module
    /// the vocabulary withholds.
    fn withheld_reads(&self, states: &[MemberCheck<'_>]) -> Vec<SetDiagnostic> {
        let mut out = Vec::new();
        if self.vocabulary.withheld().next().is_none() {
            return out;
        }
        for state in states {
            let Some(input) = &state.analysed else {
                continue;
            };
            for (rule, reads) in checker::verdict_reads(input) {
                for predicate in reads {
                    let arity = usize::try_from(predicate.arity()).unwrap_or(usize::MAX);
                    let Some(Owner::Withheld(module)) =
                        self.vocabulary.owner(predicate.name(), arity)
                    else {
                        continue;
                    };
                    let message = format!(
                        "withheld: rule \"{rule}\" reads `{predicate}` of {module}, which this run \
                         does not project; module_unavailable(\"{module}\") holds instead"
                    );
                    out.push(SetDiagnostic {
                        severity: Severity::Warning,
                        rule: Some(rule.clone()),
                        ..state.member.error(
                            SetDiagnosticKind::WithheldModule { module, predicate },
                            message,
                        )
                    });
                }
            }
        }
        out
    }

    fn run_member_oracles(
        &self,
        backend: &dyn LogicBackend,
        cx: &SolveContext,
        vocabulary: &CheckVocabulary,
        states: &[MemberCheck<'_>],
        owners: &BTreeMap<String, Vec<usize>>,
        out: &mut Vec<SetDiagnostic>,
    ) {
        for (index, state) in states.iter().enumerate() {
            let accepted = state
                .report
                .as_ref()
                .is_some_and(checker::CheckReport::accepted);
            let restricts = owners.values().any(|holders| holders.contains(&index));
            if !accepted || !restricts {
                continue;
            }
            let mut in_scope: BTreeSet<Pred> = state.own_params.clone();
            for &pack in &state.closure.packs {
                in_scope.extend(states[pack].own_params.iter().cloned());
            }
            in_scope.extend(library_parameters());
            let oracle = Oracle {
                backend,
                cx,
                member: &state.member,
                vocabulary,
                in_scope: &in_scope,
            };
            out.extend(oracle.run(&self.compose(
                &state.closure,
                Some(state.member.source),
                true,
                &[(
                    "show",
                    "#show allow/3.\n#show deny/3.\n#show defer/3.\n#show lift/3.\n",
                )],
            )));
        }
    }

    fn finalize_checked_set(
        &self,
        backend: &dyn LogicBackend,
        cx: &SolveContext,
        vocabulary: &CheckVocabulary,
        pack_index: &BTreeMap<&str, usize>,
        states: &[MemberCheck<'_>],
        mut out: Vec<SetDiagnostic>,
    ) -> Result<CheckedPolicySet, PolicySetError> {
        let pack_parameters: BTreeSet<Pred> = states
            .iter()
            .filter(|s| s.member.kind == ModuleKind::Pack)
            .flat_map(|s| s.own_params.iter().cloned())
            .collect();
        let context = vocabulary.context(&pack_parameters);
        let all = self.global_closure(pack_index);
        let set_input = match analyse_set(backend, cx, self.compose_set(&all, false, false).text())
        {
            Ok(input) => input,
            Err(diagnostic) => {
                out.push(*diagnostic);
                return Err(PolicySetError { diagnostics: out });
            }
        };
        if !set_input.exact
            || !set_input.stratified
            || set_input.refusal.is_some()
            || !set_input.safe
        {
            out.push(composition_error(&set_input));
            return Err(PolicySetError { diagnostics: out });
        }
        let weak_link_errors = checker::check_weak_links_composed(&set_input);
        if !weak_link_errors.is_empty() {
            for d in weak_link_errors {
                out.push(SetDiagnostic {
                    kind: SetDiagnosticKind::Check(d.kind),
                    severity: d.severity,
                    module: None,
                    subject: "policy set".to_owned(),
                    rule: d.rule,
                    location: None,
                    statement: None,
                    message: d.message,
                });
            }
            return Err(PolicySetError { diagnostics: out });
        }
        if !set_input.finite {
            out.push(SetDiagnostic {
                severity: Severity::Warning,
                ..SetDiagnostic::error(
                    SetDiagnosticKind::Composition,
                    None,
                    "policy set".to_owned(),
                    None,
                    "composition: grounding is not classified finite, so a solve may stop on \
                     its budget (not refused: the classifier also leaves finite fluent cycles \
                     unclassified)"
                        .to_owned(),
                )
            });
        }
        let reachable_uncertain = reachable_uncertain(&set_input, vocabulary);
        let bound_positions = compute_bound_positions(&set_input);
        let classes: Vec<ModuleClass> = states
            .iter()
            .filter_map(|s| s.report.as_ref().map(|r| r.class))
            .collect();
        let monotone = classes.iter().all(|c| c.monotone)
            && checker::is_monotone(&set_input, &context)
            && reachable_uncertain.is_disjoint(&vocabulary.exclusive);
        let stepwise = classes.iter().all(|c| c.stepwise);
        let modules = states
            .iter()
            .zip(&classes)
            .map(|(state, class)| CheckedModule {
                id: state.member.id().to_owned(),
                kind: state.member.kind,
                rules: state.member.source.module.rules.clone(),
                class: *class,
            })
            .collect();
        let composed = self.compose_set(&all, true, true);
        let parts = composed
            .parts()
            .map(|(origin, range)| {
                let name = match origin {
                    Origin::Dependency(name) => name.clone(),
                    Origin::Module => "module".to_owned(),
                };
                (name, range)
            })
            .collect();
        Ok(CheckedPolicySet {
            program: composed.text().to_owned(),
            plain_program: self.compose_set(&all, false, true).text().to_owned(),
            parts,
            composition: Composition::default(),
            rule_ids: states
                .iter()
                .flat_map(|s| s.member.source.module.rules.iter().cloned())
                .collect(),
            monotone,
            stepwise,
            reachable_uncertain,
            bound_positions: Some(bound_positions),
            patterns: self.patterns.clone(),
            modules,
            warnings: out,
        })
    }

    /// Ids are unique, no id owns another's predicates (`a` would own
    /// `a_b_x`, a private predicate of module `a_b`), and no id is a
    /// library file's.
    fn check_ids(&self, members: &[Member<'_>]) -> Vec<SetDiagnostic> {
        let mut out = Vec::new();
        let mut seen: BTreeMap<&str, &Member<'_>> = BTreeMap::new();
        for member in members {
            let id = member.id();
            if let Some(first) = seen.get(id) {
                out.push(member.error(
                    SetDiagnosticKind::Id,
                    format!(
                        "ids: `{id}` is also the id of {}; give each module and pack its own id",
                        first.subject()
                    ),
                ));
                continue;
            }
            seen.insert(id, member);
            if RESERVED_IDS.contains(&id) {
                let owner = if id == "engine" {
                    "the engine".to_owned()
                } else {
                    format!("the library file `lib/{id}`")
                };
                out.push(member.error(
                    SetDiagnosticKind::Id,
                    format!(
                        "ids: `{id}` is reserved by {owner}, whose private \
                         predicates start with `{id}_`; choose another id"
                    ),
                ));
            }
        }
        for (a, ma) in &seen {
            for (b, mb) in &seen {
                if a != b && b.starts_with(&format!("{a}_")) {
                    out.push(ma.error(
                        SetDiagnosticKind::Id,
                        format!(
                            "ids: the id `{a}` would own every predicate of {} (they start with \
                             `{a}_`); choose an id that is not a prefix of another",
                            mb.subject()
                        ),
                    ));
                }
            }
        }
        out
    }

    /// What `member` uses, transitively: libraries, and packs in
    /// dependency order; and the `uses` problems found on the way.
    fn closure(
        &self,
        member: &Member<'_>,
        pack_index: &BTreeMap<&str, usize>,
    ) -> (Closure, Vec<SetDiagnostic>) {
        let mut walk = Walk {
            set: self,
            member,
            pack_index,
            closure: Closure::default(),
            done: BTreeSet::new(),
            path: member
                .kind
                .eq(&ModuleKind::Pack)
                .then(|| pack_index.get(member.id()).copied())
                .flatten()
                .into_iter()
                .collect(),
            errors: Vec::new(),
        };
        walk.visit(&member.source.module);
        (walk.closure, walk.errors)
    }

    /// Every library any member uses, and every pack, in dependency order.
    fn global_closure(&self, pack_index: &BTreeMap<&str, usize>) -> Closure {
        let mut all = Closure::default();
        for member in self.members() {
            let (closure, _) = self.closure(&member, pack_index);
            all.libraries.extend(closure.libraries);
            for pack in closure.packs {
                if !all.packs.contains(&pack) {
                    all.packs.push(pack);
                }
            }
            if member.kind == ModuleKind::Pack
                && let Some(&index) = pack_index.get(member.id())
                && !all.packs.contains(&index)
            {
                all.packs.push(index);
            }
        }
        all
    }

    /// The vocabulary, optionally the choice file, the closure's libraries
    /// and packs, then `member` and `extra` parts.
    fn compose(
        &self,
        closure: &Closure,
        member: Option<&ModuleSource>,
        choices: bool,
        extra: &[(&str, &str)],
    ) -> Composed {
        let mut composed = Composed::new();
        composed.push(
            Origin::Dependency(VOCABULARY_PART.to_owned()),
            self.vocabulary.render_lp(),
        );
        if choices {
            composed.push(
                Origin::Dependency(CHOICES_PART.to_owned()),
                vocabulary::CHOICES_LP,
            );
        }
        for (name, text) in programs::library::ALL {
            if closure.libraries.contains(name) {
                composed.push(Origin::Dependency(name.to_owned()), text);
            }
        }
        for &index in &closure.packs {
            let pack = &self.packs[index];
            composed.push(
                Origin::Dependency(format!("pack {}", pack.module.id)),
                &pack.text,
            );
        }
        if let Some(member) = member {
            composed.push(Origin::Module, &member.text);
        }
        for (name, text) in extra {
            composed.push(Origin::Dependency((*name).to_owned()), text);
        }
        composed
    }

    /// The whole set, with the choice file when `choices` and the
    /// configuration facts when `config`: the engine's programs have the
    /// configuration, what the analysis reads has neither.
    fn compose_set(&self, all: &Closure, choices: bool, config: bool) -> Composed {
        let mut composed = self.compose(all, None, choices, &[]);
        for module in &self.modules {
            composed.push(
                Origin::Dependency(format!("module {}", module.module.id)),
                &module.text,
            );
        }
        if config && !self.config.is_empty() {
            let config: String = self.config.iter().map(|f| format!("{f}\n")).collect();
            composed.push(Origin::Dependency("configuration".to_owned()), &config);
        }
        composed
    }
}

/// The depth-first walk of `uses`.
struct Walk<'s, 'm> {
    set: &'s PolicySet,
    member: &'m Member<'m>,
    pack_index: &'m BTreeMap<&'m str, usize>,
    closure: Closure,
    done: BTreeSet<usize>,
    path: Vec<usize>,
    errors: Vec<SetDiagnostic>,
}

impl Walk<'_, '_> {
    fn visit(&mut self, module: &PolicyModule) {
        for entry in &module.uses {
            if entry.starts_with("lib/") {
                if programs::library::ALL.iter().any(|(name, _)| name == entry) {
                    self.closure.libraries.insert(entry.clone());
                } else {
                    let known: Vec<&str> = programs::library::ALL.iter().map(|(n, _)| *n).collect();
                    self.errors.push(self.member.error(
                        SetDiagnosticKind::Uses,
                        format!(
                            "uses: `{entry}` (used by `{}`) is not a library file; the library \
                             is {}",
                            module.id,
                            known.join(", ")
                        ),
                    ));
                }
                continue;
            }
            let Some(id) = pack_id(entry) else {
                continue;
            };
            // `packs/a/b` is the pack `a_b`; `packs/a`, when no pack has the
            // id `a`, is every pack whose id starts with `a_`: the whole
            // pack `a`.
            let indices: Vec<usize> = match self.pack_index.get(id.as_str()) {
                Some(&index) => vec![index],
                None => {
                    let prefix = format!("{id}_");
                    let mut whole: Vec<usize> = self
                        .pack_index
                        .iter()
                        .filter(|(pack, _)| pack.starts_with(&prefix))
                        .map(|(_, &index)| index)
                        .collect();
                    whole.sort_unstable();
                    whole
                }
            };
            if indices.is_empty() {
                let why = if self.set.modules.iter().any(|m| m.module.id == id) {
                    format!("`{id}` is a policy module, and only packs may be used")
                } else {
                    format!(
                        "no pack of the set has the id `{id}` or ids starting `{id}_`; add it \
                         with `.pack(..)` (or `.baseline()` for `packs/baseline`)"
                    )
                };
                self.errors.push(self.member.error(
                    SetDiagnosticKind::Uses,
                    format!("uses: `{entry}` (used by `{}`): {why}", module.id),
                ));
                continue;
            }
            for index in indices {
                self.enter(entry, &module.id, index);
            }
        }
    }

    fn enter(&mut self, entry: &str, user: &str, index: usize) {
        if self.path.contains(&index) {
            self.errors.push(self.member.error(
                SetDiagnosticKind::Uses,
                format!(
                    "uses: `{entry}` (used by `{user}`) closes a cycle of packs using each \
                     other; a pack may use only packs that do not use it back"
                ),
            ));
            return;
        }
        if self.done.contains(&index) {
            return;
        }
        self.path.push(index);
        let set = self.set;
        self.visit(&set.packs[index].module);
        self.path.pop();
        if self.done.insert(index) {
            self.closure.packs.push(index);
        }
    }
}

fn collect_rule_owners(
    states: &[MemberCheck<'_>],
    out: &mut Vec<SetDiagnostic>,
) -> BTreeMap<String, Vec<usize>> {
    let mut owners: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, state) in states.iter().enumerate() {
        for rule in state
            .analysed
            .as_ref()
            .map(checker::defined_rules)
            .unwrap_or_default()
        {
            owners.entry(rule).or_default().push(index);
        }
    }
    for (rule, holders) in &owners {
        let names: Vec<String> = holders
            .iter()
            .map(|&i| states[i].member.subject())
            .collect();
        for &i in holders.iter().skip(1) {
            let mut d = states[i].member.error(
                SetDiagnosticKind::RuleId,
                format!(
                    "rule ids: rule \"{rule}\" is defined by {}; a rule id names one rule \
                     of one module across the policy set, so rename it here",
                    names.join(" and ")
                ),
            );
            d.rule = Some(rule.clone());
            out.push(d);
        }
    }
    owners
}

fn collect_member_diagnostics(
    states: &[MemberCheck<'_>],
    owners: &BTreeMap<String, Vec<usize>>,
    out: &mut Vec<SetDiagnostic>,
) {
    for state in states {
        let (Some(analysed), Some(report)) = (&state.analysed, &state.report) else {
            continue;
        };
        for d in &report.diagnostics {
            if d.kind == DiagnosticKind::RuleUnused
                && d.rule.as_deref().is_some_and(|r| owners.contains_key(r))
            {
                continue;
            }
            out.push(from_check(&state.member, analysed, d));
        }
    }
}

/// Argument positions where at least one written atom in `input` writes a
/// non-anonymous argument.
fn compute_bound_positions(input: &CheckInput) -> BTreeMap<Pred, BTreeSet<usize>> {
    let mut bound: BTreeMap<Pred, BTreeSet<usize>> = BTreeMap::new();
    for stmt in &input.statements {
        for atom in stmt.heads.iter().chain(stmt.body.iter().map(|l| &l.atom)) {
            let pred = atom.predicate.pred();
            for (idx, arg) in atom.arguments.iter().enumerate() {
                if !matches!(arg, Argument::Anonymous) {
                    bound.entry(pred.clone()).or_default().insert(idx);
                }
            }
        }
    }
    bound
}

/// The two oracles of one member.
struct Oracle<'a> {
    backend: &'a dyn LogicBackend,
    cx: &'a SolveContext,
    member: &'a Member<'a>,
    vocabulary: &'a CheckVocabulary,
    in_scope: &'a BTreeSet<Pred>,
}

impl Oracle<'_> {
    fn run(&self, composed: &Composed) -> Vec<SetDiagnostic> {
        let module = &self.member.source.module;
        let program = LogicProgram::new(format!("oracle-{}", module.id), composed.text());
        let mut out = Vec::new();
        for (positive, text) in [
            (true, &module.positive_oracle),
            (false, &module.negative_oracle),
        ] {
            if let Err(d) = self.one(&program, positive, text) {
                out.push(*d);
            }
        }
        out
    }

    fn fail(&self, failure: OracleFailure, message: String) -> Box<SetDiagnostic> {
        Box::new(self.member.error(
            SetDiagnosticKind::Oracle(failure),
            format!("oracles: {message}"),
        ))
    }

    fn one(
        &self,
        program: &LogicProgram,
        positive: bool,
        text: &str,
    ) -> Result<(), Box<SetDiagnostic>> {
        let module = &self.member.source.module;
        let (which, marker) = if positive {
            ("positive", "%+")
        } else {
            ("negative", "%-")
        };
        if text.trim().is_empty() {
            return Err(self.fail(
                OracleFailure::Missing,
                format!(
                    "the module restricts with a rule but has no {which} oracle; add `{marker} <ground \
                     facts>` lines to the header: an instance on which its rules {}",
                    if positive { "fire" } else { "do not fire" }
                ),
            ));
        }
        let facts = ground::parse(text).map_err(|e| {
            self.fail(
                OracleFailure::Fact,
                format!(
                    "the {which} oracle (`{marker}` line {}): {}",
                    e.line, e.message
                ),
            )
        })?;
        let bad: Vec<String> = facts
            .iter()
            .filter_map(|f| oracle_fact_problem(&f.fact, self.vocabulary, self.in_scope))
            .collect();
        if !bad.is_empty() {
            return Err(self.fail(
                OracleFailure::Fact,
                format!("the {which} oracle: {}", bad.join("; ")),
            ));
        }
        let facts: FactSet = facts.into_iter().map(|f| f.fact).collect();
        let solved = self
            .backend
            .consequences(program, &facts, Reasoning::Brave, self.cx)
            .map_err(|e| {
                Box::new(self.member.error(
                    SetDiagnosticKind::Backend,
                    format!("oracles: the {which} oracle could not be solved: {e}"),
                ))
            })?;
        let fired = match solved {
            Solved::Found(consequences) => fired_rules(&consequences.atoms, &module.rules),
            Solved::Inconsistent => {
                return Err(self.fail(
                    OracleFailure::Inconsistent,
                    format!("the {which} oracle has no answer set"),
                ));
            }
            Solved::Stopped(stop) => {
                return Err(self.fail(
                    OracleFailure::Undecided,
                    format!(
                        "the solve of the {which} oracle did not decide ({stop:?}); make the \
                         instance smaller"
                    ),
                ));
            }
            Solved::Refused(diagnostic) => {
                return Err(Box::new(self.member.error(
                    SetDiagnosticKind::Backend,
                    format!("oracles: the {which} oracle was refused: {diagnostic}"),
                )));
            }
        };
        if positive && fired.is_empty() {
            let declared: Vec<String> = module.rules.iter().map(|r| format!("\"{r}\"")).collect();
            return Err(self.fail(
                OracleFailure::PositiveSilent,
                format!(
                    "on the positive oracle (`%+`) none of {} fires (no `allow`, `deny` or \
                     `defer` of it in any answer set); fix the rules or the instance so that it shows a \
                     case a declared rule fires on",
                    declared.join(", ")
                ),
            ));
        }
        // The negative oracle shows the module holding back: no deny or defer.
        // An `allow` there is what the case asks for, and it never overrides
        // a restriction, so it is not a firing.
        let restricted: Vec<&str> = fired
            .iter()
            .map(|(_, atom)| atom.as_str())
            .filter(|atom| {
                crate::fact::split_atom_args(atom)
                    .is_some_and(|(name, _)| VerdictHead::of(name) != Some(VerdictHead::Allow))
            })
            .collect();
        if !positive && !restricted.is_empty() {
            return Err(self.fail(
                OracleFailure::NegativeFires,
                format!(
                    "on the negative oracle (`%-`) the module still restricts: {}; narrow the \
                     rule so that this instance, a case it must allow, is neither denied nor \
                     deferred",
                    restricted.join(", ")
                ),
            ));
        }
        Ok(())
    }
}

fn has_errors(diagnostics: &[SetDiagnostic]) -> bool {
    diagnostics.iter().any(|d| d.severity == Severity::Error)
}

/// Analyses `composed` and fills the checker's input for `member`.
fn analyse(
    backend: &dyn LogicBackend,
    cx: &SolveContext,
    member: &Member<'_>,
    composed: &Composed,
) -> Result<CheckInput, Box<SetDiagnostic>> {
    let program = LogicProgram::new(format!("check-{}", member.id()), composed.text());
    match backend.analyze(&program, cx) {
        Ok(Solved::Found(analysis)) => Ok(check_input(&analysis, composed)),
        Ok(Solved::Refused(refusal)) => {
            let (origin, location) = match refusal.location {
                Some(at) => {
                    let (origin, local) = composed.locate(at);
                    (origin, Some(local))
                }
                None => (Origin::Module, None),
            };
            let place = match &origin {
                Origin::Module => String::new(),
                Origin::Dependency(name) => format!(" (in `{name}`, which it uses)"),
            };
            let mut d = member.error(
                SetDiagnosticKind::Check(DiagnosticKind::Syntax),
                format!(
                    "syntax: the program does not parse{place}: {}",
                    refusal.message
                ),
            );
            if origin == Origin::Module {
                d.location = location;
            }
            if let Some(at) = refusal.location {
                d.statement = Some(one_line(composed.snippet(at))).filter(|s| !s.is_empty());
            }
            Err(Box::new(d))
        }
        Ok(Solved::Stopped(stop)) => Err(Box::new(member.error(
            SetDiagnosticKind::Backend,
            format!("the solver stopped while analysing the module ({stop:?})"),
        ))),
        Ok(Solved::Inconsistent) => Err(Box::new(member.error(
            SetDiagnosticKind::Backend,
            "the solver reported the analysis inconsistent".to_owned(),
        ))),
        Err(e) => Err(Box::new(member.error(
            SetDiagnosticKind::Backend,
            format!("the solver could not analyse the module: {e}"),
        ))),
    }
}

fn analyse_set(
    backend: &dyn LogicBackend,
    cx: &SolveContext,
    text: &str,
) -> Result<CheckInput, Box<SetDiagnostic>> {
    let mut composed = Composed::new();
    composed.push(Origin::Dependency("policy set".to_owned()), text);
    let program = LogicProgram::new("check-policy-set", composed.text());
    match backend.analyze(&program, cx) {
        Ok(Solved::Found(analysis)) => Ok(check_input(&analysis, &composed)),
        Ok(Solved::Refused(refusal)) => Err(Box::new(SetDiagnostic::error(
            SetDiagnosticKind::Composition,
            None,
            "policy set".to_owned(),
            None,
            format!("composition: the solver refused the composed set: {refusal}"),
        ))),
        Ok(Solved::Stopped(stop)) => Err(Box::new(SetDiagnostic::error(
            SetDiagnosticKind::Composition,
            None,
            "policy set".to_owned(),
            None,
            format!("composition: the solver stopped while analysing the composed set ({stop:?})"),
        ))),
        Ok(Solved::Inconsistent) => Err(Box::new(SetDiagnostic::error(
            SetDiagnosticKind::Composition,
            None,
            "policy set".to_owned(),
            None,
            "composition: the solver reported the composed set analysis inconsistent".to_owned(),
        ))),
        Err(e) => Err(Box::new(SetDiagnostic::error(
            SetDiagnosticKind::Composition,
            None,
            "policy set".to_owned(),
            None,
            format!("composition: the solver could not analyse the composed set: {e}"),
        ))),
    }
}

fn composition_error(input: &CheckInput) -> SetDiagnostic {
    let mut message = String::from(
        "composition: the modules are each accepted, but together they are not a stratified \
         program the solver admits",
    );
    if let Some(refusal) = &input.refusal {
        message.push_str(&format!("; the solver says: {}", refusal.message));
    }
    for unsafe_statement in &input.unsafe_statements {
        message.push_str(&format!("; {}", unsafe_statement.detail));
    }
    for d in checker::check_exact(input) {
        message.push_str(&format!("; {}", d.message));
    }
    for d in checker::check_finiteness(input) {
        message.push_str(&format!("; {}", d.message));
    }
    for d in checker::check_stratification(input) {
        message.push_str(&format!("; {}", d.message));
    }
    SetDiagnostic::error(
        SetDiagnosticKind::Composition,
        None,
        "policy set".to_owned(),
        None,
        message,
    )
}

/// A checker diagnostic, with its module and source line.
fn from_check(member: &Member<'_>, input: &CheckInput, d: &CheckDiagnostic) -> SetDiagnostic {
    let line = d
        .statement
        .and_then(|index| {
            input
                .statements
                .iter()
                .find(|s| s.index == index && s.origin == Origin::Module)
        })
        .and_then(|s| s.location)
        .or(d.location);
    let snippet = line.and_then(|location| {
        let index = usize::try_from(location.line).ok()?.checked_sub(1)?;
        member.source.text.lines().nth(index).map(one_line)
    });
    SetDiagnostic {
        kind: SetDiagnosticKind::Check(d.kind),
        severity: d.severity,
        module: Some(member.id().to_owned()),
        subject: member.subject(),
        rule: d.rule.clone(),
        location: d.location,
        statement: snippet,
        message: d.message.clone(),
    }
}

/// `text` on one line, at most 200 characters.
fn one_line(text: &str) -> String {
    let out = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if out.chars().count() > 200 {
        out.chars().take(197).collect::<String>() + "..."
    } else {
        out
    }
}

/// Configuration facts must be over a parameter of some module or pack.
fn check_config(config: &[Fact], parameters: &BTreeSet<Pred>) -> Vec<SetDiagnostic> {
    let known: Vec<String> = parameters.iter().map(ToString::to_string).collect();
    config
        .iter()
        .filter_map(|fact| {
            let (name, arity) = fact.signature();
            let predicate = Pred::new(name, u32::try_from(arity).unwrap_or(u32::MAX));
            if parameters.contains(&predicate) {
                return None;
            }
            let uncertain = matches!(name, MAYBE | MAYBE_ONE | MAYBE_GROUP);
            let why = if uncertain {
                "configuration is certain, never uncertain".to_owned()
            } else {
                format!(
                    "`{name}/{arity}` is not a parameter of any module or pack in the set (a \
                     parameter is a predicate a module declares with `#defined` and never \
                     derives); the parameters are: {}",
                    if known.is_empty() {
                        "none".to_owned()
                    } else {
                        known.join(", ")
                    }
                )
            };
            let problem = if uncertain {
                ConfigProblem::Uncertain
            } else {
                ConfigProblem::NotParameter
            };
            Some(SetDiagnostic::error(
                SetDiagnosticKind::Config(problem),
                None,
                "configuration".to_owned(),
                None,
                format!("configuration: the fact `{fact}`: {why}"),
            ))
        })
        .collect()
}

/// Why an oracle fact is not allowed, if it is not.
fn oracle_fact_problem(
    fact: &Fact,
    vocabulary: &CheckVocabulary,
    in_scope: &BTreeSet<Pred>,
) -> Option<String> {
    let (name, arity) = fact.signature();
    let predicate = Pred::new(name, u32::try_from(arity).unwrap_or(u32::MAX));
    if matches!(name, MAYBE | MAYBE_ONE | MAYBE_GROUP) {
        return Some(format!(
            "`{fact}` is uncertain; an oracle holds certain facts only"
        ));
    }
    if vocabulary.record.contains(&predicate) || in_scope.contains(&predicate) {
        return None;
    }
    let near: Vec<String> = vocabulary
        .record
        .iter()
        .chain(in_scope)
        .filter(|p| p.name() == name)
        .map(ToString::to_string)
        .collect();
    Some(if near.is_empty() {
        format!(
            "`{fact}` is over `{name}/{arity}`, which is neither a record predicate nor a \
             parameter of this module or a pack it uses"
        )
    } else {
        format!(
            "`{fact}` has the wrong arity; did you mean {}?",
            near.join(" or ")
        )
    })
}

/// The `(rule, atom)` pairs of `allow/3`, `deny/3` and `defer/3` atoms
/// naming one of `rules` that are not lifted by a `lift/3` atom for the same
/// `(event, rule)`.
fn fired_rules(atoms: &BTreeSet<String>, rules: &[String]) -> BTreeSet<(String, String)> {
    let lifted: BTreeSet<(&str, String)> = atoms
        .iter()
        .filter_map(|atom| {
            let (name, args) = crate::fact::split_atom_args(atom)?;
            if VerdictHead::of(name) != Some(VerdictHead::Lift) {
                return None;
            }
            let event = *args.first()?;
            let rule = crate::fact::unquote(args.get(1)?)?;
            Some((event, rule))
        })
        .collect();
    atoms
        .iter()
        .filter_map(|atom| {
            let (name, args) = crate::fact::split_atom_args(atom)?;
            if VerdictHead::of(name).is_none_or(|head| head == VerdictHead::Lift) {
                return None;
            }
            let event = *args.first()?;
            let rule = crate::fact::unquote(args.get(1)?)?;
            (rules.contains(&rule) && !lifted.contains(&(event, rule.clone())))
                .then(|| (rule, atom.clone()))
        })
        .collect()
}

/// The uncertain-capable record predicates reachable from a verdict head
/// along any edge.
fn reachable_uncertain(input: &CheckInput, vocabulary: &CheckVocabulary) -> BTreeSet<Pred> {
    let mut graph: BTreeMap<Pred, Vec<Pred>> = BTreeMap::new();
    for edge in &input.edges {
        graph
            .entry(edge.from.pred())
            .or_default()
            .push(edge.to.pred());
    }
    let mut stack: Vec<Pred> = VerdictHead::ALL
        .iter()
        .map(|head| Pred::new(head.name(), 3))
        .collect();
    let mut seen: BTreeSet<Pred> = stack.iter().cloned().collect();
    while let Some(node) = stack.pop() {
        for next in graph.get(&node).into_iter().flatten() {
            if seen.insert(next.clone()) {
                stack.push(next.clone());
            }
        }
    }
    seen.intersection(&vocabulary.uncertain).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fired_rules_reads_rule_ids_from_shown_atoms() {
        let atoms: BTreeSet<String> = [
            r#"deny(e1,"r",f("a,b",x))"#,
            r#"lift(e1,"r",g)"#,
            r#"deny(e2,"r",f("c,d",x))"#,
            r#"defer(e2,"other",x)"#,
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let fired = fired_rules(&atoms, &["r".to_owned()]);
        assert_eq!(fired.len(), 1);
        let (rule, atom) = fired.iter().next().unwrap();
        assert_eq!(rule, "r");
        assert_eq!(atom, r#"deny(e2,"r",f("c,d",x))"#);
    }

    #[test]
    fn the_builder_reports_every_unreadable_text() {
        let err = PolicySet::builder()
            .module("no header\n")
            .config_lp("p(X).")
            .patterns("pattern(Bad")
            .build()
            .unwrap_err();
        let kinds: Vec<&SetDiagnosticKind> = err.diagnostics.iter().map(|d| &d.kind).collect();
        assert_eq!(kinds.len(), 3, "{err}");
        assert!(matches!(kinds[0], SetDiagnosticKind::Header(_)), "{err}");
        assert_eq!(
            kinds[1],
            &SetDiagnosticKind::Config(ConfigProblem::Unreadable)
        );
        assert_eq!(kinds[2], &SetDiagnosticKind::Patterns);
        assert_eq!(err.errors().count(), 3);
        assert_eq!(
            err.diagnostics[1].location,
            Some(SourceLocation { line: 1, column: 3 })
        );
    }

    #[test]
    fn the_baseline_parses() {
        let set = PolicySet::builder().baseline().build().unwrap();
        let expected: Vec<String> = programs::baseline::ALL
            .iter()
            .map(|text| PolicyModule::parse(text).expect("baseline module").id)
            .collect();
        let ids: Vec<&str> = set.packs.iter().map(|p| p.module.id.as_str()).collect();
        assert_eq!(ids, expected);
        assert!(ids.iter().all(|id| id.starts_with("baseline_")));
    }

    #[test]
    fn configuration_must_name_parameters() {
        let parameters = BTreeSet::from([Pred::new("pack_flow_allow", 4)]);
        let facts: Vec<Fact> =
            ground::parse("pack_flow_allow(org, x, y, always). tag(e1, x). maybe(p).")
                .unwrap()
                .into_iter()
                .map(|f| f.fact)
                .collect();
        let found = check_config(&facts, &parameters);
        let kinds: Vec<&SetDiagnosticKind> = found.iter().map(|d| &d.kind).collect();
        assert_eq!(
            kinds,
            [
                &SetDiagnosticKind::Config(ConfigProblem::NotParameter),
                &SetDiagnosticKind::Config(ConfigProblem::Uncertain)
            ]
        );
    }
}
