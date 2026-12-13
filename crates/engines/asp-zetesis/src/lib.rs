//! The zetesis answer-set solver as a [`LogicBackend`], CPU only.
//!
//! Each call admits the program and facts afresh and builds its own session:
//! zetesis has no multi-shot solving, and a session is `Send` but not `Sync`.
//! Brave and cautious sets fold every answer set through zetesis's `brave` and
//! `cautious` and are rendered through `#show`. A deadline starts when the
//! call is made and is cooperative across grounding, solving, and answer
//! rendering; a call stopped by its deadline, memory limit, or external
//! cancellation returns [`Solved::Stopped`] with the corresponding [`Stop`].
//! Admission, expansion, formula, session, and output-rendering capacities are
//! derived from `zetesis_solve::Resources::new(budget.memory_bytes, workers)`.
//! Ordinary solves run through `zetesis_solve::prepare_formula_execution` with
//! `Grounder::Auto` (direct CPU source evaluation for normal programs
//! classified acyclic by themelios, otherwise eager base with deferred
//! terminal definitions).
//! Arithmetic is checked 32-bit, and `@` functions are refused at admission.
//!
//! [`LogicBackend::analyze`] reads the prepared formula's analysis
//! (`source_analysis`, `analysis_basis`) without grounding; see
//! [`ProgramAnalysis`] for what it does and does not establish.
//!
//! Answer sets come back with their shown atoms in canonical sorted order, so
//! a parallel search's enumeration order never reaches a caller.
//!
//! The routed queries name the route of each solve from its
//! `SemanticOutcome` receipts, as `zetesis solve --stats` does.

mod analysis;

use sondera_policy_logic::analysis::ProgramAnalysis;
use sondera_policy_logic::{
    AdmissionDiagnostic, AdmissionKind, AnswerSet, BackendId, CancelGuard, CancelToken,
    Consequences, FactSet, LogicBackend, LogicError, LogicProgram, Optimum, QueryRoute, Reasoning,
    ScoredModel, SolveBudget, SolveContext, SolveRoute, Solved, SourceLocation, Stop,
};
use std::cmp::Ordering;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};
use zetesis_algebra::Cancellation;
use zetesis_core::{Model, ModelError, ModelFailure};
use zetesis_solve::{
    AnswerSelection, Backend, Completion, PreparedExecution, ProjectionError, Resources,
    SemanticOutcome, Session, SessionBuilder, SolveConfig, SolveError, SolveFailure,
    WorldViewDecision, WorldViewDecisionError, WorldViewDecisionFailure, WorldViewVerdict,
    prepare_formula_execution,
};
use zetesis_stable::CertificatePlanStatistics;
use zetesis_themelios::base::diagnostic::Diagnostic;
use zetesis_themelios::base::span::Location;
use zetesis_themelios::{
    AdmissionFailure, ExpansionFailure, FormulaFailure, ParsedSource, ProgramFailureKind,
    ProgramSite, ReconstructionError, SourceMetadata, observation,
};

/// The zetesis commit this backend is built from.
pub const ZETESIS_COMMIT: &str = "50a32b6a98a4679fb799d4069438a6c01940820c";
pub const ZETESIS_VERSION: &str = "0.8.0";

#[derive(Debug, Default, Clone, Copy)]
pub struct Zetesis;

struct Prepared {
    execution: PreparedExecution,
    config: SolveConfig,
    observation_limits: observation::Limits,
    cancellation: Cancellation,
    _cancel_guard: CancelGuard,
}

impl Zetesis {
    fn prepare(
        program: &LogicProgram,
        extra: &str,
        facts: &FactSet,
        cx: &SolveContext,
    ) -> Result<Solved<Prepared>, LogicError> {
        if cx.cancel.is_cancelled() {
            return Ok(Solved::Stopped(Stop::Cancelled));
        }
        let text = if extra.is_empty() {
            format!("{}\n{}\n", program.source(), facts.render())
        } else {
            format!("{}\n{extra}\n{}\n", program.source(), facts.render())
        };
        let workers = NonZeroUsize::new(cx.budget.workers).unwrap_or(NonZeroUsize::MIN);
        let resources = Resources::new(cx.budget.memory_bytes, workers);
        let admission = resources.admission_options();
        let expansion = resources.expansion_limits();
        let formula = resources.formula_limits();
        let observation_limits = resources.observation_limits();
        let config = SolveConfig {
            backend: Backend::Cpu,
            models: 0,
            ..resources.solve_config()
        };
        // The deadline starts before admission, so parsing and grounding
        // spend from it and observe cancellation cooperatively.
        let cancellation = deadline(&cx.budget)?;
        let z_cancel = cancellation.clone();
        let cancel_guard = cx.cancel.register(move || z_cancel.cancel());
        if let Some(stop) = poll_stop(&cancellation, &cx.cancel) {
            return Ok(Solved::Stopped(stop));
        }
        let parsed = match ParsedSource::new(text.clone(), admission) {
            Ok(parsed) => parsed,
            Err(e) => return Ok(Solved::Refused(source_refusal(&e, &text))),
        };
        if let Some(stop) = poll_stop(&cancellation, &cx.cancel) {
            return Ok(Solved::Stopped(stop));
        }
        let prepared =
            match parsed.prepare_formula_with_cancellation(expansion, formula, &cancellation) {
                Ok(prepared) => prepared,
                Err(err) => {
                    if let Some(stop) = formula_stop(err.error(), &cancellation, &cx.cancel) {
                        return Ok(Solved::Stopped(stop));
                    }
                    return Ok(Solved::Refused(formula_refusal(err.error(), &text)));
                }
            };
        let execution = match prepare_formula_execution(prepared, &config, None) {
            Ok(execution) => execution,
            Err(err) => {
                if let Some(stop) = formula_stop(&err, &cancellation, &cx.cancel) {
                    return Ok(Solved::Stopped(stop));
                }
                return Ok(Solved::Refused(formula_refusal(&err, &text)));
            }
        };
        if let Some(stop) = poll_stop(&cancellation, &cx.cancel) {
            return Ok(Solved::Stopped(stop));
        }
        Ok(Solved::Found(Prepared {
            execution,
            config,
            observation_limits,
            cancellation,
            _cancel_guard: cancel_guard,
        }))
    }
}

impl LogicBackend for Zetesis {
    fn id(&self) -> BackendId {
        BackendId {
            name: "zetesis".to_owned(),
            version: ZETESIS_VERSION.to_owned(),
            commit: ZETESIS_COMMIT.to_owned(),
        }
    }

    fn models(
        &self,
        program: &LogicProgram,
        facts: &FactSet,
        limit: Option<NonZeroUsize>,
        cx: &SolveContext,
    ) -> Result<Solved<Vec<AnswerSet>>, LogicError> {
        self.models_extended(program, "", facts, limit, cx)
    }

    fn models_extended(
        &self,
        program: &LogicProgram,
        extra: &str,
        facts: &FactSet,
        limit: Option<NonZeroUsize>,
        cx: &SolveContext,
    ) -> Result<Solved<Vec<AnswerSet>>, LogicError> {
        Ok(self.models_routed(program, extra, facts, limit, cx)?.0)
    }

    fn models_routed(
        &self,
        program: &LogicProgram,
        extra: &str,
        facts: &FactSet,
        limit: Option<NonZeroUsize>,
        cx: &SolveContext,
    ) -> Result<(Solved<Vec<AnswerSet>>, Option<QueryRoute>), LogicError> {
        let prepared = match Self::prepare(program, extra, facts, cx)? {
            Solved::Found(prepared) => prepared,
            Solved::Inconsistent => return Ok((Solved::Inconsistent, None)),
            Solved::Stopped(stop) => return Ok((Solved::Stopped(stop), None)),
            Solved::Refused(diag) => return Ok((Solved::Refused(diag), None)),
            _ => return Err(LogicError::solve("unexpected preparation outcome")),
        };
        let request = Session::builder(
            prepared.execution.input(),
            prepared.config,
            prepared.cancellation.clone(),
        )
        .selection(AnswerSelection::All);
        enumerate_models(
            &prepared.execution,
            request,
            limit.map_or(0, NonZeroUsize::get),
            prepared.observation_limits,
            &prepared.cancellation,
            &cx.cancel,
        )
    }

    fn consequences(
        &self,
        program: &LogicProgram,
        facts: &FactSet,
        reasoning: Reasoning,
        cx: &SolveContext,
    ) -> Result<Solved<Consequences>, LogicError> {
        Ok(self.consequences_routed(program, facts, reasoning, cx)?.0)
    }

    fn consequences_routed(
        &self,
        program: &LogicProgram,
        facts: &FactSet,
        reasoning: Reasoning,
        cx: &SolveContext,
    ) -> Result<(Solved<Consequences>, Option<QueryRoute>), LogicError> {
        let prepared = match Self::prepare(program, "", facts, cx)? {
            Solved::Found(prepared) => prepared,
            Solved::Inconsistent => return Ok((Solved::Inconsistent, None)),
            Solved::Stopped(stop) => return Ok((Solved::Stopped(stop), None)),
            Solved::Refused(diag) => return Ok((Solved::Refused(diag), None)),
            _ => return Err(LogicError::solve("unexpected preparation outcome")),
        };
        let builder = Session::builder(
            prepared.execution.input(),
            prepared.config,
            prepared.cancellation.clone(),
        );
        let decision = match reasoning {
            Reasoning::Brave => builder.brave(),
            Reasoning::Cautious => builder.cautious(),
        };
        fold_consequences(
            &prepared.execution,
            decision,
            prepared.observation_limits,
            &prepared.cancellation,
            &cx.cancel,
        )
    }

    fn optimize(
        &self,
        program: &LogicProgram,
        facts: &FactSet,
        cx: &SolveContext,
    ) -> Result<Solved<Optimum>, LogicError> {
        let prepared = match Self::prepare(program, "", facts, cx)? {
            Solved::Found(prepared) => prepared,
            Solved::Inconsistent => return Ok(Solved::Inconsistent),
            Solved::Stopped(stop) => return Ok(Solved::Stopped(stop)),
            Solved::Refused(diag) => return Ok(Solved::Refused(diag)),
            _ => return Err(LogicError::solve("unexpected preparation outcome")),
        };
        let request = Session::builder(
            prepared.execution.input(),
            prepared.config,
            prepared.cancellation.clone(),
        )
        .selection(AnswerSelection::Optimal);
        enumerate_optimal(
            &prepared.execution,
            request,
            prepared.observation_limits,
            &prepared.cancellation,
            &cx.cancel,
        )
    }

    /// Prepares the program as a query would, without grounding, and reads
    /// the prepared formula's analysis. The deadline covers parsing and
    /// preparation. A refused program is analyzed from its parse instead.
    fn analyze(
        &self,
        program: &LogicProgram,
        cx: &SolveContext,
    ) -> Result<Solved<ProgramAnalysis>, LogicError> {
        if cx.cancel.is_cancelled() {
            return Ok(Solved::Stopped(Stop::Cancelled));
        }
        let text = program.source().to_owned();
        let workers = NonZeroUsize::new(cx.budget.workers).unwrap_or(NonZeroUsize::MIN);
        let resources = Resources::new(cx.budget.memory_bytes, workers);
        let cancellation = deadline(&cx.budget)?;
        let z_cancel = cancellation.clone();
        let _cancel_guard = cx.cancel.register(move || z_cancel.cancel());
        let parsed = match ParsedSource::new(text.clone(), resources.admission_options()) {
            Ok(parsed) => parsed,
            Err(e) => return Ok(Solved::Refused(source_refusal(&e, &text))),
        };
        if let Some(stop) = poll_stop(&cancellation, &cx.cancel) {
            return Ok(Solved::Stopped(stop));
        }
        let written = zetesis_themelios::logical::raise::raise(parsed.parsed()).into_program();
        match parsed.prepare_formula_with_cancellation(
            resources.expansion_limits(),
            resources.formula_limits(),
            &cancellation,
        ) {
            Ok(prepared) => Ok(Solved::Found(analysis::admitted(
                &prepared, &written, &text,
            ))),
            Err(err) => {
                if let Some(stop) = formula_stop(err.error(), &cancellation, &cx.cancel) {
                    return Ok(Solved::Stopped(stop));
                }
                Ok(Solved::Found(analysis::refused(
                    err.error(),
                    &written,
                    &text,
                )))
            }
        }
    }
}

/// A cancellation that fires when the budget's deadline, counted from now,
/// passes.
fn deadline(budget: &SolveBudget) -> Result<Cancellation, LogicError> {
    let now = Instant::now();
    Cancellation::with_deadline(
        now.checked_add(budget.deadline)
            .unwrap_or_else(|| now + FARTHEST_DEADLINE),
    )
    .map_err(|e| LogicError::with_source("deadline timer", e))
}

/// A refusal from parsing, typed and located in `text`.
fn source_refusal(failure: &AdmissionFailure, text: &str) -> AdmissionDiagnostic {
    AdmissionDiagnostic::new(source_kind(failure), failure.to_string()).at(locate(
        &failure.diagnostics(),
        failure.site(),
        text,
    ))
}

/// A refusal from formula preparation, typed and located in `text`.
pub(crate) fn formula_refusal(failure: &FormulaFailure, text: &str) -> AdmissionDiagnostic {
    let kind = match failure.cause() {
        FormulaFailure::Expansion(ExpansionFailure::Admission(inner)) => source_kind(inner),
        FormulaFailure::Expansion(
            ExpansionFailure::Limit { .. } | ExpansionFailure::Allocation { .. },
        )
        | FormulaFailure::Limit { .. }
        | FormulaFailure::MetadataAllocation { .. }
        | FormulaFailure::AtomAllocation { .. }
        | FormulaFailure::Logical {
            error: ProgramFailureKind::Limit(_),
            ..
        } => AdmissionKind::Limit,
        FormulaFailure::UnsafeVariable { .. }
        | FormulaFailure::UnboundArgumentInput { .. }
        | FormulaFailure::UnboundValueInput { .. } => AdmissionKind::Unsafe,
        FormulaFailure::Include(_)
        | FormulaFailure::HybridUnsupported { .. }
        | FormulaFailure::CyclicValueInput { .. }
        | FormulaFailure::Aggregate { .. }
        | FormulaFailure::Objective { .. }
        | FormulaFailure::Theory { .. }
        | FormulaFailure::Logical { .. } => AdmissionKind::Unsupported,
        _ => AdmissionKind::Other,
    };
    AdmissionDiagnostic::new(kind, failure.to_string()).at(locate(
        &failure.diagnostics(),
        failure.site(),
        text,
    ))
}

fn source_kind(failure: &AdmissionFailure) -> AdmissionKind {
    match failure {
        AdmissionFailure::Syntax(_) => AdmissionKind::Syntax,
        AdmissionFailure::Limit { .. } | AdmissionFailure::Source { .. } => AdmissionKind::Limit,
        AdmissionFailure::Raise(_)
        | AdmissionFailure::Profile { .. }
        | AdmissionFailure::ExtremumEndpoint { .. } => AdmissionKind::Unsupported,
        _ => AdmissionKind::Other,
    }
}

/// The first located diagnostic, else the site's own coordinate.
fn locate(
    diagnostics: &[Diagnostic],
    site: Option<ProgramSite>,
    text: &str,
) -> Option<SourceLocation> {
    diagnostics
        .first()
        .map(|d| d.primary().location)
        .or_else(|| site.and_then(ProgramSite::location))
        .map(|location| source_location(location, text))
}

pub(crate) fn source_location(location: Location, text: &str) -> SourceLocation {
    SourceLocation::of_range(text, location.span.start().get(), location.span.end().get())
}

/// What a deadline too far off to represent is taken as.
const FARTHEST_DEADLINE: Duration = Duration::from_secs(60 * 60 * 24 * 365);

fn map_algebra_stop(stop: zetesis_algebra::Stop, cancel: &CancelToken) -> Stop {
    if cancel.is_cancelled() {
        return Stop::Cancelled;
    }
    match stop {
        zetesis_algebra::Stop::Cancelled => Stop::Cancelled,
        zetesis_algebra::Stop::StorageLimit
        | zetesis_algebra::Stop::Allocation
        | zetesis_algebra::Stop::DerivedAtomLimit
        | zetesis_algebra::Stop::CandidateLimit
        | zetesis_algebra::Stop::CarrierLimit => Stop::Memory,
        _ => Stop::Deadline,
    }
}

fn poll_stop(cancellation: &Cancellation, cancel: &CancelToken) -> Option<Stop> {
    if cancel.is_cancelled() {
        return Some(Stop::Cancelled);
    }
    cancellation
        .poll()
        .err()
        .map(|stop| map_algebra_stop(stop, cancel))
}

fn formula_stop(
    failure: &FormulaFailure,
    cancellation: &Cancellation,
    cancel: &CancelToken,
) -> Option<Stop> {
    if let Some(stop) = failure.interruption() {
        return Some(map_algebra_stop(stop, cancel));
    }
    if let Some(stop) = poll_stop(cancellation, cancel) {
        return Some(stop);
    }
    None
}

fn is_memory_formula_failure(failure: &FormulaFailure) -> bool {
    matches!(
        failure.cause(),
        FormulaFailure::Expansion(
            ExpansionFailure::Limit { .. } | ExpansionFailure::Allocation { .. },
        ) | FormulaFailure::Limit { .. }
            | FormulaFailure::MetadataAllocation { .. }
            | FormulaFailure::AtomAllocation { .. }
            | FormulaFailure::Logical {
                error: ProgramFailureKind::Limit(_),
                ..
            }
    )
}

fn solve_failure_stop(
    failure: &SolveFailure,
    cancellation: &Cancellation,
    cancel: &CancelToken,
) -> Option<Stop> {
    if let Some(stop) = poll_stop(cancellation, cancel) {
        return Some(stop);
    }
    if failure
        .semantic()
        .and_then(SemanticOutcome::interruption)
        .is_some()
    {
        return Some(Stop::Deadline);
    }
    match failure.cause.as_ref() {
        SolveError::Model(ModelError::Bytes { .. })
        | SolveError::Projection(
            ProjectionError::Limit { .. } | ProjectionError::Allocation | ProjectionError::Overflow,
        )
        | SolveError::Reconstruction(ReconstructionError::Model(ModelFailure::Model(
            ModelError::Bytes { .. },
        ))) => Some(Stop::Memory),
        SolveError::CandidateStreamNotExhausted
        | SolveError::TerminalStatisticsOverflow
        | SolveError::HybridStatisticsOverflow
        | SolveError::ModelStatisticsOverflow
        | SolveError::Projection(ProjectionError::Control(_)) => Some(Stop::Deadline),
        SolveError::Constraint(err) => err.stop().map(|stop| map_algebra_stop(stop, cancel)),
        SolveError::Reconstruction(
            ReconstructionError::Source(err)
            | ReconstructionError::Model(ModelFailure::Stopped(err)),
        ) => {
            if let Some(stop) = err.interruption() {
                Some(map_algebra_stop(stop, cancel))
            } else if is_memory_formula_failure(err) {
                Some(Stop::Memory)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn world_view_stop(
    failure: &WorldViewDecisionFailure,
    cancellation: &Cancellation,
    cancel: &CancelToken,
) -> Option<Stop> {
    if let Some(stop) = poll_stop(cancellation, cancel) {
        return Some(stop);
    }
    if failure
        .outcome()
        .and_then(SemanticOutcome::interruption)
        .is_some()
    {
        return Some(Stop::Deadline);
    }
    match failure.cause() {
        WorldViewDecisionError::Allocation
        | WorldViewDecisionError::Consequences(ModelError::Bytes { .. }) => Some(Stop::Memory),
        WorldViewDecisionError::NotExhausted => Some(Stop::Deadline),
        WorldViewDecisionError::Solve(solve) => solve_failure_stop(solve, cancellation, cancel),
        WorldViewDecisionError::Consequences(_) => None,
    }
}

fn default_stop(cancellation: &Cancellation, cancel: &CancelToken) -> Stop {
    poll_stop(cancellation, cancel).unwrap_or(Stop::Deadline)
}

/// A brave or cautious set, rendered through the program's `#show`, and
/// the route of its solve.
fn fold_consequences(
    execution: &PreparedExecution,
    decision: Result<WorldViewDecision<Model>, WorldViewDecisionFailure>,
    observation_limits: observation::Limits,
    cancellation: &Cancellation,
    cancel: &CancelToken,
) -> Result<(Solved<Consequences>, Option<QueryRoute>), LogicError> {
    let decision = match decision {
        Ok(decision) => decision,
        Err(failure) => {
            if let Some(stop) = world_view_stop(&failure, cancellation, cancel) {
                return Ok((Solved::Stopped(stop), failure.outcome().and_then(route_of)));
            }
            return Err(LogicError::with_source("world view decision", failure));
        }
    };
    let route = route_of(decision.outcome());
    let (model, exhausted) = match decision.verdict() {
        WorldViewVerdict::Decided { value, .. } => (value, false),
        WorldViewVerdict::Complete(value) => (value, true),
        WorldViewVerdict::Inconsistent => return Ok((Solved::Inconsistent, route)),
    };
    let solved = match render(
        execution.metadata(),
        model,
        observation_limits,
        cancellation,
        cancel,
    )? {
        RenderOutcome::Atoms(atoms) => Solved::Found(Consequences { atoms, exhausted }),
        RenderOutcome::Stopped(stop) => Solved::Stopped(stop),
    };
    Ok((solved, route))
}

/// The route `outcome` records, read from the receipts `zetesis solve
/// --stats` reads it from (`zetesis-cli` `statistics_view::work`).
#[must_use]
pub fn route_of(outcome: &SemanticOutcome) -> Option<QueryRoute> {
    let route = if outcome.source_evaluation().is_some() {
        SolveRoute::SourceEvaluation
    } else if outcome.hybrid_execution().is_some() {
        SolveRoute::Hybrid
    } else if outcome.formula_execution().is_some() {
        SolveRoute::FormulaBatch
    } else {
        let statistics = outcome.countermodel_statistics()?;
        match statistics.certified.and_then(|receipt| receipt.plan) {
            Some(CertificatePlanStatistics::Tight(_)) => SolveRoute::TightSupport,
            Some(CertificatePlanStatistics::Positive(_)) => SolveRoute::PositiveConsequences,
            Some(CertificatePlanStatistics::Stratified(_)) => SolveRoute::StratifiedConsequences,
            None => SolveRoute::GeneralReduct,
        }
    };
    Some(QueryRoute {
        route,
        reconstructed: outcome.terminal_execution().is_some(),
    })
}

/// Up to `limit` answer sets (every one at zero), and the route of the
/// session that found them.
fn enumerate_models(
    execution: &PreparedExecution,
    request: SessionBuilder<'_>,
    limit: usize,
    observation_limits: observation::Limits,
    cancellation: &Cancellation,
    cancel: &CancelToken,
) -> Result<(Solved<Vec<AnswerSet>>, Option<QueryRoute>), LogicError> {
    let mut session = match request.start() {
        Ok(session) => session,
        Err(failure) => {
            if let Some(stop) = solve_failure_stop(&failure, cancellation, cancel) {
                return Ok((Solved::Stopped(stop), failure.semantic().and_then(route_of)));
            }
            return Err(LogicError::with_source("solver session start", failure));
        }
    };
    let mut found: Vec<AnswerSet> = Vec::new();
    let mut stopped = None;
    for answer in session.by_ref() {
        let answer = match answer {
            Ok(answer) => answer,
            Err(failure) => {
                if let Some(stop) = solve_failure_stop(&failure, cancellation, cancel) {
                    return Ok((Solved::Stopped(stop), failure.semantic().and_then(route_of)));
                }
                return Err(LogicError::with_source("solver session step", failure));
            }
        };
        let atoms = match render(
            execution.metadata(),
            answer.interpretation(),
            observation_limits,
            cancellation,
            cancel,
        )? {
            RenderOutcome::Atoms(atoms) => atoms,
            RenderOutcome::Stopped(stop) => {
                stopped = Some(stop);
                break;
            }
        };
        found.push(atoms);
        if limit > 0 && found.len() >= limit {
            break;
        }
    }
    if let Some(stop) = stopped {
        return Ok((Solved::Stopped(stop), route_of(&session.progress())));
    }
    let outcome = session.outcome();
    let route = outcome
        .as_ref()
        .map_or_else(|| route_of(&session.progress()), route_of);
    let exhausted = outcome
        .as_ref()
        .is_some_and(|o| o.completion() == Some(Completion::Exhausted));
    if outcome.as_ref().is_some_and(|o| o.unsatisfiable()) {
        return Ok((Solved::Inconsistent, route));
    }
    if !exhausted && (limit == 0 || found.len() < limit) {
        return Ok((Solved::Stopped(default_stop(cancellation, cancel)), route));
    }
    if found.is_empty() {
        return Ok((Solved::Inconsistent, route));
    }
    found.sort();
    Ok((Solved::Found(found), route))
}

fn enumerate_optimal(
    execution: &PreparedExecution,
    request: SessionBuilder<'_>,
    observation_limits: observation::Limits,
    cancellation: &Cancellation,
    cancel: &CancelToken,
) -> Result<Solved<Optimum>, LogicError> {
    let mut session = match request.start() {
        Ok(session) => session,
        Err(failure) => {
            if let Some(stop) = solve_failure_stop(&failure, cancellation, cancel) {
                return Ok(Solved::Stopped(stop));
            }
            return Err(LogicError::with_source("optimizer session start", failure));
        }
    };
    let mut found: Vec<ScoredModel> = Vec::new();
    for answer in session.by_ref() {
        let answer = match answer {
            Ok(answer) => answer,
            Err(failure) => {
                if let Some(stop) = solve_failure_stop(&failure, cancellation, cancel) {
                    return Ok(stopped_optimum(stop, found));
                }
                return Err(LogicError::with_source("optimizer session step", failure));
            }
        };
        let mut costs: Vec<(i64, i64)> = answer
            .score()
            .map(|s| s.costs().iter().map(|&(p, c)| (i64::from(p), c)).collect())
            .unwrap_or_default();
        costs.sort_by_key(|a| std::cmp::Reverse(a.0));
        let atoms = match render(
            execution.metadata(),
            answer.interpretation(),
            observation_limits,
            cancellation,
            cancel,
        )? {
            RenderOutcome::Atoms(atoms) => atoms,
            RenderOutcome::Stopped(stop) => return Ok(stopped_optimum(stop, found)),
        };
        found.push(ScoredModel { atoms, costs });
    }
    let outcome = session.outcome();
    let exhausted = outcome
        .as_ref()
        .is_some_and(|o| o.completion() == Some(Completion::Exhausted));
    let optimum_proved = outcome.as_ref().is_some_and(|o| o.optimum_proved());
    if outcome.as_ref().is_some_and(|o| o.unsatisfiable()) {
        return Ok(Solved::Inconsistent);
    }
    // Under StrictWithTiePass, an exhausted strict pass proves the optimum
    // (`optimum_proved() == true`) even if the subsequent tie pass stopped;
    // `complete_answer_count()` stays `None` in that case. An objective-free
    // program has no incumbent and still requires full exhaustion.
    let has_objective = outcome.as_ref().is_some_and(|o| o.incumbent().is_some());
    if has_objective {
        if !optimum_proved || found.is_empty() {
            return Ok(stopped_optimum(default_stop(cancellation, cancel), found));
        }
    } else if !exhausted {
        return Ok(Solved::Stopped(default_stop(cancellation, cancel)));
    }
    if found.is_empty() {
        return Ok(Solved::Inconsistent);
    }
    let models = cheapest(found);
    let total_ties = outcome.as_ref().and_then(|o| o.complete_answer_count());
    Ok(Solved::Found(Optimum::Proved { models, total_ties }))
}

fn stopped_optimum(stop: Stop, found: Vec<ScoredModel>) -> Solved<Optimum> {
    if found.is_empty() {
        Solved::Stopped(stop)
    } else {
        Solved::Found(Optimum::Incumbent {
            stop,
            models: cheapest(found),
        })
    }
}

/// The answer sets of `found` with the least cost, sorted deterministically.
fn cheapest(mut found: Vec<ScoredModel>) -> Vec<ScoredModel> {
    found.sort_by(|a, b| a.atoms.cmp(&b.atoms).then_with(|| a.costs.cmp(&b.costs)));
    let mut best: Option<Vec<(i64, i64)>> = None;
    for model in &found {
        if best
            .as_ref()
            .is_none_or(|b| compare_costs(&model.costs, b).is_lt())
        {
            best = Some(model.costs.clone());
        }
    }
    let best = best.unwrap_or_default();
    found
        .into_iter()
        .filter(|m| compare_costs(&m.costs, &best).is_eq())
        .collect()
}

/// Lexicographic cost comparison at strictly descending priorities, treating
/// any missing priority as 0. `Ordering::Less` is better for minimization.
fn compare_costs(left: &[(i64, i64)], right: &[(i64, i64)]) -> Ordering {
    let (mut l, mut r) = (0, 0);
    while l < left.len() || r < right.len() {
        let (a, b) = match (left.get(l), right.get(r)) {
            (Some(&(pa, a)), Some(&(pb, b))) if pa == pb => {
                l += 1;
                r += 1;
                (a, b)
            }
            (Some(&(pa, a)), Some(&(pb, _))) if pa > pb => {
                l += 1;
                (a, 0)
            }
            (_, Some(&(_, b))) => {
                r += 1;
                (0, b)
            }
            (Some(&(_, a)), None) => {
                l += 1;
                (a, 0)
            }
            (None, None) => break,
        };
        let ord = a.cmp(&b);
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

enum RenderOutcome {
    Atoms(AnswerSet),
    Stopped(Stop),
}

/// An answer set's shown atoms, sorted.
fn render(
    metadata: &SourceMetadata,
    model: &Model,
    observation_limits: observation::Limits,
    cancellation: &Cancellation,
    cancel: &CancelToken,
) -> Result<RenderOutcome, LogicError> {
    let rendered = match metadata.observations().render(
        model,
        metadata.output(),
        observation_limits,
        cancellation,
    ) {
        Ok(rendered) => rendered,
        Err(err) => {
            if let Some(stop) = poll_stop(cancellation, cancel) {
                return Ok(RenderOutcome::Stopped(stop));
            }
            match err.kind() {
                observation::ErrorKind::Stopped(stop) => {
                    return Ok(RenderOutcome::Stopped(map_algebra_stop(*stop, cancel)));
                }
                observation::ErrorKind::Limit { .. } | observation::ErrorKind::Allocation => {
                    return Ok(RenderOutcome::Stopped(Stop::Memory));
                }
                _ => return Err(LogicError::with_source("answer rendering", err)),
            }
        }
    };
    Ok(RenderOutcome::Atoms(
        split_atoms(rendered.text()).into_iter().collect(),
    ))
}

/// Split a rendered answer line on whitespace outside quotes and parentheses.
fn split_atoms(line: &str) -> Vec<String> {
    let mut atoms = Vec::new();
    let mut current = String::new();
    let (mut depth, mut quoted, mut escaped) = (0usize, false, false);
    for c in line.chars() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => depth = depth.saturating_sub(1),
            c if c.is_ascii_whitespace() && !quoted && depth == 0 => {
                if !current.is_empty() {
                    atoms.push(std::mem::take(&mut current));
                }
                continue;
            }
            _ => {}
        }
        current.push(c);
    }
    if !current.is_empty() {
        atoms.push(current);
    }
    atoms
}

#[cfg(test)]
mod tests {
    use super::{Zetesis, compare_costs, split_atoms};
    use sondera_policy_logic::{
        CancelToken, FactSet, LogicBackend, LogicProgram, SolveBudget, SolveContext, Solved, Stop,
    };
    use std::cmp::Ordering;
    use std::num::NonZeroUsize;

    #[test]
    fn rendered_lines_split_on_top_level_spaces() {
        assert_eq!(
            split_atoms("a deny(e1,\"rule one\")\ts(\"x)y\")"),
            ["a", r#"deny(e1,"rule one")"#, r#"s("x)y")"#]
        );
        assert_eq!(split_atoms("a\nb\r\nc"), ["a", "b", "c"]);
    }

    #[test]
    fn cost_comparison_orders_descending_priorities_with_zero_default() {
        // Priority 2 dominates priority 1, even when priority 1 is huge.
        assert_eq!(
            compare_costs(&[(2, 0), (1, 99)], &[(2, 1), (1, 0)]),
            Ordering::Less
        );
        // Missing priority 2 defaults to 0, beating cost 1 at priority 2.
        assert_eq!(compare_costs(&[(1, 50)], &[(2, 1)]), Ordering::Less);
        // Missing priority 2 defaults to 0, losing to negative cost -1 at priority 2.
        assert_eq!(compare_costs(&[(2, -1)], &[(1, 0)]), Ordering::Less);
        // Explicitly zero priority equals omitted priority.
        assert_eq!(compare_costs(&[(2, 0), (1, 3)], &[(1, 3)]), Ordering::Equal);
    }

    #[test]
    fn pre_cancelled_token_returns_stopped_cancelled_without_solving() {
        let token = CancelToken::new();
        token.cancel();
        let cx = SolveContext::with_cancel(SolveBudget::default(), token);
        let answer = Zetesis
            .models(
                &LogicProgram::new("p", "a."),
                &FactSet::default(),
                NonZeroUsize::new(1),
                &cx,
            )
            .unwrap();
        assert_eq!(answer, Solved::Stopped(Stop::Cancelled));
    }
}
