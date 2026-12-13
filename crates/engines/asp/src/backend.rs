use crate::analysis::ProgramAnalysis;
use crate::fact::Fact;
use serde::{Deserialize, Serialize};
use sondera_trajectory_transcript::Digest;
use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Which solver answered: recorded with every logic verdict.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct BackendId {
    pub name: String,
    pub version: String,
    /// The source revision the backend was built from.
    pub commit: String,
}

/// A program in the backend's admitted language, with its identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicProgram {
    id: String,
    source: String,
    digest: String,
}

impl LogicProgram {
    #[must_use]
    pub fn new(id: impl Into<String>, source: impl Into<String>) -> Self {
        let source = source.into();
        let digest = Digest::sha256(source.as_bytes()).to_hex();
        Self {
            id: id.into(),
            source,
            digest,
        }
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// SHA-256 of the source, lowercase hex: the program revision a verdict
    /// names.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// Typed ground [`Fact`]s, rendered once inside the backend.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FactSet {
    facts: Vec<Fact>,
}

impl FactSet {
    #[must_use]
    pub fn new(facts: Vec<Fact>) -> Self {
        Self { facts }
    }

    /// Append one typed ground fact.
    pub fn push(&mut self, fact: Fact) {
        self.facts.push(fact);
    }

    #[must_use]
    pub fn facts(&self) -> &[Fact] {
        &self.facts
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.facts.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.facts.len()
    }

    /// Render the facts as ASP program text, one fact per line.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        for (i, fact) in self.facts.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            let _ = write!(out, "{fact}");
        }
        out
    }
}

impl From<Vec<Fact>> for FactSet {
    fn from(facts: Vec<Fact>) -> Self {
        Self { facts }
    }
}

impl FromIterator<Fact> for FactSet {
    fn from_iter<I: IntoIterator<Item = Fact>>(iter: I) -> Self {
        Self {
            facts: iter.into_iter().collect(),
        }
    }
}

/// One answer set, as its shown atoms in canonical sorted order.
pub type AnswerSet = BTreeSet<String>;

/// Whether consequences are brave (union of answer sets) or cautious
/// (intersection of answer sets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reasoning {
    /// Every shown atom that holds in some answer set.
    Brave,
    /// Every shown atom that holds in every answer set.
    Cautious,
}

/// How the solver decided one query, as zetesis's statistics name the
/// route. Another backend reports none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SolveRoute {
    /// Answers evaluated directly from the source during admission.
    SourceEvaluation,
    /// An eager core with source constraints checked against it.
    Hybrid,
    /// Batched formula completion.
    FormulaBatch,
    /// Native formula search, members certified by ranked (tight) support.
    TightSupport,
    /// Native formula search, members certified as the least consequence
    /// of a positive program.
    PositiveConsequences,
    /// Native formula search, members certified by stratified evaluation.
    StratifiedConsequences,
    /// Native formula search with no complete certificate: each member
    /// checked by reduct queries.
    GeneralReduct,
}

/// The route of one query, and whether its answers were rebuilt from an
/// eager base with deferred terminal definitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QueryRoute {
    pub route: SolveRoute,
    pub reconstructed: bool,
}

/// Answer to [`LogicBackend::consequences`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consequences {
    pub atoms: AnswerSet,
    /// False only when a cautious set emptied early without enumerating every
    /// answer set.
    pub exhausted: bool,
}

/// One answer set with its optimization costs as `(priority, cost)` pairs,
/// ordered by descending priority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScoredModel {
    pub atoms: AnswerSet,
    pub costs: Vec<(i64, i64)>,
}

/// Answer to [`LogicBackend::optimize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Optimum {
    /// Optimal answer sets proved by the solver.
    Proved {
        models: Vec<ScoredModel>,
        /// Solver-reported exact count of all optimal ties, or `None` when tie
        /// enumeration stopped after proving the optimum.
        total_ties: Option<u64>,
    },
    /// Optimization stopped before proving an optimum, retaining the cheapest
    /// feasible answer sets seen so far.
    Incumbent {
        stop: Stop,
        models: Vec<ScoredModel>,
    },
}

/// Why a solve or analysis stopped before deciding.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stop {
    /// The wall-clock deadline expired.
    Deadline,
    /// A memory, expansion, or storage ceiling stopped the solver.
    Memory,
    /// An external [`CancelToken`] cancelled the call before completion.
    Cancelled,
}

/// The typed outcome of any [`LogicBackend`] call.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Solved<T> {
    /// The backend produced its typed answer.
    Found(T),
    /// The program has no answer set.
    Inconsistent,
    /// The call stopped before deciding.
    Stopped(Stop),
    /// The backend refused the program or facts as outside its admitted language.
    Refused(AdmissionDiagnostic),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolveBudget {
    /// Wall-clock allowance for one query, counted from the moment the
    /// backend is asked and checked cooperatively across grounding, solving
    /// and answer rendering.
    pub deadline: Duration,
    /// Worker threads; one gives the most reproducible timing.
    pub workers: usize,
    /// Named memory allowance in bytes for admission, grounding, solving, and
    /// answer rendering capacities (not a hard RSS cap).
    pub memory_bytes: u64,
}

impl SolveBudget {
    /// Default per-query named memory allowance (512 MiB).
    pub const DEFAULT_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
}

impl Default for SolveBudget {
    fn default() -> Self {
        Self {
            deadline: Duration::from_secs(5),
            workers: 1,
            memory_bytes: Self::DEFAULT_MEMORY_BYTES,
        }
    }
}

/// Cooperative cancellation signal shared between an async caller and a
/// synchronous [`LogicBackend`] call.
///
/// Calling [`Self::cancel`] sets the atomic flag once and runs any registered
/// backend callbacks, so dropping an in-flight evaluation stops grounding,
/// solving and rendering cooperatively at their next poll boundary.
#[derive(Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
    callbacks: Arc<Mutex<CancelCallbacks>>,
}

#[derive(Default)]
struct CancelCallbacks {
    next_id: usize,
    entries: Vec<(usize, Box<dyn FnOnce() + Send>)>,
}

/// Unregisters a [`CancelToken`] callback when dropped so backend handles
/// (such as solver deadline timers) are never retained past the query.
pub struct CancelGuard {
    callbacks: Option<Arc<Mutex<CancelCallbacks>>>,
    id: usize,
}

impl fmt::Debug for CancelGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelGuard")
            .field("active", &self.callbacks.is_some())
            .field("id", &self.id)
            .finish()
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        if let Some(lock) = self.callbacks.take()
            && let Ok(mut state) = lock.lock()
        {
            state.entries.retain(|(id, _)| *id != self.id);
        }
    }
}

impl CancelToken {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Request cancellation and run any registered callbacks once.
    pub fn cancel(&self) {
        let pending = {
            let mut state = self
                .callbacks
                .lock()
                .expect("CancelToken callbacks lock is never poisoned");
            if self.cancelled.swap(true, Ordering::AcqRel) {
                return;
            }
            std::mem::take(&mut state.entries)
        };
        for (_, callback) in pending {
            callback();
        }
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Register `callback` to run once when [`Self::cancel`] is called, or
    /// immediately if already cancelled. Callbacks must be non-blocking and
    /// panic-free because dropping an async caller invokes them inline.
    /// Drop the returned guard when the call returns to release `callback`.
    #[must_use]
    pub fn register(&self, callback: impl FnOnce() + Send + 'static) -> CancelGuard {
        let mut state = self
            .callbacks
            .lock()
            .expect("CancelToken callbacks lock is never poisoned");
        if self.cancelled.load(Ordering::Acquire) {
            drop(state);
            callback();
            return CancelGuard {
                callbacks: None,
                id: 0,
            };
        }
        state.next_id = state.next_id.wrapping_add(1).max(1);
        let id = state.next_id;
        state.entries.push((id, Box::new(callback)));
        CancelGuard {
            callbacks: Some(Arc::clone(&self.callbacks)),
            id,
        }
    }
}

impl fmt::Debug for CancelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

/// Execution parameters shared by every [`LogicBackend`] call: resource budget
/// and cooperative cancellation token, and for an engine evaluation the sink
/// that receives each of its solves.
#[derive(Debug, Clone, Default)]
pub struct SolveContext {
    pub budget: SolveBudget,
    pub cancel: CancelToken,
    pub sink: Option<std::sync::Arc<dyn crate::engine::SolveSink>>,
}

impl SolveContext {
    #[must_use]
    pub fn new(budget: SolveBudget) -> Self {
        Self {
            budget,
            cancel: CancelToken::new(),
            sink: None,
        }
    }

    #[must_use]
    pub fn with_cancel(budget: SolveBudget, cancel: CancelToken) -> Self {
        Self {
            budget,
            cancel,
            sink: None,
        }
    }

    #[must_use]
    pub fn with_sink(mut self, sink: std::sync::Arc<dyn crate::engine::SolveSink>) -> Self {
        self.sink = Some(sink);
        self
    }
}

/// A place in the text a backend was given: the program source first, then
/// any facts. Lines and columns count from 1; columns count characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct SourceLocation {
    pub line: u32,
    pub column: u32,
    /// Byte range in the text, end exclusive.
    pub start: u32,
    pub end: u32,
}

impl SourceLocation {
    /// The location of the byte range `start..end` of `text`. Offsets past
    /// the end are clamped to it.
    #[must_use]
    pub fn of_range(text: &str, start: u32, end: u32) -> Self {
        let at = usize::try_from(start).unwrap_or(usize::MAX).min(text.len());
        let before = text.get(..at).unwrap_or(text);
        let line_start = before.rfind('\n').map_or(0, |i| i + 1);
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX).saturating_add(1);
        Self {
            line: count(before.matches('\n').count()),
            column: count(before[line_start..].chars().count()),
            start,
            end: end.max(start),
        }
    }
}

impl fmt::Display for SourceLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.column)
    }
}

/// Why a backend refused a program.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum AdmissionKind {
    /// The text does not parse.
    Syntax,
    /// A construct outside the backend's admitted language.
    Unsupported,
    /// A variable has no binding occurrence, including one bound only
    /// through arithmetic.
    Unsafe,
    /// An input, expansion or storage ceiling of the budget was exceeded.
    Limit,
    /// Any other refusal.
    Other,
}

/// A typed refusal: what kind, the backend's message, and where.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, thiserror::Error)]
#[error("{message}")]
pub struct AdmissionDiagnostic {
    pub kind: AdmissionKind,
    pub message: String,
    pub location: Option<SourceLocation>,
}

impl AdmissionDiagnostic {
    #[must_use]
    pub fn new(kind: AdmissionKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            location: None,
        }
    }

    #[must_use]
    pub fn at(mut self, location: Option<SourceLocation>) -> Self {
        self.location = location;
        self
    }
}

/// An unlocated refusal of kind [`AdmissionKind::Other`].
impl From<String> for AdmissionDiagnostic {
    fn from(message: String) -> Self {
        Self::new(AdmissionKind::Other, message)
    }
}

/// An unlocated refusal of kind [`AdmissionKind::Other`].
impl From<&str> for AdmissionDiagnostic {
    fn from(message: &str) -> Self {
        Self::new(AdmissionKind::Other, message)
    }
}

/// An unexpected failure in query construction or solver execution.
///
/// Expected semantic outcomes (refusals, unsatisfiability, deadline/memory/cancel
/// stops) are returned inside [`Solved`] rather than as [`LogicError`].
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum LogicError {
    #[error("invalid query: {0}")]
    Query(String),
    #[error("backend {backend} does not support {operation}")]
    Unsupported {
        backend: String,
        operation: &'static str,
    },
    #[error("solve failed: {message}")]
    Solve {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
}

impl LogicError {
    /// Construct a [`LogicError::Solve`] without an underlying source error.
    #[must_use]
    pub fn solve(message: impl Into<String>) -> Self {
        Self::Solve {
            message: message.into(),
            source: None,
        }
    }

    /// Construct a [`LogicError::Solve`] preserving an underlying `#[source]` error.
    #[must_use]
    pub fn with_source(
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::Solve {
            message: message.into(),
            source: Some(Box::new(source)),
        }
    }
}

/// A logic solver.
///
/// Implementations build fresh solver state per call, so one backend
/// serves concurrent callers.
pub trait LogicBackend: Send + Sync {
    fn id(&self) -> BackendId;

    /// Enumerate up to `limit` answer sets (`None` asks for all).
    ///
    /// # Errors
    /// Returns [`LogicError`] for unexpected solver or runtime failures.
    fn models(
        &self,
        program: &LogicProgram,
        facts: &FactSet,
        limit: Option<NonZeroUsize>,
        cx: &SolveContext,
    ) -> Result<Solved<Vec<AnswerSet>>, LogicError>;

    /// Enumerate answer sets over `program` with `extra` statements appended
    /// after a newline. The default builds an extended [`LogicProgram`];
    /// backends that join the text themselves override this to skip the copy.
    ///
    /// # Errors
    /// As [`Self::models`].
    fn models_extended(
        &self,
        program: &LogicProgram,
        extra: &str,
        facts: &FactSet,
        limit: Option<NonZeroUsize>,
        cx: &SolveContext,
    ) -> Result<Solved<Vec<AnswerSet>>, LogicError> {
        if extra.is_empty() {
            return self.models(program, facts, limit, cx);
        }
        let extended = LogicProgram::new(program.id(), format!("{}\n{extra}", program.source()));
        self.models(&extended, facts, limit, cx)
    }

    /// As [`Self::models_extended`], with the route the solver took when the
    /// backend reports one.
    ///
    /// # Errors
    /// As [`Self::models`].
    fn models_routed(
        &self,
        program: &LogicProgram,
        extra: &str,
        facts: &FactSet,
        limit: Option<NonZeroUsize>,
        cx: &SolveContext,
    ) -> Result<(Solved<Vec<AnswerSet>>, Option<QueryRoute>), LogicError> {
        Ok((
            self.models_extended(program, extra, facts, limit, cx)?,
            None,
        ))
    }

    /// As [`Self::consequences`], with the route the solver took when the
    /// backend reports one.
    ///
    /// # Errors
    /// As [`Self::consequences`].
    fn consequences_routed(
        &self,
        program: &LogicProgram,
        facts: &FactSet,
        reasoning: Reasoning,
        cx: &SolveContext,
    ) -> Result<(Solved<Consequences>, Option<QueryRoute>), LogicError> {
        Ok((self.consequences(program, facts, reasoning, cx)?, None))
    }

    /// Compute the brave or cautious consequences of `program` over `facts`.
    ///
    /// # Errors
    /// Returns [`LogicError`] for unexpected solver or runtime failures.
    fn consequences(
        &self,
        program: &LogicProgram,
        facts: &FactSet,
        reasoning: Reasoning,
        cx: &SolveContext,
    ) -> Result<Solved<Consequences>, LogicError>;

    /// Find the minimum-cost answer sets under `program`'s optimization
    /// statements.
    ///
    /// # Errors
    /// Returns [`LogicError`] for unexpected solver or runtime failures.
    fn optimize(
        &self,
        program: &LogicProgram,
        facts: &FactSet,
        cx: &SolveContext,
    ) -> Result<Solved<Optimum>, LogicError>;

    /// The solver's static analysis of `program` alone, without facts and
    /// without solving. A program the backend would refuse is still analyzed
    /// when it parses; see [`ProgramAnalysis::refusal`].
    ///
    /// # Errors
    /// Returns [`LogicError::Unsupported`] by default when a backend does not
    /// implement static analysis.
    fn analyze(
        &self,
        program: &LogicProgram,
        cx: &SolveContext,
    ) -> Result<Solved<ProgramAnalysis>, LogicError> {
        let _ = (program, cx);
        Err(LogicError::Unsupported {
            backend: self.id().name,
            operation: "analyze",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn cancel_token_fires_callbacks_once_and_runs_late_registrations_immediately() {
        let token = CancelToken::new();
        let fired = Arc::new(AtomicUsize::new(0));

        let c1 = Arc::clone(&fired);
        let _g1 = token.register(move || {
            c1.fetch_add(1, Ordering::SeqCst);
        });
        let c2 = Arc::clone(&fired);
        let g2 = token.register(move || {
            c2.fetch_add(1, Ordering::SeqCst);
        });
        drop(g2);

        token.cancel();
        token.cancel();
        assert!(token.is_cancelled());
        assert_eq!(fired.load(Ordering::SeqCst), 1);

        let c3 = Arc::clone(&fired);
        let _g3 = token.register(move || {
            c3.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(fired.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn logic_error_preserves_source_chain() {
        let io_err = std::io::Error::other("timer failure");
        let err = LogicError::with_source("deadline timer", io_err);
        assert!(err.source().is_some());
        assert!(matches!(err, LogicError::Solve { .. }));
    }
}
