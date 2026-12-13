//! What a policy engine returns for one event: a decision, an abstention or
//! a failure, the rules it matched, and the module evidence it read.

use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use sondera_trajectory_record::{
    AbstainReason, Decision as StfDecision, EngineDecision, EngineFailureKind, EngineOutcome,
    EngineRef, EngineRole, MatchedRule, ModuleOutcome, ModuleOutputStatus, SecondaryDecision,
};
use std::fmt;
use std::num::NonZeroU32;
use std::sync::Arc;

/// The role an engine takes: the one engine that may `Allow`, or a
/// forbid-only engine. It follows from the engine's decision type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContributionRole {
    /// The one engine that may `Allow`.
    Primary,
    /// A forbid-only engine.
    Secondary,
}

/// One enrichment module's typed outcome and `OUTPUT_VERSION` for secondary
/// policy engines.
///
/// Wraps [`ModuleOutcome`] so contradictory combinations (`Success` without
/// output, `Timeout` with output) cannot be constructed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleEvidence {
    output_version: Option<NonZeroU32>,
    outcome: ModuleOutcome,
}

impl ModuleEvidence {
    /// Construct evidence from a module's typed [`ModuleOutcome`] and optional
    /// `OUTPUT_VERSION`.
    #[must_use]
    pub const fn new(outcome: ModuleOutcome, output_version: Option<NonZeroU32>) -> Self {
        Self {
            output_version,
            outcome,
        }
    }

    /// Execution status tag for this module outcome.
    #[must_use]
    pub const fn status(&self) -> ModuleOutputStatus {
        self.outcome.status()
    }

    /// Recorded `OUTPUT_VERSION` of the module, when available.
    #[must_use]
    pub const fn output_version(&self) -> Option<NonZeroU32> {
        self.output_version
    }

    /// Underlying typed [`ModuleOutcome`].
    #[must_use]
    pub const fn outcome(&self) -> &ModuleOutcome {
        &self.outcome
    }

    /// Decoded JSON output when the outcome is [`ModuleOutcome::Success`].
    #[must_use]
    pub const fn output(&self) -> Option<&Value> {
        match &self.outcome {
            ModuleOutcome::Success { output, .. } => Some(output),
            _ => None,
        }
    }
}

impl Serialize for ModuleEvidence {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut field_count = 1 + usize::from(self.output_version.is_some());
        match &self.outcome {
            ModuleOutcome::Success { finding_level, .. } => {
                field_count += 1 + usize::from(finding_level.is_some());
            }
            ModuleOutcome::Error { .. } | ModuleOutcome::DependencyFailed { .. } => {
                field_count += 1;
            }
            _ => {}
        }

        let mut map = serializer.serialize_map(Some(field_count))?;
        map.serialize_entry("status", &self.outcome.status())?;
        if let Some(version) = self.output_version {
            map.serialize_entry("output_version", &version)?;
        }
        match &self.outcome {
            ModuleOutcome::Success {
                output,
                finding_level,
            } => {
                map.serialize_entry("output", output)?;
                if let Some(level) = finding_level {
                    map.serialize_entry("finding_level", level)?;
                }
            }
            ModuleOutcome::Error { code } => {
                map.serialize_entry("code", code)?;
            }
            ModuleOutcome::DependencyFailed { upstream } => {
                map.serialize_entry("upstream", upstream)?;
            }
            _ => {}
        }
        map.end()
    }
}

/// Whether a model takes part in an engine's decision.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Determinism {
    /// The same program, evidence and event give the same decision.
    Deterministic,
    /// A model takes part; replay reuses the recorded result.
    ModelAssisted,
}

/// Structured failure emitted when a secondary policy engine cannot reach a
/// verdict.
#[derive(Debug, Clone)]
pub struct EngineError {
    engine: String,
    kind: EngineFailureKind,
    message: String,
    cause: Option<Arc<dyn std::error::Error + Send + Sync + 'static>>,
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({:?}): {}", self.engine, self.kind, self.message)
    }
}

impl std::error::Error for EngineError {
    // The shared cause itself, not its `Arc`, so callers can downcast it.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause.as_deref().map(|cause| cause as _)
    }
}

impl EngineError {
    fn of(kind: EngineFailureKind, engine: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            engine: engine.into(),
            kind,
            message: message.into(),
            cause: None,
        }
    }

    /// The engine stopped because [`EventContext::deadline`](crate::EventContext::deadline) passed.
    #[must_use]
    pub fn deadline_expired(engine: impl Into<String>, message: impl Into<String>) -> Self {
        Self::of(EngineFailureKind::DeadlineExpired, engine, message)
    }

    /// A required module output or scope attribute was missing or failed.
    #[must_use]
    pub fn input_unavailable(engine: impl Into<String>, message: impl Into<String>) -> Self {
        Self::of(EngineFailureKind::InputUnavailable, engine, message)
    }

    /// The engine evaluated its program but could not decide (for example an
    /// undefined rule, Z3 `Unknown`, or zero/multiple ASP answer sets).
    #[must_use]
    pub fn undecided(engine: impl Into<String>, message: impl Into<String>) -> Self {
        Self::of(EngineFailureKind::Undecided, engine, message)
    }

    /// An internal or infrastructure error in the engine backend.
    #[must_use]
    pub fn backend(engine: impl Into<String>, message: impl Into<String>) -> Self {
        Self::of(EngineFailureKind::Backend, engine, message)
    }

    /// The loaded policy program is invalid or produced an illegal rule shape.
    #[must_use]
    pub fn invalid_program(engine: impl Into<String>, message: impl Into<String>) -> Self {
        Self::of(EngineFailureKind::InvalidProgram, engine, message)
    }

    /// Attach the underlying error cause for diagnostics and error chains.
    #[must_use]
    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.cause = Some(Arc::new(source));
        self
    }

    /// Engine name reported on the failure.
    #[must_use]
    pub fn engine(&self) -> &str {
        &self.engine
    }

    /// Structured failure kind recorded on [`EngineOutcome::Failed`].
    #[must_use]
    pub const fn kind(&self) -> EngineFailureKind {
        self.kind
    }

    /// Human-readable diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// A decision type an engine may return: the primary's [`StfDecision`]
/// (`Allow`, `Defer` or `Deny`) or a secondary's [`SecondaryDecision`]
/// (`Defer` or `Deny`). Sealed: the role an engine can take follows from its
/// decision type alone.
pub trait EngineDecisionKind:
    sealed::Sealed + Copy + fmt::Debug + PartialEq + Send + Sync + 'static
{
    /// The role an engine with this decision type takes in a plan.
    const ROLE: ContributionRole;

    /// The decision as the common [`StfDecision`].
    fn into_decision(self) -> StfDecision;
}

impl EngineDecisionKind for StfDecision {
    const ROLE: ContributionRole = ContributionRole::Primary;

    fn into_decision(self) -> StfDecision {
        self
    }
}

impl EngineDecisionKind for SecondaryDecision {
    const ROLE: ContributionRole = ContributionRole::Secondary;

    fn into_decision(self) -> StfDecision {
        Self::into_decision(self)
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::StfDecision {}
    impl Sealed for super::SecondaryDecision {}
}

/// The verdict, abstention, or failure produced by one policy engine.
///
/// Only a secondary can abstain; a primary either decides or fails.
#[derive(Debug, Clone)]
pub enum EvaluationOutcome<D = SecondaryDecision> {
    #[non_exhaustive]
    Decided {
        decision: D,
        /// The rules or policies that decided: the evaluation's matched
        /// rules whose effect is `decision`. Always non-empty for a
        /// secondary; a primary's default decision may name none.
        determining: Vec<String>,
    },
    Abstained {
        reason: AbstainReason,
    },
    Failed(EngineError),
}

/// One policy engine's evaluation of an event, combining its typed
/// [`EvaluationOutcome`] with audit metadata.
#[must_use]
#[derive(Debug, Clone)]
pub struct EngineEvaluation<D = SecondaryDecision> {
    outcome: EvaluationOutcome<D>,
    matched: Vec<MatchedRule>,
    request: Option<String>,
    diagnostics: Vec<String>,
    program_digest: Option<String>,
    detail: Value,
}

impl<D> EngineEvaluation<D> {
    const fn with_outcome(outcome: EvaluationOutcome<D>) -> Self {
        Self {
            outcome,
            matched: Vec::new(),
            request: None,
            diagnostics: Vec::new(),
            program_digest: None,
            detail: Value::Null,
        }
    }

    /// The evaluation's parts, by value, for a caller that records each one.
    pub fn into_parts(self) -> EvaluationParts<D> {
        EvaluationParts {
            outcome: self.outcome,
            matched: self.matched,
            request: self.request,
            diagnostics: self.diagnostics,
            program_digest: self.program_digest,
            detail: self.detail,
        }
    }

    /// Construct a `Failed` evaluation.
    pub const fn failed(err: EngineError) -> Self {
        Self::with_outcome(EvaluationOutcome::Failed(err))
    }

    pub fn with_request(mut self, request: impl Into<String>) -> Self {
        self.request = Some(request.into());
        self
    }

    pub fn with_program_digest(mut self, digest: impl Into<String>) -> Self {
        self.program_digest = Some(digest.into());
        self
    }

    pub fn with_detail(mut self, detail: Value) -> Self {
        self.detail = detail;
        self
    }

    pub fn with_diagnostic(mut self, diagnostic: impl Into<String>) -> Self {
        self.diagnostics.push(diagnostic.into());
        self
    }

    pub fn with_diagnostics(mut self, diagnostics: impl IntoIterator<Item = String>) -> Self {
        self.diagnostics.extend(diagnostics);
        self
    }

    #[must_use]
    pub const fn outcome(&self) -> &EvaluationOutcome<D> {
        &self.outcome
    }

    /// Determining rule/finding ids; empty unless `Decided`.
    #[must_use]
    pub fn determining(&self) -> &[String] {
        match &self.outcome {
            EvaluationOutcome::Decided { determining, .. } => determining,
            _ => &[],
        }
    }

    /// Every rule or finding the engine reports as satisfied, each with the
    /// decision it asks for, sorted by id and effect. A rule that fired
    /// without deciding, such as an escalate rule beside a deny, is here and
    /// not in [`determining`](Self::determining).
    #[must_use]
    pub fn matched(&self) -> &[MatchedRule] {
        &self.matched
    }

    /// Structured [`EngineError`] when `Failed`.
    #[must_use]
    pub const fn error(&self) -> Option<&EngineError> {
        match &self.outcome {
            EvaluationOutcome::Failed(err) => Some(err),
            _ => None,
        }
    }

    #[must_use]
    pub fn diagnostics(&self) -> &[String] {
        &self.diagnostics
    }

    #[must_use]
    pub fn request(&self) -> Option<&str> {
        self.request.as_deref()
    }

    #[must_use]
    pub fn program_digest(&self) -> Option<&str> {
        self.program_digest.as_deref()
    }

    #[must_use]
    pub const fn detail(&self) -> &Value {
        &self.detail
    }
}

/// `matched` sorted by id and effect without duplicates, and the ids of
/// those whose effect is `decision`: none when there is no decision.
fn sorted_and_determining(
    matched: impl IntoIterator<Item = MatchedRule>,
    decision: Option<StfDecision>,
) -> (Vec<MatchedRule>, Vec<String>) {
    let mut matched: Vec<MatchedRule> = matched.into_iter().collect();
    matched.sort();
    matched.dedup();
    let mut determining: Vec<String> = matched
        .iter()
        .filter(|rule| Some(rule.effect) == decision)
        .map(|rule| rule.id.clone())
        .collect();
    determining.dedup();
    (matched, determining)
}

impl EngineEvaluation<StfDecision> {
    /// A primary engine's decision, with every policy it matched. The
    /// determining policies are the matched ones whose effect is `decision`:
    /// none for a default decision.
    pub fn primary(decision: StfDecision, matched: impl IntoIterator<Item = MatchedRule>) -> Self {
        let (matched, determining) = sorted_and_determining(matched, Some(decision));
        let mut evaluation = Self::with_outcome(EvaluationOutcome::Decided {
            decision,
            determining,
        });
        evaluation.matched = matched;
        evaluation
    }
}

impl EngineEvaluation<SecondaryDecision> {
    /// The evaluation of what the engine matched. The most restrictive effect
    /// decides when it is `Deny` or `Defer`, and the matched rules with that
    /// effect determine it. With only `Allow` effects, or nothing matched,
    /// the engine abstains (`AbstainReason::NoRules`) and keeps what it
    /// matched.
    pub fn from_matched(matched: impl IntoIterator<Item = MatchedRule>) -> Self {
        let matched: Vec<MatchedRule> = matched.into_iter().collect();
        let decision = match matched.iter().map(|rule| rule.effect).max() {
            Some(StfDecision::Deny) => Some(SecondaryDecision::Deny),
            Some(StfDecision::Defer) => Some(SecondaryDecision::Defer),
            _ => None,
        };
        let (matched, determining) =
            sorted_and_determining(matched, decision.map(SecondaryDecision::into_decision));
        let mut evaluation = match decision {
            Some(decision) => Self::with_outcome(EvaluationOutcome::Decided {
                decision,
                determining,
            }),
            None => Self::abstained(AbstainReason::NoRules),
        };
        evaluation.matched = matched;
        evaluation
    }

    /// Every `denies` rule matched with effect `Deny` and every `defers`
    /// rule with effect `Defer`: `Deny` if `denies` is non-empty, else
    /// `Defer` if `defers` is non-empty, else `Abstained { reason:
    /// AbstainReason::NoRules }` (see [`from_matched`](Self::from_matched)).
    pub fn from_rule_ids(denies: Vec<String>, defers: Vec<String>) -> Self {
        Self::from_matched(
            denies
                .into_iter()
                .map(|id| MatchedRule::new(id, StfDecision::Deny))
                .chain(
                    defers
                        .into_iter()
                        .map(|id| MatchedRule::new(id, StfDecision::Defer)),
                ),
        )
    }

    /// Construct an `Abstained` evaluation.
    pub const fn abstained(reason: AbstainReason) -> Self {
        Self::with_outcome(EvaluationOutcome::Abstained { reason })
    }

    /// Canonical STF [`EngineOutcome`] for recording and combination.
    #[must_use]
    pub const fn record_outcome(&self) -> EngineOutcome {
        match &self.outcome {
            EvaluationOutcome::Decided { decision, .. } => EngineOutcome::Decided(*decision),
            EvaluationOutcome::Abstained { reason } => EngineOutcome::Abstained { reason: *reason },
            EvaluationOutcome::Failed(err) => EngineOutcome::Failed(err.kind()),
        }
    }

    /// Project into [`EngineDecision`] (`EngineRole::ForbidOnly`), passing
    /// [`EngineDecision::check`].
    #[must_use]
    pub fn to_record_decision(&self, engine: EngineRef) -> EngineDecision {
        self.clone().into_record_decision(engine)
    }

    /// Consuming projection into [`EngineDecision`] (`EngineRole::ForbidOnly`),
    /// moving `request`, `determining`, `matched` and `diagnostics` without
    /// cloning.
    #[must_use]
    pub fn into_record_decision(mut self, engine: EngineRef) -> EngineDecision {
        let outcome = self.record_outcome();
        let determining = match self.outcome {
            EvaluationOutcome::Decided { determining, .. } => determining,
            EvaluationOutcome::Failed(err) => {
                self.diagnostics.push(err.to_string());
                Vec::new()
            }
            EvaluationOutcome::Abstained { .. } => Vec::new(),
        };
        EngineDecision {
            engine,
            role: EngineRole::ForbidOnly { outcome },
            request: self.request,
            determining,
            matched: self.matched,
            diagnostics: self.diagnostics,
        }
    }
}

/// An [`EngineEvaluation`] taken apart by [`EngineEvaluation::into_parts`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct EvaluationParts<D = SecondaryDecision> {
    pub outcome: EvaluationOutcome<D>,
    pub matched: Vec<MatchedRule>,
    pub request: Option<String>,
    pub diagnostics: Vec<String>,
    pub program_digest: Option<String>,
    pub detail: Value,
}
