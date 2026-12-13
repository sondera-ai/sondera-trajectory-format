//! The outcomes a Cedar policy engine must return for the shared
//! conformance cases, so Cedar engines that implement the policy-engine
//! contract are checked the same way.
//!
//! A failed case is an engine failure, such as a backend error or an
//! expired deadline. A policy that errors during evaluation is not an
//! engine failure: each engine handles errored policies its own way.
//!
//! A case names a behavior, not a program: an engine's tests write the
//! Cedar policy that exhibits it, evaluate one event, and compare
//! [`observed`] against the case's [`Expected`]. Only the outcome,
//! the matched rules and the determining rules are compared. Diagnostics,
//! the request and the engine's detail are engine-specific text, never
//! compared.

use sondera_policy_engine_core::{EngineDecisionKind, EngineEvaluation, EvaluationOutcome};
use sondera_trajectory_record::{AbstainReason, Decision, EngineFailureKind, MatchedRule};

/// An evaluation's outcome, whatever the engine's role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Decided(Decision),
    Abstained(AbstainReason),
    Failed(EngineFailureKind),
}

/// What an evaluation must hold for a case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    pub outcome: Outcome,
    /// Every rule the engine matched, sorted by id and effect.
    pub matched: Vec<MatchedRule>,
    /// The matched rules whose effect is the decision.
    pub determining: Vec<String>,
}

impl Expected {
    /// One forbid rule matched: `Deny`, decided by that rule.
    #[must_use]
    pub fn forbid(rule: &str) -> Self {
        Self::decided(Decision::Deny, [(rule, Decision::Deny)])
    }

    /// A deny rule and an escalate rule matched on one event: `Deny`, decided
    /// by the deny rule alone, with the escalate rule among the matched.
    #[must_use]
    pub fn deny_beside_escalate(deny: &str, escalate: &str) -> Self {
        Self::decided(
            Decision::Deny,
            [(deny, Decision::Deny), (escalate, Decision::Defer)],
        )
    }

    /// Nothing forbids: `Allow`.
    #[must_use]
    pub const fn nothing_forbidden_primary() -> Self {
        Self {
            outcome: Outcome::Decided(Decision::Allow),
            matched: Vec::new(),
            determining: Vec::new(),
        }
    }

    /// The engine could not decide: a failure of `kind`, never a decision.
    #[must_use]
    pub const fn failed(kind: EngineFailureKind) -> Self {
        Self {
            outcome: Outcome::Failed(kind),
            matched: Vec::new(),
            determining: Vec::new(),
        }
    }

    fn decided<'a>(
        decision: Decision,
        matched: impl IntoIterator<Item = (&'a str, Decision)>,
    ) -> Self {
        let mut matched: Vec<MatchedRule> = matched
            .into_iter()
            .map(|(id, effect)| MatchedRule::new(id, effect))
            .collect();
        matched.sort();
        let determining = matched
            .iter()
            .filter(|rule| rule.effect == decision)
            .map(|rule| rule.id.clone())
            .collect();
        Self {
            outcome: Outcome::Decided(decision),
            matched,
            determining,
        }
    }
}

/// The compared parts of `evaluation`.
#[must_use]
pub fn observed<D: EngineDecisionKind>(evaluation: &EngineEvaluation<D>) -> Expected {
    let outcome = match evaluation.outcome() {
        EvaluationOutcome::Decided { decision, .. } => Outcome::Decided(decision.into_decision()),
        EvaluationOutcome::Abstained { reason } => Outcome::Abstained(*reason),
        EvaluationOutcome::Failed(err) => Outcome::Failed(err.kind()),
    };
    Expected {
        outcome,
        matched: evaluation.matched().to_vec(),
        determining: evaluation.determining().to_vec(),
    }
}
