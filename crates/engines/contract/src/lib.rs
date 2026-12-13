//! The policy-engine contract: the [`PolicyEngine`] trait, the
//! [`EventContext`] it evaluates, and the [`EngineEvaluation`] it returns.
//! The STF-native engines implement it.
//!
//! It holds no tenancy, plan or combining: which engines run, and what an
//! abstention or a failure means for the final verdict, is the caller's
//! concern. The result vocabulary (`Decision`, `SecondaryDecision`,
//! `MatchedRule`, `EngineRef`) is the STF record's.

mod context;
mod engine;
mod evaluation;

pub use context::{EventContext, TrajectoryContext};
pub use engine::PolicyEngine;
pub use evaluation::{
    ContributionRole, Determinism, EngineDecisionKind, EngineError, EngineEvaluation,
    EvaluationOutcome, EvaluationParts, ModuleEvidence,
};
