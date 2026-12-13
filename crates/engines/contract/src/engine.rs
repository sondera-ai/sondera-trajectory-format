//! The policy-engine contract: one event in, one [`EngineEvaluation`] out.

use crate::{Determinism, EngineDecisionKind, EngineEvaluation, EventContext};
use async_trait::async_trait;
use sondera_trajectory_record::EngineRef;
use std::fmt;

/// A policy engine: evaluates its [`Self::Input`] for one STF event and
/// returns a [`Self::Decision`].
///
/// An engine whose `Decision` is [`Decision`](sondera_trajectory_record::Decision)
/// may `Allow`; one whose `Decision` is
/// [`SecondaryDecision`](sondera_trajectory_record::SecondaryDecision) is
/// forbid-only and can never grant. [`EngineDecisionKind`] is sealed, so no
/// other role exists.
///
/// An engine compiles its program when built so one instance serves every
/// event; `evaluate` keeps no mutable per-event state across calls and bounds
/// its own work by [`EventContext::deadline`]. A failure to decide is an
/// [`EngineEvaluation::failed`] outcome, never a decision.
///
/// The trait is dyn-compatible (`Box<dyn PolicyEngine<Input = I, Decision =
/// D>>`) so a caller can hold engines of different types over one input.
#[async_trait]
pub trait PolicyEngine: Send + Sync + fmt::Debug {
    /// The prepared value the engine evaluates beside the event.
    type Input: Send + Sync + 'static;
    /// The decision the engine may return; fixes its role.
    type Decision: EngineDecisionKind;

    fn engine_ref(&self) -> EngineRef;
    fn determinism(&self) -> Determinism;

    async fn evaluate(
        &self,
        context: &EventContext<'_>,
        input: &Self::Input,
    ) -> EngineEvaluation<Self::Decision>;
}
