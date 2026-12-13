//! The STF-native engines' own evaluation outcome, and its conversion into
//! the policy-engine contract's [`EngineEvaluation`].

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sondera_policy_engine_core::EngineEvaluation;
use sondera_trajectory_record::{Decision, MatchedRule as RecordMatchedRule, SecondaryDecision};
use sondera_trajectory_transcript::Digest;
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Instant;

/// A boxed `Send` future, for traits that must stay dyn-compatible.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Reference policy engine family.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    Cedar,
    Rego,
    Arc,
    Asp,
}

impl EngineKind {
    /// Canonical lowercase engine family name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cedar => "cedar",
            Self::Rego => "rego",
            Self::Arc => "arc",
            Self::Asp => "asp",
        }
    }
}

impl fmt::Display for EngineKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One policy rule that matched during evaluation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MatchedRule {
    pub id: String,
    pub decision: Decision,
}

impl MatchedRule {
    /// Construct a matched rule record.
    #[must_use]
    pub fn new(id: impl Into<String>, decision: Decision) -> Self {
        Self {
            id: id.into(),
            decision,
        }
    }
}

/// Per-event evaluation context (optional deadline, module outcomes, and trajectory state).
#[derive(Debug, Clone, Default)]
pub struct EvalContext {
    pub deadline: Option<Instant>,
    pub modules: BTreeMap<String, Value>,
    pub state: Map<String, Value>,
}

impl EvalContext {
    /// Create an empty context with no deadline, empty modules, and empty state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach a monotonic evaluation deadline.
    #[must_use]
    pub const fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// Insert a named enrichment module outcome (for example `Shell` or `Network`).
    #[must_use]
    pub fn with_module(mut self, name: impl Into<String>, value: Value) -> Self {
        self.modules.insert(name.into(), value);
        self
    }

    /// Replace the map of enrichment module outcomes.
    #[must_use]
    pub fn with_modules(mut self, modules: BTreeMap<String, Value>) -> Self {
        self.modules = modules;
        self
    }

    /// Insert a named state entry (for example IFC labels or module state).
    #[must_use]
    pub fn with_state(mut self, key: impl Into<String>, value: Value) -> Self {
        self.state.insert(key.into(), value);
        self
    }

    /// True if a deadline is set and has already elapsed.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

/// Structured evaluation outcome for a single STF
/// [`Event`](sondera_trajectory_record::Event).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationOutcome {
    pub decision: Decision,
    pub matched: Vec<MatchedRule>,
    pub determining: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
    pub engine_name: String,
    pub engine_version: String,
    pub program_digest: Digest,
}

impl EvaluationOutcome {
    /// Construct an outcome from matched rules and determining rule IDs.
    #[must_use]
    pub fn new(
        decision: Decision,
        matched: Vec<MatchedRule>,
        determining: Vec<String>,
        engine_name: impl Into<String>,
        engine_version: impl Into<String>,
        program_digest: Digest,
    ) -> Self {
        Self {
            decision,
            matched,
            determining,
            diagnostics: Vec::new(),
            engine_name: engine_name.into(),
            engine_version: engine_version.into(),
            program_digest,
        }
    }

    /// Append advisory diagnostics.
    #[must_use]
    pub fn with_diagnostics(mut self, diagnostics: Vec<String>) -> Self {
        self.diagnostics = diagnostics;
        self
    }
}

impl EvaluationOutcome {
    /// This outcome as a primary engine's evaluation, one that may `Allow`:
    /// its decision, with every rule it matched.
    #[must_use]
    pub fn into_primary(self) -> EngineEvaluation<Decision> {
        let digest = self.program_digest.to_hex();
        EngineEvaluation::primary(
            self.decision,
            self.matched.into_iter().map(MatchedRule::into_record),
        )
        .with_diagnostics(self.diagnostics)
        .with_program_digest(digest)
    }

    /// This outcome as a forbid-only engine's evaluation: decided by the most
    /// restrictive effect it matched, abstaining when nothing forbids. A
    /// `Deny` or `Defer` that no matched rule carries is kept as a rule named
    /// `<engine>/unattributed`, so it cannot become an abstention.
    #[must_use]
    pub fn into_secondary(self) -> EngineEvaluation<SecondaryDecision> {
        let digest = self.program_digest.to_hex();
        let mut matched: Vec<RecordMatchedRule> = self
            .matched
            .into_iter()
            .map(MatchedRule::into_record)
            .collect();
        if matches!(self.decision, Decision::Deny | Decision::Defer)
            && !matched.iter().any(|rule| rule.effect == self.decision)
        {
            matched.push(RecordMatchedRule::new(
                format!("{}/unattributed", self.engine_name),
                self.decision,
            ));
        }
        EngineEvaluation::from_matched(matched)
            .with_diagnostics(self.diagnostics)
            .with_program_digest(digest)
    }
}

impl MatchedRule {
    fn into_record(self) -> RecordMatchedRule {
        RecordMatchedRule::new(self.id, self.decision)
    }
}
