//! Lean attribution and verdict primitives owned by the Sondera Trajectory Format (STF) record layer:
//! [`Actor`], [`ActorType`], [`ExecutionAttribution`], [`HostAttribution`],
//! [`TranscriptKind`], [`Decision`], [`Mode`], [`SecondaryDecision`],
//! [`AbstainReason`], [`EngineFailureKind`], [`EngineOutcome`], and
//! [`EngineDecision`].

use serde::{Deserialize, Serialize};
pub use sondera_trajectory_transcript::ExecutionAttribution;
use std::cmp::Ordering;
use std::collections::BTreeSet;

/// Who triggered an event: the authorization principal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Actor {
    pub id: String,
    pub actor_type: ActorType,
}

impl Actor {
    #[must_use]
    pub fn human(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            actor_type: ActorType::Human,
        }
    }

    #[must_use]
    pub fn agent(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            actor_type: ActorType::Agent,
        }
    }

    #[must_use]
    pub fn system(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            actor_type: ActorType::System,
        }
    }

    #[must_use]
    pub fn policy(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            actor_type: ActorType::Policy,
        }
    }

    /// A model or script standing in for a user in a simulation.
    #[must_use]
    pub fn simulator(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            actor_type: ActorType::Simulator,
        }
    }

    /// A benchmark's scorer.
    #[must_use]
    pub fn grader(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            actor_type: ActorType::Grader,
        }
    }
}

/// Principal kind of an [`Actor`]. Only [`ActorType::Human`] is a person:
/// a simulated user or a grader never carries human authority.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    Human,
    Agent,
    System,
    Policy,
    Simulator,
    Grader,
    /// The source did not say what kind of principal acted (a v1 import
    /// that never recorded it). It holds only `Role::System`, so it never
    /// carries human, agent or simulated authority.
    Unknown,
}

impl ActorType {
    /// Stable lowercase principal kind name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
            Self::System => "system",
            Self::Policy => "policy",
            Self::Simulator => "simulator",
            Self::Grader => "grader",
            Self::Unknown => "unknown",
        }
    }
}

/// Which agent harness storage a hook payload's transcript path belongs to.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptKind {
    #[default]
    Absent,
    CopilotRuntime,
    CopilotChat,
    #[serde(other)]
    Other,
}

impl TranscriptKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::CopilotRuntime => "copilot_runtime",
            Self::CopilotChat => "copilot_chat",
            Self::Other => "other",
        }
    }
}

/// Observational signals a hook recorded about the agent harness that invoked
/// it. Never authorizes and carries no raw user paths.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostAttribution {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_agent: Option<String>,
    #[serde(default)]
    pub copilot_hook_dir: bool,
    #[serde(default)]
    pub transcript: TranscriptKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_shape: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payload_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_key_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_keys_digest: Option<String>,
}

/// A policy verdict: Allow, Defer, or Deny.
///
/// Ordered by restrictiveness: `Allow < Defer < Deny`.
#[non_exhaustive]
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Defer,
    Deny,
}

impl Decision {
    pub const ALL: [Self; 3] = [Self::Allow, Self::Defer, Self::Deny];

    /// Numeric restrictiveness rank: Allow (0) < Defer (1) < Deny (2).
    #[must_use]
    pub const fn restrictiveness(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Defer => 1,
            Self::Deny => 2,
        }
    }

    /// Join two decisions, returning the more restrictive one.
    pub const fn join(self, other: Self) -> Self {
        if self.restrictiveness() >= other.restrictiveness() {
            self
        } else {
            other
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Defer => "defer",
            Self::Deny => "deny",
        }
    }
}

impl PartialOrd for Decision {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Decision {
    fn cmp(&self, other: &Self) -> Ordering {
        self.restrictiveness().cmp(&other.restrictiveness())
    }
}

/// How a bound policy set's verdicts are applied.
///
/// Ordered by restrictiveness: `Monitor < Steer < Govern`.
#[must_use]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Monitor,
    Steer,
    Govern,
}

impl Mode {
    /// Numeric restrictiveness rank: Monitor (0) < Steer (1) < Govern (2).
    #[must_use]
    pub const fn restrictiveness(self) -> u8 {
        match self {
            Self::Monitor => 0,
            Self::Steer => 1,
            Self::Govern => 2,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Monitor => "monitor",
            Self::Steer => "steer",
            Self::Govern => "govern",
        }
    }
}

impl PartialOrd for Mode {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Mode {
    fn cmp(&self, other: &Self) -> Ordering {
        self.restrictiveness().cmp(&other.restrictiveness())
    }
}

/// Forbid-only verdict emitted by a secondary policy engine beside Cedar.
///
/// Cedar is the sole engine that can permit; secondary engines cannot represent
/// `Allow` by type.
#[non_exhaustive]
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecondaryDecision {
    Defer,
    Deny,
}

impl SecondaryDecision {
    /// Numeric restrictiveness rank: Defer (1) < Deny (2).
    #[must_use]
    pub const fn restrictiveness(self) -> u8 {
        match self {
            Self::Defer => 1,
            Self::Deny => 2,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Defer => "defer",
            Self::Deny => "deny",
        }
    }

    pub const fn into_decision(self) -> Decision {
        match self {
            Self::Defer => Decision::Defer,
            Self::Deny => Decision::Deny,
        }
    }
}

impl PartialOrd for SecondaryDecision {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SecondaryDecision {
    fn cmp(&self, other: &Self) -> Ordering {
        self.restrictiveness().cmp(&other.restrictiveness())
    }
}

impl From<SecondaryDecision> for Decision {
    fn from(decision: SecondaryDecision) -> Self {
        decision.into_decision()
    }
}

/// Why a secondary policy engine abstained without restricting an action.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbstainReason {
    /// The engine does not apply to the event or the organization.
    NotApplicable,
    /// The engine evaluated the event and nothing it holds restricts the
    /// action: no rule fired, or every check passed.
    NoRules,
    /// The engine cannot read the event's format.
    UnsupportedEvent,
}

impl AbstainReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotApplicable => "not_applicable",
            Self::NoRules => "no_rules",
            Self::UnsupportedEvent => "unsupported_event",
        }
    }
}

/// Why a secondary policy engine failed to produce a verdict.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineFailureKind {
    DeadlineExpired,
    InputUnavailable,
    Undecided,
    Backend,
    InvalidProgram,
}

impl EngineFailureKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeadlineExpired => "deadline_expired",
            Self::InputUnavailable => "input_unavailable",
            Self::Undecided => "undecided",
            Self::Backend => "backend",
            Self::InvalidProgram => "invalid_program",
        }
    }
}

/// Outcome of a secondary policy engine running beside Cedar.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "outcome", content = "data", rename_all = "snake_case")]
pub enum EngineOutcome {
    Decided(SecondaryDecision),
    Abstained { reason: AbstainReason },
    Failed(EngineFailureKind),
}

impl EngineOutcome {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Decided(_) => "decided",
            Self::Abstained { .. } => "abstained",
            Self::Failed(_) => "failed",
        }
    }

    /// Combine Cedar's verdict with zero or more secondary engine outcomes.
    ///
    /// Cedar is the sole engine that permits; `Abstained` outcomes are ignored;
    /// `Failed` outcomes fail closed by joining as [`Decision::Defer`]; and
    /// `Decided(d)` joins via [`Decision::join`].
    pub fn join_with_cedar(cedar: Decision, secondaries: &[Self]) -> Decision {
        let mut combined = cedar;
        for outcome in secondaries {
            match outcome {
                Self::Decided(decision) => {
                    combined = combined.join(decision.into_decision());
                }
                Self::Abstained { .. } => {}
                Self::Failed(_) => {
                    combined = combined.join(Decision::Defer);
                }
            }
        }
        combined
    }
}

/// A policy engine and the versions it evaluated with.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EngineRef {
    pub name: String,
    pub version: String,
    /// The schema or policy-bundle version it evaluated against.
    pub schema_version: String,
}

/// An engine's role in an adjudication and its outcome. Only the permitting
/// engine can allow: a forbid-only engine's outcome has no `Allow`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum EngineRole {
    Permitting { decision: Decision },
    ForbidOnly { outcome: EngineOutcome },
}

/// A rule an engine reports as satisfied, with the decision it asks for: a
/// Cedar `permit` asks for `Allow`, a `forbid` with `@escalate` or a Rego
/// `escalate` rule for `Defer`, a `forbid` or a Rego `deny` rule for
/// `Deny`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MatchedRule {
    pub id: String,
    pub effect: Decision,
}

impl MatchedRule {
    #[must_use]
    pub fn new(id: impl Into<String>, effect: Decision) -> Self {
        Self {
            id: id.into(),
            effect,
        }
    }
}

/// One engine's own decision on an adjudicated action.
///
/// `matched` holds every rule that fired and `determining` the ones that
/// decided: the matched rules whose effect is the engine's decision. A rule
/// that fired without deciding, such as an escalate rule beside a forbid, is
/// in `matched` and not in `determining`. An engine that abstained or failed
/// has no decision, so nothing it matched determined anything.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EngineDecision {
    pub engine: EngineRef,
    pub role: EngineRole,
    /// What the engine evaluated, such as a Cedar action (`ToolCall::Bash`,
    /// which the event kind cannot reproduce) or a Rego entrypoint. `None`
    /// when the event bypassed the engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    /// The policies or rules that decided the outcome: those in `matched`
    /// whose effect is the engine's decision. A permitting engine's default
    /// decision names none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub determining: Vec<String>,
    /// Every policy or rule the engine reports as satisfied, each with the
    /// decision it asks for. Empty when the writer did not record them; then
    /// `determining` is not checked against it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched: Vec<MatchedRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

/// Why an adjudication's engine decisions disagree with its decision.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EngineDecisionsError {
    #[error("recorded engine decisions name {count} permitting engines, not one")]
    PermittingCount { count: usize },
    #[error("combined decision {recorded:?} is not the join {joined:?} of the engines' outcomes")]
    DecisionMismatch {
        recorded: Decision,
        joined: Decision,
    },
    #[error(
        "engine decision {engine}'s determining rules are not its matched rules whose effect is its decision"
    )]
    DeterminingMismatch { engine: usize },
    #[error("engine decision {engine} matched a rule asking for more than its own decision")]
    MatchedExceedsDecision { engine: usize },
}

impl EngineDecision {
    /// The engine's own decision: a permitting engine's, or a forbid-only
    /// engine's when it decided. `None` when it abstained or failed.
    #[must_use]
    pub fn decision(&self) -> Option<Decision> {
        match self.role {
            EngineRole::Permitting { decision } => Some(decision),
            EngineRole::ForbidOnly {
                outcome: EngineOutcome::Decided(decision),
            } => Some(decision.into_decision()),
            EngineRole::ForbidOnly { .. } => None,
        }
    }

    /// Check `engines` against the combined `decision`. Empty passes: the
    /// writer did not record per-engine decisions. Otherwise exactly one
    /// engine permits and `decision` is
    /// [`EngineOutcome::join_with_cedar`] of its decision and every
    /// forbid-only outcome. Each engine that recorded `matched` names as
    /// `determining` exactly the matched rules whose effect is its own
    /// decision, and matched no rule asking for more than that decision; one
    /// that recorded none is not checked.
    ///
    /// # Errors
    /// [`EngineDecisionsError`] naming the disagreement.
    pub fn check(decision: Decision, engines: &[Self]) -> Result<(), EngineDecisionsError> {
        if engines.is_empty() {
            return Ok(());
        }
        let mut permitting = Vec::new();
        let mut forbid_only = Vec::new();
        for (index, engine) in engines.iter().enumerate() {
            engine.check_matched(index)?;
            match engine.role {
                EngineRole::Permitting { decision } => permitting.push(decision),
                EngineRole::ForbidOnly { outcome } => forbid_only.push(outcome),
            }
        }
        let [permitted] = permitting.as_slice() else {
            return Err(EngineDecisionsError::PermittingCount {
                count: permitting.len(),
            });
        };
        let joined = EngineOutcome::join_with_cedar(*permitted, &forbid_only);
        if joined == decision {
            Ok(())
        } else {
            Err(EngineDecisionsError::DecisionMismatch {
                recorded: decision,
                joined,
            })
        }
    }

    /// `determining` against `matched`, compared as sets of ids, and no
    /// matched rule asking for more than the engine decided: an engine that
    /// abstained or failed matched none that restricts. `index` names the
    /// engine in the error.
    fn check_matched(&self, index: usize) -> Result<(), EngineDecisionsError> {
        if self.matched.is_empty() {
            return Ok(());
        }
        let decision = self.decision();
        let ceiling = decision.unwrap_or(Decision::Allow);
        if self.matched.iter().any(|rule| rule.effect > ceiling) {
            return Err(EngineDecisionsError::MatchedExceedsDecision { engine: index });
        }
        let decided: BTreeSet<&str> = self
            .matched
            .iter()
            .filter(|rule| Some(rule.effect) == decision)
            .map(|rule| rule.id.as_str())
            .collect();
        let determining: BTreeSet<&str> = self.determining.iter().map(String::as_str).collect();
        if decided == determining {
            Ok(())
        } else {
            Err(EngineDecisionsError::DeterminingMismatch { engine: index })
        }
    }
}
