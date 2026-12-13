//! What scoring a policy over an STF trajectory store needs: the
//! [`PolicyAdapter`] seam engines implement, leak-filtered
//! [`CorpusTrajectory`] loading, and the confidence intervals reports state.

mod adapter;
mod ci;
mod corpus;
mod event;
pub mod stats;
mod types;

pub use adapter::{
    Diagnostic, EffectiveArtifact, EngineEventFacts, EngineIdentity, EvalCost, FiringDiff,
    FiringMatrix, Governance, Granularity, OracleExpectation, PackTrajectoryVerdict, PolicyAdapter,
    PolicyLanguage, Replay, ReplayMatrix, Restrictive, RuleEventFiring, RuleMeta, StfOracleFixture,
    TrainDiff, ValidatedCandidate, ValidationOutcome, apply_authority, whole_pack_rule_id,
};
pub use ci::{
    BootstrapCi, DEFAULT_BOOTSTRAP_SEED, PairedClusterDiffCi, WilsonCi, cluster_bootstrap_ci_95,
    paired_cluster_diff_bootstrap_ci_95, wilson_ci_95,
};
pub use corpus::{
    CorpusLabels, CorpusLoadError, CorpusTrajectory, KeptModuleOutputs, LabelMode,
    extract_source_and_cluster, load_corpus_trajectories_from_store,
};
pub use event::rebuild_event;
pub use types::{
    CandidateId, ChangeClass, EngineKind, IdentifierError, RuleAuthority, RuleId, SplitLabel,
};

/// Wall-clock allowance of one engine solve in seconds, the same for static
/// scoring and for the adaptive replay, so a trajectory decided in one is
/// decided in the other.
pub const DEFAULT_SOLVE_DEADLINE_SECS: u64 = 10;
