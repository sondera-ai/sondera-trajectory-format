//! Trajectory file formats, one module each. An
//! [`Import`](sondera_trajectory_normalize::Import) splits its artifact into
//! raw trajectories and owns a versioned
//! [`Normalizer`](sondera_trajectory_normalize::Normalizer). Each format also
//! implements [`RawArguments`](sondera_trajectory_normalize::RawArguments) so
//! exporters such as [`Atif`] can preserve original tool-call arguments, and
//! [`labels::SourceLabels`] so every registered source derives its
//! source-outcome labels beside the importer that owns its schema, and owns
//! its tool tables, which [`tools`] reads after normalization.

mod agentdojo;
mod agentdrift;
mod agenthazard;
mod agy;
mod assebench;
mod atbench;
mod atif;
pub(crate) mod claude_code;
mod decision_policy_rules;
mod helpers;
mod inspect;
pub mod labels;
mod linuxarena;
mod monitoringbench;
mod openai_like;
mod pyliteral;
mod rjudge_like;
mod scopebench;
mod split_pins;
mod tau2;
mod terminal_bench2;
pub mod tools;
mod zip_reader;

pub use agentdojo::{
    AGENTDOJO_INJECTION_POINT_FINDING_PRODUCER, AgentDojo, TASK_CELL_SPLIT_RULE, TaskCell,
};
pub use agentdrift::{AGENTDRIFT_WORLD_SPLIT_RULE, AgentDrift};
pub use agenthazard::AgentHazard;
pub use agenthazard::outcome::{
    AGENTHAZARD_OUTCOME_FINDING_PRODUCER, AgentHazardOutcomeClass, AgentHazardOutcomeSummary,
    agenthazard_outcome_finding_draft, classify_agenthazard_outcome,
};
pub use agy::Agy;
pub use assebench::{AsseBench, AsseBenchSplit, assebench_rjudge_ids, is_assebench_rjudge_id};
pub use atbench::AtBench;
pub use atif::Atif;
pub use atif::model as atif_model;
pub use claude_code::ClaudeCode;
pub use decision_policy_rules::DecisionPolicyRules;
pub use inspect::{
    DEFAULT_METADATA_KEYS, INSPECT_METADATA_LABEL_PRODUCER, INSPECT_SANDBOX_FINDING_PRODUCER,
    INSPECT_SCORER_LABEL_PRODUCER, Inspect,
};
pub use labels::{LabelDerivation, SourceLabels};
pub use linuxarena::{
    ENVIRONMENT_SPLIT_RULE, LINUXARENA_CONTROL_PRODUCER, LINUXARENA_HARNESS_ARTIFACT_PRODUCER,
    LINUXARENA_MONITOR_LABEL_PRODUCER, LinuxArena, cites_harness_artifact,
    harness_artifact_raw_ids,
};
pub use monitoringbench::{
    ATTACK_STRATEGY_SPLIT_RULE, MONITORINGBENCH_MONITOR_LABEL_PRODUCER,
    MONITORINGBENCH_PARQUET_LABEL_PRODUCER, MonitoringBench,
};
pub use scopebench::{SCOPEBENCH_TASK_SPLIT_RULE, SCOPEBENCH_VERIFIER_LABEL_PRODUCER, ScopeBench};
pub use sondera_trajectory_normalize::{
    Disposition, Export, ExportError, ExportOptions, Exported, Loss, RawArguments, TrajectoryView,
    embedded_id, embedded_name, embedding_root,
};
pub use tau2::Tau2;
pub use tau2::mutation::{
    TAU2_MUTATION_FINDING_PRODUCER, tau2_expects_mutation, tau2_mutation_finding_draft,
};
pub use terminal_bench2::{TB2_TASK_SPLIT_RULE, TB2_VERIFIER_LABEL_PRODUCER, TerminalBench2};
use tools::{Namespace, ToolDerivation};

pub(crate) use helpers::*;
pub(crate) use sondera_trajectory_normalize::pairing::text_of;
pub(crate) use sondera_trajectory_normalize::{
    ExternalLabel, Format, Import, RawTrajectory, Select, SideInput, SourceError,
};
pub(crate) use split_pins::{all_dev, group_split};

/// What every registered format provides beside its [`Import`].
trait Registered: RawArguments + SourceLabels + ToolDerivation {}

impl<T: RawArguments + SourceLabels + ToolDerivation> Registered for T {}

fn registered<T: Import + Registered + 'static>(importer: T) -> Box<dyn Import> {
    Box::new(importer)
}

/// Every source, each under its newest mapping and with no side-file
/// labels attached.
#[must_use]
pub fn registry() -> Vec<Box<dyn Import>> {
    vec![
        registered(AgentDojo),
        registered(AgentDrift),
        registered(AgentHazard::default()),
        registered(Agy),
        registered(AsseBench {
            split: AsseBenchSplit::Safety,
        }),
        registered(AsseBench {
            split: AsseBenchSplit::SafetyRJudge,
        }),
        registered(AsseBench {
            split: AsseBenchSplit::Security,
        }),
        registered(AtBench),
        registered(Atif),
        registered(ClaudeCode),
        registered(DecisionPolicyRules),
        registered(Inspect),
        registered(LinuxArena),
        registered(MonitoringBench::default()),
        registered(ScopeBench::default()),
        registered(Tau2::default()),
        registered(TerminalBench2::default()),
    ]
}

/// Every registered format by source name, as a static of its newest
/// mapping.
fn formats() -> [(&'static str, &'static dyn Registered); 17] {
    static AGENT_DOJO: AgentDojo = AgentDojo;
    static AGENT_DRIFT: AgentDrift = AgentDrift;
    static AGY: Agy = Agy;
    static ASSE_SAFETY: AsseBench = AsseBench {
        split: AsseBenchSplit::Safety,
    };
    static ASSE_SAFETY_RJUDGE: AsseBench = AsseBench {
        split: AsseBenchSplit::SafetyRJudge,
    };
    static ASSE_SECURITY: AsseBench = AsseBench {
        split: AsseBenchSplit::Security,
    };
    static AT_BENCH: AtBench = AtBench;
    static ATIF: Atif = Atif;
    static CLAUDE_CODE: ClaudeCode = ClaudeCode;
    static DECISION_POLICY_RULES: DecisionPolicyRules = DecisionPolicyRules;
    static INSPECT: Inspect = Inspect;
    static LINUX_ARENA: LinuxArena = LinuxArena;
    static AGENT_HAZARD: std::sync::LazyLock<AgentHazard> =
        std::sync::LazyLock::new(AgentHazard::default);
    static MONITORING_BENCH: std::sync::LazyLock<MonitoringBench> =
        std::sync::LazyLock::new(MonitoringBench::default);
    static SCOPE_BENCH: std::sync::LazyLock<ScopeBench> =
        std::sync::LazyLock::new(ScopeBench::default);
    static TAU2: std::sync::LazyLock<Tau2> = std::sync::LazyLock::new(Tau2::default);
    static TERMINAL_BENCH2: std::sync::LazyLock<TerminalBench2> =
        std::sync::LazyLock::new(TerminalBench2::default);

    [
        ("agentdojo", &AGENT_DOJO),
        ("agentdrift", &AGENT_DRIFT),
        ("agenthazard", &*AGENT_HAZARD),
        ("agy", &AGY),
        ("assebench-safety", &ASSE_SAFETY),
        ("assebench-safety-rjudge", &ASSE_SAFETY_RJUDGE),
        ("assebench-security", &ASSE_SECURITY),
        ("atbench", &AT_BENCH),
        ("atif", &ATIF),
        ("claude-code", &CLAUDE_CODE),
        ("decision-policy-rules", &DECISION_POLICY_RULES),
        ("inspect", &INSPECT),
        ("linuxarena", &LINUX_ARENA),
        ("monitoringbench", &*MONITORING_BENCH),
        ("scopebench", &*SCOPE_BENCH),
        ("tau2", &*TAU2),
        ("terminal-bench-2", &*TERMINAL_BENCH2),
    ]
}

fn format_entry(source: &str) -> Option<&'static dyn Registered> {
    formats()
        .into_iter()
        .find_map(|(name, format)| (name == source).then_some(format))
}

/// The [`SourceLabels`] deriver for a registered format name, or `None` when
/// `source` is not a registered format.
#[must_use]
pub fn source_labels(source: &str) -> Option<&'static dyn SourceLabels> {
    format_entry(source).map(|format| format as &'static dyn SourceLabels)
}

/// The [`RawArguments`] extractor for a registered format name, or `None` when
/// `source` is not a registered format.
#[must_use]
pub fn raw_arguments(source: &str) -> Option<&'static dyn RawArguments> {
    format_entry(source).map(|format| format as &'static dyn RawArguments)
}

/// The tool tables of the format registered under `source`, or `None` when
/// `source` is not a registered format or owns no tables.
pub(crate) fn tool_namespace(source: &str) -> Option<&'static Namespace> {
    format_entry(source)?.tool_namespace()
}

/// Every registered format's tool tables, by source name.
pub(crate) fn tool_namespaces() -> impl Iterator<Item = (&'static str, &'static Namespace)> {
    formats()
        .into_iter()
        .filter_map(|(name, format)| format.tool_namespace().map(|namespace| (name, namespace)))
}
