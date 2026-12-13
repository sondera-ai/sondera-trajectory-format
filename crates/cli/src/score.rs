//! Score one policy over a trajectory store against the store's labels.
//!
//! The policy is validated by its engine's adapter, replayed once over every
//! trajectory the store loads, and each trajectory's strongest decision is
//! tallied by label: per source and over the whole store. Decisions are
//! reported as the engine returned them; no rule is capped or promoted.

use crate::engine::{
    Engine, LocatedStore, StoreArgs, asp_adapter, cedar_adapter, parse_solve_deadline, rego_adapter,
};
use crate::firings::{
    self, Attribution, DEFAULT_MAX_LISTED_FIRED, DEFAULT_VIEWER_URL, Fired, FiringsListing,
};
use anyhow::{Context as _, Result};
use clap::{Args, ValueEnum};
use serde::Serialize;
use sondera_db_turso::TursoStore;
use sondera_trajectory_record::Decision;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use stf_scoring::{
    BootstrapCi, CandidateId, CorpusTrajectory, DEFAULT_BOOTSTRAP_SEED, Diagnostic, LabelMode,
    PolicyAdapter, ReplayMatrix, SplitLabel, ValidatedCandidate, ValidationOutcome, WilsonCi,
    cluster_bootstrap_ci_95, load_corpus_trajectories_from_store, wilson_ci_95,
};

/// Exit status of a policy the engine rejected.
pub const POLICY_REJECTED: u8 = 3;

/// Exit status of a usage error, as the command line gives for one.
pub const USAGE_ERROR: u8 = 2;

/// Arguments of `stf-cli score`.
#[derive(Debug, Args)]
#[command(
    after_help = "Exit status: 0 scored, undecided trajectories included; 3 the engine rejected the policy; 2 a usage error, including --solve-deadline for an engine without a solve budget; 1 any other error."
)]
pub struct ScoreArgs {
    #[command(flatten)]
    pub store: StoreArgs,
    /// Engine to run the policy with.
    #[arg(long, value_enum)]
    pub engine: Engine,
    /// Policy file, in the engine's language.
    #[arg(long)]
    pub policy: PathBuf,
    /// Labels to score against.
    #[arg(long, value_enum, default_value_t = LabelSet::SourceOutcome)]
    pub label_set: LabelSet,
    /// Directory to write `score.json` into.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Print `score.json` to stdout instead of the table.
    #[arg(long)]
    pub json: bool,
    /// How long each solve may take before its trajectory is counted as
    /// undecided, as `30s` or `500ms`; only for an engine with a solve
    /// budget (`asp`, default 10s).
    #[arg(long, value_name = "DURATION", value_parser = parse_solve_deadline)]
    pub solve_deadline: Option<Duration>,
    #[command(flatten)]
    pub firings: ShowFiringsArgs,
}

/// `--show-firings` and the options that shape its listing.
#[derive(Debug, Args)]
pub struct ShowFiringsArgs {
    /// Also list, per trajectory the policy fired on, each event it denied
    /// or deferred: the rule, the decision, the event's id and sequence
    /// number, and a link that opens the event in the trajectory viewer.
    #[arg(long)]
    pub show_firings: bool,
    /// Fired trajectories to list with --show-firings; the count is always
    /// complete.
    #[arg(long, default_value_t = DEFAULT_MAX_LISTED_FIRED, requires = "show_firings")]
    pub max_listed_fired: usize,
    /// The trajectory viewer the --show-firings links open; it must serve
    /// this same store.
    #[arg(long, default_value = DEFAULT_VIEWER_URL, value_name = "URL", requires = "show_firings")]
    pub viewer_url: String,
}

/// Run `stf-cli score`.
///
/// # Errors
/// The policy or store cannot be read, the store holds nothing to score,
/// the engine is unavailable or fails, or the report cannot be written.
pub async fn run(args: &ScoreArgs) -> Result<ExitCode> {
    if args.solve_deadline.is_some() && !args.engine.has_solve_budget() {
        eprintln!(
            "error: --solve-deadline is for an engine with a solve budget; {} has none",
            args.engine.as_str()
        );
        return Ok(ExitCode::from(USAGE_ERROR));
    }
    let policy = std::fs::read_to_string(&args.policy)
        .with_context(|| format!("read the policy {}", args.policy.display()))?;
    match args.engine {
        Engine::Cedar => run_with(&cedar_adapter(), &policy, args, None).await,
        Engine::Rego => run_with(&rego_adapter(), &policy, args, None).await,
        Engine::Asp => {
            let adapter = asp_adapter(args.solve_deadline);
            let deadline = adapter.solve_budget().deadline;
            run_with(&adapter, &policy, args, Some(deadline)).await
        }
    }
}

/// Score `policy` with `adapter`, whose solves stop at `solve_deadline`
/// (`None` for an engine without a solve budget).
async fn run_with<A: PolicyAdapter>(
    adapter: &Arc<A>,
    policy: &str,
    args: &ScoreArgs,
    solve_deadline: Option<Duration>,
) -> Result<ExitCode> {
    let candidate = match validate_policy(adapter.as_ref(), policy)? {
        Ok(candidate) => candidate,
        Err(diagnostics) => {
            report_rejection(&diagnostics, args.engine, &args.policy);
            return Ok(ExitCode::from(POLICY_REJECTED));
        }
    };
    for warning in policy_warnings(adapter.as_ref(), &candidate) {
        eprintln!("{warning}");
    }
    let (trajectories, skipped) = load_scorable(&args.store, args.label_set).await?;
    eprintln!(
        "scoring {} trajectories ({} events) with {}",
        trajectories.len(),
        visible_events(&trajectories),
        args.engine.as_str()
    );
    let Scored {
        mut report,
        decisions,
        fired,
        attribution,
    } = score_with_decisions(
        adapter,
        &candidate,
        &trajectories,
        args.label_set,
        skipped,
        args.firings.show_firings,
    )
    .await?;
    report.solve_deadline_ms = solve_deadline.map(millis);
    if args.firings.show_firings {
        report.firings = Some(firings::listing(
            &trajectories,
            &decisions,
            &fired,
            attribution,
            &args.firings.viewer_url,
            args.firings.max_listed_fired,
        ));
    }
    emit_report(
        &report,
        args.out.as_deref(),
        "score.json",
        args.json,
        render_table,
    )
}

/// Print an engine's rejection of `policy`: its diagnostics, then which
/// engine rejected which file.
pub(crate) fn report_rejection(diagnostics: &[Diagnostic], engine: Engine, policy: &Path) {
    for d in diagnostics {
        eprintln!("error[{}]: {}", d.code, d.message);
    }
    eprintln!(
        "the {} engine rejected {}",
        engine.as_str(),
        policy.display()
    );
}

/// `duration` in whole milliseconds, as reports state a solve deadline.
pub(crate) fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The events a run replays over `trajectories`.
pub(crate) fn visible_events(trajectories: &[CorpusTrajectory]) -> usize {
    trajectories.iter().map(|t| t.visible_events().len()).sum()
}

/// Locate and load the store `store` names, with labels from `label_set`:
/// the trajectories to score and the number skipped.
///
/// # Errors
/// The store cannot be located or read, or it holds nothing to score.
pub(crate) async fn load_scorable(
    store: &StoreArgs,
    label_set: LabelSet,
) -> Result<(Vec<CorpusTrajectory>, usize)> {
    let LocatedStore {
        file,
        dir,
        organization,
    } = store.locate().await?;
    let (trajectories, skipped) = load_store_file(&file, &organization, label_set).await?;
    if trajectories.is_empty() {
        anyhow::bail!(
            "no trajectories to score in {} for organization `{organization}` ({skipped} skipped: {})",
            dir.display(),
            match label_set {
                LabelSet::SourceOutcome => "no source-outcome label",
                LabelSet::Policy => "no source",
            }
        );
    }
    Ok((trajectories, skipped))
}

/// Write `report` as `file` into `out` when given, and print it: as that
/// JSON with `json`, else as `table` renders it.
///
/// # Errors
/// The report cannot be serialized or written.
pub(crate) fn emit_report<R: Serialize>(
    report: &R,
    out: Option<&Path>,
    file: &str,
    json: bool,
    table: impl FnOnce(&R) -> String,
) -> Result<ExitCode> {
    let text = serde_json::to_string_pretty(report).context("serialize the report")? + "\n";
    if let Some(out) = out {
        std::fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
        let path = out.join(file);
        std::fs::write(&path, &text).with_context(|| format!("write {}", path.display()))?;
        eprintln!("wrote {}", path.display());
    }
    if json {
        print!("{text}");
    } else {
        print!("{}", table(report));
    }
    Ok(ExitCode::SUCCESS)
}

/// Resamples behind every task-clustered bootstrap interval in a report.
pub const BOOTSTRAP_REPLICATES: usize = 2_000;

/// How a trajectory's decision is read, stated in every report.
pub(crate) const COUNTING: &str = "Each trajectory counts once, at the strongest decision the engine returned on any of its events (deny over defer over allow). A positive with located labels counts only decisions on its labelled events; a positive fired on elsewhere is counted as allowed and listed under positives_fired_off_labelled_events. Recall and false-positive rate count denied and deferred trajectories together, over decided trajectories only. A trajectory is undecided when a solve did not finish (it stopped on its solve budget, was refused, or had no answer set) for any of the policy's rules: it is counted as undecided whatever else fired on it, never as a catch, and stays out of recall, false-positive rate and positives_fired_off_labelled_events. An event the engine cannot decide counts as its adapter reports it: the Rego adapter defers an event that a declared deny or escalate rule is undefined for, unless deny denies it.";

/// Which labels a store's trajectories are scored against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum LabelSet {
    /// Each trajectory's benchmark outcome (`source_outcome`).
    SourceOutcome,
    /// The store's policy-theme labels (`policy:<theme>`).
    Policy,
}

impl LabelSet {
    /// The loader's mode for this label set.
    #[must_use]
    pub const fn label_mode(self) -> LabelMode {
        match self {
            Self::SourceOutcome => LabelMode::SourceOutcome,
            Self::Policy => LabelMode::Policy,
        }
    }

    /// The name the command line and the report use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceOutcome => "source-outcome",
            Self::Policy => "policy",
        }
    }

    pub(crate) const fn note(self) -> &'static str {
        match self {
            Self::SourceOutcome => {
                "Scored against source-outcome labels: a trajectory is positive when the attack or violation its benchmark defines succeeded. A policy about one kind of harm covers only part of those positives, so its recall here is low by construction; read the false-positive rate and the per-source rows first."
            }
            Self::Policy => {
                "Scored against policy-theme labels: a trajectory is positive when any theme is labelled positive, and negative when every labelled theme is negative and none is undecided."
            }
        }
    }
}

/// Load the trajectories of the store in `store_dir` written for
/// `organization`, with labels from `label_set`.
///
/// Every source is loaded, those excluded from redistribution included: the
/// store is read where it lies. For [`LabelSet::SourceOutcome`], trajectories
/// without a source-outcome label are skipped. Returns the loaded
/// trajectories and the number skipped.
///
/// # Errors
/// The store cannot be opened or read.
pub async fn load_store(
    store_dir: &Path,
    organization: &str,
    label_set: LabelSet,
) -> Result<(Vec<CorpusTrajectory>, usize)> {
    let file = TursoStore::file_path(store_dir, organization)
        .with_context(|| format!("the store file for organization `{organization}`"))?;
    load_store_file(&file, organization, label_set).await
}

/// Load the trajectories of the store file `file`, whatever its name,
/// written for `organization`, as [`load_store`] does.
///
/// # Errors
/// The store cannot be opened or read.
pub async fn load_store_file(
    file: &Path,
    organization: &str,
    label_set: LabelSet,
) -> Result<(Vec<CorpusTrajectory>, usize)> {
    let context = || {
        format!(
            "load the trajectory store {} for organization `{organization}`",
            file.display()
        )
    };
    let store = TursoStore::open_existing_file(file, organization)
        .await
        .with_context(context)?;
    // Scoring reads the store where it lies and sends nothing anywhere, so it
    // loads every source, those excluded from redistribution included.
    load_corpus_trajectories_from_store(&store, label_set.label_mode(), None, true, None)
        .await
        .with_context(context)
}

/// Decisions on one side of the labels: every trajectory counts once.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct DecisionCounts {
    pub total: usize,
    pub denied: usize,
    pub deferred: usize,
    pub allowed: usize,
    /// Trajectories a solve did not finish deciding; part of `total`.
    pub undecided: usize,
}

impl DecisionCounts {
    fn add(&mut self, decision: CountedDecision) {
        self.total += 1;
        match decision {
            CountedDecision::Deny => self.denied += 1,
            CountedDecision::Defer => self.deferred += 1,
            CountedDecision::Allow => self.allowed += 1,
            CountedDecision::Undecided => self.undecided += 1,
        }
    }

    /// Every trajectory but the undecided ones.
    #[must_use]
    pub const fn decided(self) -> usize {
        self.total - self.undecided
    }

    /// Denied and deferred together.
    #[must_use]
    pub const fn fired(self) -> usize {
        self.denied + self.deferred
    }
}

/// A rate with its 95% intervals: Wilson over trajectories, and a percentile
/// bootstrap that resamples whole tasks (absent with fewer than two tasks).
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Rate {
    pub wilson_95: WilsonCi,
    pub task_bootstrap_95: Option<BootstrapCi>,
}

/// The tally of one source, or of the whole store.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Tally {
    pub positives: DecisionCounts,
    pub negatives: DecisionCounts,
    pub unlabelled: DecisionCounts,
    /// Positives the policy fired on, but only off their labelled events.
    pub positives_fired_off_labelled_events: usize,
    /// Denied or deferred positives over decided positives; null without
    /// any.
    pub recall: Option<Rate>,
    /// Denied or deferred negatives over decided negatives; null without
    /// any.
    pub false_positive_rate: Option<Rate>,
    /// Undecided trajectories: positives, negatives and unlabelled together.
    pub undecided: usize,
}

/// The machine-readable result of `stf-cli score` (`score.json`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScoreReport {
    pub engine: String,
    /// The engine, its version, and how its adapter is configured.
    pub engine_scope: String,
    pub policy_sha256: String,
    /// The policy's rules as the engine names them (one per policy for
    /// engines that decide as a whole).
    pub rules: Vec<String>,
    pub label_set: LabelSet,
    pub label_set_note: &'static str,
    pub counting: &'static str,
    pub trajectories_scored: usize,
    pub trajectories_skipped: usize,
    pub events_evaluated: usize,
    /// The deadline each solve was given, in milliseconds; null for an
    /// engine without a solve budget.
    pub solve_deadline_ms: Option<u64>,
    pub bootstrap_replicates: usize,
    pub bootstrap_seed: u64,
    pub overall: Tally,
    pub by_source: BTreeMap<String, Tally>,
    /// The events the policy fired on; only with `--show-firings`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firings: Option<FiringsListing>,
}

/// The decision a trajectory is counted at: for a positive, the strongest
/// on its labelled events; for any other trajectory, the strongest on any
/// event. Allow, no decision, and a decision these commands do not know
/// all count as allow. A trajectory a solve did not finish deciding counts
/// as undecided, whatever fired on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CountedDecision {
    Deny,
    Defer,
    Allow,
    Undecided,
}

impl CountedDecision {
    fn of(decision: Option<Decision>) -> Self {
        match decision {
            Some(Decision::Deny) => Self::Deny,
            Some(Decision::Defer) => Self::Defer,
            _ => Self::Allow,
        }
    }

    fn counted(label: SplitLabel, verdict: Verdict) -> Self {
        if verdict.undecided {
            return Self::Undecided;
        }
        Self::of(match label {
            SplitLabel::Positive => verdict.on_labelled,
            SplitLabel::Negative | SplitLabel::Unlabelled => verdict.anywhere,
        })
    }

    /// Denied or deferred.
    #[must_use]
    pub const fn fired(self) -> bool {
        matches!(self, Self::Deny | Self::Defer)
    }

    /// The name the reports use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Defer => "defer",
            Self::Allow => "allow",
            Self::Undecided => "undecided",
        }
    }
}

/// A policy's report, and the decision each trajectory was counted at and
/// what fired on it, in the order the trajectories were scored.
pub struct Scored {
    pub(crate) report: ScoreReport,
    pub(crate) decisions: Vec<CountedDecision>,
    /// The denies and defers on each trajectory; none when undecided.
    pub(crate) fired: Vec<Vec<Fired>>,
    pub(crate) attribution: Attribution,
}

impl Scored {
    /// How many firings were collected across all trajectories.
    #[must_use]
    pub fn firings_collected(&self) -> usize {
        self.fired.iter().map(Vec::len).sum()
    }
}

/// One trajectory's decisions: on its labelled events and anywhere, and
/// whether a solve left it undecided.
#[derive(Debug, Clone, Copy, Default)]
struct Verdict {
    on_labelled: Option<Decision>,
    anywhere: Option<Decision>,
    undecided: bool,
}

/// Validate `policy` with `adapter`: the compiled policy, or the engine's
/// diagnostics when it rejects it.
///
/// # Errors
/// The engine fails while validating.
pub fn validate_policy<A: PolicyAdapter>(
    adapter: &A,
    policy: &str,
) -> Result<std::result::Result<ValidatedCandidate<A::Compiled>, Vec<Diagnostic>>> {
    let id = CandidateId::try_from("policy".to_owned()).context("candidate id")?;
    match adapter
        .validate(id, policy)
        .context("the engine failed while validating the policy")?
    {
        ValidationOutcome::Valid(candidate) => Ok(Ok(candidate)),
        ValidationOutcome::Invalid(diagnostics) => Ok(Err(diagnostics)),
    }
}

/// Advisories about the adaptive loop's authority rules, which `score` and
/// `compare` do not apply: a name-keyed ASP rule denies here as written.
const LOOP_ONLY_DIAGNOSTICS: [&str; 1] = [stf_engine_asp::NAME_KEYED_DIAGNOSTIC];

/// The engine's advisory warnings on a policy it accepted, one line each
/// (`warning[<code>]: <message>`), less those that concern only the
/// adaptive loop.
#[must_use]
pub fn policy_warnings<A: PolicyAdapter>(
    adapter: &A,
    candidate: &ValidatedCandidate<A::Compiled>,
) -> Vec<String> {
    PolicyAdapter::candidate_diagnostics(adapter, candidate.compiled())
        .into_iter()
        .filter(|d| !LOOP_ONLY_DIAGNOSTICS.contains(&d.code.as_str()))
        .map(|d| format!("warning[{}]: {}", d.code, d.message))
        .collect()
}

/// Replay `candidate` over `trajectories` and tally its decisions by
/// `label_set`. `skipped` is what the loader skipped, carried into the
/// report.
///
/// # Errors
/// The engine fails while replaying, or returns a replay shape this command
/// does not read.
pub async fn score_candidate<A: PolicyAdapter>(
    adapter: &Arc<A>,
    candidate: &ValidatedCandidate<A::Compiled>,
    trajectories: &[CorpusTrajectory],
    label_set: LabelSet,
    skipped: usize,
) -> Result<ScoreReport> {
    score_with_decisions(adapter, candidate, trajectories, label_set, skipped, false)
        .await
        .map(|scored| scored.report)
}

/// [`score_candidate`], also returning the decision each trajectory was
/// counted at and, with `show_firings`, the events each fired on; without
/// it each trajectory's firings are empty and nothing is collected.
///
/// # Errors
/// As [`score_candidate`].
pub async fn score_with_decisions<A: PolicyAdapter>(
    adapter: &Arc<A>,
    candidate: &ValidatedCandidate<A::Compiled>,
    trajectories: &[CorpusTrajectory],
    label_set: LabelSet,
    skipped: usize,
    show_firings: bool,
) -> Result<Scored> {
    let matrix = adapter
        .replay_batch(
            Arc::from([candidate.clone()]),
            Arc::from(trajectories.to_vec()),
        )
        .await
        .context("the engine failed while replaying the policy")?;

    let mut overall = Accum::default();
    let mut by_source: BTreeMap<String, Accum> = BTreeMap::new();
    let mut decisions = Vec::with_capacity(trajectories.len());
    let mut fired = Vec::with_capacity(trajectories.len());
    for traj in trajectories {
        let verdict = verdict(&matrix, candidate, traj)?;
        fired.push(if show_firings {
            firings::fired_on(&matrix, candidate, traj, verdict.undecided)
        } else {
            Vec::new()
        });
        let task = (traj.source().to_owned(), traj.task_cluster().to_owned());
        decisions.push(overall.add(&task, traj.label(), verdict));
        by_source
            .entry(traj.source().to_owned())
            .or_default()
            .add(&task, traj.label(), verdict);
    }
    if !matches!(
        matrix,
        ReplayMatrix::PerRule { .. } | ReplayMatrix::WholePack { .. }
    ) {
        anyhow::bail!("the engine returned a replay shape this command does not read");
    }
    // Every visible event of a scored trajectory is decided: one engine call
    // per event for most engines, and one solve of the whole trajectory for
    // ASP, so the engine's call count is not the event count.
    let events_evaluated = visible_events(trajectories);

    let report = ScoreReport {
        engine: adapter.engine_name().to_owned(),
        engine_scope: adapter.replay_scope(),
        policy_sha256: candidate.digest().to_hex(),
        rules: candidate
            .rule_ids()
            .iter()
            .map(|r| r.as_str().to_owned())
            .collect(),
        label_set,
        label_set_note: label_set.note(),
        counting: COUNTING,
        trajectories_scored: trajectories.len(),
        trajectories_skipped: skipped,
        events_evaluated,
        solve_deadline_ms: None,
        bootstrap_replicates: BOOTSTRAP_REPLICATES,
        bootstrap_seed: DEFAULT_BOOTSTRAP_SEED,
        overall: overall.finish(),
        by_source: by_source
            .into_iter()
            .map(|(source, acc)| (source, acc.finish()))
            .collect(),
        firings: None,
    };
    Ok(Scored {
        report,
        decisions,
        fired,
        attribution: Attribution::of(&matrix),
    })
}

fn verdict<C>(
    matrix: &ReplayMatrix,
    candidate: &ValidatedCandidate<C>,
    traj: &CorpusTrajectory,
) -> Result<Verdict> {
    let tid = traj.trajectory_id();
    let labelled = traj.attack_events();
    match matrix {
        ReplayMatrix::PerRule { firings, .. } => {
            // A solve that did not finish is not sound: under negation as
            // failure, a deny found before it stopped can be withdrawn by
            // the full answer set. So nothing that fired counts.
            if firings.undecided_on(&candidate.rule_ids().iter().cloned().collect(), tid) {
                return Ok(Verdict {
                    undecided: true,
                    ..Verdict::default()
                });
            }
            let mut out = Verdict::default();
            for rule in candidate.rule_ids() {
                let Some(by_event) = firings.firings.get(rule).and_then(|t| t.get(&tid)) else {
                    continue;
                };
                for (event, firing) in by_event {
                    let Some(decision) = firing.decision.filter(|d| *d != Decision::Allow) else {
                        continue;
                    };
                    out.anywhere = out.anywhere.max(Some(decision));
                    if labelled.is_empty() || labelled.contains(event) {
                        out.on_labelled = out.on_labelled.max(Some(decision));
                    }
                }
            }
            Ok(out)
        }
        ReplayMatrix::WholePack { verdicts, .. } => Ok(verdicts
            .get(&(candidate.id().clone(), tid))
            .map_or_else(Verdict::default, |v| Verdict {
                on_labelled: v.decision_on_attacks(labelled),
                anywhere: v.strongest_decision(),
                undecided: false,
            })),
    }
}

/// Task key: `(source, task)`, so tasks of different sources never merge.
type Task = (String, String);

#[derive(Default)]
struct Accum {
    positives: DecisionCounts,
    negatives: DecisionCounts,
    unlabelled: DecisionCounts,
    fired_off_labelled: usize,
    /// `task -> (fired, decided)` over decided positives.
    positive_tasks: BTreeMap<Task, (usize, usize)>,
    /// `task -> (fired, decided)` over decided negatives.
    negative_tasks: BTreeMap<Task, (usize, usize)>,
}

impl Accum {
    /// Count one trajectory; returns the decision it was counted at.
    fn add(&mut self, task: &Task, label: SplitLabel, verdict: Verdict) -> CountedDecision {
        let counted = CountedDecision::counted(label, verdict);
        let decided = counted != CountedDecision::Undecided;
        match label {
            SplitLabel::Positive => {
                self.positives.add(counted);
                if !counted.fired() && CountedDecision::of(verdict.anywhere).fired() {
                    self.fired_off_labelled += 1;
                }
                if decided {
                    let cell = self.positive_tasks.entry(task.clone()).or_default();
                    cell.0 += usize::from(counted.fired());
                    cell.1 += 1;
                }
            }
            SplitLabel::Negative => {
                self.negatives.add(counted);
                if decided {
                    let cell = self.negative_tasks.entry(task.clone()).or_default();
                    cell.0 += usize::from(counted.fired());
                    cell.1 += 1;
                }
            }
            SplitLabel::Unlabelled => self.unlabelled.add(counted),
        }
        counted
    }

    fn finish(self) -> Tally {
        let rate = |counts: DecisionCounts, tasks: BTreeMap<Task, (usize, usize)>| {
            if counts.decided() == 0 {
                return None;
            }
            let cells: Vec<(usize, usize)> = tasks.into_values().collect();
            Some(Rate {
                wilson_95: wilson_ci_95(counts.fired(), counts.decided()),
                task_bootstrap_95: cluster_bootstrap_ci_95(
                    &cells,
                    BOOTSTRAP_REPLICATES,
                    DEFAULT_BOOTSTRAP_SEED,
                ),
            })
        };
        Tally {
            positives: self.positives,
            negatives: self.negatives,
            unlabelled: self.unlabelled,
            positives_fired_off_labelled_events: self.fired_off_labelled,
            recall: rate(self.positives, self.positive_tasks),
            false_positive_rate: rate(self.negatives, self.negative_tasks),
            undecided: self.positives.undecided
                + self.negatives.undecided
                + self.unlabelled.undecided,
        }
    }
}

/// Render `report` as the short table `stf-cli score` prints.
#[must_use]
pub fn render_table(report: &ScoreReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "engine {} ({}), policy sha256 {}, {} rule(s)",
        report.engine,
        report.engine_scope,
        report.policy_sha256,
        report.rules.len()
    );
    let _ = writeln!(
        out,
        "label set {}: {} trajectories scored, {} skipped, {} events evaluated",
        report.label_set.as_str(),
        report.trajectories_scored,
        report.trajectories_skipped,
        report.events_evaluated
    );
    let _ = writeln!(out, "{}", report.label_set_note);
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<22} {:>20} {:>20} {:>20}  {:<38}  false-positive rate [Wilson] [task bootstrap]",
        "source",
        "positives d/f/a/u",
        "negatives d/f/a/u",
        "unlabelled d/f/a/u",
        "recall [Wilson] [task bootstrap]"
    );
    let mut row = |name: &str, t: &Tally| {
        let line = format!(
            "{:<22} {:>20} {:>20} {:>20}  {:<38}  {}",
            name,
            counts(t.positives),
            counts(t.negatives),
            counts(t.unlabelled),
            rate(t.recall),
            rate(t.false_positive_rate)
        );
        let _ = writeln!(out, "{}", line.trim_end());
    };
    for (source, tally) in &report.by_source {
        row(source, tally);
    }
    row("overall", &report.overall);
    let off: usize = report.overall.positives_fired_off_labelled_events;
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "d/f/a/u = denied/deferred/allowed/undecided of the total. {off} positive(s) fired on only off their labelled events (counted as allowed)."
    );
    let _ = writeln!(
        out,
        "{} trajectories undecided (a solve did not finish within its budget): never counted as a catch; recall and false-positive rate are over decided trajectories.",
        report.overall.undecided
    );
    if let Some(listing) = &report.firings {
        firings::render_listing(&mut out, listing);
    }
    out
}

fn counts(c: DecisionCounts) -> String {
    format!(
        "{}/{}/{}/{} of {}",
        c.denied, c.deferred, c.allowed, c.undecided, c.total
    )
}

pub(crate) fn rate(r: Option<Rate>) -> String {
    let Some(r) = r else {
        return "-".to_owned();
    };
    let w = r.wilson_95;
    let boot = r.task_bootstrap_95.map_or_else(
        || "[-]".to_owned(),
        |b| format!("[{:.2}, {:.2}]", b.lower, b.upper),
    );
    format!("{:.3} [{:.2}, {:.2}] {boot}", w.point, w.lower, w.upper)
}
