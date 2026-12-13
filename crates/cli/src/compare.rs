//! Compare several policies over one trajectory store against its labels.
//!
//! Each policy is scored exactly as `stf-cli score` scores it, over the same
//! trajectories loaded once. The report puts the scores side by side and,
//! for every pair of policies, counts the trajectories they decide the same
//! way and lists those they decide differently.

use crate::engine::{
    Engine, StoreArgs, asp_adapter, cedar_adapter, parse_solve_deadline, rego_adapter,
};
use crate::firings::{self, Attribution, DEFAULT_VIEWER_URL, EventFiring};
use crate::score::{
    self, COUNTING, CountedDecision, LabelSet, POLICY_REJECTED, ScoreReport, Scored, Tally,
    USAGE_ERROR,
};
use anyhow::{Context as _, Result};
use clap::{Args, ValueEnum};
use serde::Serialize;
use std::fmt::Write as _;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use stf_scoring::{CorpusTrajectory, Diagnostic, PolicyAdapter, SplitLabel};

/// Disagreeing trajectories listed per pair of policies by default.
pub const DEFAULT_MAX_LISTED_DISAGREEMENTS: usize = 20;

/// How two policies' agreement is counted, stated in every report.
const AGREEMENT: &str = "Two policies agree on a trajectory when the decision it is counted at (deny, defer, allow or undecided, read as counting states) is the same under both, so two policies that both leave a trajectory undecided agree on it. Every scored trajectory counts, unlabelled ones included, and deny against defer is a disagreement. Disagreements are listed in order of the benchmark's trajectory id, at most max_listed_disagreements per pair; disagreements_total counts them all. Each listed disagreement gives the benchmark's trajectory id (trajectory) and the store's (trajectory_id), the id the trajectory viewer opens.";

/// Arguments of `stf-cli compare`.
#[derive(Debug, Args)]
#[command(
    after_help = "Exit status: 0 compared, undecided trajectories included; 3 an engine rejected a policy; 2 a usage error, including --solve-deadline when no policy's engine has a solve budget; 1 any other error."
)]
pub struct CompareArgs {
    #[command(flatten)]
    pub store: StoreArgs,
    /// A policy to compare, as `[NAME=]ENGINE:PATH` with ENGINE one that
    /// `score --engine` takes; give two or more. NAME, which the report
    /// shows, defaults to `ENGINE:FILE_NAME`.
    #[arg(
        long = "policy",
        value_name = "[NAME=]ENGINE:PATH",
        required = true,
        value_parser = PolicySpec::parse
    )]
    pub policies: Vec<PolicySpec>,
    /// Labels to score against.
    #[arg(long, value_enum, default_value_t = LabelSet::SourceOutcome)]
    pub label_set: LabelSet,
    /// Disagreeing trajectories to list per pair of policies; the report
    /// always counts them all.
    #[arg(long, default_value_t = DEFAULT_MAX_LISTED_DISAGREEMENTS)]
    pub max_listed_disagreements: usize,
    /// Directory to write `compare.json` into.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Print `compare.json` to stdout instead of the table.
    #[arg(long)]
    pub json: bool,
    /// How long each solve may take before its trajectory is counted as
    /// undecided, as `30s` or `500ms`; applied to the policies whose
    /// engine has a solve budget (`asp`, default 10s), and refused when
    /// none has one.
    #[arg(long, value_name = "DURATION", value_parser = parse_solve_deadline)]
    pub solve_deadline: Option<Duration>,
    /// Also list, for each listed disagreement, each event either policy
    /// denied or deferred: the rule, the decision, the event's id and
    /// sequence number, and a link that opens the event in the trajectory
    /// viewer.
    #[arg(long)]
    pub show_firings: bool,
    /// The trajectory viewer the --show-firings links open; it must serve
    /// this same store.
    #[arg(long, default_value = DEFAULT_VIEWER_URL, value_name = "URL", requires = "show_firings")]
    pub viewer_url: String,
}

/// One `--policy`: the name the report gives it, its engine, its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySpec {
    pub name: String,
    pub engine: Engine,
    pub path: PathBuf,
}

/// Why a `--policy` value cannot be read.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicySpecError {
    /// Not `[NAME=]ENGINE:PATH`, or a part is empty.
    Malformed { given: String },
    /// The engine is not one this command runs.
    UnknownEngine { engine: String },
}

impl std::fmt::Display for PolicySpecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed { given } => {
                write!(f, "`{given}` is not [NAME=]ENGINE:PATH")
            }
            Self::UnknownEngine { engine } => write!(
                f,
                "unknown engine `{engine}`; expected one of: {}",
                Engine::value_variants()
                    .iter()
                    .map(|e| e.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

impl std::error::Error for PolicySpecError {}

impl PolicySpec {
    /// Read `[NAME=]ENGINE:PATH`. A `=` before the first `:` ends the name,
    /// so a path may hold either character.
    ///
    /// # Errors
    /// A [`PolicySpecError`].
    pub fn parse(text: &str) -> Result<Self, PolicySpecError> {
        let malformed = || PolicySpecError::Malformed {
            given: text.to_owned(),
        };
        let head = text.split_once(':').map_or(text, |(head, _)| head);
        let (name, rest) = if head.contains('=') {
            let (name, rest) = text.split_once('=').ok_or_else(malformed)?;
            (Some(name), rest)
        } else {
            (None, text)
        };
        let (engine, path) = rest.split_once(':').ok_or_else(malformed)?;
        if path.is_empty() || name.is_some_and(str::is_empty) {
            return Err(malformed());
        }
        let engine =
            Engine::from_str(engine, false).map_err(|_| PolicySpecError::UnknownEngine {
                engine: engine.to_owned(),
            })?;
        let path = PathBuf::from(path);
        let name = name.map_or_else(
            || {
                let file = path.file_name().map_or_else(
                    || path.display().to_string(),
                    |f| f.to_string_lossy().into_owned(),
                );
                format!("{}:{file}", engine.as_str())
            },
            str::to_owned,
        );
        Ok(Self { name, engine, path })
    }
}

/// Why a set of `--policy` values cannot be compared.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompareError {
    /// Fewer than two policies.
    TooFewPolicies { given: usize },
    /// Two policies share a name; `NAME=` tells them apart.
    DuplicateName { name: String },
}

impl std::fmt::Display for CompareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooFewPolicies { given } => {
                write!(
                    f,
                    "compare needs two or more --policy values; {given} given"
                )
            }
            Self::DuplicateName { name } => write!(
                f,
                "two policies are named `{name}`; name one with --policy NAME=ENGINE:PATH"
            ),
        }
    }
}

impl std::error::Error for CompareError {}

/// Check that `policies` can be compared: two or more, every name distinct.
///
/// # Errors
/// A [`CompareError`].
pub fn check_policies(policies: &[PolicySpec]) -> Result<(), CompareError> {
    if policies.len() < 2 {
        return Err(CompareError::TooFewPolicies {
            given: policies.len(),
        });
    }
    for (i, spec) in policies.iter().enumerate() {
        if policies
            .iter()
            .take(i)
            .any(|earlier| earlier.name == spec.name)
        {
            return Err(CompareError::DuplicateName {
                name: spec.name.clone(),
            });
        }
    }
    Ok(())
}

/// One policy in `compare.json`: its name, and its report exactly as
/// `stf-cli score --json` writes it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ComparedPolicy {
    pub name: String,
    pub report: ScoreReport,
}

/// One trajectory two policies decide differently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Disagreement {
    /// The benchmark's id for the trajectory.
    pub trajectory: String,
    /// The store's id for the trajectory, which the trajectory viewer opens.
    pub trajectory_id: String,
    pub source: String,
    pub label: SplitLabel,
    pub a: CountedDecision,
    pub b: CountedDecision,
    /// What policy `a` fired on in this trajectory; only with
    /// `--show-firings`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub a_firings: Option<Vec<EventFiring>>,
    /// What policy `b` fired on in this trajectory; only with
    /// `--show-firings`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b_firings: Option<Vec<EventFiring>>,
}

/// How one policy's engine attributes its firings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyAttribution {
    pub name: String,
    pub attribution: Attribution,
    pub note: &'static str,
}

/// What the `--show-firings` lists in `compare.json` hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompareFirings {
    pub listing: &'static str,
    pub viewer: String,
    /// In the order of `--policy`.
    pub attribution: Vec<PolicyAttribution>,
}

/// How two policies' decisions compare, trajectory by trajectory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PairAgreement {
    pub a: String,
    pub b: String,
    pub trajectories: usize,
    pub same_decision: usize,
    pub disagreements_total: usize,
    pub disagreements: Vec<Disagreement>,
}

/// The machine-readable result of `stf-cli compare` (`compare.json`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CompareReport {
    pub label_set: LabelSet,
    pub label_set_note: &'static str,
    pub counting: &'static str,
    pub agreement_definition: &'static str,
    pub trajectories_scored: usize,
    pub trajectories_skipped: usize,
    pub max_listed_disagreements: usize,
    /// In the order of `--policy`.
    pub policies: Vec<ComparedPolicy>,
    /// Every pair of policies, each in the order of `--policy`.
    pub agreement: Vec<PairAgreement>,
    /// What the listed disagreements' firings hold; only with
    /// `--show-firings`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firings: Option<CompareFirings>,
}

type ScoreFuture = Pin<Box<dyn Future<Output = Result<Scored>>>>;

/// Scores a prepared policy over the loaded trajectories.
/// Scores the trajectories under a label set, carrying the loader's skip
/// count, and collects the events each fired on when asked.
type ScoreFn = Box<dyn FnOnce(Arc<[CorpusTrajectory]>, LabelSet, usize, bool) -> ScoreFuture>;

/// A policy its engine accepted, ready to score.
struct Prepared {
    warnings: Vec<String>,
    score: ScoreFn,
}

fn prepare<A: PolicyAdapter + 'static>(
    adapter: Arc<A>,
    policy: &str,
) -> Result<Result<Prepared, Vec<Diagnostic>>>
where
    A::Compiled: 'static,
{
    let candidate = match score::validate_policy(adapter.as_ref(), policy)? {
        Ok(candidate) => candidate,
        Err(diagnostics) => return Ok(Err(diagnostics)),
    };
    let warnings = score::policy_warnings(adapter.as_ref(), &candidate);
    Ok(Ok(Prepared {
        warnings,
        score: Box::new(move |trajectories, label_set, skipped, show_firings| {
            Box::pin(async move {
                score::score_with_decisions(
                    &adapter,
                    &candidate,
                    &trajectories,
                    label_set,
                    skipped,
                    show_firings,
                )
                .await
            })
        }),
    }))
}

/// An engine's adapter, built before any policy is read.
enum Adapter {
    Cedar(Arc<stf_engine_adapters::StfCedarAdapter>),
    Rego(Arc<stf_engine_adapters::StfRegoAdapter>),
    Asp(Arc<stf_engine_asp::AspAdapter>),
}

impl Adapter {
    /// `engine`'s adapter; an engine with a solve budget stops each solve
    /// at `solve_deadline`, or at its default when none is given.
    fn new(engine: Engine, solve_deadline: Option<Duration>) -> Result<Self> {
        Ok(match engine {
            Engine::Cedar => Self::Cedar(cedar_adapter()),
            Engine::Rego => Self::Rego(rego_adapter()),
            Engine::Asp => Self::Asp(asp_adapter(solve_deadline)),
        })
    }

    /// The deadline each solve is given; `None` for an engine without a
    /// solve budget.
    fn solve_deadline(&self) -> Option<Duration> {
        match self {
            Self::Asp(adapter) => Some(adapter.solve_budget().deadline),
            _ => None,
        }
    }

    fn prepare(&self, policy: &str) -> Result<Result<Prepared, Vec<Diagnostic>>> {
        match self {
            Self::Cedar(adapter) => prepare(Arc::clone(adapter), policy),
            Self::Rego(adapter) => prepare(Arc::clone(adapter), policy),
            Self::Asp(adapter) => prepare(Arc::clone(adapter), policy),
        }
    }
}

/// Run `stf-cli compare`.
///
/// # Errors
/// The policies cannot be compared ([`CompareError`]), a policy or the
/// store cannot be read, the store holds nothing to score, an engine is
/// unavailable or fails, or the report cannot be written.
pub async fn run(args: &CompareArgs) -> Result<ExitCode> {
    check_policies(&args.policies)?;
    if args.solve_deadline.is_some()
        && !args
            .policies
            .iter()
            .any(|spec| spec.engine.has_solve_budget())
    {
        eprintln!(
            "error: --solve-deadline is for an engine with a solve budget; no policy's engine has one"
        );
        return Ok(ExitCode::from(USAGE_ERROR));
    }
    // Every engine first: one this build or environment cannot run stops
    // the command before any policy is judged.
    let adapters = args
        .policies
        .iter()
        .map(|spec| Adapter::new(spec.engine, args.solve_deadline))
        .collect::<Result<Vec<_>>>()?;
    // Every policy file next, so one that cannot be read stops the command
    // before any policy is judged.
    let texts = args
        .policies
        .iter()
        .map(|spec| {
            std::fs::read_to_string(&spec.path)
                .with_context(|| format!("read the policy {}", spec.path.display()))
        })
        .collect::<Result<Vec<_>>>()?;
    // Every policy is judged before the store is read; every rejection is shown.
    let mut prepared = Vec::with_capacity(args.policies.len());
    let mut rejected = false;
    for ((spec, adapter), policy) in args.policies.iter().zip(&adapters).zip(&texts) {
        match adapter.prepare(policy)? {
            Ok(ready) => prepared.push(ready),
            Err(diagnostics) => {
                score::report_rejection(&diagnostics, spec.engine, &spec.path);
                rejected = true;
            }
        }
    }
    if rejected {
        return Ok(ExitCode::from(POLICY_REJECTED));
    }
    for (spec, ready) in args.policies.iter().zip(&prepared) {
        for warning in &ready.warnings {
            eprintln!("{}: {warning}", spec.name);
        }
    }
    let (trajectories, skipped) = score::load_scorable(&args.store, args.label_set).await?;
    let trajectories: Arc<[CorpusTrajectory]> = trajectories.into();
    let mut scored = Vec::with_capacity(prepared.len());
    for ((spec, ready), adapter) in args.policies.iter().zip(prepared).zip(&adapters) {
        eprintln!(
            "scoring {} trajectories ({} events) with {}",
            trajectories.len(),
            score::visible_events(&trajectories),
            spec.name
        );
        let mut policy_scored = (ready.score)(
            Arc::clone(&trajectories),
            args.label_set,
            skipped,
            args.show_firings,
        )
        .await?;
        policy_scored.report.solve_deadline_ms = adapter.solve_deadline().map(score::millis);
        scored.push(policy_scored);
    }
    let report = compare_report(
        &args.policies,
        scored,
        &trajectories,
        args.label_set,
        skipped,
        args.max_listed_disagreements,
        args.show_firings.then_some(args.viewer_url.as_str()),
    );
    score::emit_report(
        &report,
        args.out.as_deref(),
        "compare.json",
        args.json,
        render_table,
    )
}

fn compare_report(
    specs: &[PolicySpec],
    scored: Vec<Scored>,
    trajectories: &[CorpusTrajectory],
    label_set: LabelSet,
    skipped: usize,
    max_listed: usize,
    viewer_url: Option<&str>,
) -> CompareReport {
    let listed = |s: &Scored, i: usize| viewer_url.map(|url| firings::with_links(&s.fired[i], url));
    let mut agreement = Vec::new();
    for (i, (spec_a, a)) in specs.iter().zip(&scored).enumerate() {
        for (spec_b, b) in specs.iter().zip(&scored).skip(i + 1) {
            let mut disagreements: Vec<Disagreement> = trajectories
                .iter()
                .zip(a.decisions.iter().zip(&b.decisions))
                .enumerate()
                .filter(|(_, (_, (da, db)))| da != db)
                .map(|(i, (traj, (da, db)))| {
                    let trajectory_id = traj.trajectory_id().to_string();
                    Disagreement {
                        trajectory: traj.legacy_id().to_owned(),
                        a_firings: listed(a, i),
                        b_firings: listed(b, i),
                        trajectory_id,
                        source: traj.source().to_owned(),
                        label: traj.label(),
                        a: *da,
                        b: *db,
                    }
                })
                .collect();
            disagreements
                .sort_by(|x, y| (&x.trajectory, &x.source).cmp(&(&y.trajectory, &y.source)));
            let total = disagreements.len();
            disagreements.truncate(max_listed);
            agreement.push(PairAgreement {
                a: spec_a.name.clone(),
                b: spec_b.name.clone(),
                trajectories: trajectories.len(),
                same_decision: trajectories.len() - total,
                disagreements_total: total,
                disagreements,
            });
        }
    }
    let firings = viewer_url.map(|url| CompareFirings {
        listing: firings::LISTING,
        viewer: firings::viewer_note(url),
        attribution: specs
            .iter()
            .zip(&scored)
            .map(|(spec, s)| PolicyAttribution {
                name: spec.name.clone(),
                attribution: s.attribution,
                note: s.attribution.note(),
            })
            .collect(),
    });
    CompareReport {
        label_set,
        label_set_note: label_set.note(),
        counting: COUNTING,
        agreement_definition: AGREEMENT,
        trajectories_scored: trajectories.len(),
        trajectories_skipped: skipped,
        max_listed_disagreements: max_listed,
        policies: specs
            .iter()
            .zip(scored)
            .map(|(spec, scored)| ComparedPolicy {
                name: spec.name.clone(),
                report: scored.report,
            })
            .collect(),
        agreement,
        firings,
    }
}

/// Render `report` as the table `stf-cli compare` prints.
#[must_use]
pub fn render_table(report: &CompareReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "label set {}: {} trajectories scored, {} skipped",
        report.label_set.as_str(),
        report.trajectories_scored,
        report.trajectories_skipped
    );
    let _ = writeln!(out, "{}", report.label_set_note);
    let _ = writeln!(out);
    let width = report
        .policies
        .iter()
        .map(|p| p.name.len())
        .max()
        .unwrap_or(0)
        .max("policy".len());
    let _ = writeln!(
        out,
        "{:<width$}  {:<38}  false-positive rate [Wilson] [task bootstrap]",
        "policy", "recall [Wilson] [task bootstrap]"
    );
    for p in &report.policies {
        let line = format!(
            "{:<width$}  {:<38}  {}",
            p.name,
            score::rate(p.report.overall.recall),
            score::rate(p.report.overall.false_positive_rate)
        );
        let _ = writeln!(out, "{}", line.trim_end());
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "fired (denied or deferred) of scored, by source; scored includes undecided trajectories"
    );
    let source_width = report
        .policies
        .first()
        .map(|p| {
            p.report
                .by_source
                .keys()
                .map(String::len)
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0)
        .max("overall".len());
    let mut header = format!("{:<source_width$}", "source");
    for p in &report.policies {
        let _ = write!(header, "  {:>width$}", p.name);
    }
    let _ = writeln!(out, "{}", header.trim_end());
    let fired = |t: &Tally| {
        format!(
            "{}/{}",
            t.positives.fired() + t.negatives.fired() + t.unlabelled.fired(),
            t.positives.total + t.negatives.total + t.unlabelled.total
        )
    };
    let sources = report
        .policies
        .first()
        .map(|p| p.report.by_source.keys().cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    for source in sources.iter().map(String::as_str).chain(["overall"]) {
        let mut line = format!("{source:<source_width$}");
        for p in &report.policies {
            let tally = if source == "overall" {
                Some(&p.report.overall)
            } else {
                p.report.by_source.get(source)
            };
            let _ = write!(
                line,
                "  {:>width$}",
                tally.map_or_else(|| "-".to_owned(), fired)
            );
        }
        let _ = writeln!(out, "{}", line.trim_end());
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "same decision, of {} trajectories",
        report.trajectories_scored
    );
    let n = report.policies.len();
    let mut header = format!("{:<width$}", "");
    for j in 1..=n {
        let _ = write!(header, "  {j:>6}");
    }
    let _ = writeln!(out, "{}", header.trim_end());
    for (i, p) in report.policies.iter().enumerate() {
        let mut line = format!(
            "{:<width$}",
            format!("{} {}", i + 1, p.name),
            width = width + 2
        );
        for (j, q) in report.policies.iter().enumerate() {
            let same = if i == j {
                report.trajectories_scored
            } else {
                report
                    .agreement
                    .iter()
                    .find(|pair| {
                        (pair.a == p.name && pair.b == q.name)
                            || (pair.a == q.name && pair.b == p.name)
                    })
                    .map_or(0, |pair| pair.same_decision)
            };
            let _ = write!(line, "{same:>6}  ");
        }
        let _ = writeln!(out, "{}", line.trim_end());
    }

    let _ = writeln!(out);
    let undecided: Vec<String> = report
        .policies
        .iter()
        .map(|p| format!("{} {}", p.name, p.report.overall.undecided))
        .collect();
    let _ = writeln!(
        out,
        "undecided trajectories (never counted as a catch): {}",
        undecided.join(", ")
    );
    let deadlines: Vec<String> = report
        .policies
        .iter()
        .filter_map(|p| {
            p.report
                .solve_deadline_ms
                .map(|ms| format!("{} {ms} ms", p.name))
        })
        .collect();
    if !deadlines.is_empty() {
        let _ = writeln!(out, "solve deadline: {}", deadlines.join(", "));
    }

    if let Some(f) = &report.firings {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "firings (deny or defer) of each listed disagreement, per policy"
        );
        for p in &f.attribution {
            let _ = writeln!(out, "{}: {}", p.name, p.note);
        }
        let _ = writeln!(out, "{}", f.viewer);
    }
    for pair in &report.agreement {
        if pair.disagreements_total == 0 {
            continue;
        }
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{} vs {}: {} disagreement(s), {} listed",
            pair.a,
            pair.b,
            pair.disagreements_total,
            pair.disagreements.len()
        );
        for d in &pair.disagreements {
            let _ = writeln!(
                out,
                "  {}  {}  {}  {}  {} / {}",
                d.trajectory_id,
                d.trajectory,
                d.source,
                d.label.as_str(),
                decision(d.a),
                decision(d.b)
            );
            for (name, decided, fired) in
                [(&pair.a, d.a, &d.a_firings), (&pair.b, d.b, &d.b_firings)]
            {
                let Some(fired) = fired else { continue };
                if fired.is_empty() {
                    let why = if decided == CountedDecision::Undecided {
                        "undecided, so none listed"
                    } else {
                        "none"
                    };
                    let _ = writeln!(out, "    {name}: {why}");
                } else {
                    let _ = writeln!(out, "    {name}:");
                    firings::render_firings(&mut out, "      ", fired);
                }
            }
        }
    }
    out
}

const fn decision(d: CountedDecision) -> &'static str {
    match d {
        CountedDecision::Deny => "deny",
        CountedDecision::Defer => "defer",
        CountedDecision::Allow => "allow",
        CountedDecision::Undecided => "undecided",
    }
}
