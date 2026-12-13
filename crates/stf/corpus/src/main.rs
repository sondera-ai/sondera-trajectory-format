//! `benchmark-load`: record benchmark trajectories, with their labels as
//! external judgments, into a local Turso file per organization.

use anyhow::{Result, bail};
use clap::Parser;
use sondera_trajectory_corpus::{Input, Options, Selection, load_corpus_reporting};
use sondera_trajectory_transcript::Timestamp;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::time::Duration;

/// Load raw datasets (`--raw <dir>/<source>/...`) or a per-dataset store
/// directory (`--export <dir>`, its `stores/`) into `<out>/<organization>.db`
/// across the four-layer STF stack (Transcript, Trajectory, Derivation;
/// Substrate reserved), with each label recorded as an external judgment.
/// `--manifest` confines the load to the trajectories a selection names, so
/// several sources' chosen runs land in one store. Rerunning is idempotent.
/// Excluded sources (personal, unlicensed or redistribution-restricted
/// datasets) are refused.
#[derive(Debug, Parser)]
#[command(name = "benchmark-load")]
struct Args {
    /// Raw datasets, one subdirectory per source.
    #[arg(long, conflicts_with = "export", required_unless_present = "export")]
    raw: Option<PathBuf>,

    /// A per-dataset store export directory (`<dir>/stores/`).
    #[arg(long)]
    export: Option<PathBuf>,

    /// The organization the trajectories are imported under.
    #[arg(long)]
    organization: String,

    /// The directory holding `<organization>.db`.
    #[arg(long)]
    out: PathBuf,

    /// A source to load; every non-excluded source when none is named.
    #[arg(long = "source")]
    sources: Vec<String>,

    /// Load only the trajectories this JSON Lines manifest names, one
    /// `{"source": ..., "source_trajectory": ...}` object per line, and only
    /// their sources. A trajectory the input lacks fails the load.
    #[arg(long)]
    manifest: Option<PathBuf>,

    /// Load this many trajectories per source, chosen by a stable hash.
    #[arg(long)]
    sample: Option<usize>,

    /// Normalize and count what would be loaded; write nothing.
    #[arg(long)]
    dry_run: bool,

    /// Where to keep which trajectories are loaded; a rerun resumes after them.
    #[arg(long)]
    checkpoint: Option<PathBuf>,

    /// Also write the report as JSON here.
    #[arg(long)]
    report_json: Option<PathBuf>,

    /// The recorder clock, RFC 3339. Fix it so a rebuild records the same
    /// rows with the same timestamps; the wall clock when absent.
    #[arg(long)]
    clock: Option<Timestamp>,

    /// After loading, checkpoint the store and write `SEAL.json` beside it:
    /// the file's SHA-256, row counts and the selection manifests loaded.
    #[arg(long, requires = "clock")]
    seal: bool,

    /// SHA-256 of an earlier selection manifest loaded into the same store,
    /// recorded in the seal before this load's own.
    #[arg(long = "sealed-with")]
    earlier_selections: Vec<String>,

    /// The git commit of this build, recorded in the seal.
    #[arg(long)]
    loader_commit: Option<String>,

    /// Threads normalizing at once; the machine's parallelism when absent.
    /// The store is the same whatever the number.
    #[arg(long)]
    workers: Option<NonZeroUsize>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let input = match (args.raw, args.export) {
        (Some(raw), None) => Input::Raw(raw),
        (None, Some(export)) => Input::DatasetStores(export),
        _ => bail!("pass exactly one of --raw and --export"),
    };
    let mut selections = args.earlier_selections.clone();
    let selection = match &args.manifest {
        Some(path) => {
            let text = tokio::fs::read_to_string(path).await?;
            selections.push(sondera_trajectory_corpus::sha256_hex(text.as_bytes()));
            Some(Selection::from_jsonl(&path.display().to_string(), &text)?)
        }
        None => None,
    };
    let clock = args.clock.unwrap_or_else(Timestamp::now);
    let (out, organization) = (args.out.clone(), args.organization.clone());
    let options = Options {
        input,
        organization: args.organization,
        out: args.out,
        sources: args.sources,
        selection,
        sample: args.sample,
        dry_run: args.dry_run,
        checkpoint: args.checkpoint,
        clock,
        workers: args.workers,
    };
    let report = load_corpus_reporting(&options, Duration::from_secs(60)).await?;
    print!("{report}");
    if let Some(path) = args.report_json {
        tokio::fs::write(&path, serde_json::to_vec_pretty(&report)?).await?;
    }
    if args.seal && !args.dry_run {
        let seal = sondera_trajectory_corpus::seal_merged(
            &out,
            &organization,
            clock,
            selections,
            args.loader_commit,
        )
        .await?;
        eprintln!("sealed {} sha256 {}", seal.file, seal.sha256);
    }
    Ok(())
}
