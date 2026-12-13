//! `corpus-export`: normalize raw benchmark datasets into sealed per-dataset
//! Turso stores under `<out>/stores/`, with `STORE_MANIFEST.json`,
//! `stats.json`, and `STATS.md`.

use anyhow::Result;
use clap::Parser;
use sondera_trajectory_corpus::{ExportProvenance, StoreManifest, build_dataset_stores_with};
use sondera_trajectory_transcript::Timestamp;
use std::num::NonZeroUsize;
use std::path::PathBuf;

/// Normalize raw datasets (`--raw <dir>/<source>/...`) into sealed
/// per-dataset Turso stores (`<out>/stores/dataset__<source>.db`) across the
/// four-layer STF stack (Transcript, Trajectory, Derivation; Substrate
/// reserved), writing `<out>/stores/STORE_MANIFEST.json`, `<out>/stats.json`,
/// and `<out>/STATS.md`.
///
/// Excluded sources (personal, unlicensed or redistribution-restricted
/// datasets) are skipped unless explicitly opted in with
/// `--include-excluded-local` for local-only stores.
#[derive(Debug, Parser)]
#[command(name = "corpus-export")]
struct Args {
    /// Raw datasets root directory (`<raw>/<source>/...`).
    #[arg(long)]
    raw: PathBuf,

    /// Output directory receiving `<out>/stores/`, `stats.json`, and `STATS.md`.
    #[arg(long)]
    out: PathBuf,

    /// Specific sources to build (repeatable); every non-excluded source under
    /// `--raw` when omitted.
    #[arg(long = "source", value_name = "SOURCE")]
    sources: Vec<String>,

    /// Git commit SHA of the exporter build recorded in `STORE_MANIFEST.json`.
    #[arg(long)]
    exporter_commit: Option<String>,

    /// Local-only opt-in to build Turso stores for excluded sources. External
    /// sinks always refuse them.
    #[arg(long, default_value_t = false)]
    include_excluded_local: bool,

    /// Stamp current UTC wall-clock time instead of the deterministic Unix
    /// epoch (`1970-01-01T00:00:00Z`).
    #[arg(long, default_value_t = false)]
    wall_clock: bool,

    /// Print the report as JSON on stdout instead of Markdown.
    #[arg(long, default_value_t = false)]
    json: bool,

    /// Threads normalizing at once; the machine's parallelism when absent.
    /// The stores are the same whatever the number.
    #[arg(long)]
    workers: Option<NonZeroUsize>,

    /// Keep a source's sealed store when its raw files, raw manifest, clock,
    /// `--exporter-commit` (required), normalizer versions and store schema
    /// match its manifest entry and the file still verifies; every selected
    /// store is rebuilt without it. `stats.json` and `STATS.md` then describe
    /// only the stores rebuilt.
    #[arg(long, default_value_t = false, requires = "exporter_commit")]
    incremental: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let clock = if args.wall_clock {
        Timestamp::now()
    } else {
        Timestamp::UNIX_EPOCH
    };
    let provenance = ExportProvenance {
        exporter_commit: args.exporter_commit,
        clock,
        include_excluded_local: args.include_excluded_local,
        workers: args.workers,
        incremental: args.incremental,
    };
    let report =
        build_dataset_stores_with(&args.raw, &args.out, &args.sources, &provenance).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", report.markdown);
    }
    eprintln!(
        "sealed store manifest: {}",
        StoreManifest::path(&args.out).display()
    );
    Ok(())
}
