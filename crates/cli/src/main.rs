//! `stf-cli`: run policies over STF Preview trajectory stores.

use clap::{Parser, Subcommand};
use std::process::ExitCode;
use stf_cli::compare::{self, CompareArgs};
use stf_cli::score::{self, ScoreArgs};

#[derive(Debug, Parser)]
#[command(
    name = "stf-cli",
    version,
    about = "Run policies over STF Preview trajectory stores"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Score one policy against a store's labels.
    Score(ScoreArgs),
    /// Score several policies against a store's labels, side by side.
    Compare(CompareArgs),
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match &cli.command {
        Command::Score(args) => score::run(args).await,
        Command::Compare(args) => compare::run(args).await,
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
