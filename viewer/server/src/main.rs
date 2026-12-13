//! `trajectory-viewer`: serve STF stores to the viewer UI without writing to them.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;

/// Serve Sondera Trajectory Format stores on a loopback address without
/// writing to them; each store file and its directory must be writable.
#[derive(Debug, Parser)]
#[command(name = "trajectory-viewer")]
struct Args {
    /// A store file (`.db`), verified against the `SEAL.json` or
    /// `STORE_MANIFEST.json` beside it. Repeat for several stores.
    #[arg(long = "store", required = true)]
    stores: Vec<PathBuf>,
    /// The loopback address to serve gRPC on.
    #[arg(long, default_value = "127.0.0.1:50071")]
    listen: SocketAddr,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let stores = sondera_trajectory_viewer::open_all(&args.stores).await?;
    for store in &stores {
        eprintln!(
            "store {}: {} ({:?}, {} trajectories, SHA-256 {})",
            store.id,
            store.path.display(),
            store.verification,
            store.row_counts.trajectories,
            store.computed_sha256
        );
    }
    eprintln!("serving on {}", args.listen);
    sondera_trajectory_viewer::serve(
        sondera_trajectory_viewer::Viewer::new(stores),
        args.listen,
        async {
            let _ = tokio::signal::ctrl_c().await;
        },
    )
    .await
}
