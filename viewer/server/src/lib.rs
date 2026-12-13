//! A gRPC server over Sondera Trajectory Format stores on disk that never
//! writes to them, for the trajectory viewer's web UI.
//!
//! Each store is verified against the `SEAL.json` or `STORE_MANIFEST.json`
//! beside it when opened, refused while its log holds pages, and indexed
//! once. The server binds to a loopback address only: benchmark content is
//! hostile by design and some sources never leave the machine.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod convert;
pub mod service;

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Result, ensure};
use sondera_trajectory_viewer_pb::v1alpha1::trajectory_viewer_service_server::TrajectoryViewerServiceServer;

pub use service::Viewer;

/// Open every store in `paths` (ids `0`, `1`, ... in order).
///
/// # Errors
/// The first store that fails to open or verify.
pub async fn open_all(paths: &[PathBuf]) -> Result<Vec<catalog::OpenedStore>> {
    let mut stores = Vec::with_capacity(paths.len());
    for (i, path) in paths.iter().enumerate() {
        stores.push(catalog::open(path, i.to_string()).await?);
    }
    Ok(stores)
}

/// Serve `viewer` on `address` until `shutdown` resolves.
///
/// # Errors
/// A non-loopback address, or a transport failure.
pub async fn serve(
    viewer: Viewer,
    address: SocketAddr,
    shutdown: impl std::future::Future<Output = ()> + Send,
) -> Result<()> {
    ensure!(
        address.ip().is_loopback(),
        "the viewer serves loopback addresses only, not {address}"
    );
    tonic::transport::Server::builder()
        .add_service(TrajectoryViewerServiceServer::new(viewer))
        .serve_with_shutdown(address, shutdown)
        .await?;
    Ok(())
}
