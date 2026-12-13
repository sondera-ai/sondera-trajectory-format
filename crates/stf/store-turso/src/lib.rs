//! Experimental Turso store for the implemented append-only layers of the
//! four-layer Sondera Trajectory Format (STF) stack (**Layer 1: Transcript**
//! `raw_events`, **Layer 2: Trajectory** `normalized_events`, and **Layer 3:
//! Derivation** `derived_results`; **Layer 0: Substrate** is reserved), with
//! versioned configuration tables, approval consumption, export leases,
//! head-export deduplication, and export cursors.
//!
//! One database file per organization: isolation is physical, and erasing
//! or expiring a whole organization deletes its file
//! ([`TursoStore::delete_organization_file`]). Rows still carry
//! `organization_id`, so they export unchanged to AlloyDB or BigQuery.
//!
//! Writes are shaped by transaction, not table: [`TursoStore::append`]
//! commits what one delivery captured and what the normalizer made of it,
//! assigning positions from the head rows; [`TursoStore::put_derived`] (and
//! the [`DerivedResultStore`] impl) commits derived results at the derived
//! head. The schema and its departures from the AlloyDB DDL are in
//! [`schema`](crate::schema) (private; see its module doc).
//!
//! [`DerivedResultStore`]: sondera_trajectory_store::DerivedResultStore

mod codec;
mod config;
mod derived;
mod error;
mod export;
mod lifecycle;
mod schema;
mod store;
mod thread;

pub use config::{AgentConfigRecord, ApprovalConsumption, ConfigBlob};
pub use error::{StoreError, Subject};
pub use lifecycle::{ErasureReport, ExportCursor};
pub use store::{
    AppendBatch, AppendOutcome, Committed, EventPosition, HeadMetadata, NewStream, NewTrajectory,
    Origin, RowCounts, StreamHead, TrajectoryHead, TrajectoryStatus, TursoStore,
    organization_of_file_name,
};
pub use thread::StoreThread;
/// The store schema version this crate reads and writes.
pub const SCHEMA_VERSION: u32 = schema::SCHEMA_VERSION;
