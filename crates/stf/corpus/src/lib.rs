//! Loads benchmark trajectories into a local Turso store, one database file
//! per organization (`<out>/<organization>.db`).
//!
//! Each source trajectory is recorded across the three implemented append-only
//! layers of the four-layer Sondera Trajectory Format (STF) stack (**Layer 1:
//! Transcript** `raw_events`, **Layer 2: Trajectory** `normalized_events`, and
//! **Layer 3: Derivation** `derived_results`; **Layer 0: Substrate** is
//! reserved): an imported root trajectory with an `Import` stream, its scrubbed
//! raw source events, normalized events folded by the source's normalizer, and
//! derived results including dataset labels as external judgments. Input is the
//! raw datasets or a per-dataset store directory, whose stores are re-recorded
//! from their raw events. Nothing is sent over the network, and excluded
//! sources ([`dataset::EXCLUDED_SOURCES`]) are refused by default.

mod atomic;
mod checkpoint;
pub mod dataset;
mod error;
mod export;
mod export_atif;
pub mod import;
mod manifest;
mod pace;
mod pipeline;
mod provenance;
mod report;
mod run;
mod sealed_export;
mod selection;
pub mod store;

pub use checkpoint::{Checkpoint, SAVE_EVERY_TRAJECTORIES};
pub use error::{CorpusError, Result};
pub use export::{
    DatasetStoreReport, Distribution, ExportProvenance, SourceStats, build_dataset_stores,
    build_dataset_stores_with,
};
pub use export_atif::{AtifExportOptions, AtifExportReport, AtifSourceReport, export_atif};
pub use manifest::{
    MERGED_SEAL, MergedSeal, NormalizerPin, STORE_MANIFEST, STORE_MANIFEST_VERSION, SourceStore,
    StoreManifest, StoreMismatch, seal_merged, store_file_sha256,
};
pub use provenance::{RAW_MANIFEST, RawManifest, sha256_hex};
pub use report::{MAX_FAILURES, Report, SourceReport};
pub use run::{Input, Options, load_corpus, load_corpus_reporting};
pub use sealed_export::{cursor_file_path, drain_sealed_store};
pub use selection::Selection;
pub use sondera_trajectory_formats::AGENTDOJO_INJECTION_POINT_FINDING_PRODUCER;
pub use sondera_trajectory_formats::TAU2_MUTATION_FINDING_PRODUCER;
