//! Normalizers from native agent transcripts and public datasets into the
//! Trajectory layer (L2), the reconstruction recorder, and format export
//! traits.
//!
//! Across the four-layer Sondera Trajectory Format stack (Substrate L0,
//! Transcript L1, Trajectory L2, Derivation L3), this crate sits at the
//! boundary from Transcript into Trajectory and Derivation:
//!
//! - An [`Import`] splits a native artifact into [`RawTrajectory`]s: ordered
//!   raw units plus the labels the source attaches.
//! - A [`Normalizer`] is one source's versioned fold from Transcript raw events
//!   to Trajectory [`sondera_trajectory_record::EventDraft`]s.
//! - [`record`] scrubs each unit into a Transcript raw event (via
//!   `sondera-trajectory-scrub`), folds the raw events, commits verified
//!   normalized events, records absence as Derivation results, and turns
//!   labels into external judgments.
//! - [`renormalize`] rebuilds a trajectory from its stored Transcript raw
//!   events alone and diffs against the stored fold.
//! - An [`Export`] writes a [`TrajectoryView`] into a target format and
//!   reports its losses.
//!
//! Reconstructed evidence is agent-writable by construction: whatever an
//! imported source says, the governed agent or dataset author could have
//! written.

mod config;
mod export;
mod format;
mod normalizer;
pub mod pairing;
mod record;
mod resolve;

/// Helpers for building [`sondera_trajectory_record::EventDraft`]s and
/// [`sondera_trajectory_record::NormalizerVersion`]s inside format
/// normalizers.
pub mod draft {
    pub use crate::normalizer::{at, version, version_patch};
}

pub use config::{ConfigTracker, contains_redaction_marker};
pub use export::{
    AllDerived, AllEvents, Disposition, Export, ExportError, ExportOptions, Exported, Loss,
    TrajectoryView, embedded_id, embedded_name, embedding_root,
};
pub use format::{
    ExternalLabel, Format, Import, LabelTarget, RawArguments, RawTrajectory, RawUnit, Select,
    SideInput, SourceError,
};
pub use normalizer::{FindingDraft, Folded, Normalizer, UnitContext, Unread};
pub use pairing::{Occurrences, Requester};
pub use record::{
    Coverage, Fold, FoldInput, IMPORT_ENVELOPE_MAJOR, INFERRED_CONFIG_TOKEN, RAW_PAYLOAD_CAP,
    RECONCILER_ID, RECONCILER_VERSION, RECORDER_ID, RecordContext, Recorded, RenormalizationReport,
    capture, coverage, fold, record, renormalize,
};
pub use resolve::{ContentResolver, extract_external_labels};
pub use sondera_trajectory_scrub::{
    SCRUB_RULES_VERSION, contains_credential, contains_credential_text, scrub, scrub_json,
    scrub_text,
};
