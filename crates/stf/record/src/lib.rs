//! Sondera Trajectory Format (STF): pure normalized events, derived results, and
//! versioned agent configuration layered above the raw transcript ledger
//! ([`sondera_trajectory_transcript`]).
//!
//! Two independently versioned pure-value crates hold the three primitives:
//!
//! - **Raw transcript** ([`sondera_trajectory_transcript::RawEvent`]): what a
//!   hook, SDK, gateway, importer, Console reviewer, census, or OS observer
//!   delivered, as exact bytes after the edge scrub.
//! - **Normalized trajectory** ([`Event`]): Sondera's normalized account, a
//!   pure function of raw events under a versioned normalizer; a normalizer
//!   emits [`EventDraft`]s and the recorder commits them.
//! - **Derived results** ([`DerivedResult`]): a verdict, gap, lapse, scan,
//!   finding, module output, external judgment, or seed that cites its inputs
//!   and transform and is never authority on its own.
//!
//! Every primitive carries an engine-minted typed id
//! ([`sondera_trajectory_transcript::RawEventId`],
//! [`sondera_trajectory_transcript::EventId`],
//! [`sondera_trajectory_transcript::DerivedId`]), a per-trajectory position,
//! and a SHA-256 content [`sondera_trajectory_transcript::Digest`]; normalized
//! events and derived results carry the lineage erasure walks. Agent
//! configuration is versioned input: see [`ConfigVersion`] and [`ConfigPin`].
//!
//! Async store traits live in `sondera-trajectory-store`, so this crate stays
//! purely synchronous.

mod attribution;
mod body;
mod canonical;
mod config;
mod content;
mod derived;
mod event;
mod ids;
mod links;
mod split;

pub use attribution::*;
pub use body::*;
pub use canonical::*;
pub use config::*;
pub use content::*;
pub use derived::*;
pub use event::*;
pub use ids::*;
pub use links::*;
pub use split::*;

#[cfg(test)]
mod tests;
