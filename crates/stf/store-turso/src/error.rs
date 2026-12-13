//! The store's one error type.

use sondera_trajectory_record::ConfigFingerprint;
use sondera_trajectory_store::{DerivedStoreError, TrajectoryStoreError};
use sondera_trajectory_transcript::{DerivedId, EventId, RawEventId, StreamId, TrajectoryId};

/// The record a refusal is about, so callers can act on it without parsing
/// the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Subject {
    /// The batch or call as a whole.
    Input,
    Trajectory(TrajectoryId),
    /// A raw source event.
    RawEvent(RawEventId),
    /// A normalized trajectory event.
    Event(EventId),
    /// A derived result.
    Derived(DerivedId),
    Stream(StreamId),
    ConfigBlob(ConfigFingerprint),
    ExportCursor(TrajectoryId),
}

/// Why a store call failed. Callers match on the variant, never the text.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The engine refused a statement or the transaction.
    #[error("turso: {context}")]
    Database {
        context: &'static str,
        #[source]
        source: turso::Error,
    },
    /// The filesystem refused creating or removing the database file.
    #[error("io: {context}")]
    Io {
        context: &'static str,
        #[source]
        source: std::io::Error,
    },
    /// The organization id is empty or the nil placeholder tenant.
    #[error("organization id is empty or the nil placeholder")]
    InvalidOrganization,
    /// The file, the caller, or a seed names another organization than this
    /// store holds. One database file holds exactly one organization.
    #[error("this store holds a different organization")]
    OrganizationMismatch,
    /// The file was written under another schema version.
    #[error("schema version {found} is not the supported {supported}")]
    SchemaVersion { found: String, supported: u32 },
    /// The caller's input breaks an invariant the store checks.
    #[error("invalid input ({subject:?}): {reason}")]
    Invalid { subject: Subject, reason: String },
    /// The input contradicts what is already kept: a resend under a kept id
    /// with other content, a head or stream that disagrees with the kept
    /// one, a moved export cursor.
    #[error("conflict ({subject:?}): {reason}")]
    Conflict { subject: Subject, reason: String },
    /// No head row for this trajectory.
    #[error("unknown trajectory {0}")]
    UnknownTrajectory(TrajectoryId),
    /// The trajectory was erased; it accepts no further writes.
    #[error("trajectory {0} was erased")]
    Erased(TrajectoryId),
    /// A stored row does not decode.
    #[error("stored row does not decode: {0}")]
    Corrupt(String),
    /// The thread a [`crate::StoreThread`] runs its store on stopped, as
    /// after a panic in an earlier call.
    #[error("the store's thread stopped")]
    ThreadStopped,
}

impl StoreError {
    pub(crate) fn db(context: &'static str) -> impl FnOnce(turso::Error) -> Self {
        move |source| Self::Database { context, source }
    }

    pub(crate) fn corrupt(what: impl std::fmt::Display) -> Self {
        Self::Corrupt(what.to_string())
    }

    pub(crate) fn invalid(subject: Subject, reason: impl Into<String>) -> Self {
        Self::Invalid {
            subject,
            reason: reason.into(),
        }
    }

    pub(crate) fn conflict(subject: Subject, reason: impl Into<String>) -> Self {
        Self::Conflict {
            subject,
            reason: reason.into(),
        }
    }

    /// The error display string plus its full `Error::source` chain.
    fn full_message(&self) -> String {
        let mut message = self.to_string();
        let mut source = std::error::Error::source(self);
        while let Some(cause) = source {
            message.push_str(": ");
            message.push_str(&cause.to_string());
            source = cause.source();
        }
        message
    }
}

pub(crate) type Result<T> = std::result::Result<T, StoreError>;

/// How the storage traits classify a [`StoreError`]: content and erasure
/// conflicts, caller input and cross-organization violations, and engine,
/// IO and decode failures.
enum TraitClass {
    Conflict,
    InvalidInput,
    Unavailable,
}

impl StoreError {
    const fn trait_class(&self) -> TraitClass {
        match self {
            Self::Conflict { .. } | Self::Erased(_) => TraitClass::Conflict,
            Self::InvalidOrganization
            | Self::OrganizationMismatch
            | Self::Invalid { .. }
            | Self::UnknownTrajectory(_)
            | Self::SchemaVersion { .. } => TraitClass::InvalidInput,
            Self::Database { .. } | Self::Io { .. } | Self::Corrupt(_) | Self::ThreadStopped => {
                TraitClass::Unavailable
            }
        }
    }
}

impl From<StoreError> for TrajectoryStoreError {
    fn from(error: StoreError) -> Self {
        let message = error.full_message();
        match error.trait_class() {
            TraitClass::Conflict => Self::conflict(message),
            TraitClass::InvalidInput => Self::invalid_input(message),
            TraitClass::Unavailable => Self::unavailable(message),
        }
    }
}

impl From<StoreError> for DerivedStoreError {
    fn from(error: StoreError) -> Self {
        let message = error.full_message();
        match error.trait_class() {
            TraitClass::Conflict => Self::conflict(message),
            TraitClass::InvalidInput => Self::invalid_input(message),
            TraitClass::Unavailable => Self::unavailable(message),
        }
    }
}
