//! Async persistence and export contracts for the Sondera Trajectory Format
//! (STF) layers — Transcript (`raw_events`), Trajectory (`normalized_events`),
//! Derivation (`derived_results`), trajectory heads, and versioned agent
//! configuration — plus in-memory reference implementations for tests and
//! single-process tools.
//!
//! Kept outside `sondera-trajectory-record` so the record crate stays
//! purely synchronous with zero `futures` dependency.

mod export;
mod readback;

pub use export::{
    AgentConfigVersionRecord, ConfigBlobRecord, DrainOptions, DrainProgress, DrainReport,
    ErasureSinkReport, ExportCursor, ExportFailure, ExportFailureTarget, ExportRow, ExportRowKey,
    GenerationRecord, InMemoryTrajectorySink, InMemoryTrajectorySource, NIL_ORGANIZATION_ID,
    SinkOperation, SinkWriteOutcome, TrajectoryExportSink, TrajectoryExportSource,
    TrajectoryStoreError, TrajectoryStoreErrorKind, TrajectoryStoreFuture, drain_pending_exports,
    drain_pending_exports_with_progress, validate_organization_id,
};
pub use readback::state_revision_writers;

use sondera_trajectory_record::{Derived, DerivedDraft, DerivedResult, DerivedSeq, EvidenceGrade};
use sondera_trajectory_transcript::{DerivedId, TrajectoryId};
use std::fmt;

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerivedStoreErrorKind {
    Conflict,
    InvalidInput,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("derived result store: {message}")]
pub struct DerivedStoreError {
    pub kind: DerivedStoreErrorKind,
    pub message: String,
}

impl DerivedStoreError {
    #[must_use]
    pub fn conflict(message: impl Into<String>) -> Self {
        Self {
            kind: DerivedStoreErrorKind::Conflict,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self {
            kind: DerivedStoreErrorKind::InvalidInput,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            kind: DerivedStoreErrorKind::Unavailable,
            message: message.into(),
        }
    }
}

pub type DerivedStoreFuture<'a, T> = futures::future::BoxFuture<'a, Result<T, DerivedStoreError>>;

/// Where derived results are kept. Trait objects, because the storage backend
/// is a runtime choice.
pub trait DerivedResultStore: Send + Sync + fmt::Debug {
    /// Commit a draft at the trajectory's next derived position. A draft
    /// whose id is already kept returns the kept result when its content
    /// digest matches and fails with [`DerivedStoreErrorKind::Conflict`] when
    /// it differs. A [`Derived::Seed`] must name `organization_id` and carry
    /// [`EvidenceGrade::Reconstructed`].
    fn put<'a>(
        &'a self,
        organization_id: &'a str,
        draft: DerivedDraft,
    ) -> DerivedStoreFuture<'a, DerivedResult>;

    fn get<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        id: DerivedId,
    ) -> DerivedStoreFuture<'a, Option<DerivedResult>>;

    /// Every result of a trajectory, in derived order.
    fn list<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> DerivedStoreFuture<'a, Vec<DerivedResult>>;

    /// Whether any seed is kept for the trajectory, without decoding every
    /// result.
    fn has_seed<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> DerivedStoreFuture<'a, bool>;
}

fn validate_derived_org(organization_id: &str) -> Result<(), DerivedStoreError> {
    validate_organization_id(organization_id)
        .map_err(|err| DerivedStoreError::invalid_input(err.message))
}

/// An in-memory store, for tests and single-process tools.
#[derive(Debug, Default)]
pub struct InMemoryDerivedResults {
    inner: std::sync::Mutex<std::collections::BTreeMap<(String, TrajectoryId), Vec<DerivedResult>>>,
}

impl InMemoryDerivedResults {
    fn put_sync(
        &self,
        organization_id: &str,
        draft: DerivedDraft,
    ) -> Result<DerivedResult, DerivedStoreError> {
        validate_derived_org(organization_id)?;
        if let Derived::Seed(seed) = &draft.body {
            if seed.organization() != organization_id {
                return Err(DerivedStoreError::invalid_input(
                    "seed belongs to a different organization",
                ));
            }
            if draft.grade != EvidenceGrade::Reconstructed {
                return Err(DerivedStoreError::invalid_input(
                    "a seed must have Reconstructed evidence grade",
                ));
            }
        }
        let mut kept = self
            .inner
            .lock()
            .map_err(|_| DerivedStoreError::unavailable("in-memory store lock poisoned"))?;
        let results = kept
            .entry((organization_id.to_owned(), draft.trajectory))
            .or_default();
        let next_seq = DerivedSeq::new(results.len() as u64);
        let candidate = draft.commit(next_seq).map_err(|e| {
            DerivedStoreError::invalid_input(format!("derived result failed validation: {e}"))
        })?;
        candidate.verify().map_err(|e| {
            DerivedStoreError::invalid_input(format!("derived result failed verification: {e}"))
        })?;
        if let Some(existing) = results
            .iter()
            .find(|r| r.event_id() == candidate.event_id())
        {
            existing.verify().map_err(|e| {
                DerivedStoreError::unavailable(format!("stored derived result failed verify: {e}"))
            })?;
            if existing.content_digest() != candidate.content_digest() {
                return Err(DerivedStoreError::conflict(
                    "a resent derived result carries different content than the kept one",
                ));
            }
            return Ok(existing.clone());
        }
        results.push(candidate.clone());
        Ok(candidate)
    }
}

impl DerivedResultStore for InMemoryDerivedResults {
    fn put<'a>(
        &'a self,
        organization_id: &'a str,
        draft: DerivedDraft,
    ) -> DerivedStoreFuture<'a, DerivedResult> {
        Box::pin(async move { self.put_sync(organization_id, draft) })
    }

    fn get<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
        id: DerivedId,
    ) -> DerivedStoreFuture<'a, Option<DerivedResult>> {
        Box::pin(async move {
            validate_derived_org(organization_id)?;
            let kept = self
                .inner
                .lock()
                .map_err(|_| DerivedStoreError::unavailable("in-memory store lock poisoned"))?;
            let found = kept
                .get(&(organization_id.to_owned(), trajectory))
                .and_then(|results| results.iter().find(|r| r.event_id() == id).cloned());
            if let Some(ref item) = found {
                item.verify().map_err(|e| {
                    DerivedStoreError::unavailable(format!(
                        "stored derived result failed verify: {e}"
                    ))
                })?;
            }
            Ok(found)
        })
    }

    fn list<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> DerivedStoreFuture<'a, Vec<DerivedResult>> {
        Box::pin(async move {
            validate_derived_org(organization_id)?;
            let kept = self
                .inner
                .lock()
                .map_err(|_| DerivedStoreError::unavailable("in-memory store lock poisoned"))?;
            let items = kept
                .get(&(organization_id.to_owned(), trajectory))
                .cloned()
                .unwrap_or_default();
            for item in &items {
                item.verify().map_err(|e| {
                    DerivedStoreError::unavailable(format!(
                        "stored derived result failed verify: {e}"
                    ))
                })?;
            }
            Ok(items)
        })
    }

    fn has_seed<'a>(
        &'a self,
        organization_id: &'a str,
        trajectory: TrajectoryId,
    ) -> DerivedStoreFuture<'a, bool> {
        Box::pin(async move {
            validate_derived_org(organization_id)?;
            let kept = self
                .inner
                .lock()
                .map_err(|_| DerivedStoreError::unavailable("in-memory store lock poisoned"))?;
            Ok(kept
                .get(&(organization_id.to_owned(), trajectory))
                .is_some_and(|results| {
                    results.iter().any(|r| matches!(r.body(), Derived::Seed(_)))
                }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sondera_trajectory_record::{
        FindingKind, InputRef, NonEmpty, Seed, SeedAuthority, SeedEffect, TransformRef,
    };
    use sondera_trajectory_transcript::Timestamp;

    const ORG: &str = "org-1";

    fn seed_draft(
        seed: Seed,
        trajectory: TrajectoryId,
        inputs: NonEmpty<InputRef>,
        transform: TransformRef,
        grade: EvidenceGrade,
    ) -> DerivedDraft {
        DerivedDraft {
            trajectory,
            inputs,
            transform,
            grade,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::Seed(seed),
        }
    }

    fn draft_about(body: Derived, inputs: NonEmpty<InputRef>) -> DerivedDraft {
        DerivedDraft {
            trajectory: TrajectoryId::from_legacy(ORG, "subject"),
            inputs,
            transform: TransformRef::new("test", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body,
        }
    }

    #[test]
    fn in_memory_derived_store_rejects_blank_and_nil_organization_ids() {
        let store = InMemoryDerivedResults::default();
        let tid = TrajectoryId::from_legacy(ORG, "nil-org-check");
        let raw_id = sondera_trajectory_transcript::RawEventId::from_uuid(uuid::Uuid::from_u128(1));
        let draft = draft_about(
            Derived::Finding {
                producer: "scanner".into(),
                key: "k1".into(),
                kind: FindingKind::InferredFact,
                output: serde_json::json!({"ok": true}),
            },
            NonEmpty::one(InputRef::Raw {
                trajectory: tid,
                id: raw_id,
            }),
        );
        let id = draft.event_id();

        for invalid in ["", "   ", NIL_ORGANIZATION_ID] {
            assert_eq!(
                futures::executor::block_on(store.put(invalid, draft.clone()))
                    .unwrap_err()
                    .kind,
                DerivedStoreErrorKind::InvalidInput
            );
            assert_eq!(
                futures::executor::block_on(store.get(invalid, tid, id))
                    .unwrap_err()
                    .kind,
                DerivedStoreErrorKind::InvalidInput
            );
            assert_eq!(
                futures::executor::block_on(store.list(invalid, tid))
                    .unwrap_err()
                    .kind,
                DerivedStoreErrorKind::InvalidInput
            );
            assert_eq!(
                futures::executor::block_on(store.has_seed(invalid, tid))
                    .unwrap_err()
                    .kind,
                DerivedStoreErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn in_memory_derived_store_is_lazy_until_polled() {
        let store = InMemoryDerivedResults::default();
        let tid = TrajectoryId::from_legacy(ORG, "lazy");
        let raw_id = sondera_trajectory_transcript::RawEventId::from_uuid(uuid::Uuid::from_u128(2));
        let draft = DerivedDraft {
            trajectory: tid,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: tid,
                id: raw_id,
            }),
            transform: TransformRef::new("scanner", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::Finding {
                producer: "scanner".into(),
                key: "lazy-key".into(),
                kind: FindingKind::InferredFact,
                output: serde_json::json!({}),
            },
        };

        // Constructing the future must not mutate store state before polling.
        let fut = store.put(ORG, draft);
        assert!(
            futures::executor::block_on(store.list(ORG, tid))
                .unwrap()
                .is_empty()
        );
        let stored = futures::executor::block_on(fut).unwrap();
        assert_eq!(
            futures::executor::block_on(store.list(ORG, tid)).unwrap(),
            vec![stored]
        );
    }

    #[test]
    fn in_memory_derived_store_enforces_seed_and_conflict_invariants() {
        let store = InMemoryDerivedResults::default();
        let from = TrajectoryId::from_legacy(ORG, "imported");
        let live = TrajectoryId::from_legacy(ORG, "live");
        let inputs = NonEmpty::one(InputRef::Raw {
            trajectory: from,
            id: sondera_trajectory_transcript::RawEventId::from_uuid(uuid::Uuid::from_u128(10)),
        });
        let effects = NonEmpty::one(SeedEffect::RaiseTaint {
            label: "secret".into(),
        });
        let authority = SeedAuthority::Admin {
            principal: "admin-1".into(),
        };
        let transform = TransformRef::new("seeder", "1").unwrap();

        let other_org_seed = seed_draft(
            Seed::new("org-2", from, authority.clone(), effects.clone()).unwrap(),
            live,
            inputs.clone(),
            transform.clone(),
            EvidenceGrade::Reconstructed,
        );
        let err = futures::executor::block_on(store.put(ORG, other_org_seed)).unwrap_err();
        assert_eq!(err.kind, DerivedStoreErrorKind::InvalidInput);

        let forged_grade = seed_draft(
            Seed::new(ORG, from, authority.clone(), effects.clone()).unwrap(),
            live,
            inputs.clone(),
            transform.clone(),
            EvidenceGrade::Reported,
        );
        let err = futures::executor::block_on(store.put(ORG, forged_grade)).unwrap_err();
        assert_eq!(err.kind, DerivedStoreErrorKind::InvalidInput);

        let valid_seed = seed_draft(
            Seed::for_same_organization(ORG, ORG, from, authority, effects).unwrap(),
            live,
            inputs.clone(),
            transform,
            EvidenceGrade::Reconstructed,
        );
        let first = futures::executor::block_on(store.put(ORG, valid_seed.clone())).unwrap();
        let second = futures::executor::block_on(store.put(ORG, valid_seed)).unwrap();
        assert_eq!(first, second);
        assert!(futures::executor::block_on(store.has_seed(ORG, live)).unwrap());

        let finding_a = draft_about(
            Derived::Finding {
                producer: "scanner".into(),
                key: "k".into(),
                kind: FindingKind::InferredFact,
                output: serde_json::json!({"ok": true}),
            },
            inputs.clone(),
        );
        let finding_b = draft_about(
            Derived::Finding {
                producer: "scanner".into(),
                key: "k".into(),
                kind: FindingKind::InferredFact,
                output: serde_json::json!({"ok": false}),
            },
            inputs,
        );
        assert_eq!(finding_a.event_id(), finding_b.event_id());
        futures::executor::block_on(store.put(ORG, finding_a)).unwrap();
        let err = futures::executor::block_on(store.put(ORG, finding_b)).unwrap_err();
        assert_eq!(err.kind, DerivedStoreErrorKind::Conflict);
    }

    #[test]
    fn grade_and_lossy_change_on_same_derived_id_returns_conflict() {
        let tid = TrajectoryId::from_legacy(ORG, "t-grade");
        let draft = |grade: EvidenceGrade, lossy: bool| DerivedDraft {
            trajectory: tid,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: tid,
                id: sondera_trajectory_transcript::RawEventId::from_uuid(uuid::Uuid::from_u128(7)),
            }),
            transform: TransformRef::new("scanner", "1").unwrap(),
            grade,
            lossy,
            supersedes: None,
            recorded_at: Timestamp::UNIX_EPOCH,
            body: Derived::Finding {
                producer: "scanner".into(),
                key: "hit".into(),
                kind: FindingKind::InferredFact,
                output: serde_json::json!({"hit": true}),
            },
        };

        let weak = draft(EvidenceGrade::Reconstructed, true);
        let strong = draft(EvidenceGrade::Observed, false);
        assert_eq!(weak.event_id(), strong.event_id());
        let a = weak.clone().commit(DerivedSeq::ZERO).unwrap();
        let b = strong.clone().commit(DerivedSeq::ZERO).unwrap();
        assert_ne!(a.content_digest(), b.content_digest());

        let store = InMemoryDerivedResults::default();
        futures::executor::block_on(store.put(ORG, weak)).unwrap();
        let err = futures::executor::block_on(store.put(ORG, strong)).unwrap_err();
        assert_eq!(err.kind, DerivedStoreErrorKind::Conflict);
    }
}
