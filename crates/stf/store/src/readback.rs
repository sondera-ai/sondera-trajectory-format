//! Reads that answer questions across archived derived results.

use sondera_trajectory_record::{Derived, DerivedResult};
use sondera_trajectory_transcript::EventId;
use std::collections::BTreeSet;
use std::num::NonZeroU64;

/// The events whose state receipts record committing `revision` of
/// `namespace`: the writer a read of that revision links to, whatever the
/// order of the events' own timestamps. A well-formed history names exactly
/// one; none means no recorded receipt wrote it.
#[must_use]
pub fn state_revision_writers<'a>(
    results: impl IntoIterator<Item = &'a DerivedResult>,
    namespace: &str,
    revision: NonZeroU64,
) -> BTreeSet<EventId> {
    results
        .into_iter()
        .filter_map(|result| match result.body() {
            Derived::StateReceipt(receipt) => receipt
                .writes
                .iter()
                .flatten()
                .any(|write| write.namespace == namespace && write.revision == revision)
                .then_some(receipt.source),
            _ => None,
        })
        .collect()
}
