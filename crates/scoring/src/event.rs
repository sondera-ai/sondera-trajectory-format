//! Rebuilding an STF event after changing its parts.

use sondera_trajectory_record::{Event, EventParts};

/// Rebuild an STF event after mutating its parts, recomputing `content_digest`.
#[doc(hidden)]
pub fn rebuild_event(event: &Event, update: impl FnOnce(&mut EventParts)) -> Option<Event> {
    let mut parts = event.clone().into_parts();
    update(&mut parts);
    parts.content_digest = Event::semantic_digest(
        &parts.actor,
        parts.role,
        &parts.occurred_at,
        &parts.execution,
        &parts.hook,
        &parts.origin,
        &parts.links,
        &parts.provider_call_id,
        &parts.body,
    )
    .ok()?;
    Event::from_stored(parts).ok()
}
