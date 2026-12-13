//! What an engine sees of one event: the STF event, its trajectory
//! context, the module evidence, the mode and the deadline.

use crate::ModuleEvidence;
use sondera_trajectory_record::{
    ConfigComponent, ConfigPin, DerivedResult, Event as StfEvent, Mode, Observed, OpaqueEvent,
    StateReadRef, TrajectoryHead, UnavailableReason,
};
use sondera_trajectory_transcript::{RawEvent, TrajectoryId};
use std::collections::BTreeMap;
use std::time::Instant;

/// Borrowed STF trajectory context supplied to native trajectory engines.
///
/// `Copy`: holds borrowed slices plus `Copy` [`Observed<ConfigPin>`].
#[derive(Debug, Clone, Copy)]
pub struct TrajectoryContext<'a> {
    heads: &'a [TrajectoryHead],
    prefix: &'a [StfEvent],
    /// Newer-minor normalized events decoded as `StoredEvent::Opaque`.
    /// Trajectory engines must fail closed if any entry has `!opaque.may_ignore()`.
    opaque_prefix_events: &'a [OpaqueEvent],
    raw: &'a [RawEvent],
    derived: &'a [DerivedResult],
    config: Observed<ConfigPin>,
    unknown_config: &'a [ConfigComponent],
    state_in: &'a [StateReadRef],
}

impl Default for TrajectoryContext<'_> {
    fn default() -> Self {
        Self {
            heads: &[],
            prefix: &[],
            opaque_prefix_events: &[],
            raw: &[],
            derived: &[],
            config: Observed::Unavailable(UnavailableReason::NotExposed),
            unknown_config: &[],
            state_in: &[],
        }
    }
}

impl<'a> TrajectoryContext<'a> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn with_heads(mut self, heads: &'a [TrajectoryHead]) -> Self {
        self.heads = heads;
        self
    }

    #[must_use]
    pub const fn with_prefix(mut self, prefix: &'a [StfEvent]) -> Self {
        self.prefix = prefix;
        self
    }

    #[must_use]
    pub const fn with_opaque_prefix_events(
        mut self,
        opaque_prefix_events: &'a [OpaqueEvent],
    ) -> Self {
        self.opaque_prefix_events = opaque_prefix_events;
        self
    }

    #[must_use]
    pub const fn with_raw(mut self, raw: &'a [RawEvent]) -> Self {
        self.raw = raw;
        self
    }

    #[must_use]
    pub const fn with_derived(mut self, derived: &'a [DerivedResult]) -> Self {
        self.derived = derived;
        self
    }

    #[must_use]
    pub const fn with_config(mut self, config: Observed<ConfigPin>) -> Self {
        self.config = config;
        self
    }

    #[must_use]
    pub const fn with_unknown_config(mut self, unknown_config: &'a [ConfigComponent]) -> Self {
        self.unknown_config = unknown_config;
        self
    }

    #[must_use]
    pub const fn with_state_in(mut self, state_in: &'a [StateReadRef]) -> Self {
        self.state_in = state_in;
        self
    }

    #[must_use]
    pub const fn heads(&self) -> &'a [TrajectoryHead] {
        self.heads
    }

    #[must_use]
    pub const fn prefix(&self) -> &'a [StfEvent] {
        self.prefix
    }

    #[must_use]
    pub const fn opaque_prefix_events(&self) -> &'a [OpaqueEvent] {
        self.opaque_prefix_events
    }

    #[must_use]
    pub const fn raw(&self) -> &'a [RawEvent] {
        self.raw
    }

    #[must_use]
    pub const fn derived(&self) -> &'a [DerivedResult] {
        self.derived
    }

    #[must_use]
    pub const fn config(&self) -> Observed<ConfigPin> {
        self.config
    }

    #[must_use]
    pub const fn unknown_config(&self) -> &'a [ConfigComponent] {
        self.unknown_config
    }

    #[must_use]
    pub const fn state_in(&self) -> &'a [StateReadRef] {
        self.state_in
    }
}

/// One STF event as an engine evaluates it, with its trajectory context, the
/// enrichment modules' evidence, the mode and the deadline. It carries no
/// tenancy: which engines run for an organization is the caller's concern.
#[derive(Debug, Clone, Copy)]
pub struct EventContext<'a> {
    trajectory: TrajectoryId,
    event: &'a StfEvent,
    context: TrajectoryContext<'a>,
    modules: Option<&'a BTreeMap<String, ModuleEvidence>>,
    mode: Mode,
    deadline: Instant,
}

impl<'a> EventContext<'a> {
    /// The context for `event` of `trajectory`, with an empty trajectory
    /// context and no module evidence.
    #[must_use]
    pub fn new(
        trajectory: TrajectoryId,
        event: &'a StfEvent,
        mode: Mode,
        deadline: Instant,
    ) -> Self {
        Self {
            trajectory,
            event,
            context: TrajectoryContext::new(),
            modules: None,
            mode,
            deadline,
        }
    }

    #[must_use]
    pub const fn with_context(mut self, context: TrajectoryContext<'a>) -> Self {
        self.context = context;
        self
    }

    /// Each enrichment module's evidence for this event, by module name.
    #[must_use]
    pub const fn with_modules(mut self, modules: &'a BTreeMap<String, ModuleEvidence>) -> Self {
        self.modules = Some(modules);
        self
    }

    #[must_use]
    pub const fn trajectory(&self) -> TrajectoryId {
        self.trajectory
    }

    #[must_use]
    pub const fn event(&self) -> &'a StfEvent {
        self.event
    }

    #[must_use]
    pub const fn context(&self) -> TrajectoryContext<'a> {
        self.context
    }

    /// The evidence of module `name`, when the caller supplied it.
    #[must_use]
    pub fn module(&self, name: &str) -> Option<&'a ModuleEvidence> {
        self.modules.and_then(|modules| modules.get(name))
    }

    #[must_use]
    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// When the engine must have finished; past it, an engine fails with
    /// [`EngineError::deadline_expired`](crate::EngineError::deadline_expired).
    #[must_use]
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }
}
