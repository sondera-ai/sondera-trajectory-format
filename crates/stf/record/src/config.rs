//! Agent configuration as versioned input: components stored once by
//! fingerprint, monotone generations, and the pin each adjudication records.

use crate::{CanonicalBytes, ConfigGeneration};
use serde::{Deserialize, Serialize};
use sondera_trajectory_transcript::Digest;
use std::collections::BTreeMap;

const CONFIG_FINGERPRINT_TAG: &str = "sondera.tem2.config.v1";

macro_rules! config_components {
    ($( $(#[$meta:meta])* $variant:ident => $wire:literal ),+ $(,)?) => {
        /// The versioned configuration components.
        #[non_exhaustive]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum ConfigComponent {
            $( $(#[$meta])* $variant, )+
        }

        impl ConfigComponent {
            const COUNT: usize = [$(Self::$variant),+].len();
            pub const ALL: [Self; Self::COUNT] = [$(Self::$variant),+];

            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$variant => $wire, )+
                }
            }
        }
    };
}

config_components! {
    /// The Agent Card's identity fields.
    Card => "card",
    /// System instructions and instruction files.
    Instructions => "instructions",
    McpServers => "mcp_servers",
    Hooks => "hooks",
    /// Allow and deny permission rules.
    PermissionRules => "permission_rules",
    /// The runtime's permission mode, such as whether tool calls ask first.
    PermissionMode => "permission_mode",
    /// The model the agent runs on.
    Model => "model",
    /// Installed skill definitions.
    Skills => "skills",
    /// Built-in tool, slash-command and subagent definitions.
    Tools => "tools",
    /// Persistent memory the runtime loads into context.
    Memory => "memory",
}

/// Content address of one component's canonical content, stored once per
/// organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConfigFingerprint(Digest);

impl ConfigFingerprint {
    /// Length-prefixed SHA-256 over a versioned tag, the component and the
    /// canonical content.
    #[must_use]
    pub fn of(component: ConfigComponent, canonical: &CanonicalBytes) -> Self {
        Self(Digest::tagged(
            CONFIG_FINGERPRINT_TAG,
            &[component.as_str().as_bytes(), canonical.as_bytes()],
        ))
    }

    /// Rehydrate a fingerprint read back from storage.
    #[must_use]
    pub const fn from_digest(digest: Digest) -> Self {
        Self(digest)
    }

    #[must_use]
    pub const fn as_digest(&self) -> &Digest {
        &self.0
    }

    #[must_use]
    pub const fn digest(self) -> Digest {
        self.0
    }
}

/// How a writer sees a component.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    /// A change hook or second writer reports every change.
    Watched,
    /// Seen only at snapshots.
    SnapshotOnly,
}

/// Why a component's content is unknown.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigUnknownReason {
    /// No writer for the runtime can observe it.
    NotObservable,
    /// The observing writer had a gap or restarted since the last snapshot.
    WriterGap,
    /// The snapshot was truncated.
    Truncated,
    /// The content was erased.
    Erased,
    /// The source shows a part of the component, or that it changed, and
    /// never the whole of it.
    PartlyShown,
    /// The component's content was redacted before observation.
    Redacted,
}

/// One component's state in a configuration version.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ComponentState {
    Known {
        fingerprint: ConfigFingerprint,
        visibility: Visibility,
    },
    Unknown {
        reason: ConfigUnknownReason,
    },
}

/// Why a [`ConfigVersion`] fails invariant validation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfigVersionError {
    #[error("configuration version at generation 0 must have no components")]
    ComponentsAtZeroGeneration,
}

/// A configuration version: one generation and its components.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(try_from = "ConfigVersionRepr")]
pub struct ConfigVersion {
    generation: ConfigGeneration,
    components: BTreeMap<ConfigComponent, ComponentState>,
}

#[derive(Deserialize)]
struct ConfigVersionRepr {
    generation: ConfigGeneration,
    #[serde(default)]
    components: BTreeMap<ConfigComponent, ComponentState>,
}

impl TryFrom<ConfigVersionRepr> for ConfigVersion {
    type Error = ConfigVersionError;

    fn try_from(repr: ConfigVersionRepr) -> Result<Self, Self::Error> {
        Self::from_parts(repr.generation, repr.components)
    }
}

/// Error returned when advancing a configuration version overflows `u64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("configuration generation overflowed u64::MAX")]
pub struct ConfigGenerationOverflow;

impl ConfigVersion {
    /// Construct a validated [`ConfigVersion`] from stored parts.
    ///
    /// # Errors
    /// [`ConfigVersionError::ComponentsAtZeroGeneration`] if `generation` is
    /// [`ConfigGeneration::ZERO`] while `components` is non-empty.
    pub fn from_parts(
        generation: ConfigGeneration,
        components: BTreeMap<ConfigComponent, ComponentState>,
    ) -> Result<Self, ConfigVersionError> {
        if generation == ConfigGeneration::ZERO && !components.is_empty() {
            return Err(ConfigVersionError::ComponentsAtZeroGeneration);
        }
        Ok(Self {
            generation,
            components,
        })
    }

    /// The first recorded configuration version, at [`ConfigGeneration::FIRST`],
    /// distinct from [`ConfigVersion::default`] whose [`ConfigGeneration::ZERO`]
    /// means no configuration has been recorded yet.
    #[must_use]
    pub fn initial(components: BTreeMap<ConfigComponent, ComponentState>) -> Self {
        Self {
            generation: ConfigGeneration::FIRST,
            components,
        }
    }

    #[must_use]
    pub const fn generation(&self) -> ConfigGeneration {
        self.generation
    }

    #[must_use]
    pub const fn components(&self) -> &BTreeMap<ConfigComponent, ComponentState> {
        &self.components
    }

    /// The components whose content is unknown, including components absent
    /// from this version.
    pub fn unknown(&self) -> impl Iterator<Item = ConfigComponent> + '_ {
        ConfigComponent::ALL.into_iter().filter(|component| {
            !matches!(
                self.components.get(component),
                Some(ComponentState::Known { .. })
            )
        })
    }

    /// Apply one observation. Returns `Ok(Some(next))` when anything changed
    /// (including a revert to earlier content, a move to `Unknown`, or a
    /// repeated `Unknown` caused by `WriterGap`, `Truncated`, `PartlyShown`,
    /// or `Redacted` — each of which signals a distinct unobserved change
    /// window and never collapses as a no-op), `Ok(None)` for an unchanged
    /// repeat, or `Err(ConfigGenerationOverflow)` if the generation would
    /// overflow `u64`.
    ///
    /// # Errors
    /// [`ConfigGenerationOverflow`] when advancing `self.generation` overflows `u64`.
    pub fn observe(
        &self,
        component: ConfigComponent,
        state: ComponentState,
    ) -> Result<Option<Self>, ConfigGenerationOverflow> {
        let always_advances = matches!(
            state,
            ComponentState::Unknown {
                reason: ConfigUnknownReason::WriterGap
                    | ConfigUnknownReason::Truncated
                    | ConfigUnknownReason::PartlyShown
                    | ConfigUnknownReason::Redacted,
            }
        );
        if !always_advances && self.components.get(&component) == Some(&state) {
            return Ok(None);
        }
        let generation = self.generation.next().ok_or(ConfigGenerationOverflow)?;
        let mut components = self.components.clone();
        components.insert(component, state);
        Ok(Some(Self {
            generation,
            components,
        }))
    }

    /// Apply a change the source shows only in part: `component` is
    /// `Unknown{PartlyShown}` at a new generation, even where it already
    /// was, because each such record is a change and none is a repeat.
    ///
    /// # Errors
    /// [`ConfigGenerationOverflow`] when advancing `self.generation` overflows `u64`.
    pub fn observe_partial_change(
        &self,
        component: ConfigComponent,
    ) -> Result<Self, ConfigGenerationOverflow> {
        let generation = self.generation.next().ok_or(ConfigGenerationOverflow)?;
        let mut components = self.components.clone();
        components.insert(
            component,
            ComponentState::Unknown {
                reason: ConfigUnknownReason::PartlyShown,
            },
        );
        Ok(Self {
            generation,
            components,
        })
    }
}

/// The generations an adjudication saw: the agent's and the trajectory's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct ConfigPin {
    /// Agent scope: cards the Console holds and the census emits.
    pub agent: ConfigGeneration,
    /// Trajectory scope: what the runtime reported for this run.
    pub trajectory: ConfigGeneration,
}

impl ConfigPin {
    /// Whether an approval bound to `self` still holds at `current`. Any
    /// change in either scope stales it.
    #[must_use]
    pub fn still_current(self, current: Self) -> bool {
        self == current
    }
}

/// Where each component last changed: the agent-scope and trajectory-scope
/// generations of its latest change, [`ConfigGeneration::ZERO`] in a scope
/// where it never changed. A revert to earlier content is a change.
pub type ComponentChanges = BTreeMap<ConfigComponent, ConfigPin>;

/// The configuration components an approved decision relied on. A change to
/// a component it did not rely on leaves the approval current.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "relies_on", content = "components", rename_all = "snake_case")]
pub enum ConfigReliance {
    /// Every component: any change in either scope stales the approval. The
    /// conservative default, for an approval that records no components.
    #[default]
    All,
    /// Only these components, each with where it last changed when the
    /// decision was approved.
    Components(ReliedComponents),
}

/// A non-empty set of relied-on components and where each last changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ComponentChanges", into = "ComponentChanges")]
pub struct ReliedComponents(ComponentChanges);

impl ReliedComponents {
    /// `None` for no components: an approval that names none relies on all,
    /// which is [`ConfigReliance::All`].
    #[must_use]
    pub fn new(components: ComponentChanges) -> Option<Self> {
        (!components.is_empty()).then_some(Self(components))
    }

    #[must_use]
    pub const fn components(&self) -> &ComponentChanges {
        &self.0
    }
}

/// Why an empty component map is rejected by [`ReliedComponents::try_from`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("relied-on components must not be empty")]
pub struct EmptyReliedComponents;

impl TryFrom<ComponentChanges> for ReliedComponents {
    type Error = EmptyReliedComponents;
    fn try_from(components: ComponentChanges) -> Result<Self, Self::Error> {
        Self::new(components).ok_or(EmptyReliedComponents)
    }
}

impl From<ReliedComponents> for ComponentChanges {
    fn from(relied: ReliedComponents) -> Self {
        relied.0
    }
}

impl ConfigReliance {
    /// Rely on `components` as they stand in `changes`, where each last
    /// changed; [`ConfigReliance::All`] when `components` is empty.
    #[must_use]
    pub fn on(
        components: impl IntoIterator<Item = ConfigComponent>,
        changes: &ComponentChanges,
    ) -> Self {
        let relied: ComponentChanges = components
            .into_iter()
            .map(|c| (c, changes.get(&c).copied().unwrap_or_default()))
            .collect();
        ReliedComponents::new(relied).map_or(Self::All, Self::Components)
    }

    /// Whether an approval bound under `approved` with this reliance still
    /// holds, given the generations kept now and where each component last
    /// changed now. Relying on every component, any change in either scope
    /// stales it; relying on some, only a later change to one of them does.
    /// Fails closed when `current` lags `approved` or when a scope advanced
    /// without `changes` accounting for the current generation.
    #[must_use]
    pub fn still_current(
        &self,
        approved: ConfigPin,
        current: ConfigPin,
        changes: &ComponentChanges,
    ) -> bool {
        match self {
            Self::All => approved.still_current(current),
            Self::Components(relied) => {
                if current.agent < approved.agent || current.trajectory < approved.trajectory {
                    return false;
                }
                let latest_agent = changes
                    .values()
                    .map(|pin| pin.agent)
                    .max()
                    .unwrap_or(ConfigGeneration::ZERO);
                let latest_trajectory = changes
                    .values()
                    .map(|pin| pin.trajectory)
                    .max()
                    .unwrap_or(ConfigGeneration::ZERO);
                if current.agent > approved.agent && latest_agent < current.agent {
                    return false;
                }
                if current.trajectory > approved.trajectory
                    && latest_trajectory < current.trajectory
                {
                    return false;
                }
                relied.components().iter().all(|(component, at)| {
                    at.agent <= approved.agent
                        && at.trajectory <= approved.trajectory
                        && changes.get(component).copied().unwrap_or_default() == *at
                })
            }
        }
    }

    /// Like [`Self::still_current`], and additionally fails closed if any
    /// relied-on component is currently [`ComponentState::Unknown`] or absent
    /// from `current_states`. Relying on every component, one no writer can
    /// observe (`Unknown{NotObservable}`) is not held against the approval:
    /// a source that never shows it would otherwise stale every approval.
    /// A component named explicitly must be known.
    #[must_use]
    pub fn still_current_with_states(
        &self,
        approved: ConfigPin,
        current: ConfigPin,
        changes: &ComponentChanges,
        current_states: &BTreeMap<ConfigComponent, ComponentState>,
    ) -> bool {
        if !self.still_current(approved, current, changes) {
            return false;
        }
        let is_known = |component: &ConfigComponent| {
            matches!(
                current_states.get(component),
                Some(ComponentState::Known { .. })
            )
        };
        let is_unobservable = |component: &ConfigComponent| {
            matches!(
                current_states.get(component),
                Some(ComponentState::Unknown {
                    reason: ConfigUnknownReason::NotObservable
                })
            )
        };
        match self {
            Self::All => ConfigComponent::ALL
                .iter()
                .all(|component| is_known(component) || is_unobservable(component)),
            Self::Components(relied) => relied.components().keys().all(is_known),
        }
    }
}
