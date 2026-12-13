//! Agent configuration a source shows, as configuration observations: one
//! `ConfigObserved` per change of a component, fingerprinted over its JCS
//! content, with that content kept for the store's `config_blobs`.
//!
//! What a source cannot see is recorded as unknown, never left out: a
//! component the source's format never shows is
//! `Unknown{NotObservable}` from the start ([`Import::config_shown`]
//! declares what it shows), and one it shows but a trajectory never does
//! is `Unknown{NotObservable}` when that trajectory's input ends, unless an
//! earlier unknown already covers it; after a raw unit that was truncated or
//! could not be parsed, every component it shows is `Unknown{Truncated}` or
//! `Unknown{WriterGap}` until the source shows it again. Content redacted by
//! scrubbing is recorded as `Unknown{Redacted}` and never hashed as if it were
//! the real configuration.
//!
//! A record that shows a part of a component, or that it changed, without
//! showing the whole is a change to `Unknown{PartlyShown}`
//! ([`ConfigTracker::partial_change`]): the component is never `Known` from
//! a part, and each such record is an event at a new generation.
//!
//! [`Import::config_shown`]: crate::Import::config_shown

use serde_json::Value;
use sondera_trajectory_record::{
    Body, CanonicalBytes, ComponentState, ConfigComponent, ConfigFingerprint, ConfigGeneration,
    ConfigGenerationOverflow, ConfigUnknownReason, ConfigVersion, Observed, State,
    UnavailableReason, Visibility,
};
use sondera_trajectory_transcript::RedactionDescriptor;
use sondera_trajectory_transcript::Timestamp;
use std::collections::BTreeMap;

/// Whether `value` contains a scrub redaction marker (`[REDACTED:<rule>]`) in
/// any JSON string value or object key.
#[must_use]
pub fn contains_redaction_marker(value: &Value) -> bool {
    fn has_marker(text: &str) -> bool {
        let mut rest = text;
        while let Some(pos) = rest.find("[REDACTED:") {
            let after = &rest[pos + "[REDACTED:".len()..];
            if let Some(end) = after.find(']') {
                let rule = &after[..end];
                if !rule.is_empty()
                    && rule
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                {
                    return true;
                }
            }
            rest = &rest[pos + 1..];
        }
        false
    }

    match value {
        Value::String(text) => has_marker(text),
        Value::Array(items) => items.iter().any(contains_redaction_marker),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| has_marker(k) || contains_redaction_marker(v)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// One trajectory's configuration as its source shows it.
#[derive(Debug, Default)]
pub struct ConfigTracker {
    version: ConfigVersion,
    /// The canonical content of every `Known` state observed, by
    /// fingerprint.
    blobs: BTreeMap<ConfigFingerprint, (ConfigComponent, CanonicalBytes)>,
}

impl ConfigTracker {
    /// Start a tracker from an existing [`ConfigVersion`].
    #[must_use]
    pub fn from_version(version: ConfigVersion) -> Self {
        Self {
            version,
            blobs: BTreeMap::new(),
        }
    }

    /// The `ConfigObserved` body when `content` changes `component` at the
    /// given [`Visibility`], or `Ok(None)` for an unchanged repeat.
    ///
    /// Redaction is driven by [`RedactionDescriptor`] metadata (via
    /// [`Self::observe_with_redaction`], [`Self::observe_for_redaction`], or
    /// the recorder's fragment-level check in [`crate::fold`]) rather than an
    /// unconditional string marker scan, so benign instructions mentioning a
    /// redaction marker literally stay [`ComponentState::Known`]. If `content`
    /// cannot be canonicalized under JCS, records `Unknown{PartlyShown}`.
    ///
    /// # Errors
    /// [`ConfigGenerationOverflow`] when advancing the generation overflows
    /// `u64`.
    pub fn observe(
        &mut self,
        component: ConfigComponent,
        content: &Value,
        visibility: Visibility,
        changed_at: Option<Timestamp>,
    ) -> Result<Option<Body>, ConfigGenerationOverflow> {
        let Ok(bytes) = CanonicalBytes::jcs(content) else {
            return self.partial_change(component, changed_at).map(Some);
        };
        let fingerprint = ConfigFingerprint::of(component, &bytes);
        let state = ComponentState::Known {
            fingerprint,
            visibility,
        };
        let Some(body) = self.change(component, state, changed_at)? else {
            return Ok(None);
        };
        self.blobs.entry(fingerprint).or_insert((component, bytes));
        Ok(Some(body))
    }

    /// Convenience wrapper over [`Self::observe`] for snapshot-only sources
    /// (`Visibility::SnapshotOnly`).
    ///
    /// # Errors
    /// [`ConfigGenerationOverflow`] when advancing the generation overflows
    /// `u64`.
    pub fn observe_snapshot(
        &mut self,
        component: ConfigComponent,
        content: &Value,
        changed_at: Option<Timestamp>,
    ) -> Result<Option<Body>, ConfigGenerationOverflow> {
        self.observe(component, content, Visibility::SnapshotOnly, changed_at)
    }

    /// Like [`Self::observe`], recording `Unknown{Redacted}` (without hashing
    /// or storing redacted bytes in `blobs`) when `redacted` is `true`.
    ///
    /// # Errors
    /// [`ConfigGenerationOverflow`] when advancing the generation overflows
    /// `u64`.
    pub fn observe_with_redaction(
        &mut self,
        component: ConfigComponent,
        content: &Value,
        visibility: Visibility,
        redacted: bool,
        changed_at: Option<Timestamp>,
    ) -> Result<Option<Body>, ConfigGenerationOverflow> {
        if redacted {
            return self.unknown_at(component, ConfigUnknownReason::Redacted, changed_at);
        }
        self.observe(component, content, visibility, changed_at)
    }

    /// Like [`Self::observe_with_redaction`], deriving `redacted` directly from
    /// a raw unit's [`RedactionDescriptor`] (`!redaction.is_empty()`).
    ///
    /// # Errors
    /// [`ConfigGenerationOverflow`] when advancing the generation overflows
    /// `u64`.
    pub fn observe_for_redaction(
        &mut self,
        component: ConfigComponent,
        content: &Value,
        visibility: Visibility,
        redaction: &RedactionDescriptor,
        changed_at: Option<Timestamp>,
    ) -> Result<Option<Body>, ConfigGenerationOverflow> {
        self.observe_with_redaction(
            component,
            content,
            visibility,
            !redaction.is_empty(),
            changed_at,
        )
    }

    /// The `ConfigObserved` body when `component` becomes unknown for
    /// `reason`, or `Ok(None)` when it already is and `reason` does not signal
    /// a new unobserved change window.
    ///
    /// # Errors
    /// [`ConfigGenerationOverflow`] when advancing the generation overflows
    /// `u64`.
    pub fn unknown(
        &mut self,
        component: ConfigComponent,
        reason: ConfigUnknownReason,
    ) -> Result<Option<Body>, ConfigGenerationOverflow> {
        self.unknown_at(component, reason, None)
    }

    /// Like [`Self::unknown`], carrying an optional source timestamp.
    ///
    /// # Errors
    /// [`ConfigGenerationOverflow`] when advancing the generation overflows
    /// `u64`.
    pub fn unknown_at(
        &mut self,
        component: ConfigComponent,
        reason: ConfigUnknownReason,
        changed_at: Option<Timestamp>,
    ) -> Result<Option<Body>, ConfigGenerationOverflow> {
        self.change(component, ComponentState::Unknown { reason }, changed_at)
    }

    /// The `ConfigObserved` body for a change to `component` the source
    /// shows only in part: unknown after it, at a new generation every time.
    ///
    /// # Errors
    /// [`ConfigGenerationOverflow`] when advancing the generation overflows
    /// `u64`.
    pub fn partial_change(
        &mut self,
        component: ConfigComponent,
        changed_at: Option<Timestamp>,
    ) -> Result<Body, ConfigGenerationOverflow> {
        self.version = self.version.observe_partial_change(component)?;
        Ok(Body::State(State::ConfigObserved {
            component,
            state: ComponentState::Unknown {
                reason: ConfigUnknownReason::PartlyShown,
            },
            generation: self.version.generation(),
            changed_at: Observed::from_option(changed_at, UnavailableReason::NotExposed),
        }))
    }

    /// `component`'s current state; `None` before any observation of it.
    #[must_use]
    pub fn state(&self, component: ConfigComponent) -> Option<ComponentState> {
        self.version.components().get(&component).copied()
    }

    /// Current configuration version tracked by this tracker.
    #[must_use]
    pub const fn version(&self) -> &ConfigVersion {
        &self.version
    }

    /// Each distinct `Known` content observed, with its component, in
    /// fingerprint order: what the store keeps once per organization.
    #[must_use]
    pub fn blobs(&self) -> Vec<(ConfigComponent, CanonicalBytes)> {
        self.blobs.values().cloned().collect()
    }

    /// Keep known blobs from another trajectory's tracker (such as a
    /// sidechain) so `blobs()` holds every `Known` fingerprint referenced
    /// by the recorded events without affecting this trajectory's version.
    pub fn merge_blobs_from(&mut self, other: &Self) {
        for (fingerprint, (component, bytes)) in &other.blobs {
            self.blobs
                .entry(*fingerprint)
                .or_insert_with(|| (*component, bytes.clone()));
        }
    }

    pub(crate) fn set_version(&mut self, version: ConfigVersion) {
        self.version = version;
    }

    pub(crate) const fn blobs_map(
        &self,
    ) -> &BTreeMap<ConfigFingerprint, (ConfigComponent, CanonicalBytes)> {
        &self.blobs
    }

    pub(crate) fn insert_blob(
        &mut self,
        fingerprint: ConfigFingerprint,
        component: ConfigComponent,
        bytes: CanonicalBytes,
    ) {
        self.blobs.entry(fingerprint).or_insert((component, bytes));
    }

    pub(crate) fn remove_blob(&mut self, fingerprint: &ConfigFingerprint) {
        self.blobs.remove(fingerprint);
    }

    pub(crate) fn observe_state(
        &mut self,
        component: ConfigComponent,
        state: ComponentState,
    ) -> Result<Option<ConfigGeneration>, ConfigGenerationOverflow> {
        let Some(next) = self.version.observe(component, state)? else {
            return Ok(None);
        };
        self.version = next;
        Ok(Some(self.version.generation()))
    }

    /// Transition `component` in place from `Known { fingerprint: rejected_fingerprint, .. }`
    /// to `Unknown { reason: Redacted }` at the current generation, and remove
    /// `rejected_fingerprint` from `blobs` unless `keep_blob` is `true` or
    /// another component still references it.
    pub(crate) fn replace_known_with_redacted(
        &mut self,
        component: ConfigComponent,
        rejected_fingerprint: ConfigFingerprint,
        keep_blob: bool,
    ) {
        let mut components = self.version.components().clone();
        if matches!(
            components.get(&component),
            Some(ComponentState::Known { fingerprint, .. }) if *fingerprint == rejected_fingerprint
        ) {
            components.insert(
                component,
                ComponentState::Unknown {
                    reason: ConfigUnknownReason::Redacted,
                },
            );
            if let Ok(updated) = ConfigVersion::from_parts(self.version.generation(), components) {
                self.version = updated;
            }
        }
        let still_referenced = keep_blob || self.version.components().values().any(|state| {
            matches!(
                state,
                ComponentState::Known { fingerprint, .. } if *fingerprint == rejected_fingerprint
            )
        });
        if !still_referenced {
            self.blobs.remove(&rejected_fingerprint);
        }
    }

    fn change(
        &mut self,
        component: ConfigComponent,
        state: ComponentState,
        changed_at: Option<Timestamp>,
    ) -> Result<Option<Body>, ConfigGenerationOverflow> {
        let Some(next) = self.version.observe(component, state)? else {
            return Ok(None);
        };
        self.version = next;
        Ok(Some(Body::State(State::ConfigObserved {
            component,
            state,
            generation: self.version.generation(),
            changed_at: Observed::from_option(changed_at, UnavailableReason::NotExposed),
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sondera_trajectory_record::ConfigGeneration;

    fn generation(body: Option<Body>) -> Option<ConfigGeneration> {
        match body? {
            Body::State(State::ConfigObserved { generation, .. }) => Some(generation),
            _ => None,
        }
    }

    #[test]
    fn a_repeat_is_not_a_change_and_a_revert_is() {
        let mut config = ConfigTracker::default();
        let a = json!({"system": "a"});
        let b = json!({"system": "b"});
        assert_eq!(
            generation(
                config
                    .observe_snapshot(ConfigComponent::Instructions, &a, None)
                    .unwrap()
            ),
            Some(ConfigGeneration::new(1))
        );
        assert_eq!(
            generation(
                config
                    .observe_snapshot(ConfigComponent::Instructions, &a, None)
                    .unwrap()
            ),
            None
        );
        assert_eq!(
            generation(
                config
                    .observe_snapshot(ConfigComponent::Instructions, &b, None)
                    .unwrap()
            ),
            Some(ConfigGeneration::new(2))
        );
        assert_eq!(
            generation(
                config
                    .observe_snapshot(ConfigComponent::Instructions, &a, None)
                    .unwrap()
            ),
            Some(ConfigGeneration::new(3))
        );
        assert_eq!(config.blobs().len(), 2, "a and b, each once");
    }

    #[test]
    fn watched_visibility_is_preserved_and_distinct_from_snapshot_only() {
        let mut config = ConfigTracker::default();
        let a = json!({"mode": "strict"});
        let body = config
            .observe(
                ConfigComponent::PermissionMode,
                &a,
                Visibility::Watched,
                None,
            )
            .unwrap()
            .expect("first observation emits body");
        assert!(matches!(
            body,
            Body::State(State::ConfigObserved {
                component: ConfigComponent::PermissionMode,
                state: ComponentState::Known {
                    visibility: Visibility::Watched,
                    ..
                },
                generation,
                ..
            }) if generation == ConfigGeneration::new(1)
        ));
    }

    #[test]
    fn benign_config_mentioning_redaction_marker_stays_known_when_not_redacted() {
        let mut config = ConfigTracker::default();
        let benign = json!({"system": "never log [REDACTED:api-secret-key] verbatim"});
        let body = config
            .observe_for_redaction(
                ConfigComponent::Instructions,
                &benign,
                Visibility::Watched,
                &RedactionDescriptor::default(),
                None,
            )
            .unwrap()
            .expect("benign observation emits body");
        assert!(matches!(
            body,
            Body::State(State::ConfigObserved {
                component: ConfigComponent::Instructions,
                state: ComponentState::Known {
                    visibility: Visibility::Watched,
                    ..
                },
                generation,
                ..
            }) if generation == ConfigGeneration::new(1)
        ));
        assert_eq!(
            config.blobs().len(),
            1,
            "benign config mentioning redaction marker must keep its blob"
        );
    }

    #[test]
    fn redacted_config_marks_unknown_redacted_and_hashes_no_blob() {
        let mut config = ConfigTracker::default();
        let redacted = json!({"system": "use key [MASKED]"});
        let descriptor = RedactionDescriptor {
            replacements: 1,
            rules: vec!["edge-mask".to_owned()],
            ..RedactionDescriptor::default()
        };
        let body = config
            .observe_for_redaction(
                ConfigComponent::Instructions,
                &redacted,
                Visibility::SnapshotOnly,
                &descriptor,
                None,
            )
            .unwrap()
            .expect("redacted observation emits body");
        assert!(matches!(
            body,
            Body::State(State::ConfigObserved {
                component: ConfigComponent::Instructions,
                state: ComponentState::Unknown {
                    reason: ConfigUnknownReason::Redacted,
                },
                generation,
                ..
            }) if generation == ConfigGeneration::new(1)
        ));
        assert!(
            config.blobs().is_empty(),
            "redacted config bytes must never be stored as a known blob"
        );
        // Repeated redacted observation advances generation.
        assert_eq!(
            generation(
                config
                    .observe_for_redaction(
                        ConfigComponent::Instructions,
                        &redacted,
                        Visibility::SnapshotOnly,
                        &descriptor,
                        None,
                    )
                    .unwrap()
            ),
            Some(ConfigGeneration::new(2))
        );
    }

    #[test]
    fn unknown_reasons_advance_per_window_while_not_observable_collapses() {
        let mut config = ConfigTracker::default();
        let a = json!({"system": "a"});
        let c = ConfigComponent::Instructions;
        assert_eq!(
            generation(
                config
                    .unknown(c, ConfigUnknownReason::NotObservable)
                    .unwrap()
            ),
            Some(ConfigGeneration::new(1))
        );
        assert_eq!(
            generation(
                config
                    .unknown(c, ConfigUnknownReason::NotObservable)
                    .unwrap()
            ),
            None
        );
        assert_eq!(
            generation(config.observe_snapshot(c, &a, None).unwrap()),
            Some(ConfigGeneration::new(2))
        );
        assert_eq!(
            generation(config.unknown(c, ConfigUnknownReason::WriterGap).unwrap()),
            Some(ConfigGeneration::new(3))
        );
        // Each WriterGap signals a distinct unobserved change window.
        assert_eq!(
            generation(config.unknown(c, ConfigUnknownReason::WriterGap).unwrap()),
            Some(ConfigGeneration::new(4))
        );
        assert_eq!(
            generation(config.unknown(c, ConfigUnknownReason::Truncated).unwrap()),
            Some(ConfigGeneration::new(5))
        );
        assert_eq!(
            generation(config.observe_snapshot(c, &a, None).unwrap()),
            Some(ConfigGeneration::new(6)),
            "the same content after an unknown is a change"
        );
        assert_eq!(config.blobs().len(), 1);
    }

    #[test]
    fn generation_overflow_is_surfaced_not_swallowed() {
        let version = ConfigVersion::from_parts(ConfigGeneration::new(u64::MAX), BTreeMap::new())
            .expect("non-zero generation accepts empty components");
        let mut config = ConfigTracker::from_version(version);
        assert_eq!(
            config.observe_snapshot(ConfigComponent::Card, &json!({"id": 1}), None),
            Err(ConfigGenerationOverflow)
        );
        assert_eq!(
            config.unknown(ConfigComponent::Card, ConfigUnknownReason::WriterGap),
            Err(ConfigGenerationOverflow)
        );
        assert_eq!(
            config.partial_change(ConfigComponent::Card, None),
            Err(ConfigGenerationOverflow)
        );
    }
}
