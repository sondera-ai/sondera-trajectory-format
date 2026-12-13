//! Causal and data edges, recorded at ingest as origin × target count.

use crate::{EventRef, TransformRef};
use serde::{Deserialize, Serialize};
use sondera_trajectory_transcript::JsonPointer;
use std::borrow::Cow;
use std::fmt;

/// What an edge means.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum LinkRel {
    /// A parent the source declares; never plain sequence order.
    CausedBy,
    /// A result to its action.
    ResultOf,
    /// A fresh approved action to the deferred action it answers; the deferral
    /// adjudication itself is cited by [`crate::Approval::deferral`].
    Approves,
    /// An action to the model response that emitted it.
    ProducedBy,
    /// An action argument, named by JSON pointer into `Invoke.arguments`, to
    /// the observation that produced it.
    Consumes { argument: JsonPointer },
}

impl LinkRel {
    /// Stable relation name matching the serde tag.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::CausedBy => "caused_by",
            Self::ResultOf => "result_of",
            Self::Approves => "approves",
            Self::ProducedBy => "produced_by",
            Self::Consumes { .. } => "consumes",
        }
    }
}

/// Why a [`MatchRule`] is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("match rule must be non-empty lowercase ASCII alphanumeric words joined by '-'")]
pub struct MatchRuleError;

const fn is_valid_match_rule(rule: &str) -> bool {
    let bytes = rule.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0;
    let mut prev_hyphen = true;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'-' {
            if prev_hyphen {
                return false;
            }
            prev_hyphen = true;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_hyphen = false;
        } else {
            return false;
        }
        i += 1;
    }
    !prev_hyphen
}

/// A match rule: lowercase ASCII alphanumeric words joined by `-`. The formats
/// crate owns the names; the event's generation versions them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct MatchRule(Cow<'static, str>);

impl MatchRule {
    /// Build a validated match rule from a static string at compile time.
    ///
    /// # Panics
    /// Panics (and fails to compile in a `const` item) if `rule` is not
    /// lowercase ASCII alphanumeric words joined by `-`.
    #[must_use]
    pub const fn new_static(rule: &'static str) -> Self {
        assert!(
            is_valid_match_rule(rule),
            "match rule must be lowercase ASCII alphanumeric words joined by '-'"
        );
        Self(Cow::Borrowed(rule))
    }

    /// Build a validated match rule at runtime.
    ///
    /// # Errors
    /// [`MatchRuleError`] when `rule` is not non-empty lowercase ASCII
    /// alphanumeric words joined by `-`.
    pub fn new(rule: impl Into<String>) -> Result<Self, MatchRuleError> {
        let rule = rule.into();
        if is_valid_match_rule(&rule) {
            Ok(Self(Cow::Owned(rule)))
        } else {
            Err(MatchRuleError)
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for MatchRule {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MatchRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for MatchRule {
    type Error = MatchRuleError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for MatchRule {
    type Error = MatchRuleError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<MatchRule> for String {
    fn from(rule: MatchRule) -> Self {
        rule.0.into_owned()
    }
}

/// Why a candidate list is rejected by [`Candidates::try_from`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an ambiguous link has two or more candidates")]
pub struct TooFewCandidates;

/// Two or more targets; re-checked on decode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<T>")]
pub struct Candidates<T>(Vec<T>);

impl<T> TryFrom<Vec<T>> for Candidates<T> {
    type Error = TooFewCandidates;

    fn try_from(v: Vec<T>) -> Result<Self, Self::Error> {
        if v.len() >= 2 {
            Ok(Self(v))
        } else {
            Err(TooFewCandidates)
        }
    }
}

impl<T> Candidates<T> {
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        self.0.iter()
    }
}

impl<T> AsRef<[T]> for Candidates<T> {
    fn as_ref(&self) -> &[T] {
        &self.0
    }
}

impl<T> IntoIterator for Candidates<T> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a, T> IntoIterator for &'a Candidates<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// How many targets a link found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Targets<T> {
    Missing,
    One(T),
    Ambiguous(Candidates<T>),
}

impl<T> Targets<T> {
    /// The single target, when there is exactly one.
    #[must_use]
    pub const fn one(&self) -> Option<&T> {
        match self {
            Self::One(target) => Some(target),
            Self::Missing | Self::Ambiguous(_) => None,
        }
    }

    /// Every target, whatever the count.
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        match self {
            Self::Missing => &[],
            Self::One(target) => std::slice::from_ref(target),
            Self::Ambiguous(candidates) => candidates.as_slice(),
        }
    }

    /// Iterate over every target, whatever the count.
    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        self.as_slice().iter()
    }

    /// Whether no target was found.
    #[must_use]
    pub const fn is_missing(&self) -> bool {
        matches!(self, Self::Missing)
    }
}

impl<T> From<Vec<T>> for Targets<T> {
    fn from(mut targets: Vec<T>) -> Self {
        match targets.len() {
            0 => Self::Missing,
            1 => Self::One(targets.remove(0)),
            _ => Self::Ambiguous(Candidates(targets)),
        }
    }
}

impl<'a, T> IntoIterator for &'a Targets<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Who established a recorded edge.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Origin {
    /// Sondera instrumentation, or a provider key the agent cannot write.
    Instrumented,
    /// The source record's own layout, or a key the provider, runtime or harness minted.
    Declared,
    /// A named, versioned reader of a record it trusts.
    Reader(TransformRef),
    /// A key the model could write, or a heuristic. Restrict-only even when unique.
    Matched { rule: MatchRule },
}

impl Origin {
    /// Whether an edge with this origin may support a permit or deny when it
    /// has one target. The single place certainty of origin is decided.
    #[must_use]
    pub const fn can_permit(&self) -> bool {
        match self {
            Self::Instrumented | Self::Declared | Self::Reader(_) => true,
            Self::Matched { .. } => false,
        }
    }

    /// Stable origin name matching the serde tag.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Instrumented => "instrumented",
            Self::Declared => "declared",
            Self::Reader(_) => "reader",
            Self::Matched { .. } => "matched",
        }
    }
}

/// What a normalizer may claim about an imported record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum DraftOrigin {
    Declared,
    Matched { rule: MatchRule },
}

impl From<DraftOrigin> for Origin {
    fn from(origin: DraftOrigin) -> Self {
        match origin {
            DraftOrigin::Declared => Self::Declared,
            DraftOrigin::Matched { rule } => Self::Matched { rule },
        }
    }
}

/// A normalizer's link, naming targets by draft key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftLink {
    rel: LinkRel,
    origin: DraftOrigin,
    targets: Targets<String>,
}

impl DraftLink {
    /// A source-declared link naming one target draft key.
    #[must_use]
    pub fn declared(rel: LinkRel, key: impl Into<String>) -> Self {
        Self {
            rel,
            origin: DraftOrigin::Declared,
            targets: Targets::One(key.into()),
        }
    }

    /// A source-declared link with no target (such as a source-declared "no call").
    #[must_use]
    pub const fn declared_missing(rel: LinkRel) -> Self {
        Self {
            rel,
            origin: DraftOrigin::Declared,
            targets: Targets::Missing,
        }
    }

    /// A source-declared link over zero or more target draft keys (for example,
    /// when a declared provider key matched several calls).
    #[must_use]
    pub fn declared_keys(rel: LinkRel, keys: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let targets: Vec<String> = keys.into_iter().map(Into::into).collect();
        Self {
            rel,
            origin: DraftOrigin::Declared,
            targets: Targets::from(targets),
        }
    }

    /// A heuristic or model-key link over zero or more candidate draft keys.
    #[must_use]
    pub fn matched(
        rel: LinkRel,
        rule: MatchRule,
        keys: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let targets: Vec<String> = keys.into_iter().map(Into::into).collect();
        Self {
            rel,
            origin: DraftOrigin::Matched { rule },
            targets: Targets::from(targets),
        }
    }

    #[must_use]
    pub const fn rel(&self) -> &LinkRel {
        &self.rel
    }

    #[must_use]
    pub const fn origin(&self) -> &DraftOrigin {
        &self.origin
    }

    #[must_use]
    pub const fn targets(&self) -> &Targets<String> {
        &self.targets
    }

    /// Resolve every draft key in `self` through `lookup` and recount the
    /// resulting targets, preserving `self.origin`.
    #[must_use]
    pub fn record<I>(self, mut lookup: impl FnMut(&str) -> I) -> Link
    where
        I: IntoIterator<Item = EventRef>,
    {
        let mut resolved = Vec::new();
        for key in &self.targets {
            for event in lookup(key) {
                if !resolved.contains(&event) {
                    resolved.push(event);
                }
            }
        }
        Link {
            rel: self.rel,
            origin: self.origin.into(),
            targets: Targets::from(resolved),
        }
    }
}

/// A recorded edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    rel: LinkRel,
    origin: Origin,
    targets: Targets<EventRef>,
}

impl Link {
    /// A single-target edge established by a named, versioned reader.
    #[must_use]
    pub const fn read(rel: LinkRel, target: EventRef, reader: TransformRef) -> Self {
        Self {
            rel,
            origin: Origin::Reader(reader),
            targets: Targets::One(target),
        }
    }

    /// A missing edge expected by a named, versioned reader.
    #[must_use]
    pub const fn read_missing(rel: LinkRel, reader: TransformRef) -> Self {
        Self {
            rel,
            origin: Origin::Reader(reader),
            targets: Targets::Missing,
        }
    }

    #[must_use]
    pub const fn rel(&self) -> &LinkRel {
        &self.rel
    }

    #[must_use]
    pub const fn origin(&self) -> &Origin {
        &self.origin
    }

    #[must_use]
    pub const fn targets(&self) -> &Targets<EventRef> {
        &self.targets
    }

    /// The single target, when there is one.
    #[must_use]
    pub const fn target(&self) -> Option<&EventRef> {
        self.targets.one()
    }

    /// Whether policy may treat the edge as fact: true exclusively when the
    /// origin can permit and there is exactly one target.
    #[must_use]
    pub const fn is_certain(&self) -> bool {
        self.origin.can_permit() && matches!(self.targets, Targets::One(_))
    }

    /// This link keeping only targets for which `keep` returns true, preserving
    /// `rel` and `origin` and recounting the remaining targets.
    #[must_use]
    pub fn retain_targets(&self, mut keep: impl FnMut(&EventRef) -> bool) -> Self {
        let kept: Vec<EventRef> = self
            .targets
            .iter()
            .copied()
            .filter(|target| keep(target))
            .collect();
        Self {
            rel: self.rel.clone(),
            origin: self.origin.clone(),
            targets: Targets::from(kept),
        }
    }
}
