//! Trajectory-layer primitives, positions, references, availability wrappers,
//! and non-empty collections.

use serde::{Deserialize, Serialize};
use sondera_trajectory_transcript::{
    DerivedId, EventId, NegativePosition, RawEventId, TrajectoryId,
};
use std::fmt;

/// The trajectory record primitives. Marked `#[non_exhaustive]` to reserve
/// Layer 0 (`Substrate`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Primitive {
    Raw,
    Normalized,
    Derived,
}

impl Primitive {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Normalized => "normalized",
            Self::Derived => "derived",
        }
    }
}

/// An event in a named trajectory: the public reference (never an id alone,
/// because stores partition by trajectory).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EventRef {
    pub trajectory: TrajectoryId,
    pub event: EventId,
}

/// A typed reference to one record of any trajectory primitive.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "primitive", content = "id", rename_all = "snake_case")]
pub enum RecordRef {
    Raw(RawEventId),
    Normalized(EventId),
    Derived(DerivedId),
}

impl RecordRef {
    /// Which primitive this reference names.
    #[must_use]
    pub const fn primitive(&self) -> Primitive {
        match self {
            Self::Raw(_) => Primitive::Raw,
            Self::Normalized(_) => Primitive::Normalized,
            Self::Derived(_) => Primitive::Derived,
        }
    }

    /// Raw 16-byte UUID of the referenced record.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        match self {
            Self::Raw(id) => id.as_uuid().as_bytes(),
            Self::Normalized(id) => id.as_uuid().as_bytes(),
            Self::Derived(id) => id.as_uuid().as_bytes(),
        }
    }

    /// Hyphenated UUID text of the referenced record (without primitive prefix),
    /// for storage columns that store primitive and UUID separately.
    #[must_use]
    pub fn uuid_string(&self) -> String {
        match self {
            Self::Raw(id) => id.to_bare_uuid_string(),
            Self::Normalized(id) => id.to_bare_uuid_string(),
            Self::Derived(id) => id.to_bare_uuid_string(),
        }
    }
}

sondera_trajectory_transcript::__define_position!(
    /// Per-(trajectory, generation) order of normalized events. Never an
    /// identity.
    EventSeq
);
sondera_trajectory_transcript::__define_position!(
    /// Per-trajectory order of derived results.
    DerivedSeq
);
sondera_trajectory_transcript::__define_position!(
    /// Monotone configuration generation, per agent or per trajectory.
    /// [`ConfigGeneration::ZERO`] means no configuration has been recorded yet;
    /// recorded versions start at [`ConfigGeneration::FIRST`].
    ConfigGeneration
);

impl ConfigGeneration {
    /// Generation of the first recorded configuration version.
    pub const FIRST: Self = Self(1);
}

/// Error returned when converting a signed `i64` into a [`Generation`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GenerationRangeError {
    #[error("stored generation {0} is negative")]
    Negative(i64),
    #[error("stored generation {0} exceeds u32::MAX")]
    Overflow(i64),
}

/// The normalizer generation that produced a trajectory's normalized events.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Generation(u32);

impl Generation {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The next generation, or `None` on overflow.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(n) => Some(Self(n)),
            None => None,
        }
    }

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for Generation {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl TryFrom<i32> for Generation {
    type Error = NegativePosition;

    fn try_from(v: i32) -> Result<Self, Self::Error> {
        u32::try_from(v)
            .map(Self)
            .map_err(|_| NegativePosition(i64::from(v)))
    }
}

impl TryFrom<i64> for Generation {
    type Error = GenerationRangeError;

    fn try_from(v: i64) -> Result<Self, Self::Error> {
        if v < 0 {
            return Err(GenerationRangeError::Negative(v));
        }
        u32::try_from(v)
            .map(Self)
            .map_err(|_| GenerationRangeError::Overflow(v))
    }
}

/// A value that is known or explicitly unavailable, with the reason:
/// populated or marked unavailable, never silently absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "availability", content = "value", rename_all = "snake_case")]
pub enum Observed<T> {
    Known(T),
    Unavailable(UnavailableReason),
}

impl<T> Observed<T> {
    /// `Known` for `Some`, otherwise unavailable for `reason`.
    #[must_use]
    pub fn from_option(value: Option<T>, reason: UnavailableReason) -> Self {
        value.map_or(Self::Unavailable(reason), Self::Known)
    }

    #[must_use]
    pub const fn known(&self) -> Option<&T> {
        match self {
            Self::Known(value) => Some(value),
            Self::Unavailable(_) => None,
        }
    }

    #[must_use]
    pub fn into_known(self) -> Option<T> {
        match self {
            Self::Known(value) => Some(value),
            Self::Unavailable(_) => None,
        }
    }
}

/// Why a value is unavailable.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableReason {
    /// The runtime or source does not expose it.
    NotExposed,
    /// The source exposes it but did not send it this time.
    NotSent,
    /// Present but unparseable.
    Unparseable,
}

impl UnavailableReason {
    /// Stable reason name, matching its serde name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotExposed => "not_exposed",
            Self::NotSent => "not_sent",
            Self::Unparseable => "unparseable",
        }
    }
}

/// Error returned when converting an empty collection into [`NonEmpty`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("collection must not be empty")]
pub struct EmptyCollectionError;

/// At least one element, by construction.
///
/// Serializes as a JSON array (`[head, tail...]`) and rejects empty arrays on
/// deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NonEmpty<T> {
    pub head: T,
    pub tail: Vec<T>,
}

impl<T: Serialize> Serialize for NonEmpty<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.len()))?;
        for item in self.iter() {
            seq.serialize_element(item)?;
        }
        seq.end()
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for NonEmpty<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let items = Vec::<T>::deserialize(deserializer)?;
        Self::try_from(items).map_err(serde::de::Error::custom)
    }
}

impl<T> NonEmpty<T> {
    #[must_use]
    pub const fn one(head: T) -> Self {
        Self {
            head,
            tail: Vec::new(),
        }
    }

    /// `None` for an empty vector.
    #[must_use]
    pub fn from_vec(mut items: Vec<T>) -> Option<Self> {
        if items.is_empty() {
            return None;
        }
        let head = items.remove(0);
        Some(Self { head, tail: items })
    }

    #[must_use]
    pub const fn first(&self) -> &T {
        &self.head
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        std::iter::once(&self.head).chain(self.tail.iter())
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        std::iter::once(&mut self.head).chain(self.tail.iter_mut())
    }

    #[must_use]
    pub fn last(&self) -> &T {
        self.tail.last().unwrap_or(&self.head)
    }

    pub fn push(&mut self, item: T) {
        self.tail.push(item);
    }

    #[must_use]
    pub fn len(&self) -> usize {
        1 + self.tail.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    #[must_use]
    pub fn into_vec(self) -> Vec<T> {
        let mut items = Vec::with_capacity(1 + self.tail.len());
        items.push(self.head);
        items.extend(self.tail);
        items
    }
}

impl<T> TryFrom<Vec<T>> for NonEmpty<T> {
    type Error = EmptyCollectionError;

    fn try_from(items: Vec<T>) -> Result<Self, Self::Error> {
        Self::from_vec(items).ok_or(EmptyCollectionError)
    }
}

impl<T> From<NonEmpty<T>> for Vec<T> {
    fn from(items: NonEmpty<T>) -> Self {
        items.into_vec()
    }
}

impl<T> Extend<T> for NonEmpty<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        self.tail.extend(iter);
    }
}

impl<T> IntoIterator for NonEmpty<T> {
    type Item = T;
    type IntoIter = std::iter::Chain<std::iter::Once<T>, std::vec::IntoIter<T>>;

    fn into_iter(self) -> Self::IntoIter {
        std::iter::once(self.head).chain(self.tail)
    }
}

impl<'a, T> IntoIterator for &'a NonEmpty<T> {
    type Item = &'a T;
    type IntoIter = std::iter::Chain<std::iter::Once<&'a T>, std::slice::Iter<'a, T>>;

    fn into_iter(self) -> Self::IntoIter {
        std::iter::once(&self.head).chain(self.tail.iter())
    }
}

impl<'a, T> IntoIterator for &'a mut NonEmpty<T> {
    type Item = &'a mut T;
    type IntoIter = std::iter::Chain<std::iter::Once<&'a mut T>, std::slice::IterMut<'a, T>>;

    fn into_iter(self) -> Self::IntoIter {
        std::iter::once(&mut self.head).chain(self.tail.iter_mut())
    }
}
