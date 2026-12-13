//! Identities, digests, raw positions, and RFC 6901 payload pointers shared
//! across raw transcripts and higher trajectory layers.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::borrow::Cow;
use std::fmt;
use uuid::Uuid;

/// SHA-256 over `domain_tag` and then each of `fields`, each written as its
/// byte length (big-endian `u32`) followed by its bytes. Length prefixing
/// means no byte value is reserved and field boundaries cannot shift.
///
/// # Panics
/// Panics if `domain_tag` or any element of `fields` exceeds `u32::MAX` bytes.
#[must_use]
pub fn length_prefixed_sha256(domain_tag: &str, fields: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for element in std::iter::once(domain_tag.as_bytes()).chain(fields.iter().copied()) {
        let len = u32::try_from(element.len()).expect("hashed field longer than u32::MAX");
        hasher.update(len.to_be_bytes());
        hasher.update(element);
    }
    hasher.finalize().into()
}

/// A SHA-256 value, serialized as lowercase hex. It is the content digest
/// every store carries.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest([u8; 32]);

impl Digest {
    /// Construct a digest from raw 32-byte SHA-256 output.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte SHA-256 value.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// SHA-256 of `bytes`.
    #[must_use]
    pub fn sha256(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// Length-prefixed SHA-256 over a versioned tag and fields.
    #[must_use]
    pub fn tagged(tag: &str, fields: &[&[u8]]) -> Self {
        Self(length_prefixed_sha256(tag, fields))
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        self.to_string()
    }

    /// Parse 64 hex digits.
    ///
    /// # Errors
    /// [`DigestParseError`] for a wrong length or a non-hex character.
    pub fn from_hex(hex: &str) -> Result<Self, DigestParseError> {
        let bytes = hex.as_bytes();
        if bytes.len() != 64 {
            return Err(DigestParseError::Length(bytes.len()));
        }
        let mut out = [0u8; 32];
        for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_value(pair[0]).ok_or(DigestParseError::NotHex)?;
            let lo = hex_value(pair[1]).ok_or(DigestParseError::NotHex)?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<[u8; 32]> for Digest {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Error returned when a byte slice is not 32 bytes long.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a SHA-256 digest is 32 bytes, got {0}")]
pub struct DigestBytesError(pub usize);

impl TryFrom<&[u8]> for Digest {
    type Error = DigestBytesError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        <[u8; 32]>::try_from(bytes)
            .map(Self)
            .map_err(|_| DigestBytesError(bytes.len()))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl std::str::FromStr for Digest {
    type Err = DigestParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DigestParseError {
    #[error("a digest is 64 hex digits, got {0} characters")]
    Length(usize),
    #[error("a digest contains a non-hex character")]
    NotHex,
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({})", self.to_hex())
    }
}

impl Serialize for Digest {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let hex = String::deserialize(d)?;
        Self::from_hex(&hex).map_err(serde::de::Error::custom)
    }
}

/// Sixteen digest bytes as a UUID whose version and variant bits say it is
/// a custom (version 8) id, so a derived id never collides with a minted one.
fn custom_uuid(digest: &Digest) -> Uuid {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.0[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

macro_rules! uuid_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// Rehydrate an id read back from storage.
            #[must_use]
            pub const fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }

            /// The underlying UUID, for storage binding.
            #[must_use]
            pub const fn as_uuid(&self) -> &Uuid {
                &self.0
            }
        }

        impl std::str::FromStr for $name {
            type Err = uuid::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s).map(Self)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }
    };
}

uuid_id!(
    /// One agent run: the unit of policy and serialization.
    TrajectoryId
);
uuid_id!(
    /// One writer's raw stream for one runtime session or import source.
    StreamId
);

const LEGACY_TRAJECTORY_TAG: &str = "sondera.tem2.legacy-trajectory.v1";
const IMPORT_TRAJECTORY_TAG: &str = "sondera.stf.import-trajectory.v1";
const IMPORTED_STREAM_TAG: &str = "sondera.tem2.import-stream.v1";

impl TrajectoryId {
    /// The id of a trajectory first named by a legacy or source string: a
    /// deterministic custom id over the organization and the string, so
    /// re-reading the same source yields the same id and two organizations
    /// never share one, even for a client-chosen UUID.
    #[must_use]
    pub fn from_legacy(organization_id: &str, legacy: &str) -> Self {
        Self(custom_uuid(&Digest::tagged(
            LEGACY_TRAJECTORY_TAG,
            &[organization_id.as_bytes(), legacy.as_bytes()],
        )))
    }

    /// Deterministic id for an imported trajectory, scoped by organization,
    /// source name, and source-local identifier.
    #[must_use]
    pub fn for_import(organization_id: &str, source_name: &str, source_id: &str) -> Self {
        Self(custom_uuid(&Digest::tagged(
            IMPORT_TRAJECTORY_TAG,
            &[
                organization_id.as_bytes(),
                source_name.as_bytes(),
                source_id.as_bytes(),
            ],
        )))
    }
}

impl StreamId {
    /// A deterministic stream id for one imported source session.
    #[must_use]
    pub fn for_import(trajectory: TrajectoryId, writer: &str, session: &str) -> Self {
        Self(custom_uuid(&Digest::tagged(
            IMPORTED_STREAM_TAG,
            &[
                trajectory.as_uuid().as_bytes(),
                writer.as_bytes(),
                session.as_bytes(),
            ],
        )))
    }
}

macro_rules! define_typed_id {
    (
        $(#[$meta:meta])*
        $name:ident,
        prefix = $prefix:literal,
        error = $err:ident,
        error_msg = $err_msg:literal
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Uuid);

        impl $name {
            /// Derive a deterministic custom (UUIDv8) id from a versioned domain
            /// tag and length-prefixed coordinate fields.
            #[must_use]
            pub fn from_tagged(tag: &str, fields: &[&[u8]]) -> Self {
                Self(custom_uuid(&Digest::tagged(tag, fields)))
            }

            /// Rehydrate an id read back from storage.
            #[must_use]
            pub const fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }

            /// The underlying UUID, for storage binding.
            #[must_use]
            pub const fn as_uuid(&self) -> &Uuid {
                &self.0
            }

            /// Render the underlying bare UUID without the typed prefix, for
            /// SQL or BigQuery bare-UUID column codecs.
            #[must_use]
            pub fn to_bare_uuid_string(&self) -> String {
                self.0.to_string()
            }

            /// Parse a bare UUID without the typed prefix, for SQL or BigQuery
            /// bare-UUID column codecs.
            ///
            /// # Errors
            /// Returns [`$err`] if `s` is not a valid bare UUID.
            pub fn parse_bare_uuid(s: &str) -> Result<Self, $err> {
                Uuid::parse_str(s).map(Self).map_err(|_| $err)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!($prefix, "{}"), self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
        #[error($err_msg)]
        pub struct $err;

        impl std::str::FromStr for $name {
            type Err = $err;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                let uuid = s.strip_prefix($prefix).ok_or($err)?;
                Uuid::parse_str(uuid).map(Self).map_err(|_| $err)
            }
        }

        /// Serialized with its typed prefix so primitives cannot be confused on
        /// the wire.
        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }

        /// Requires the typed prefix; rejects bare UUIDs and other primitives'
        /// prefixes on JSON wire.
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let text = String::deserialize(d)?;
                text.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

define_typed_id!(
    /// Engine-minted identity of a raw source event ([`crate::RawEvent`]).
    /// Displayed and serialized as `raw-<uuid>`.
    RawEventId,
    prefix = "raw-",
    error = RawEventIdParseError,
    error_msg = "not a raw-<uuid> raw event id"
);

define_typed_id!(
    /// Engine-minted identity of a normalized trajectory event.
    /// Displayed and serialized as `evt-<uuid>`.
    EventId,
    prefix = "evt-",
    error = EventIdParseError,
    error_msg = "not an evt-<uuid> event id"
);

define_typed_id!(
    /// Engine-minted identity of a derived result.
    /// Displayed and serialized as `drv-<uuid>`.
    DerivedId,
    prefix = "drv-",
    error = DerivedIdParseError,
    error_msg = "not a drv-<uuid> derived result id"
);

const RAW_ID_TAG: &str = "sondera.tem2.raw.v1";
const LEGACY_EVENT_TAG: &str = "sondera.tem2.legacy-event.v1";

impl RawEventId {
    /// A raw event's id: its stream and writer sequence.
    #[must_use]
    pub fn for_raw(stream: StreamId, writer_seq: WriterSeq) -> Self {
        Self::from_tagged(
            RAW_ID_TAG,
            &[stream.as_uuid().as_bytes(), &writer_seq.get().to_be_bytes()],
        )
    }
}

impl EventId {
    /// Deterministic id of a legacy event, always bound to `(trajectory, legacy)`
    /// via `LEGACY_EVENT_TAG` so two trajectories can never collide even when
    /// `legacy` already has the `evt-<uuid>` shape.
    #[must_use]
    pub fn from_legacy(trajectory: TrajectoryId, legacy: &str) -> Self {
        Self::from_tagged(
            LEGACY_EVENT_TAG,
            &[trajectory.as_uuid().as_bytes(), legacy.as_bytes()],
        )
    }
}

/// Runtime identity of the child agent executing an event.
///
/// Observational only: authorization continues to use the trajectory's
/// principal and actor rather than execution attribution.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutionAttribution {
    /// Runtime-local name of the executing agent.
    pub agent_name: String,
    /// Names from the root agent through the executing agent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agent_path: Vec<String>,
}

/// Error returned when a stored position is negative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("stored position {0} is negative")]
pub struct NegativePosition(pub i64);

/// Define a monotone `u64` position newtype with fallible SQL `i64` decoding.
#[doc(hidden)]
#[macro_export]
macro_rules! __define_position {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(
            Debug,
            Clone,
            Copy,
            PartialEq,
            Eq,
            PartialOrd,
            Ord,
            Hash,
            Default,
            serde::Serialize,
            serde::Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(u64);

        impl $name {
            pub const ZERO: Self = Self(0);

            #[must_use]
            pub const fn new(value: u64) -> Self {
                Self(value)
            }

            /// The next position, or `None` on overflow.
            #[must_use]
            pub const fn next(self) -> Option<Self> {
                match self.0.checked_add(1) {
                    Some(n) => Some(Self(n)),
                    None => None,
                }
            }

            #[must_use]
            pub const fn get(self) -> u64 {
                self.0
            }
        }

        impl From<u64> for $name {
            fn from(value: u64) -> Self {
                Self(value)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                std::fmt::Display::fmt(&self.0, f)
            }
        }

        // SQL `bigint` is signed; the boundary conversion is fallible.
        impl TryFrom<i64> for $name {
            type Error = $crate::NegativePosition;
            fn try_from(v: i64) -> Result<Self, Self::Error> {
                u64::try_from(v)
                    .map(Self)
                    .map_err(|_| $crate::NegativePosition(v))
            }
        }
    };
}

__define_position!(
    /// The writer's own gapless counter: capture order, gaps, resend dedup.
    WriterSeq
);
__define_position!(
    /// Per-trajectory order of raw events, assigned by the Harness: the fold,
    /// replay and export order.
    RawSeq
);

/// An RFC 6901 pointer into a raw payload.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct JsonPointer(String);

impl TryFrom<String> for JsonPointer {
    type Error = JsonPointerError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(text)
    }
}

impl From<JsonPointer> for String {
    fn from(pointer: JsonPointer) -> Self {
        pointer.0
    }
}

/// Why a string is not a valid RFC 6901 JSON pointer.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JsonPointerError {
    #[error("JSON pointer must be empty or start with '/'")]
    MissingLeadingSlash,
    #[error("invalid '~' escape in JSON pointer (expected '~0' or '~1')")]
    InvalidEscape,
}

impl JsonPointer {
    /// The whole document.
    #[must_use]
    pub fn root() -> Self {
        Self(String::new())
    }

    /// # Errors
    /// [`JsonPointerError::MissingLeadingSlash`] unless the text is empty or
    /// starts with `/`, or [`JsonPointerError::InvalidEscape`] if any `~` is
    /// not followed by `0` or `1`.
    pub fn parse(text: impl Into<String>) -> Result<Self, JsonPointerError> {
        let text = text.into();
        if text.is_empty() {
            return Ok(Self(text));
        }
        if !text.starts_with('/') {
            return Err(JsonPointerError::MissingLeadingSlash);
        }
        let bytes = text.as_bytes();
        let mut i = 1;
        while i < bytes.len() {
            if bytes[i] == b'~' {
                match bytes.get(i + 1) {
                    Some(b'0' | b'1') => i += 2,
                    _ => return Err(JsonPointerError::InvalidEscape),
                }
            } else {
                i += 1;
            }
        }
        Ok(Self(text))
    }

    /// This pointer extended by one reference token, escaped per RFC 6901.
    #[must_use]
    pub fn push(&self, token: impl fmt::Display) -> Self {
        let token = token.to_string().replace('~', "~0").replace('/', "~1");
        Self(format!("{}/{token}", self.0))
    }

    /// This pointer's reference tokens, unescaped per RFC 6901: what
    /// [`push`](Self::push) was given, in order.
    pub fn tokens(&self) -> impl Iterator<Item = Cow<'_, str>> {
        self.0.split('/').skip(1).map(|token| {
            if token.contains('~') {
                Cow::Owned(token.replace("~1", "/").replace("~0", "~"))
            } else {
                Cow::Borrowed(token)
            }
        })
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
