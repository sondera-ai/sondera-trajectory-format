//! Content carried by a normalized event: bounded text inline, or a
//! reference into the raw payload, where large content stays.

use crate::CanonicalBytes;
use serde::{Deserialize, Serialize};
use sondera_trajectory_transcript::{Digest, JsonPointer, RawEventId};

/// Text at or below this many bytes stays inline; above it, a
/// [`ContentRef`] points into the raw payload with a bounded preview.
pub const INLINE_BOUND: usize = 2048;

/// Bytes of a [`ContentRef`] preview.
pub const PREVIEW_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Content {
    Inline { text: String },
    Ref(ContentRef),
}

impl Content {
    /// Inline text, whatever its size; the recorder moves large text out.
    pub fn text(text: impl Into<String>) -> Self {
        Self::Inline { text: text.into() }
    }

    /// The inline text, or `None` when it is held by reference.
    #[must_use]
    pub fn as_inline(&self) -> Option<&str> {
        match self {
            Self::Inline { text } => Some(text),
            Self::Ref(_) => None,
        }
    }

    /// The inline text, or the reference's preview.
    #[must_use]
    pub fn as_text(&self) -> &str {
        match self {
            Self::Inline { text } => text,
            Self::Ref(reference) => reference.preview().unwrap_or(""),
        }
    }

    /// Whether the full text is here rather than only a preview.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Inline { .. })
    }
}

/// Structured JSON carried by a normalized event: inline while small, a
/// JCS-verified reference into the raw payload where large values stay, or a
/// typed unknown when effect-bearing arguments could not be safely
/// canonicalized.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Structured {
    Inline(serde_json::Value),
    Ref(StructuredRef),
    /// Arguments could not be represented or canonicalized safely; approvals
    /// cannot bind to an `Unknown` argument payload.
    Unknown {
        reason: String,
    },
}

impl Structured {
    /// Inline JSON value, whatever its size; the recorder moves large values out.
    #[must_use]
    pub const fn inline(value: serde_json::Value) -> Self {
        Self::Inline(value)
    }

    /// Typed unknown for uncanonicalizable structured payloads.
    #[must_use]
    pub fn unknown(reason: impl Into<String>) -> Self {
        Self::Unknown {
            reason: reason.into(),
        }
    }

    /// The inline value, or `None` when held by reference or unknown.
    #[must_use]
    pub const fn as_value(&self) -> Option<&serde_json::Value> {
        match self {
            Self::Inline(value) => Some(value),
            Self::Ref(_) | Self::Unknown { .. } => None,
        }
    }

    /// Whether this structured value is [`Self::Unknown`].
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown { .. })
    }
}

/// Where raw text content lives in a raw payload.
///
/// Fields are private so callers mint references through [`Self::for_text`] or
/// explicit storage rehydration ([`Self::from_stored`]). Structured JSON
/// references use [`StructuredRef`] so raw-text digests cannot be passed to
/// [`crate::EffectDigest::for_request`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentRef {
    /// The raw event holding it.
    raw: RawEventId,
    /// Its location within the raw payload.
    fragment: JsonPointer,
    /// SHA-256 of the full UTF-8 text.
    digest: Digest,
    bytes: u64,
    /// The first [`PREVIEW_BYTES`] bytes, cut at a character boundary.
    preview: Option<String>,
}

/// Where JCS-canonical structured JSON lives in a raw payload.
///
/// Separate from [`ContentRef`] so [`Structured::Ref`] and
/// [`crate::EffectDigest::for_request`] can only carry JCS-verified structured
/// digests, never raw-text digests. Keeps the same JSON wire shape as
/// [`ContentRef`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredRef {
    /// The raw event holding it.
    raw: RawEventId,
    /// Its location within the raw payload.
    fragment: JsonPointer,
    /// SHA-256 of the JCS-canonical structured bytes.
    digest: Digest,
    bytes: u64,
    /// The first [`PREVIEW_BYTES`] bytes of the canonical rendering, cut at a
    /// character boundary.
    preview: Option<String>,
}

fn preview_utf8(text: &str) -> String {
    let mut end = text.len().min(PREVIEW_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

impl ContentRef {
    /// A reference to `text`, held in raw event `raw` at `fragment`.
    #[must_use]
    pub fn for_text(raw: RawEventId, fragment: JsonPointer, text: &str) -> Self {
        Self {
            raw,
            fragment,
            digest: Digest::sha256(text.as_bytes()),
            bytes: u64::try_from(text.len()).unwrap_or(u64::MAX),
            preview: Some(preview_utf8(text)),
        }
    }

    /// Rehydrate a raw-text content reference read back from storage.
    #[must_use]
    pub const fn from_stored(
        raw: RawEventId,
        fragment: JsonPointer,
        digest: Digest,
        bytes: u64,
        preview: Option<String>,
    ) -> Self {
        Self {
            raw,
            fragment,
            digest,
            bytes,
            preview,
        }
    }

    #[must_use]
    pub const fn raw(&self) -> RawEventId {
        self.raw
    }

    #[must_use]
    pub const fn fragment(&self) -> &JsonPointer {
        &self.fragment
    }

    #[must_use]
    pub const fn digest(&self) -> Digest {
        self.digest
    }

    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    #[must_use]
    pub fn preview(&self) -> Option<&str> {
        self.preview.as_deref()
    }
}

impl StructuredRef {
    /// A reference to JCS-canonical structured JSON held in raw event `raw` at
    /// `fragment`, storing its JCS-verified SHA-256 digest, canonical byte
    /// length, and bounded preview.
    #[must_use]
    pub fn for_canonical(
        raw: RawEventId,
        fragment: JsonPointer,
        canonical: &CanonicalBytes,
    ) -> Self {
        let bytes = canonical.as_bytes();
        let preview = std::str::from_utf8(bytes).ok().map(preview_utf8);
        Self {
            raw,
            fragment,
            digest: canonical.digest(),
            bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            preview,
        }
    }

    /// Rehydrate a JCS-verified structured reference read back from storage.
    #[must_use]
    pub const fn from_stored(
        raw: RawEventId,
        fragment: JsonPointer,
        digest: Digest,
        bytes: u64,
        preview: Option<String>,
    ) -> Self {
        Self {
            raw,
            fragment,
            digest,
            bytes,
            preview,
        }
    }

    #[must_use]
    pub const fn raw(&self) -> RawEventId {
        self.raw
    }

    #[must_use]
    pub const fn fragment(&self) -> &JsonPointer {
        &self.fragment
    }

    #[must_use]
    pub const fn digest(&self) -> Digest {
        self.digest
    }

    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    #[must_use]
    pub fn preview(&self) -> Option<&str> {
        self.preview.as_deref()
    }
}
