//! Canonical (RFC 8785 / JCS) bytes, effect-binding digests, request scope,
//! and delivery-evident occurrence tracking.

use crate::{Actor, RemotePath, Structured, ToolRef};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sondera_trajectory_transcript::{Digest, TrajectoryId};

/// Canonical (JCS, RFC 8785) bytes. Constructed exclusively through
/// [`CanonicalBytes::jcs`], so a digest is never taken over non-canonical bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalBytes(Vec<u8>);

impl CanonicalBytes {
    /// Produce RFC 8785 (JCS) canonical bytes for any serializable value.
    ///
    /// # Errors
    /// Fails when `value` cannot be represented in JCS, such as a non-finite
    /// number or a non-string map key.
    pub fn jcs<T: Serialize>(value: &T) -> Result<Self, CanonicalizeError> {
        serde_json_canonicalizer::to_vec(value)
            .map(Self)
            .map_err(|e| CanonicalizeError {
                reason: e.to_string(),
            })
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// SHA-256 digest of these canonical bytes.
    #[must_use]
    pub fn digest(&self) -> Digest {
        Digest::sha256(&self.0)
    }
}

/// Maximum integer magnitude (`2^53`) represented exactly by IEEE 754
/// binary64 (RFC 8785 / JCS).
pub const MAX_SAFE_JCS_INT: u64 = 1 << 53;

const MAX_SAFE_JCS_F64: f64 = 9_007_199_254_740_992.0;

/// SHA-256 of `value`'s RFC 8785 (JCS) canonical bytes.
///
/// # Errors
/// [`CanonicalizeError`] when `value` cannot be canonicalized under JCS
/// (for example, an overflowing number, non-finite float, or non-string map
/// key).
pub fn try_jcs_digest<T: Serialize>(value: &T) -> Result<Digest, CanonicalizeError> {
    CanonicalBytes::jcs(value).map(|bytes| bytes.digest())
}

/// Why a stored record did not decode: its JSON does not fit the type, or it
/// fits and fails verification with `E`.
#[derive(Debug)]
pub(crate) enum StoredDecodeError<E> {
    Shape(serde_json::Error),
    Integrity(E),
}

impl<E: std::fmt::Display> std::fmt::Display for StoredDecodeError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shape(err) => err.fmt(f),
            Self::Integrity(err) => err.fmt(f),
        }
    }
}

/// The stored record's `schema_major`, when it holds one this crate can type.
pub(crate) fn stored_schema_major(stored: &serde_json::Value) -> Option<u32> {
    stored
        .get("schema_major")
        .and_then(serde_json::Value::as_u64)
        .and_then(|major| u32::try_from(major).ok())
}

/// Drop from `stored` each null or empty (`[]`, `{}`, `""`) member that
/// `typed`, the same record as this crate serializes it, omits: an optional
/// field a writer emitted explicitly where this crate's `skip_serializing_if`
/// rule leaves it out. A member `typed` omits that holds a value is a field
/// this crate does not know, and stays in the digest.
pub(crate) fn drop_omitted_empties(stored: &mut serde_json::Value, typed: &serde_json::Value) {
    use serde_json::Value;
    match (stored, typed) {
        (Value::Object(stored), Value::Object(typed)) => {
            stored.retain(|key, value| {
                typed.contains_key(key)
                    || !match value {
                        Value::Null => true,
                        Value::Array(items) => items.is_empty(),
                        Value::Object(members) => members.is_empty(),
                        Value::String(text) => text.is_empty(),
                        Value::Bool(_) | Value::Number(_) => false,
                    }
            });
            for (key, value) in stored.iter_mut() {
                if let Some(typed) = typed.get(key) {
                    drop_omitted_empties(value, typed);
                }
            }
        }
        (Value::Array(stored), Value::Array(typed)) if stored.len() == typed.len() => {
            for (value, typed) in stored.iter_mut().zip(typed) {
                drop_omitted_empties(value, typed);
            }
        }
        _ => {}
    }
}

/// Returns `true` iff the exact decimal number spelled by `raw` has magnitude
/// equal to `MAX_SAFE_JCS_INT` (`9007199254740992`).
///
/// Used when `f.abs() == MAX_SAFE_JCS_F64` to distinguish exact `±2^53`
/// (`9007199254740992.0`, `9.007199254740992e15`) from nearby values that
/// round to `2^53` in binary64 (`9007199254740993.0`, `9007199254740992.5`,
/// `9007199254740993e0`, `9007199254740991.9999999`).
fn decimal_magnitude_equals_max_safe(raw: &str) -> bool {
    let unsigned = raw
        .strip_prefix('-')
        .or_else(|| raw.strip_prefix('+'))
        .unwrap_or(raw);
    let (mantissa, exp_part) = match unsigned.find(['e', 'E']) {
        Some(idx) => (&unsigned[..idx], Some(&unsigned[idx + 1..])),
        None => (unsigned, None),
    };
    let mut exp: i64 = match exp_part {
        Some(s) => match s.parse::<i64>() {
            Ok(v) => v,
            Err(_) => return false,
        },
        None => 0,
    };
    let (int_part, frac_part) = match mantissa.find('.') {
        Some(idx) => (&mantissa[..idx], &mantissa[idx + 1..]),
        None => (mantissa, ""),
    };
    let Ok(frac_len) = i64::try_from(frac_part.len()) else {
        return false;
    };
    let Some(adjusted) = exp.checked_sub(frac_len) else {
        return false;
    };
    exp = adjusted;

    let mut digits = String::with_capacity(int_part.len() + frac_part.len());
    digits.push_str(int_part);
    digits.push_str(frac_part);
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let trimmed_leading = digits.trim_start_matches('0');
    let trimmed = trimmed_leading.trim_end_matches('0');
    let trailing_zeros = trimmed_leading.len() - trimmed.len();
    let Ok(trailing_zeros_i64) = i64::try_from(trailing_zeros) else {
        return false;
    };
    let Some(final_exp) = exp.checked_add(trailing_zeros_i64) else {
        return false;
    };
    trimmed == "9007199254740992" && final_exp == 0
}

/// Validate that every JSON number inside `value` fits IEEE 754 binary64
/// cleanly and stays within the exact JCS integer safe bound
/// (`|x| <= 2^53`), rejecting non-finite numbers, underflow to zero, integers
/// above `2^53`, and imprecise float-formatted numbers at or above `2^53`
/// (such as `9007199254740993.0`, `9007199254740993e0`, `9007199254740992.5`,
/// or `1e400`).
///
/// Scoped to effect-bearing values ([`EffectDigest::for_request`]), not global
/// [`CanonicalBytes::jcs`].
///
/// # Errors
/// [`CanonicalizeError`] if any number overflows/underflows `f64`, is
/// non-finite, exceeds `2^53`, or rounds imprecisely onto `±2^53`.
pub fn check_effect_value(value: &serde_json::Value) -> Result<(), CanonicalizeError> {
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::String(_) => {
            Ok(())
        }
        serde_json::Value::Number(n) => {
            if let Some(magnitude) = n.as_i64().map(i64::unsigned_abs).or_else(|| n.as_u64()) {
                return if magnitude > MAX_SAFE_JCS_INT {
                    Err(CanonicalizeError {
                        reason: format!("integer `{n}` exceeds IEEE 754 safe range (2^53)"),
                    })
                } else {
                    Ok(())
                };
            }
            let raw = n.to_string();
            if !raw.contains(['.', 'e', 'E']) {
                return Err(CanonicalizeError {
                    reason: format!("integer `{raw}` exceeds IEEE 754 safe range (2^53)"),
                });
            }
            let f = n.as_f64().ok_or_else(|| CanonicalizeError {
                reason: format!("number `{raw}` cannot be represented as IEEE 754 f64"),
            })?;
            if !f.is_finite() {
                return Err(CanonicalizeError {
                    reason: format!("number `{raw}` is not finite under IEEE 754 f64"),
                });
            }
            let mantissa = raw.split(['e', 'E']).next().unwrap_or(&raw);
            if f == 0.0 && mantissa.bytes().any(|b| matches!(b, b'1'..=b'9')) {
                return Err(CanonicalizeError {
                    reason: format!("number `{raw}` underflows IEEE 754 f64 to zero"),
                });
            }
            let abs = f.abs();
            if abs > MAX_SAFE_JCS_F64 {
                return Err(CanonicalizeError {
                    reason: format!("number `{raw}` exceeds IEEE 754 safe range (2^53)"),
                });
            }
            if abs == MAX_SAFE_JCS_F64 && !decimal_magnitude_equals_max_safe(&raw) {
                return Err(CanonicalizeError {
                    reason: format!(
                        "number `{raw}` rounds imprecisely onto 2^53 under IEEE 754 f64"
                    ),
                });
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for item in items {
                check_effect_value(item)?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                check_effect_value(v)?;
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("value cannot be canonicalized: {reason}")]
pub struct CanonicalizeError {
    pub reason: String,
}

/// Execution scope attached to a request when computing its [`EffectDigest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<RemotePath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<serde_json::Value>,
}

/// Digest of an action's effect-bearing descriptor: full [`ToolRef`] identity,
/// canonicalized arguments, and [`RequestScope`]; never call ids, timestamps,
/// or narration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EffectDigest(Digest);

impl EffectDigest {
    #[must_use]
    pub fn of(canonical: &CanonicalBytes) -> Self {
        Self(canonical.digest())
    }

    /// Rehydrate an effect digest read back from storage.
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

    /// Canonical JCS effect digest binding the full [`ToolRef`] identity
    /// (namespace, runtime/server/plugin/source/suite, and name), the
    /// structured arguments, and [`RequestScope`].
    ///
    /// # Errors
    /// [`CanonicalizeError`] when `arguments` is [`Structured::Unknown`]
    /// (approvals cannot bind unknown arguments) or when any inline JSON value
    /// fails [`check_effect_value`] or JCS canonicalization.
    pub fn for_request(
        tool: &ToolRef,
        arguments: &Structured,
        scope: &RequestScope,
    ) -> Result<Self, CanonicalizeError> {
        let args_digest = match arguments {
            Structured::Inline(value) => {
                check_effect_value(value)?;
                try_jcs_digest(value)?.to_hex()
            }
            Structured::Ref(reference) => reference.digest().to_hex(),
            Structured::Unknown { reason } => {
                return Err(CanonicalizeError {
                    reason: format!("cannot bind effect digest to unknown arguments: {reason}"),
                });
            }
        };
        if let Some(extra) = &scope.extra {
            check_effect_value(extra)?;
        }
        let descriptor = json!({
            "tool": tool,
            "arguments": args_digest,
            "scope": scope,
        });
        CanonicalBytes::jcs(&descriptor).map(|bytes| Self::of(&bytes))
    }
}

/// Delivery-evident occurrence classes for an invocation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OccurrenceClass {
    First,
    /// The same request delivered again.
    Resend,
    ConcurrentDuplicate,
}

impl OccurrenceClass {
    /// Stable class name, matching its serde name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::First => "first",
            Self::Resend => "resend",
            Self::ConcurrentDuplicate => "concurrent_duplicate",
        }
    }
}

const OCCURRENCE_TAG: &str = "sondera.tem2.occurrence.v1";

/// An occurrence: kept apart from the digest, because two intentional
/// identical calls are not a retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Occurrence {
    pub id: Digest,
    pub attempt: u32,
    pub class: OccurrenceClass,
    #[serde(default)]
    pub sub_hook_retry_possible: bool,
}

impl Occurrence {
    /// `H(trajectory ‖ actor_type ‖ actor_id ‖ kind ‖ attempt ‖ digest)`,
    /// length-prefixed. Scoped per `(trajectory, actor, digest)` so distinct
    /// actors and child trajectories count occurrences independently.
    #[must_use]
    pub fn new(
        trajectory: TrajectoryId,
        actor: &Actor,
        kind: &str,
        attempt: u32,
        digest: &EffectDigest,
        class: OccurrenceClass,
    ) -> Self {
        Self {
            id: Digest::tagged(
                OCCURRENCE_TAG,
                &[
                    trajectory.as_uuid().as_bytes(),
                    actor.actor_type.as_str().as_bytes(),
                    actor.id.as_bytes(),
                    kind.as_bytes(),
                    &attempt.to_be_bytes(),
                    digest.as_digest().as_bytes(),
                ],
            ),
            attempt,
            class,
            sub_hook_retry_possible: false,
        }
    }

    /// Occurrence for an invocation whose arguments could not be canonicalized
    /// (`request_digest: None`), hashing an empty digest slot so its length
    /// prefix stays disjoint from any 32-byte [`EffectDigest`].
    #[must_use]
    pub fn unbindable(
        trajectory: TrajectoryId,
        actor: &Actor,
        kind: &str,
        attempt: u32,
        class: OccurrenceClass,
    ) -> Self {
        Self {
            id: Digest::tagged(
                OCCURRENCE_TAG,
                &[
                    trajectory.as_uuid().as_bytes(),
                    actor.actor_type.as_str().as_bytes(),
                    actor.id.as_bytes(),
                    kind.as_bytes(),
                    &attempt.to_be_bytes(),
                    &[],
                ],
            ),
            attempt,
            class,
            sub_hook_retry_possible: false,
        }
    }

    #[must_use]
    pub const fn with_sub_hook_retry_possible(mut self, possible: bool) -> Self {
        self.sub_hook_retry_possible = possible;
        self
    }
}
