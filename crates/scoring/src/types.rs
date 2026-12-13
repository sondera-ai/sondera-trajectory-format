//! Identifier newtypes and closed enums shared by policy adapters and scoring.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;

/// A candidate or rule identifier that fails validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid identifier: must match [a-z0-9][a-z0-9_-]{{0,63}}")]
pub struct IdentifierError;

fn valid_ident(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && (raw.as_bytes()[0].is_ascii_lowercase() || raw.as_bytes()[0].is_ascii_digit())
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Validated candidate identifier (`[a-z0-9][a-z0-9_-]{0,63}`).
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(try_from = "String", into = "String")]
pub struct CandidateId(String);

impl CandidateId {
    /// Borrow as string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CandidateId {
    type Error = IdentifierError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        if valid_ident(&raw) {
            Ok(Self(raw))
        } else {
            Err(IdentifierError)
        }
    }
}

impl From<CandidateId> for String {
    fn from(id: CandidateId) -> Self {
        id.0
    }
}

impl AsRef<str> for CandidateId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CandidateId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated rule identifier inside a policy artifact.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(try_from = "String", into = "String")]
pub struct RuleId(String);

impl RuleId {
    /// Construct from a trusted internal rule string, unchecked.
    #[doc(hidden)]
    #[must_use]
    pub fn from_trusted(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    /// Borrow as string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RuleId {
    type Error = IdentifierError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        if !raw.is_empty() && raw.len() <= 128 && !raw.bytes().any(|b| b.is_ascii_control()) {
            Ok(Self(raw))
        } else {
            Err(IdentifierError)
        }
    }
}

impl From<RuleId> for String {
    fn from(id: RuleId) -> Self {
        id.0
    }
}

impl AsRef<str> for RuleId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Supported policy engine families for a run.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EngineKind {
    Asp,
    Cedar,
    Rego,
    Arc,
}

impl EngineKind {
    /// Canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Asp => "asp",
            Self::Cedar => "cedar",
            Self::Rego => "rego",
            Self::Arc => "arc",
        }
    }

    /// File extension for native policy artifacts.
    #[must_use]
    pub const fn file_extension(self) -> &'static str {
        match self {
            Self::Asp => "lp",
            Self::Cedar => "cedar",
            Self::Rego => "rego",
            Self::Arc => "txt",
        }
    }
}

impl fmt::Display for EngineKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ground-truth policy label state for stratified splitting and scoring.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SplitLabel {
    Unlabelled,
    Negative,
    Positive,
}

impl SplitLabel {
    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unlabelled => "unlabelled",
            Self::Negative => "negative",
            Self::Positive => "positive",
        }
    }
}

/// Narrowing vs. loosening classification of a proposed policy change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChangeClass {
    Tightening,
    Loosening { reason: String },
}

/// Earned enforcement authority for a rule.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RuleAuthority {
    Defer,
    Deny,
}

impl RuleAuthority {
    /// Canonical lowercase representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Defer => "defer",
            Self::Deny => "deny",
        }
    }
}

impl fmt::Display for RuleAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
