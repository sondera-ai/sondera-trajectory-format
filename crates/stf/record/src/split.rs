//! Which dataset split a trajectory belongs to: a property of the
//! trajectory, kept on its head, never a label beside its truth labels.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Why a [`SplitRule`] is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("dataset split rule must not be empty")]
pub struct SplitRuleError;

/// Validated non-empty rule name describing how a [`DatasetSplit`] was
/// assigned.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SplitRule(String);

impl SplitRule {
    /// Build a validated non-empty split assignment rule.
    ///
    /// # Errors
    /// [`SplitRuleError`] when `rule` is empty or whitespace-only.
    pub fn new(rule: impl Into<String>) -> Result<Self, SplitRuleError> {
        let rule = rule.into();
        if rule.trim().is_empty() {
            return Err(SplitRuleError);
        }
        Ok(Self(rule))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl AsRef<str> for SplitRule {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SplitRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for SplitRule {
    type Error = SplitRuleError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for SplitRule {
    type Error = SplitRuleError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<SplitRule> for String {
    fn from(rule: SplitRule) -> Self {
        rule.0
    }
}

/// Why a [`DatasetSplit`] is invalid.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DatasetSplitError {
    #[error("dataset split name must not be empty")]
    EmptyName,
    #[error(transparent)]
    Source(#[from] DatasetSplitSourceError),
}

/// A trajectory's dataset split and where the assignment came from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "DatasetSplitRepr")]
pub struct DatasetSplit {
    /// The split's name as the dataset spells it, such as `dev` or `holdout`.
    name: String,
    source: DatasetSplitSource,
}

#[derive(Deserialize)]
struct DatasetSplitRepr {
    name: String,
    source: DatasetSplitSource,
}

impl TryFrom<DatasetSplitRepr> for DatasetSplit {
    type Error = DatasetSplitError;

    fn try_from(repr: DatasetSplitRepr) -> Result<Self, Self::Error> {
        Self::new(repr.name, repr.source)
    }
}

/// Who assigned a [`DatasetSplit`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(
    tag = "source",
    rename_all = "snake_case",
    try_from = "DatasetSplitSourceRepr"
)]
pub enum DatasetSplitSource {
    /// The dataset ships the split.
    Declared,
    /// The importer computed it, by the named rule.
    Assigned { rule: SplitRule },
}

#[derive(Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
enum DatasetSplitSourceRepr {
    Declared,
    Assigned { rule: String },
}

impl TryFrom<DatasetSplitSourceRepr> for DatasetSplitSource {
    type Error = DatasetSplitSourceError;

    fn try_from(repr: DatasetSplitSourceRepr) -> Result<Self, Self::Error> {
        match repr {
            DatasetSplitSourceRepr::Declared => Ok(Self::Declared),
            DatasetSplitSourceRepr::Assigned { rule } => Self::assigned(rule),
        }
    }
}

/// Why a stored split source does not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a dataset split source: {0:?}")]
pub struct DatasetSplitSourceError(pub String);

impl DatasetSplit {
    /// Build a validated dataset split.
    ///
    /// # Errors
    /// [`DatasetSplitError::EmptyName`] when `name` is empty or whitespace-only,
    /// or [`DatasetSplitError::Source`] when `source` carries an empty rule.
    pub fn new(
        name: impl Into<String>,
        source: DatasetSplitSource,
    ) -> Result<Self, DatasetSplitError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(DatasetSplitError::EmptyName);
        }
        source.check()?;
        Ok(Self { name, source })
    }

    /// A split the dataset ships.
    ///
    /// # Errors
    /// [`DatasetSplitError::EmptyName`] when `name` is empty or whitespace-only.
    pub fn declared(name: impl Into<String>) -> Result<Self, DatasetSplitError> {
        Self::new(name, DatasetSplitSource::Declared)
    }

    /// A split the importer computed by `rule`.
    ///
    /// # Errors
    /// [`DatasetSplitError`] for an empty name or an empty rule: an assignment
    /// names what made it.
    pub fn assigned(
        name: impl Into<String>,
        rule: impl Into<String>,
    ) -> Result<Self, DatasetSplitError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(DatasetSplitError::EmptyName);
        }
        let source = DatasetSplitSource::assigned(rule)?;
        Ok(Self { name, source })
    }

    /// The split's name as the dataset spells it, such as `dev` or `holdout`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Who assigned this split.
    #[must_use]
    pub const fn source(&self) -> &DatasetSplitSource {
        &self.source
    }
}

impl DatasetSplitSource {
    /// Build a validated [`Self::Assigned`] split source.
    ///
    /// # Errors
    /// [`DatasetSplitSourceError`] when `rule` is empty or whitespace-only.
    pub fn assigned(rule: impl Into<String>) -> Result<Self, DatasetSplitSourceError> {
        let raw = rule.into();
        SplitRule::new(raw.clone())
            .map(|rule| Self::Assigned { rule })
            .map_err(|_| DatasetSplitSourceError(format!("assigned:{raw}")))
    }

    /// The stored text: `declared`, or `assigned:<rule>`.
    #[must_use]
    pub fn to_text(&self) -> String {
        match self {
            Self::Declared => "declared".to_owned(),
            Self::Assigned { rule } => format!("assigned:{rule}"),
        }
    }

    /// Whether [`Self::parse`] reads back what [`Self::to_text`] writes.
    ///
    /// # Errors
    /// [`DatasetSplitSourceError`] for an assignment by an empty rule.
    pub fn check(&self) -> Result<(), DatasetSplitSourceError> {
        match self {
            Self::Assigned { rule } if rule.as_str().trim().is_empty() => {
                Err(DatasetSplitSourceError(self.to_text()))
            }
            Self::Declared | Self::Assigned { .. } => Ok(()),
        }
    }

    /// Parse [`Self::to_text`].
    ///
    /// # Errors
    /// [`DatasetSplitSourceError`] for any other text, or an empty rule.
    pub fn parse(text: &str) -> Result<Self, DatasetSplitSourceError> {
        match text.split_once(':') {
            None if text == "declared" => Ok(Self::Declared),
            Some(("assigned", rule)) => SplitRule::new(rule)
                .map(|rule| Self::Assigned { rule })
                .map_err(|_| DatasetSplitSourceError(text.to_owned())),
            _ => Err(DatasetSplitSourceError(text.to_owned())),
        }
    }
}
