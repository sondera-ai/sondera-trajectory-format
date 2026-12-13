//! Typed error values for STF-native policy engines.

use sondera_policy_engine_core::EngineError;
use std::error::Error as StdError;

/// Error returned while compiling or evaluating an STF policy engine.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum StfEngineError {
    /// Policy source failed syntax, schema, or structural validation.
    #[error("invalid {engine} policy program: {detail}")]
    InvalidProgram { engine: String, detail: String },

    /// Evaluation could not complete due to an internal or backend error.
    #[error("{engine} evaluation failed: {detail}")]
    Evaluation {
        engine: String,
        detail: String,
        #[source]
        source: Option<Box<dyn StdError + Send + Sync>>,
    },

    /// Evaluation deadline elapsed before a verdict could be reached.
    #[error("{engine} evaluation deadline expired")]
    DeadlineExpired { engine: String },

    /// Policy left the verdict undefined for the input event (fail-closed).
    #[error("{engine} policy was undecided: {detail}")]
    Undecided { engine: String, detail: String },
}

impl StfEngineError {
    /// Construct an [`Self::InvalidProgram`] error.
    #[must_use]
    pub fn invalid_program(engine: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::InvalidProgram {
            engine: engine.into(),
            detail: detail.into(),
        }
    }

    /// Construct an [`Self::Evaluation`] error without a wrapped source error.
    #[must_use]
    pub fn evaluation(engine: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::Evaluation {
            engine: engine.into(),
            detail: detail.into(),
            source: None,
        }
    }

    /// Construct an [`Self::Evaluation`] error preserving the underlying error source.
    #[must_use]
    pub fn evaluation_with_source(
        engine: impl Into<String>,
        detail: impl Into<String>,
        source: impl StdError + Send + Sync + 'static,
    ) -> Self {
        Self::Evaluation {
            engine: engine.into(),
            detail: detail.into(),
            source: Some(Box::new(source)),
        }
    }

    /// Construct an [`Self::Undecided`] error.
    #[must_use]
    pub fn undecided(engine: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::Undecided {
            engine: engine.into(),
            detail: detail.into(),
        }
    }
}

/// The policy-engine contract's form of this error, so a caller records a
/// failure, never a decision.
impl From<StfEngineError> for EngineError {
    fn from(err: StfEngineError) -> Self {
        match err {
            StfEngineError::InvalidProgram { engine, detail } => {
                Self::invalid_program(engine, detail)
            }
            StfEngineError::Evaluation {
                engine,
                detail,
                source,
            } => {
                let message = match source {
                    Some(source) => format!("{detail}: {source}"),
                    None => detail,
                };
                Self::backend(engine, message)
            }
            StfEngineError::DeadlineExpired { engine } => {
                Self::deadline_expired(engine, "the deadline expired before a verdict")
            }
            StfEngineError::Undecided { engine, detail } => Self::undecided(engine, detail),
        }
    }
}
