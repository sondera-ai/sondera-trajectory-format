//! The STF-native reference engines' shared parts: the typed
//! [`StfEventProjection`] derived directly from
//! [`sondera_trajectory_record::Event`] and [`sondera_shell_parse`], the
//! engines' own [`EvaluationOutcome`] and [`StfEngineError`], and their
//! conversion into the policy-engine contract (`sondera-policy-engine-core`),
//! which each engine implements.

mod engine;
mod error;
mod projection;

pub use engine::{BoxFuture, EngineKind, EvalContext, EvaluationOutcome, MatchedRule};
pub use error::StfEngineError;
pub use projection::{ActionKind, StfEventProjection, UrlParseSummary};
pub use sondera_trajectory_record::Decision;
