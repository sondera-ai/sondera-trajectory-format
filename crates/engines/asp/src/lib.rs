//! Logic policy programs: stratified Datalog for history rules and answer
//! set programming for decisions under uncertain facts.
//!
//! A [`LogicBackend`] answers typed queries (`models`, `consequences`,
//! `optimize`, `analyze`) over a [`LogicProgram`] and a [`FactSet`]. The
//! verdict reads only set properties of the answer sets (brave and cautious
//! consequences), so a parallel solver's enumeration order cannot change it,
//! and every answer names its backend for provenance.

pub mod analysis;
mod backend;
pub mod bundle;
pub mod check_input;
pub mod checker;
pub mod engine;
pub mod enrichment;
pub mod fact;
pub mod module;
pub mod policy_set;
pub mod programs;
pub mod select;
pub mod trajectory;
pub mod vocabulary;

pub use analysis::Pred;
pub use backend::*;
pub use select::RuleAuthority;
