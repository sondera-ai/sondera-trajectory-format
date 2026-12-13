//! Command-line tools over STF Preview trajectory stores.
//!
//! [`score`] runs one policy over a store with one engine and tallies the
//! engine's decisions against the store's labels; [`compare`] scores several
//! policies that way side by side. [`engine`] holds what the
//! commands share: the store they read and the engines they run.

pub mod compare;
pub mod engine;
pub mod firings;
pub mod score;
