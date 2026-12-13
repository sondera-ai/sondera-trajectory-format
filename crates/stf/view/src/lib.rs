//! The trajectory viewer's read model: Sondera Trajectory Format records in,
//! page-shaped values out. No IO, so it can be checked on synthetic records.
//!
//! - [`display`]: one normalized event in the shape the viewer UI's trajectory
//!   components take; an event of a newer schema minor reads as opaque.
//! - [`lanes`]: label lanes, engine lanes and their agreement.
//! - [`filter`]: the trajectory list's filter.

#![forbid(unsafe_code)]

pub mod display;
pub mod filter;
pub mod lanes;
