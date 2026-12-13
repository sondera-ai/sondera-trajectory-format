//! Wire bindings for `sondera.trajectory.v1alpha1`, the read-only trajectory
//! viewer contract over Sondera Trajectory Format stores.
//!
//! Generated from `contracts/sondera` by this crate's build script
//! (sondera-pb-build) into `OUT_DIR`; nothing generated is committed.

#![forbid(unsafe_code)]

#[allow(
    clippy::allow_attributes_without_reason,
    reason = "tonic and prost emit allow attributes without reasons into generated code"
)]
pub mod v1alpha1 {
    include!(concat!(env!("OUT_DIR"), "/sondera.trajectory.v1alpha1.rs"));
}
