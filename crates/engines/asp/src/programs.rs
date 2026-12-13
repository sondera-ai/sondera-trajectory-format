//! The ASP programs this crate ships, embedded as text.
//!
//! - [`library`]: the library files modules compose with (`programs/lib/`).
//! - [`baseline`]: the opt-in baseline pack (`programs/packs/baseline/`).
//! - [`select`]: the schema-independent policy-selection optimizer
//!   (`programs/select/policy-select.lp`), used at authoring time.
//!
//! The record vocabulary and the choice file are generated from one table
//! and live in [`crate::vocabulary`].

/// The library policy modules compose with (`programs/lib/`), written over
/// the record vocabulary of [`crate::vocabulary`]. A module names each file
/// it uses in its `%! uses:` directive; see [`crate::policy_set`].
pub mod library {
    /// `lib/fluents`: `initiates` / `terminates` to `holds/2`.
    pub const FLUENTS: &str = include_str!("../programs/lib/fluents.lp");
    /// `lib/counts`: `counted` to `count/3`.
    pub const COUNTS: &str = include_str!("../programs/lib/counts.lp");
    /// `lib/sequences`: step and reset facts to `state/3`.
    pub const SEQUENCES: &str = include_str!("../programs/lib/sequences.lp");
    /// `lib/grants`: approvals to `granted/2`.
    pub const GRANTS: &str = include_str!("../programs/lib/grants.lp");
    /// Every library file by its `uses` name, in the order a program
    /// composes them. No file reads another's outputs, so any order is a
    /// dependency order.
    pub const ALL: [(&str, &str); 4] = [
        ("lib/fluents", FLUENTS),
        ("lib/counts", COUNTS),
        ("lib/sequences", SEQUENCES),
        ("lib/grants", GRANTS),
    ];
}

/// The opt-in baseline pack (`programs/packs/baseline/`): the former
/// built-in rules as ordinary modules, on certain links only. Its
/// parameters are configuration facts a policy set supplies.
pub mod baseline {
    pub const TAINT: &str = include_str!("../programs/packs/baseline/taint.lp");
    pub const FLOW: &str = include_str!("../programs/packs/baseline/flow.lp");
    pub const CONFIG: &str = include_str!("../programs/packs/baseline/config.lp");
    pub const CARD: &str = include_str!("../programs/packs/baseline/card.lp");
    pub const COMPLETENESS: &str = include_str!("../programs/packs/baseline/completeness.lp");
    /// Every baseline module, dependencies first.
    pub const ALL: [&str; 5] = [TAINT, FLOW, CONFIG, CARD, COMPLETENESS];
}

/// Schema-independent authoring-time selection programs.
pub mod select {
    /// Optimal candidate policy-set selection over a rule-hit matrix (supports
    /// unweighted trajectory facts or weighted equivalence-class groups).
    /// Solved with [`LogicBackend::optimize`](crate::LogicBackend::optimize)
    /// over an instance of `candidate/1`, `fires/2`, `positive/1`, `benign/1`,
    /// `max_fp/1` and the optional weight and pruning facts.
    pub const POLICY_SELECT: &str = include_str!("../programs/select/policy-select.lp");
}
