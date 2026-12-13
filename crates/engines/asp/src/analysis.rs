//! What a backend's static analysis says about one program, before any
//! facts or solving: [`LogicBackend::analyze`](crate::LogicBackend::analyze).
//!
//! Two layers. The solver's verdicts (safety, stratification, the
//! predicate dependency graph) are trustworthy as statements about the
//! written program only when [`ProgramAnalysis::exact`] is true. The
//! per-statement description ([`ProgramAnalysis::statements`]) is read from
//! the written program as parsed and does not depend on that flag.

use crate::{AdmissionDiagnostic, SourceLocation};
use serde::Serialize;
use std::collections::BTreeSet;

/// A predicate by name and arity (`name/arity`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Pred {
    name: String,
    arity: u32,
}

impl Pred {
    #[must_use]
    pub fn new(name: impl Into<String>, arity: u32) -> Self {
        Self {
            name: name.into(),
            arity,
        }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub const fn arity(&self) -> u32 {
        self.arity
    }
}

impl std::fmt::Display for Pred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.name, self.arity)
    }
}

/// A predicate: name, arity, and whether it is strongly negated (`-p`).
/// `p/1` and `-p/1` are different predicates.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Signature {
    pub name: String,
    pub arity: u32,
    pub negated: bool,
}

impl Signature {
    #[must_use]
    pub fn new(name: impl Into<String>, arity: u32) -> Self {
        Self {
            name: name.into(),
            arity,
            negated: false,
        }
    }

    /// The unsigned predicate `(name, arity)` this signature names.
    #[must_use]
    pub fn pred(&self) -> Pred {
        Pred::new(self.name.clone(), self.arity)
    }
}

impl std::fmt::Display for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sign = if self.negated { "-" } else { "" };
        write!(f, "{sign}{}/{}", self.name, self.arity)
    }
}

/// How a rule's head depends on a predicate in its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum EdgeKind {
    /// A plain positive occurrence.
    Positive,
    /// Under default negation, directly or around an aggregate.
    Negative,
    /// Inside an aggregate.
    Aggregate,
}

/// One edge of the predicate dependency graph. It points from the head
/// predicate `from` to the body predicate `to` it depends on, as the
/// solver's graph does. One occurrence can give several edges: a predicate
/// inside a negated aggregate gives both an [`EdgeKind::Aggregate`] and an
/// [`EdgeKind::Negative`] edge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Edge {
    pub from: Signature,
    pub kind: EdgeKind,
    pub to: Signature,
}

/// A statement the solver found unsafe: a variable with no binding
/// occurrence. `statement` indexes [`ProgramAnalysis::statements`] when the
/// solver's statement could be matched to a written one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnsafeStatement {
    pub statement: Option<usize>,
    pub unbound: Vec<String>,
    pub location: Option<SourceLocation>,
}

/// The form of one written statement.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum StatementKind {
    /// A rule with one atom head and an empty body.
    Fact,
    /// A rule with one atom head and a body.
    Rule,
    /// A rule with an empty head (`:- body.`).
    Constraint,
    /// A rule with a choice head (`{ a } :- body.`).
    Choice,
    /// A rule with a disjunctive head (`a ; b :- body.`).
    Disjunction,
    /// A rule with an aggregate head.
    HeadAggregate,
    /// A weak constraint (`:~ body. [w]`).
    WeakConstraint,
    /// `#minimize` or `#maximize`.
    Optimize,
    Show,
    Defined,
    Project,
    External,
    Const,
    Include,
    Script,
    /// A theory definition, or a rule with a theory atom head.
    Theory,
    /// Any other directive.
    Other,
}

/// One top-level argument of an atom as written.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum Argument {
    /// A named variable.
    Variable(String),
    /// `_`.
    Anonymous,
    /// A string literal, unquoted.
    String(String),
    /// An integer literal.
    Number(i32),
    /// A symbolic constant such as `shell`.
    Constant(String),
    /// Anything else: a function term such as `operation(shell)`, a tuple,
    /// or arithmetic. `functor` is the function name when there is one;
    /// `variables` are the named variables inside it.
    Compound {
        functor: Option<String>,
        variables: BTreeSet<String>,
    },
}

/// One atom occurrence: its predicate, its arguments as written, every
/// string constant at any depth inside them, and where it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AtomOccurrence {
    pub predicate: Signature,
    pub arguments: Vec<Argument>,
    pub strings: BTreeSet<String>,
    pub location: Option<SourceLocation>,
}

impl AtomOccurrence {
    /// The named variables in the arguments, at any depth.
    #[must_use]
    pub fn variables(&self) -> BTreeSet<&str> {
        let mut out = BTreeSet::new();
        for argument in &self.arguments {
            match argument {
                Argument::Variable(name) => {
                    out.insert(name.as_str());
                }
                Argument::Compound { variables, .. } => {
                    out.extend(variables.iter().map(String::as_str));
                }
                _ => {}
            }
        }
        out
    }
}

/// How a body atom occurs. Default negation inside an aggregate (on the
/// aggregate or on the element) is `Aggregate { negated: true }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum LiteralSign {
    Positive,
    /// Under `not` or `not not`.
    Negated,
    /// Inside an aggregate's elements.
    Aggregate {
        negated: bool,
    },
}

/// One atom a statement depends on. Atoms in the conditions of conditional
/// literals and of choice or disjunction elements are included, signed as
/// their position makes them; comparisons are not atoms and are left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BodyLiteral {
    pub atom: AtomOccurrence,
    pub sign: LiteralSign,
}

/// One written statement. `heads` are the atoms it derives (every element
/// of a choice or disjunction head); `body` the atoms it depends on. Both
/// are in text order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatementInfo {
    /// Position in text order.
    pub index: usize,
    pub kind: StatementKind,
    pub heads: Vec<AtomOccurrence>,
    pub body: Vec<BodyLiteral>,
    /// For [`StatementKind::Defined`], the signature declared by `#defined`.
    pub defined: Option<Signature>,
    pub location: Option<SourceLocation>,
}

/// A backend's structural reading of one program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProgramAnalysis {
    /// True when the backend admitted the program and its verdicts describe
    /// the program as written. False when the backend refused it
    /// ([`Self::refusal`]) or analyzed only a dependency projection of it:
    /// `safe`, `finite`, `stratified` and `edges` are then not conclusions
    /// about the source. zetesis projects a choice element that is not an
    /// atom (`{ a ; #true }`) and some conditional literals; a choice over
    /// atoms is analyzed exactly.
    pub exact: bool,
    /// Why the backend would refuse to solve the program, if it would. The
    /// verdicts below then come from the parsed program alone.
    pub refusal: Option<AdmissionDiagnostic>,
    /// themelios's safety verdict: every variable has a binding occurrence.
    /// It does not count an aggregate assignment (`N = #count { .. }`) as
    /// binding `N`, which zetesis admits and solves, so a program can be
    /// unsafe here and still have no [`Self::refusal`]. zetesis's own
    /// binding check is admission: a refusal of kind
    /// [`AdmissionKind::Unsafe`](crate::AdmissionKind::Unsafe).
    pub safe: bool,
    pub unsafe_statements: Vec<UnsafeStatement>,
    /// Grounding is classified finite by themelios. False means unclassified,
    /// not infinite.
    pub finite: bool,
    /// No recursion runs through default negation or an aggregate. Exact
    /// for negation; recursion through an aggregate counts as unstratified
    /// even where it could be stratified.
    pub stratified: bool,
    /// The predicates of a recursive component that breaks
    /// stratification; empty when stratified.
    pub unstratified_cycle: Vec<Signature>,
    pub uses_choice: bool,
    pub uses_disjunction: bool,
    /// Every predicate in a head or body.
    pub predicates: BTreeSet<Signature>,
    /// The dependency graph's edges, sorted.
    pub edges: Vec<Edge>,
    pub statements: Vec<StatementInfo>,
}

impl ProgramAnalysis {
    /// The edges out of `from`: the predicates `from`'s rules read.
    pub fn edges_from<'a>(&'a self, from: &'a Signature) -> impl Iterator<Item = &'a Edge> + 'a {
        self.edges.iter().filter(move |edge| &edge.from == from)
    }
}
