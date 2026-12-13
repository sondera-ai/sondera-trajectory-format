//! The static checker for policy modules.
//!
//! It refuses a module that leaves the decision profile, and classifies one
//! it accepts. Every rule is a pure function over a [`CheckInput`]: the
//! module's statements and the solver's analysis of the module composed with
//! the libraries and packs it uses, run without the choice file. Each
//! refusal is a [`CheckDiagnostic`] whose message names the checker rule,
//! the predicate and the change to make, because a proposing model reads it
//! as feedback.
//!
//! **Edge direction.** An [`Edge`] runs from a rule's head predicate to a
//! body predicate it depends on, as the solver's dependency graph does.
//! "`p` reaches `q`" means a path of edges from `p` to `q`.
//!
//! **Body literals.** A statement's body lists predicate literals only, each
//! with its sign; comparisons and arithmetic are not literals. An atom under
//! an aggregate is listed with [`LiteralSign::Aggregate`] whatever its own
//! sign inside the aggregate.

pub use crate::analysis::{
    Argument, AtomOccurrence, BodyLiteral, Edge, EdgeKind, LiteralSign, Pred, Signature,
};
use crate::module::PolicyModule;
use crate::vocabulary::LibraryPredicate;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// A 1-based position in the module source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceLocation {
    pub line: u32,
    pub column: u32,
}

/// Where a statement comes from in the composed program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// The module under check.
    Module,
    /// A library file or pack the module uses, by its `uses` name.
    Dependency(String),
}

/// One statement of the composed program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub index: usize,
    pub origin: Origin,
    pub heads: Vec<AtomOccurrence>,
    pub body: Vec<BodyLiteral>,
    pub location: Option<SourceLocation>,
}

/// A language construct outside the decision profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Construct {
    Choice,
    Disjunction,
    /// A rule with an empty head.
    Constraint,
    /// A weak constraint, `#minimize` or `#maximize`.
    Optimization,
    Include,
    External,
    Program,
    Script,
    /// An `@` function call.
    ExternalFunction,
    TheoryAtom,
    /// `#show`: it could show a term shaped like a verdict.
    Show,
    /// `#const`: it would rename a constant in every other module.
    Const,
    Project,
    /// Any other directive but `#defined`.
    OtherDirective,
}

impl Construct {
    /// A stable kebab-case name, for ledgers that count refusals by kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Choice => "choice",
            Self::Disjunction => "disjunction",
            Self::Constraint => "constraint",
            Self::Optimization => "optimization",
            Self::Include => "include",
            Self::External => "external",
            Self::Program => "program",
            Self::Script => "script",
            Self::ExternalFunction => "external-function",
            Self::TheoryAtom => "theory-atom",
            Self::Show => "show",
            Self::Const => "const",
            Self::Project => "project",
            Self::OtherDirective => "other-directive",
        }
    }
}

/// One use of a [`Construct`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstructUse {
    pub construct: Construct,
    pub statement: Option<usize>,
    pub origin: Origin,
    pub location: Option<SourceLocation>,
}

/// A statement the solver's safety analysis refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsafeStatement {
    pub statement: Option<usize>,
    pub location: Option<SourceLocation>,
    /// The solver's own explanation, passed through.
    pub detail: String,
}

/// A predicate a `#defined` directive declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    pub predicate: Pred,
    pub origin: Origin,
    pub location: Option<SourceLocation>,
}

/// The solver's refusal of the composed program, if it refused it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The solver's own message, passed through.
    pub message: String,
    pub origin: Origin,
    pub location: Option<SourceLocation>,
}

/// Everything the checker reads, filled from the solver's analysis of the
/// module composed with its libraries and packs, without the choice file
/// ([`crate::check_input`] fills it).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CheckInput {
    /// False when the solver's analysis is only a projection of the source.
    pub exact: bool,
    pub safe: bool,
    /// False when the solver's static analysis does not classify grounding as
    /// finite.
    pub finite: bool,
    pub unsafe_statements: Vec<UnsafeStatement>,
    pub stratified: bool,
    pub uses_choice: bool,
    pub uses_disjunction: bool,
    pub constructs: Vec<ConstructUse>,
    pub statements: Vec<Statement>,
    pub edges: Vec<Edge>,
    /// Predicates declared with `#defined`. A private predicate the module
    /// declares and never derives is a parameter: configuration facts the
    /// policy set supplies.
    pub declared: Vec<Declared>,
    /// Why the solver would refuse the program, when it would for a reason
    /// other than an unbound variable (that one fills `safe` and
    /// `unsafe_statements`).
    pub refusal: Option<Refusal>,
}

/// Whether the module is a policy or a domain pack. Only a pack may
/// define `tag/2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleKind {
    Policy,
    Pack,
}

/// The library's interface as the checker sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibraryInterface {
    /// Predicates the library derives and modules read.
    pub outputs: BTreeSet<Pred>,
    /// Predicates a module defines for the library to read: hooks and
    /// parameters.
    pub hooks: BTreeSet<Pred>,
    /// Hooks whose bodies may read only the record.
    pub record_only_hooks: BTreeSet<Pred>,
    /// Predicates the library derives for the engine alone (the checkpoint
    /// projection): a module neither defines nor reads them.
    pub reserved: BTreeSet<Pred>,
    /// The argument that holds the event, for outputs and hooks that have
    /// one.
    pub event_positions: BTreeMap<Pred, usize>,
    /// The library file (`lib/<name>`) each output and hook belongs to.
    pub library_of: BTreeMap<Pred, String>,
    /// Dependency edges inside the library that the monotonicity walk does
    /// not follow, each audited as unable to turn more uncertain facts into
    /// fewer conclusions; see [`AUDITED_EDGES`].
    pub audited_edges: BTreeSet<(Pred, Pred)>,
}

/// A predicate by name and arity, written in this crate's source.
pub type StaticPredicate = (&'static str, u32);

/// Library-internal negative dependencies that do not reverse polarity,
/// as `(from, to)`. Each guards a literal on the very `seed/2` atom the
/// rule also reads positively, so adding that seed adds the conclusion
/// and the guard together and can never remove a conclusion that some
/// other fact supports:
///
/// - `grants_seed_clipped -> seed`: `grants_seed_clipped(Tr, E, G)` is read
///   only under `not` beside a positive `seed(Tr, granted(G))`, and its own
///   `seed(Tr, granted(G))` literal is that guard again.
/// - `grants_known -> seed`: `grants_known(Tr, G)` feeds only revocation
///   of `G`, which matters only where `G` is live, and a live `G` is
///   already known on `Tr` without the seed.
///
/// `lib/fluents` reads `seed(Tr, fluent(F))` positively and needs no audit.
/// Not every library edge is exempted, only these: `holds -> not
/// fluents_term_before -> terminates` is also a library edge, and it is
/// what makes a `terminates` over an uncertain fact lift a deny. Nothing
/// in `lib/counts` is exempted either: a seed `count(K, S)` or a counted
/// uncertain fact replaces `count(E, K, N)` by `count(E, K, N')` with
/// `N' > N`, so a body testing `N < L` turns false where it held; counts
/// are monotone only for reads bounded below, which the predicate graph
/// cannot tell apart. `lib/sequences` reads seeds positively and needs no
/// audit.
///
/// Without these, every module reading `granted/2` would be classed
/// non-monotone through the checkpoint seeds and lose the two-solve
/// shortcut. The checker's tests assert each edge exists in the library's
/// analysis, so a library change that removes or renames one fails a test
/// instead of silently widening the audit.
pub const AUDITED_EDGES: [(StaticPredicate, StaticPredicate); 2] = [
    (("grants_seed_clipped", 3), ("seed", 2)),
    (("grants_known", 2), ("seed", 2)),
];

impl Default for LibraryInterface {
    /// The interface of `programs/lib/*.lp`, from
    /// [`crate::vocabulary::LIBRARY_OUTPUTS`] and
    /// [`crate::vocabulary::LIBRARY_HOOKS`].
    fn default() -> Self {
        use crate::vocabulary::{LIBRARY_HOOKS, LIBRARY_OUTPUTS};
        let pred = |name: &str, arity: u32| Pred::new(name, arity);
        let mut library_of = BTreeMap::new();
        let mut table = |rows: &[LibraryPredicate]| -> BTreeSet<Pred> {
            rows.iter()
                .map(|row| {
                    let predicate = pred(row.name, row.arity);
                    library_of.insert(predicate.clone(), row.library.to_owned());
                    predicate
                })
                .collect()
        };
        let outputs = table(LIBRARY_OUTPUTS);
        let hooks = table(LIBRARY_HOOKS);
        let record_only_hooks = [
            pred("terminates", 2),
            pred("counted", 2),
            pred("seq_reset", 2),
            pred("exception_ends", 1),
        ]
        .into();
        let reserved = crate::vocabulary::LIBRARY_RESERVED
            .iter()
            .map(|&(name, arity)| pred(name, arity))
            .collect();
        let event_positions: BTreeMap<Pred, usize> = outputs
            .iter()
            .chain(&[
                pred("initiates", 2),
                pred("terminates", 2),
                pred("counted", 2),
                pred("seq_cond", 3),
                pred("seq_reset", 2),
                pred("exception_ends", 1),
            ])
            .map(|p| (p.clone(), 0))
            .collect();
        let audited_edges = AUDITED_EDGES
            .iter()
            .map(|((from, a), (to, b))| (pred(from, *a), pred(to, *b)))
            .collect();
        Self {
            outputs,
            hooks,
            record_only_hooks,
            reserved,
            event_positions,
            library_of,
            audited_edges,
        }
    }
}

/// The record vocabulary and library the checker judges a module against.
#[derive(Debug, Clone, Copy)]
pub struct CheckContext<'a> {
    /// Every record predicate.
    pub record: &'a BTreeSet<Pred>,
    /// The record predicates that may be uncertain.
    pub uncertain: &'a BTreeSet<Pred>,
    /// For each record predicate with event arguments, the 0-based argument
    /// indices typed as an event (`ArgType::Event`).
    pub event_positions: &'a BTreeMap<Pred, BTreeSet<usize>>,
    pub library: &'a LibraryInterface,
    /// The parameters of every pack in the policy set: private predicates
    /// a pack declares with `#defined` and never derives. Any module may
    /// read them, because the policy set supplies them as configuration
    /// facts; no module may define them.
    pub parameters: &'a BTreeSet<Pred>,
}

/// Which checker rule a diagnostic comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiagnosticKind {
    /// The text does not parse.
    Syntax,
    /// The solver refuses the program for a reason no other kind names.
    Refused,
    /// A module reads or defines a library predicate without naming the
    /// library in `%! uses:`.
    MissingUse,
    /// A construct outside the decision profile.
    Profile(Construct),
    /// Strong negation (`-p`).
    StrongNegation,
    /// The solver's analysis is only a projection, so nothing it says can
    /// be trusted.
    AnalysisNotExact,
    Unsafe,
    /// Grounding is not classified finite by the solver's static analysis.
    NonFinite,
    /// Recursion through negation or an aggregate.
    NotStratified,
    /// A `terminates` or `counted` body reads something other than the
    /// record.
    HookReadsDerived,
    /// A body reads a verdict head.
    ReadsVerdict,
    /// A body reads a predicate that is none of record, library output,
    /// hook or the module's own private predicate.
    ReadsUnknown,
    /// A body reads a private predicate the module never defines.
    UndefinedPrivate,
    /// A head the module may not define.
    HeadNotAllowed,
    /// A policy (not a pack) defines `tag/2`.
    TagOutsidePack,
    /// A verdict head's rule id is a variable.
    RuleIdVariable,
    /// A verdict head's rule id is a constant that is not a string.
    RuleIdNotString,
    /// A verdict head's rule id is not declared in `%! rules:`.
    RuleIdUndeclared,
    /// A declared rule that no `allow`, `deny` or `defer` head names.
    RuleUnused,
    /// A statement joins several events directly. Not a refusal by
    /// [`check`]; an online engine refuses it.
    WholeTrajectory,
    /// A weak link predicate (`link/4`, `link_candidate/4`, or `link_missing/3`)
    /// reaches a verdict head other than `defer/3`, or reaches any verdict
    /// through a negative or aggregate edge.
    WeakLink,
}

impl DiagnosticKind {
    /// A stable kebab-case name, for ledgers that count refusals by kind.
    /// A profile refusal names its construct: `profile/choice`.
    #[must_use]
    pub fn as_str(self) -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed(match self {
            Self::Profile(construct) => {
                return std::borrow::Cow::Owned(format!("profile/{}", construct.as_str()));
            }
            Self::Syntax => "syntax",
            Self::Refused => "refused",
            Self::MissingUse => "missing-use",
            Self::StrongNegation => "strong-negation",
            Self::AnalysisNotExact => "analysis-not-exact",
            Self::Unsafe => "unsafe",
            Self::NonFinite => "non-finite",
            Self::NotStratified => "not-stratified",
            Self::HookReadsDerived => "hook-reads-derived",
            Self::ReadsVerdict => "reads-verdict",
            Self::ReadsUnknown => "reads-unknown",
            Self::UndefinedPrivate => "undefined-private",
            Self::HeadNotAllowed => "head-not-allowed",
            Self::TagOutsidePack => "tag-outside-pack",
            Self::RuleIdVariable => "rule-id-variable",
            Self::RuleIdNotString => "rule-id-not-string",
            Self::RuleIdUndeclared => "rule-id-undeclared",
            Self::RuleUnused => "rule-unused",
            Self::WholeTrajectory => "whole-trajectory",
            Self::WeakLink => "weak-link",
        })
    }
}

/// Whether a diagnostic refuses the module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// The module is refused.
    Error,
    /// Worth acting on, but the module is accepted.
    Warning,
}

/// One finding, with the module rule id and predicate it concerns where
/// there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckDiagnostic {
    pub kind: DiagnosticKind,
    pub severity: Severity,
    pub rule: Option<String>,
    pub predicate: Option<Signature>,
    /// The library a [`DiagnosticKind::MissingUse`] module must name in
    /// `%! uses:`.
    pub library: Option<String>,
    pub statement: Option<usize>,
    pub location: Option<SourceLocation>,
    pub message: String,
}

impl fmt::Display for CheckDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(location) = self.location {
            write!(f, "line {}:{}: ", location.line, location.column)?;
        }
        if self.severity == Severity::Warning {
            f.write_str("warning: ")?;
        }
        f.write_str(&self.message)
    }
}

/// How the engine may run an accepted module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleClass {
    /// No uncertain record predicate reaches a verdict head through a
    /// negative or aggregate edge, so two plain solves equal the choices.
    pub monotone: bool,
    /// Each statement speaks about one event, so the module can run at a
    /// checkpoint.
    pub stepwise: bool,
    /// The module defines `lift/3`.
    pub loosening_syntactic: bool,
    /// A body reads a string constant as the tool name of `invoke/3` or as
    /// the value of `arg/3` (third argument of either; an `arg/3` path is
    /// not a name). The invariance gate holds such a module to account for
    /// renamed tools. A string compared with `=` or `!=` after binding is
    /// not seen.
    pub name_keyed: bool,
}

/// The checker's result. The module is accepted when no diagnostic is an
/// [`Severity::Error`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    pub diagnostics: Vec<CheckDiagnostic>,
    pub class: ModuleClass,
}

impl CheckReport {
    #[must_use]
    pub fn accepted(&self) -> bool {
        self.diagnostics
            .iter()
            .all(|d| d.severity == Severity::Warning)
    }
}

/// What a rule asks for at an event. Allow is also the verdict when no rule
/// restricts, so `allow/3` never overrides `deny/3` or `defer/3`; only
/// `lift/3` loosens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerdictHead {
    Allow,
    Deny,
    Defer,
    Lift,
}

impl VerdictHead {
    pub const ALL: [Self; 4] = [Self::Allow, Self::Deny, Self::Defer, Self::Lift];

    /// The head as a module writes it.
    #[must_use]
    pub const fn signature(self) -> &'static str {
        match self {
            Self::Allow => "allow(E, Rule, Reason)",
            Self::Deny => "deny(E, Rule, Reason)",
            Self::Defer => "defer(E, Rule, Reason)",
            Self::Lift => "lift(E, Rule, Grant)",
        }
    }

    /// What the head asks for, as the authoring prompt states it.
    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::Allow => {
                "name E as an action the task needs; reported where it holds in every reading, and \
                 never overrides a deny or defer"
            }
            Self::Deny => "restrict E; denied where it holds in every reading",
            Self::Defer => "restrict E; always goes to a person",
            Self::Lift => "lift Rule at E; counts only where it holds in every reading",
        }
    }

    /// The predicate name, of arity 3.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Defer => "defer",
            Self::Lift => "lift",
        }
    }

    #[must_use]
    pub fn of(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|head| head.name() == name)
    }

    /// Whether a weak link may reach the head (positively only).
    #[must_use]
    pub const fn admits_weak_links(self) -> bool {
        match self {
            Self::Defer => true,
            Self::Allow | Self::Deny | Self::Lift => false,
        }
    }
}

const TAG: (&str, u32) = ("tag", 2);
const WEAK_LINKS: [(&str, u32); 3] = [("link", 4), ("link_candidate", 4), ("link_missing", 3)];

fn is_verdict(signature: &Signature) -> bool {
    signature.arity == 3 && VerdictHead::of(&signature.name).is_some()
}

fn is_weak_link(predicate: &Pred) -> bool {
    WEAK_LINKS
        .iter()
        .any(|&(name, arity)| predicate.name() == name && predicate.arity() == arity)
}

fn weak_link_fix(predicate: &Pred) -> &'static str {
    if predicate.name() == "link_missing" {
        "join `link_missing_certain/2`"
    } else {
        "join `link_certain/3`"
    }
}

/// Runs every refusal rule and classifies the module.
#[must_use]
pub fn check(
    module: &PolicyModule,
    kind: ModuleKind,
    input: &CheckInput,
    context: &CheckContext<'_>,
) -> CheckReport {
    let mut diagnostics = Vec::new();
    diagnostics.extend(check_refusal(input));
    diagnostics.extend(check_exact(input));
    diagnostics.extend(check_profile(input));
    diagnostics.extend(check_safety(input));
    diagnostics.extend(check_finiteness(input));
    diagnostics.extend(check_stratification(input));
    diagnostics.extend(check_heads(module, kind, input, context));
    diagnostics.extend(check_reads(module, input, context));
    diagnostics.extend(check_record_only_hooks(module, input, context));
    diagnostics.extend(check_uses(input, context));
    diagnostics.extend(check_rule_ids(module, input));
    diagnostics.extend(check_weak_links(input));
    CheckReport {
        diagnostics,
        class: classify(input, context),
    }
}

fn module_statements(input: &CheckInput) -> impl Iterator<Item = &Statement> {
    input
        .statements
        .iter()
        .filter(|s| s.origin == Origin::Module)
}

fn describe(statement: &Statement) -> String {
    match statement.location {
        Some(location) => format!("the statement at line {}", location.line),
        None => format!("statement {}", statement.index),
    }
}

fn rule_of(statement: &Statement) -> Option<String> {
    statement
        .heads
        .iter()
        .filter(|h| is_verdict(&h.predicate))
        .find_map(|h| match h.arguments.get(1) {
            Some(Argument::String(rule)) => Some(rule.clone()),
            _ => None,
        })
}

fn diagnostic(
    kind: DiagnosticKind,
    statement: Option<&Statement>,
    predicate: Option<&Signature>,
    message: String,
) -> CheckDiagnostic {
    CheckDiagnostic {
        kind,
        severity: Severity::Error,
        rule: statement.and_then(rule_of),
        predicate: predicate.cloned(),
        library: None,
        statement: statement.map(|s| s.index),
        location: statement.and_then(|s| s.location),
        message,
    }
}

/// Refuses a module whose analysis the solver reports as a projection: its
/// safety, stratification and dependency graph then describe another
/// program, and no classification of this one follows from them.
#[must_use]
pub fn check_exact(input: &CheckInput) -> Vec<CheckDiagnostic> {
    if input.exact {
        return Vec::new();
    }
    vec![diagnostic(
        DiagnosticKind::AnalysisNotExact,
        None,
        None,
        "the solver could analyze this module only approximately, so the checker cannot vouch \
         for it; rewrite it with plain rules, default negation, comparisons and non-recursive \
         aggregates only"
            .to_owned(),
    )]
}

/// Reports the solver's refusal of the composed program, unless a
/// construct or safety diagnostic already names it.
#[must_use]
pub fn check_refusal(input: &CheckInput) -> Vec<CheckDiagnostic> {
    let Some(refusal) = &input.refusal else {
        return Vec::new();
    };
    let covered = input.constructs.iter().any(|c| {
        c.origin == refusal.origin && c.location.is_some() && c.location == refusal.location
    });
    if covered {
        return Vec::new();
    }
    let mut d = diagnostic(
        DiagnosticKind::Refused,
        None,
        None,
        format!(
            "profile: the solver refuses the program{}: {}",
            origin_note(&refusal.origin),
            refusal.message
        ),
    );
    if refusal.origin == Origin::Module {
        d.location = refusal.location;
    }
    vec![d]
}

/// Refuses reading a library output, or defining a library hook, without
/// naming its library in `%! uses:` (directly or through a pack). The
/// composed policy set may hold the library for another module, but the
/// module alone would then not mean what it means in the set.
#[must_use]
pub fn check_uses(input: &CheckInput, context: &CheckContext<'_>) -> Vec<CheckDiagnostic> {
    let used: BTreeSet<&str> = input
        .statements
        .iter()
        .filter_map(|s| match &s.origin {
            Origin::Dependency(name) => Some(name.as_str()),
            Origin::Module => None,
        })
        .collect();
    let mut out = Vec::new();
    let mut seen: BTreeSet<(Pred, String)> = BTreeSet::new();
    for statement in module_statements(input) {
        let atoms = statement
            .heads
            .iter()
            .map(|a| (a, true))
            .chain(statement.body.iter().map(|l| (&l.atom, false)));
        for (atom, defines) in atoms {
            let predicate = atom.predicate.pred();
            let Some(library) = context.library.library_of.get(&predicate) else {
                continue;
            };
            if used.contains(library.as_str()) || !seen.insert((predicate, library.clone())) {
                continue;
            }
            let verb = if defines { "defines" } else { "reads" };
            out.push(CheckDiagnostic {
                library: Some(library.clone()),
                ..diagnostic(
                    DiagnosticKind::MissingUse,
                    Some(statement),
                    Some(&atom.predicate),
                    format!(
                        "uses: {} {verb} `{}`, which belongs to `{library}`; add `{library}` to \
                         the module's `%! uses:` line",
                        describe(statement),
                        atom.predicate
                    ),
                )
            });
        }
    }
    out
}

fn construct_advice(construct: Construct) -> (&'static str, &'static str) {
    match construct {
        Construct::Choice => (
            "a choice rule",
            "a module decides; it does not guess. Derive the head with an ordinary rule",
        ),
        Construct::Disjunction => (
            "a disjunctive head",
            "write one rule per alternative, each with its own head",
        ),
        Construct::Constraint => (
            "a constraint (a rule with no head)",
            "a constraint can leave no answer set; derive `deny(E, Rule, Reason)` or `defer(E, Rule, Reason)` from the same body instead",
        ),
        Construct::Optimization => (
            "an optimization statement",
            "remove it; a verdict does not depend on preferences between answer sets",
        ),
        Construct::Include => (
            "`#include`",
            "name the library or pack in `%! uses:` instead",
        ),
        Construct::External => ("`#external`", "remove it; the record supplies every fact"),
        Construct::Program => (
            "a `#program` part",
            "remove the directive; a module is one flat program",
        ),
        Construct::Script => ("a `#script` block", "remove it; scripts are not admitted"),
        Construct::ExternalFunction => (
            "an `@` function",
            "remove it; compute with comparisons and arithmetic instead",
        ),
        Construct::TheoryAtom => ("a theory atom", "remove it; theory atoms are not admitted"),
        Construct::Show => (
            "`#show`",
            "remove it; the engine chooses what a solve shows",
        ),
        Construct::Const => (
            "`#const`",
            "write the value where it is used; a constant would change every other module too",
        ),
        Construct::Project => ("`#project`", "remove it"),
        Construct::OtherDirective => (
            "a directive",
            "remove it; the only directive a module may write is `#defined`",
        ),
    }
}

fn origin_note(origin: &Origin) -> String {
    match origin {
        Origin::Module => String::new(),
        Origin::Dependency(name) => format!(" (in `{name}`)"),
    }
}

/// Refuses constructs outside the decision profile, and strong negation.
///
/// The profile keeps every reading of the record to exactly one answer
/// set: a stratified normal program has exactly one stable model (Gelfond
/// and Lifschitz 1988), while choices, disjunction and constraints each add
/// or remove answer sets. Strong negation is refused because zetesis 0.8.0 compiles it with
/// coherence constraints.
#[must_use]
pub fn check_profile(input: &CheckInput) -> Vec<CheckDiagnostic> {
    let mut out = Vec::new();
    let statement_at =
        |index: Option<usize>| index.and_then(|i| input.statements.iter().find(|s| s.index == i));
    for found in &input.constructs {
        let (what, advice) = construct_advice(found.construct);
        let statement = statement_at(found.statement);
        let mut d = diagnostic(
            DiagnosticKind::Profile(found.construct),
            statement,
            None,
            format!(
                "profile: {what}{} is outside the decision profile; {advice}",
                origin_note(&found.origin)
            ),
        );
        d.location = found.location.or(d.location);
        out.push(d);
    }
    for (flag, construct) in [
        (input.uses_choice, Construct::Choice),
        (input.uses_disjunction, Construct::Disjunction),
    ] {
        if flag && !input.constructs.iter().any(|c| c.construct == construct) {
            let (what, advice) = construct_advice(construct);
            out.push(diagnostic(
                DiagnosticKind::Profile(construct),
                None,
                None,
                format!("profile: the composed program uses {what}; {advice}"),
            ));
        }
    }
    for statement in &input.statements {
        let negated = statement
            .heads
            .iter()
            .chain(statement.body.iter().map(|l| &l.atom))
            .map(|a| &a.predicate)
            .find(|s| s.negated);
        if let Some(signature) = negated {
            out.push(diagnostic(
                DiagnosticKind::StrongNegation,
                Some(statement),
                Some(signature),
                format!(
                    "profile: {}{} uses strong negation `{signature}`; write `not {}(...)` \
                     (default negation) in a body, or derive a private predicate for the \
                     negative case",
                    describe(statement),
                    origin_note(&statement.origin),
                    signature.name
                ),
            ));
        }
    }
    out
}

/// Refuses each statement the solver's safety analysis refused.
#[must_use]
pub fn check_safety(input: &CheckInput) -> Vec<CheckDiagnostic> {
    if input.safe {
        return Vec::new();
    }
    let advice = "bind every variable in a positive body literal over a record, library or \
                  private predicate; a variable bound only by arithmetic or a comparison is \
                  unsafe";
    if input.unsafe_statements.is_empty() {
        return vec![diagnostic(
            DiagnosticKind::Unsafe,
            None,
            None,
            format!("safety: the program is unsafe; {advice}"),
        )];
    }
    input
        .unsafe_statements
        .iter()
        .map(|found| {
            let statement = found
                .statement
                .and_then(|i| input.statements.iter().find(|s| s.index == i));
            let mut d = diagnostic(
                DiagnosticKind::Unsafe,
                statement,
                None,
                format!("safety: {}; {advice}", found.detail),
            );
            d.location = found.location.or(d.location);
            d
        })
        .collect()
}

/// Warns, without refusing, about a module whose grounding is not
/// classified finite: a cycle through a function term (`p(f(X)) :- p(X).`)
/// can grow without bound and stall every solve on its budget. Not classified
/// is not infinite: the classifier also leaves unclassified a finite cycle
/// through the fluent library's `holds`/`initiates` hook whose `initiates`
/// head builds a compound fluent (the baseline pack's), so a refusal would
/// refuse sets that solve. A truly growing module is admitted and its solves
/// stop on the budget as undecided.
#[must_use]
pub fn check_finiteness(input: &CheckInput) -> Vec<CheckDiagnostic> {
    if input.finite {
        return Vec::new();
    }
    let mut d = diagnostic(
        DiagnosticKind::NonFinite,
        None,
        None,
        "finiteness: grounding is not classified finite, so a solve may stop on its budget; \
         break any recursive rule that builds a deeper compound term or unbounded arithmetic \
         value"
            .to_owned(),
    );
    d.severity = Severity::Warning;
    vec![d]
}

fn adjacency(edges: &[Edge]) -> BTreeMap<Pred, Vec<(EdgeKind, Pred)>> {
    let mut graph: BTreeMap<Pred, Vec<(EdgeKind, Pred)>> = BTreeMap::new();
    for edge in edges {
        graph
            .entry(edge.from.pred())
            .or_default()
            .push((edge.kind, edge.to.pred()));
    }
    graph
}

fn reachable(graph: &BTreeMap<Pred, Vec<(EdgeKind, Pred)>>, start: &Pred) -> BTreeSet<Pred> {
    reachable_from(graph, [start.clone()])
}

/// Every predicate reachable from any of `starts`, the starts included.
fn reachable_from(
    graph: &BTreeMap<Pred, Vec<(EdgeKind, Pred)>>,
    starts: impl IntoIterator<Item = Pred>,
) -> BTreeSet<Pred> {
    let mut seen = BTreeSet::new();
    let mut stack: Vec<Pred> = starts
        .into_iter()
        .filter(|start| seen.insert(start.clone()))
        .collect();
    while let Some(node) = stack.pop() {
        for (_, next) in graph.get(&node).into_iter().flatten() {
            if seen.insert(next.clone()) {
                stack.push(next.clone());
            }
        }
    }
    seen
}

/// Refuses recursion through negation or an aggregate, at the predicate
/// level.
///
/// The test is the solver's: any cycle with a negative or aggregate edge
/// is refused, even one a finer, atom-level analysis could stratify.
/// zetesis 0.8.0 calls its test definite for negation and conservative for
/// aggregates, and recursive aggregates have several disagreeing
/// semantics in the literature. The checker names each offending
/// cycle from the dependency edges; when the solver reports a failure the
/// edges do not show, it reports that alone.
#[must_use]
pub fn check_stratification(input: &CheckInput) -> Vec<CheckDiagnostic> {
    let graph = adjacency(&input.edges);
    let mut cycles: BTreeSet<Vec<Pred>> = BTreeSet::new();
    for edge in &input.edges {
        if edge.kind == EdgeKind::Positive {
            continue;
        }
        let (from, to) = (edge.from.pred(), edge.to.pred());
        let forward = reachable(&graph, &to);
        if !forward.contains(&from) {
            continue;
        }
        let members: Vec<Pred> = forward
            .into_iter()
            .filter(|p| reachable(&graph, p).contains(&from))
            .collect();
        cycles.insert(members);
    }
    let mut out: Vec<CheckDiagnostic> = cycles
        .into_iter()
        .map(|members| {
            let names: Vec<String> = members.iter().map(ToString::to_string).collect();
            let hint = if members
                .iter()
                .any(|p| matches!(p.name(), "terminates" | "counted"))
            {
                "; `terminates` and `counted` may read only record predicates"
            } else if members
                .iter()
                .any(|p| p.name().starts_with("seq_") || p.name() == "state")
            {
                "; a state machine that leaves a state belongs in `lib/sequences` as step and \
                 reset facts"
            } else {
                ""
            };
            diagnostic(
                DiagnosticKind::NotStratified,
                None,
                None,
                format!(
                    "stratification: {} depend on each other through `not` or an aggregate; \
                     break the cycle so no predicate depends negatively or through an \
                     aggregate on itself{hint}",
                    names.join(", ")
                ),
            )
        })
        .collect();
    if out.is_empty() && !input.stratified {
        out.push(diagnostic(
            DiagnosticKind::NotStratified,
            None,
            None,
            "stratification: the solver reports recursion through negation or an aggregate; \
             make sure no predicate depends negatively or through an aggregate on itself"
                .to_owned(),
        ));
    }
    out
}

fn reserved_fluent_functor(term: &Argument) -> Option<&str> {
    match term {
        Argument::Compound {
            functor: Some(name),
            ..
        } if matches!(name.as_str(), "count" | "state" | "granted" | "fluent") => {
            Some(name.as_str())
        }
        _ => None,
    }
}

/// Refuses heads a module may not define.
///
/// A module may define the verdict heads, the library hooks, `tag/2` in a
/// pack, and private predicates named `<id>_...`. Record predicates and
/// library outputs are refused: deriving one would forge evidence or
/// bypass the library.
#[must_use]
pub fn check_heads(
    module: &PolicyModule,
    kind: ModuleKind,
    input: &CheckInput,
    context: &CheckContext<'_>,
) -> Vec<CheckDiagnostic> {
    let mut out = Vec::new();
    for statement in module_statements(input) {
        for head in &statement.heads {
            let signature = &head.predicate;
            if signature.negated {
                continue; // Reported by the profile.
            }
            let predicate = signature.pred();
            let forged = context.record.contains(&predicate)
                || context.library.outputs.contains(&predicate)
                || context.library.reserved.contains(&predicate)
                || (context.parameters.contains(&predicate)
                    && !module.owns_predicate(&signature.name));
            if !forged
                && (is_verdict(signature)
                    || context.library.hooks.contains(&predicate)
                    || module.owns_predicate(&signature.name))
            {
                if matches!(
                    (signature.name.as_str(), signature.arity),
                    ("initiates" | "terminates", 2)
                ) && let Some(functor) = head.arguments.get(1).and_then(reserved_fluent_functor)
                {
                    out.push(diagnostic(
                        DiagnosticKind::HeadNotAllowed,
                        Some(statement),
                        Some(signature),
                        format!(
                            "heads: {} uses reserved seed functor `{functor}` as a fluent in \
                             `{signature}`; rename the fluent so it does not collide with \
                             library seed wrappers",
                            describe(statement)
                        ),
                    ));
                }
                continue;
            }
            if predicate == Pred::new(TAG.0, TAG.1) {
                if kind == ModuleKind::Pack {
                    continue;
                }
                out.push(diagnostic(
                    DiagnosticKind::TagOutsidePack,
                    Some(statement),
                    Some(signature),
                    format!(
                        "heads: {} defines `tag/2`, which only a domain pack may do; move the \
                         classification to a pack and name it in `%! uses:`, or derive a \
                         private predicate `{}_...` instead",
                        describe(statement),
                        module.id
                    ),
                ));
                continue;
            }
            let why = if context.record.contains(&predicate) {
                "is a record predicate; a module may read the record but not add to it".to_owned()
            } else if context.library.reserved.contains(&predicate)
                && signature.name.starts_with("engine_")
            {
                "is an internal engine predicate; define `allow/3`, `deny/3`, `defer/3` or \
                 `lift/3` instead"
                    .to_owned()
            } else if context.library.outputs.contains(&predicate)
                || context.library.reserved.contains(&predicate)
            {
                "is a library output; define the hooks (`initiates`, `terminates`, `counted`) the \
                 library derives it from"
                    .to_owned()
            } else if context.parameters.contains(&predicate) {
                "is another pack's parameter; the policy set supplies it as configuration facts"
                    .to_owned()
            } else if VerdictHead::of(&signature.name).is_some() {
                format!(
                    "has the wrong arity; write `{}(E, Rule, Reason)` with three arguments",
                    signature.name
                )
            } else {
                format!(
                    "is not a verdict head, library hook or private predicate; rename it \
                     `{}_{}`",
                    module.id, signature.name
                )
            };
            out.push(diagnostic(
                DiagnosticKind::HeadNotAllowed,
                Some(statement),
                Some(signature),
                format!(
                    "heads: {} defines `{signature}`, which {why}",
                    describe(statement)
                ),
            ));
        }
    }
    out
}

fn defined_private(module: &PolicyModule, input: &CheckInput) -> BTreeSet<Pred> {
    module_statements(input)
        .flat_map(|s| &s.heads)
        .filter(|h| module.owns_predicate(&h.predicate.name))
        .map(|h| h.predicate.pred())
        .chain(own_parameters(module, input))
        .collect()
}

/// The module's parameters: private predicates it declares with
/// `#defined` and derives in no rule. The policy set supplies them as
/// configuration facts.
#[must_use]
pub fn own_parameters(module: &PolicyModule, input: &CheckInput) -> BTreeSet<Pred> {
    let derived: BTreeSet<Pred> = module_statements(input)
        .flat_map(|s| &s.heads)
        .map(|h| h.predicate.pred())
        .collect();
    input
        .declared
        .iter()
        .filter(|d| d.origin == Origin::Module && module.owns_predicate(d.predicate.name()))
        .map(|d| d.predicate.clone())
        .filter(|p| !derived.contains(p))
        .collect()
}

/// The rule ids this module defines: those its `allow`, `deny` and `defer`
/// heads name. A `lift` may name another module's rule.
#[must_use]
pub fn defined_rules(input: &CheckInput) -> BTreeSet<String> {
    module_statements(input)
        .flat_map(|s| &s.heads)
        .filter(|h| {
            h.predicate.arity == 3
                && VerdictHead::of(&h.predicate.name).is_some_and(|head| head != VerdictHead::Lift)
        })
        .filter_map(|h| match h.arguments.get(1) {
            Some(Argument::String(rule)) => Some(rule.clone()),
            _ => None,
        })
        .collect()
}

/// Refuses body reads outside what a module may see.
///
/// A body may read record predicates, library outputs, library hooks (as
/// the spec's own refund example reads `counted/2`), and the module's own
/// private predicates. It may never read a verdict head, and a name it
/// does not own is another module's private predicate or a misspelling.
#[must_use]
pub fn check_reads(
    module: &PolicyModule,
    input: &CheckInput,
    context: &CheckContext<'_>,
) -> Vec<CheckDiagnostic> {
    let defined = defined_private(module, input);
    let mut out = Vec::new();
    for statement in module_statements(input) {
        for literal in &statement.body {
            let signature = &literal.atom.predicate;
            if signature.negated {
                continue; // Reported by the profile.
            }
            let predicate = signature.pred();
            if context.record.contains(&predicate)
                || context.library.outputs.contains(&predicate)
                || context.library.hooks.contains(&predicate)
                || context.parameters.contains(&predicate)
            {
                continue;
            }
            if !context.library.reserved.contains(&predicate)
                && module.owns_predicate(&signature.name)
            {
                if !defined.contains(&predicate) {
                    out.push(diagnostic(
                        DiagnosticKind::UndefinedPrivate,
                        Some(statement),
                        Some(signature),
                        format!(
                            "reads: {} reads `{signature}`, which no rule of this module \
                             defines, so it is always false; define it or fix the name or arity",
                            describe(statement)
                        ),
                    ));
                }
                continue;
            }
            if VerdictHead::of(&signature.name).is_some() {
                out.push(diagnostic(
                    DiagnosticKind::ReadsVerdict,
                    Some(statement),
                    Some(signature),
                    format!(
                        "reads: {} reads the verdict head `{signature}`; verdicts are combined \
                         by the engine, not by rules. Derive the condition into a private \
                         predicate `{}_...` and read that instead",
                        describe(statement),
                        module.id
                    ),
                ));
                continue;
            }
            let near: Vec<String> = context
                .record
                .iter()
                .chain(&context.library.outputs)
                .chain(&context.library.hooks)
                .filter(|p| p.name() == signature.name)
                .map(ToString::to_string)
                .collect();
            let hint = if context.library.reserved.contains(&predicate) {
                if signature.name.starts_with("engine_") {
                    "it is an internal engine predicate, which no module may read".to_owned()
                } else {
                    "it is the library's checkpoint projection, which only the engine reads; read \
                     `holds/2`, `count/3`, `state/3`, `in_state/3` or `granted/2` instead"
                        .to_owned()
                }
            } else if near.is_empty() {
                format!(
                    "a module reads only record predicates, library outputs and hooks, pack \
                     parameters, and its own private predicates named `{}_...`; another \
                     module's derived predicates are not visible",
                    module.id
                )
            } else {
                format!("did you mean {}? Check the arity", near.join(" or "))
            };
            out.push(diagnostic(
                DiagnosticKind::ReadsUnknown,
                Some(statement),
                Some(signature),
                format!(
                    "reads: {} reads `{signature}`, which is unknown here; {hint}",
                    describe(statement)
                ),
            ));
        }
    }
    out
}

/// Private predicates whose every defining rule reads only record
/// predicates and other such private predicates (greatest fixpoint, so a
/// positive recursion over the record qualifies).
fn record_only_private(
    module: &PolicyModule,
    input: &CheckInput,
    context: &CheckContext<'_>,
) -> BTreeSet<Pred> {
    let mut candidates = defined_private(module, input);
    loop {
        let before = candidates.len();
        let rejected: Vec<Pred> = module_statements(input)
            .filter(|s| {
                s.body.iter().any(|l| {
                    let p = l.atom.predicate.pred();
                    !context.record.contains(&p)
                        && !context.parameters.contains(&p)
                        && !candidates.contains(&p)
                })
            })
            .flat_map(|s| &s.heads)
            .map(|h| h.predicate.pred())
            .collect();
        for predicate in rejected {
            candidates.remove(&predicate);
        }
        if candidates.len() == before {
            return candidates;
        }
    }
}

/// The first non-record predicate a private predicate depends on, for the
/// diagnostic.
fn first_derived(
    module: &PolicyModule,
    input: &CheckInput,
    context: &CheckContext<'_>,
    start: &Pred,
) -> Option<Pred> {
    let mut seen = BTreeSet::from([start.clone()]);
    let mut stack = vec![start.clone()];
    while let Some(node) = stack.pop() {
        for statement in module_statements(input) {
            if !statement.heads.iter().any(|h| h.predicate.pred() == node) {
                continue;
            }
            for literal in &statement.body {
                let p = literal.atom.predicate.pred();
                if context.record.contains(&p) || context.parameters.contains(&p) {
                    continue;
                }
                if !module.owns_predicate(p.name()) {
                    return Some(p);
                }
                if seen.insert(p.clone()) {
                    stack.push(p);
                }
            }
        }
    }
    None
}

/// Refuses a `terminates` or `counted` rule that reads anything but the
/// record.
///
/// `holds` depends on `terminates` through negation and `count` on
/// `counted` through an aggregate, so either hook reading derived state
/// risks the recursion the predicate-level test refuses (spec decision 4).
/// The checker states the rule directly so the diagnostic names the hook.
/// Decision: a private predicate is allowed in such a body when it, in
/// turn, reads only the record; it adds no dependency the record does not
/// already have, and naming a sub-condition is ordinary style.
#[must_use]
pub fn check_record_only_hooks(
    module: &PolicyModule,
    input: &CheckInput,
    context: &CheckContext<'_>,
) -> Vec<CheckDiagnostic> {
    let allowed = record_only_private(module, input, context);
    let mut out = Vec::new();
    for statement in module_statements(input) {
        let Some(hook) = statement
            .heads
            .iter()
            .map(|h| &h.predicate)
            .find(|s| context.library.record_only_hooks.contains(&s.pred()))
        else {
            continue;
        };
        for literal in &statement.body {
            let signature = &literal.atom.predicate;
            let predicate = signature.pred();
            if context.record.contains(&predicate)
                || context.parameters.contains(&predicate)
                || allowed.contains(&predicate)
            {
                continue;
            }
            let via = if module.owns_predicate(&signature.name) {
                first_derived(module, input, context, &predicate)
                    .map(|p| format!(", which reads `{p}`"))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            out.push(diagnostic(
                DiagnosticKind::HookReadsDerived,
                Some(statement),
                Some(signature),
                format!(
                    "stratification: {} defines `{hook}` and reads `{signature}`{via}; \
                     `terminates`, `counted`, `seq_reset` and `exception_ends` may read only \
                     record predicates, pack parameters and private predicates that read only \
                     those. Test the record directly, or use `lib/sequences` for a state \
                     machine that leaves a state",
                    describe(statement)
                ),
            ));
        }
    }
    out
}

/// Refuses verdict heads whose rule id is not a declared string, and
/// declared rules no restricting head names.
#[must_use]
pub fn check_rule_ids(module: &PolicyModule, input: &CheckInput) -> Vec<CheckDiagnostic> {
    let declared = || {
        if module.rules.is_empty() {
            "none are declared; add `%! rules: \"<id>\"` to the header".to_owned()
        } else {
            let quoted: Vec<String> = module.rules.iter().map(|r| format!("\"{r}\"")).collect();
            format!("declared: {}", quoted.join(", "))
        }
    };
    let mut used: BTreeSet<&str> = BTreeSet::new();
    let mut out = Vec::new();
    for statement in module_statements(input) {
        for head in statement.heads.iter().filter(|h| is_verdict(&h.predicate)) {
            let signature = &head.predicate;
            let (kind, what) = match head.arguments.get(1) {
                Some(Argument::String(rule)) if module.rules.contains(rule) => {
                    if VerdictHead::of(&signature.name) != Some(VerdictHead::Lift) {
                        used.insert(rule);
                    }
                    continue;
                }
                Some(Argument::String(rule)) => (
                    DiagnosticKind::RuleIdUndeclared,
                    format!("names rule \"{rule}\", which `%! rules:` does not declare"),
                ),
                Some(Argument::Variable(var)) => (
                    DiagnosticKind::RuleIdVariable,
                    format!("takes its rule id from the variable `{var}`"),
                ),
                Some(Argument::Anonymous) => (
                    DiagnosticKind::RuleIdVariable,
                    "takes its rule id from the variable `_`".to_owned(),
                ),
                Some(Argument::Number(_) | Argument::Compound { .. } | Argument::Constant(_))
                | None => (
                    DiagnosticKind::RuleIdNotString,
                    "has a rule id that is not a string".to_owned(),
                ),
            };
            out.push(diagnostic(
                kind,
                Some(statement),
                Some(signature),
                format!(
                    "rule ids: `{}` in {} {what}; the second argument must be one of the \
                     module's declared rule ids as a string constant ({})",
                    signature.name,
                    describe(statement),
                    declared()
                ),
            ));
        }
    }
    for rule in &module.rules {
        if !used.contains(rule.as_str()) {
            out.push(CheckDiagnostic {
                kind: DiagnosticKind::RuleUnused,
                severity: Severity::Warning,
                rule: Some(rule.clone()),
                predicate: None,
                library: None,
                statement: None,
                location: None,
                message: format!(
                    "rule ids: rule \"{rule}\" is declared but no `allow`, `deny` or `defer` \
                     head of this module names it; that is right for a module that only grants \
                     a `lift` of it, otherwise add a rule that derives it or remove it from \
                     `%! rules:`"
                ),
            });
        }
    }
    out
}

/// Refuses weak link predicates (`link/4`, `link_candidate/4`,
/// `link_missing/3`) reaching a verdict head other than `defer/3` through
/// any path, or reaching any verdict through a negative (`not`) or aggregate edge.
/// `link_certain/3` and `link_missing_certain/2` are unrestricted.
#[must_use]
pub fn check_weak_links(input: &CheckInput) -> Vec<CheckDiagnostic> {
    check_weak_links_in(input, true)
}

/// Same restrict-only check across every statement of a composed policy set,
/// catching cross-module paths where one module feeds a library hook from a
/// weak link and another derives a verdict from the library output.
#[must_use]
pub fn check_weak_links_composed(input: &CheckInput) -> Vec<CheckDiagnostic> {
    check_weak_links_in(input, false)
}

/// The solver's dependency edges with each statement's head-to-body edges.
fn dependency_graph(input: &CheckInput) -> BTreeMap<Pred, Vec<(EdgeKind, Pred)>> {
    let mut graph = adjacency(&input.edges);
    for statement in &input.statements {
        for head in &statement.heads {
            if head.predicate.negated {
                continue;
            }
            let from = head.predicate.pred();
            for literal in &statement.body {
                let kind = match literal.sign {
                    LiteralSign::Positive => EdgeKind::Positive,
                    LiteralSign::Negated => EdgeKind::Negative,
                    LiteralSign::Aggregate { .. } => EdgeKind::Aggregate,
                };
                graph
                    .entry(from.clone())
                    .or_default()
                    .push((kind, literal.atom.predicate.pred()));
            }
        }
    }
    graph
}

/// Each rule id a verdict head of the module names, with every predicate
/// the head's bodies reach in the composed program, through any edge.
#[must_use]
pub fn verdict_reads(input: &CheckInput) -> BTreeMap<String, BTreeSet<Pred>> {
    let graph = dependency_graph(input);
    let mut out: BTreeMap<String, BTreeSet<Pred>> = BTreeMap::new();
    for statement in module_statements(input) {
        let rules: Vec<&String> = statement
            .heads
            .iter()
            .filter(|h| !h.predicate.negated && is_verdict(&h.predicate))
            .filter_map(|h| match h.arguments.get(1) {
                Some(Argument::String(rule)) => Some(rule),
                _ => None,
            })
            .collect();
        if rules.is_empty() {
            continue;
        }
        let reads = reachable_from(
            &graph,
            statement.body.iter().map(|l| l.atom.predicate.pred()),
        );
        for rule in rules {
            out.entry(rule.clone())
                .or_default()
                .extend(reads.iter().cloned());
        }
    }
    out
}

fn check_weak_links_in(input: &CheckInput, only_module: bool) -> Vec<CheckDiagnostic> {
    let graph = dependency_graph(input);
    let mut out = Vec::new();
    let mut covered: BTreeSet<(&str, Pred, bool)> = BTreeSet::new();

    for statement in &input.statements {
        if only_module && statement.origin != Origin::Module {
            continue;
        }
        let verdict_heads: Vec<&AtomOccurrence> = statement
            .heads
            .iter()
            .filter(|h| !h.predicate.negated && is_verdict(&h.predicate))
            .collect();
        if verdict_heads.is_empty() {
            continue;
        }
        let mut seen: BTreeSet<(Pred, bool)> = BTreeSet::new();
        let mut stack: Vec<(Pred, bool)> = Vec::new();
        for literal in &statement.body {
            let crossed = !matches!(literal.sign, LiteralSign::Positive);
            let state = (literal.atom.predicate.pred(), crossed);
            if seen.insert(state.clone()) {
                stack.push(state);
            }
        }
        let mut reached: BTreeMap<Pred, (bool, bool)> = BTreeMap::new();
        while let Some((node, crossed)) = stack.pop() {
            if is_weak_link(&node) {
                let entry = reached.entry(node.clone()).or_insert((false, false));
                if crossed {
                    entry.1 = true;
                } else {
                    entry.0 = true;
                }
            }
            for (kind, next) in graph.get(&node).into_iter().flatten() {
                let state = (next.clone(), crossed || *kind != EdgeKind::Positive);
                if seen.insert(state.clone()) {
                    stack.push(state);
                }
            }
        }
        if reached.is_empty() {
            continue;
        }
        let mut reported: BTreeSet<(&str, Pred)> = BTreeSet::new();
        for head in verdict_heads {
            let Some(verdict) = VerdictHead::of(&head.predicate.name) else {
                continue;
            };
            let head_name = verdict.name();
            for (weak, &(_pos, non_pos)) in &reached {
                let refused = non_pos || !verdict.admits_weak_links();
                if !refused || !reported.insert((head_name, weak.clone())) {
                    continue;
                }
                covered.insert((head_name, weak.clone(), non_pos));
                let sig = Signature::new(weak.name(), weak.arity());
                let fix = weak_link_fix(weak);
                let rule_label = match head.arguments.get(1) {
                    Some(Argument::String(rule)) => format!(" (rule \"{rule}\")"),
                    _ => String::new(),
                };
                let why = if verdict.admits_weak_links() {
                    format!(
                        "reaches weak link `{weak}` through `not` or an aggregate; {fix} instead"
                    )
                } else if non_pos {
                    format!(
                        "reaches weak link `{weak}` through `not` or an aggregate; a weak link \
                         may only reach `defer/3` positively. {fix} instead"
                    )
                } else {
                    format!(
                        "reaches weak link `{weak}`; a weak link may only reach `defer/3` \
                         positively, never `{head_name}/3`. {fix} instead"
                    )
                };
                let mut diag = diagnostic(
                    DiagnosticKind::WeakLink,
                    Some(statement),
                    Some(&sig),
                    format!(
                        "links: {} deriving `{head_name}/3`{rule_label} {why}",
                        describe(statement)
                    ),
                );
                if let Some(Argument::String(rule)) = head.arguments.get(1) {
                    diag.rule = Some(rule.clone());
                }
                out.push(diag);
            }
        }
    }

    // Backstop on the signed dependency graph itself: catches any negative or
    // aggregate edge from a verdict head that the statement-body walk could not
    // distinguish (such as a conditional literal condition).
    for head in VerdictHead::ALL {
        let verdict = head.name();
        let start = Pred::new(verdict, 3);
        let has_head = input.statements.iter().any(|s| {
            (!only_module || s.origin == Origin::Module)
                && s.heads
                    .iter()
                    .any(|h| !h.predicate.negated && h.predicate.pred() == start)
        });
        if !has_head && !graph.contains_key(&start) {
            continue;
        }
        if only_module && !has_head {
            continue;
        }
        let mut seen: BTreeSet<(Pred, bool)> = BTreeSet::from([(start.clone(), false)]);
        let mut stack: Vec<(Pred, bool)> = vec![(start, false)];
        let mut reached: BTreeMap<Pred, (bool, bool)> = BTreeMap::new();
        while let Some((node, crossed)) = stack.pop() {
            if is_weak_link(&node) {
                let entry = reached.entry(node.clone()).or_insert((false, false));
                if crossed {
                    entry.1 = true;
                } else {
                    entry.0 = true;
                }
            }
            for (kind, next) in graph.get(&node).into_iter().flatten() {
                let state = (next.clone(), crossed || *kind != EdgeKind::Positive);
                if seen.insert(state.clone()) {
                    stack.push(state);
                }
            }
        }
        for (weak, &(_pos, non_pos)) in &reached {
            let refused = non_pos || !head.admits_weak_links();
            if !refused || covered.contains(&(verdict, weak.clone(), non_pos)) {
                continue;
            }
            if !head.admits_weak_links()
                && (covered.contains(&(verdict, weak.clone(), true))
                    || covered.contains(&(verdict, weak.clone(), false)))
            {
                continue;
            }
            let sig = Signature::new(weak.name(), weak.arity());
            let fix = weak_link_fix(weak);
            out.push(diagnostic(
                DiagnosticKind::WeakLink,
                None,
                Some(&sig),
                format!(
                    "links: `{verdict}/3` reaches weak link `{weak}`{}; {fix} instead",
                    if non_pos {
                        " through `not` or an aggregate"
                    } else {
                        ""
                    }
                ),
            ));
        }
    }

    out
}

/// Classifies a module.
#[must_use]
pub fn classify(input: &CheckInput, context: &CheckContext<'_>) -> ModuleClass {
    ModuleClass {
        monotone: is_monotone(input, context),
        stepwise: whole_trajectory_statements(input, context).is_empty(),
        loosening_syntactic: module_statements(input)
            .flat_map(|s| &s.heads)
            .any(|h| h.predicate.name == VerdictHead::Lift.name() && h.predicate.arity == 3),
        name_keyed: is_name_keyed(input),
    }
}

/// Whether no uncertain record predicate reaches a verdict head through a
/// negative or aggregate edge, walking the composed program's edges from
/// each verdict head.
///
/// Decision: any negative or aggregate edge on the path counts, so a
/// double negation (`not not p`) or an aggregate that only grows with its
/// input still classifies as not monotone. The parity of negations would
/// admit more, but a double negation may be reported as one negative edge,
/// and an aggregate's direction depends on its bound; misjudging either
/// would make the two-solve shortcut wrong, while the conservative answer
/// costs only a solve with choices. Monotonicity in what the input states
/// is Tschantz and Krishnamurthi's policy safety, as quoted by Crampton et
/// al.; SecPAL (Becker, Fournet and Gordon 2010) keeps negation out of
/// assertions for the same reason.
#[must_use]
pub fn is_monotone(input: &CheckInput, context: &CheckContext<'_>) -> bool {
    let graph = adjacency(&input.edges);
    let starts: BTreeSet<Pred> = input
        .edges
        .iter()
        .map(|e| &e.from)
        .chain(
            input
                .statements
                .iter()
                .flat_map(|s| s.heads.iter().map(|h| &h.predicate)),
        )
        .filter(|s| is_verdict(s))
        .map(Signature::pred)
        .collect();
    let mut seen: BTreeSet<(Pred, bool)> = starts.into_iter().map(|p| (p, false)).collect();
    let mut stack: Vec<(Pred, bool)> = seen.iter().cloned().collect();
    while let Some((node, crossed)) = stack.pop() {
        if crossed && context.uncertain.contains(&node) {
            return false;
        }
        for (kind, next) in graph.get(&node).into_iter().flatten() {
            if context
                .library
                .audited_edges
                .contains(&(node.clone(), next.clone()))
            {
                continue;
            }
            let state = (next.clone(), crossed || *kind != EdgeKind::Positive);
            if seen.insert(state.clone()) {
                stack.push(state);
            }
        }
    }
    true
}

fn is_name_keyed(input: &CheckInput) -> bool {
    module_statements(input).flat_map(|s| &s.body).any(|l| {
        let s = &l.atom.predicate;
        matches!((s.name.as_str(), s.arity), ("invoke" | "arg", 3))
            && matches!(l.atom.arguments.get(2), Some(Argument::String(_)))
    })
}

fn is_fixed_predicate(predicate: &Pred, context: &CheckContext<'_>) -> bool {
    context.record.contains(predicate)
        || context.library.outputs.contains(predicate)
        || context.library.hooks.contains(predicate)
        || context.library.reserved.contains(predicate)
        || (predicate.arity() == 3 && VerdictHead::of(predicate.name()).is_some())
}

fn collect_term_vars<'a>(term: &'a Argument, out: &mut BTreeSet<&'a str>) {
    match term {
        Argument::Variable(v) => {
            out.insert(v.as_str());
        }
        Argument::Compound { variables, .. } => {
            out.extend(variables.iter().map(String::as_str));
        }
        _ => {}
    }
}

fn term_mentions_any_var(term: &Argument, vars: &BTreeSet<&str>) -> bool {
    match term {
        Argument::Variable(v) => vars.contains(v.as_str()),
        Argument::Compound { variables, .. } => variables.iter().any(|v| vars.contains(v.as_str())),
        _ => false,
    }
}

fn is_link_predicate(signature: &Signature) -> bool {
    matches!(
        (signature.name.as_str(), signature.arity),
        ("link_certain", 3) | ("link" | "link_candidate", 4)
    )
}

/// Variables bound as the target (arg 2) of a positive `link_*` body literal
/// and referenced nowhere else in the statement except position 0 of
/// `invoke/3` or `tool_within/2` body literals. `Stepper::instance`
/// materializes those two predicates for every linked target outside a chunk.
fn one_hop_link_targets(statement: &Statement) -> BTreeSet<&str> {
    let mut candidates: BTreeSet<&str> = BTreeSet::new();
    for literal in &statement.body {
        if literal.sign == LiteralSign::Positive
            && is_link_predicate(&literal.atom.predicate)
            && let Some(Argument::Variable(target)) = literal.atom.arguments.get(2)
            && !matches!(literal.atom.arguments.first(), Some(Argument::Variable(e)) if e == target)
        {
            candidates.insert(target.as_str());
        }
    }
    if candidates.is_empty() {
        return candidates;
    }
    candidates.retain(|&target| {
        let target_set = BTreeSet::from([target]);
        if statement.heads.iter().any(|h| {
            h.arguments
                .iter()
                .any(|a| term_mentions_any_var(a, &target_set))
        }) {
            return false;
        }
        for literal in &statement.body {
            let sig = &literal.atom.predicate;
            let is_positive_link = literal.sign == LiteralSign::Positive && is_link_predicate(sig);
            let is_target_lookup = matches!(
                (sig.name.as_str(), sig.arity),
                ("invoke", 3) | ("tool_within", 2)
            );
            for (idx, arg) in literal.atom.arguments.iter().enumerate() {
                if !term_mentions_any_var(arg, &target_set) {
                    continue;
                }
                let is_target_var = matches!(arg, Argument::Variable(v) if v == target);
                let allowed = is_target_var
                    && ((is_positive_link && idx == 2) || (is_target_lookup && idx == 0));
                if !allowed {
                    return false;
                }
            }
        }
        true
    });
    candidates
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EventIdRef<'a> {
    Var(&'a str),
    Ground(&'a Argument),
}

impl EventIdRef<'_> {
    fn display(self) -> String {
        match self {
            Self::Var(v) => v.to_owned(),
            Self::Ground(term) => match term {
                Argument::Variable(v) | Argument::Constant(v) | Argument::String(v) => v.clone(),
                Argument::Anonymous => "_".to_owned(),
                Argument::Number(i) => i.to_string(),
                Argument::Compound { functor, .. } => {
                    format!("{}(..)", functor.as_deref().unwrap_or(""))
                }
            },
        }
    }
}

fn record_event_term<'a>(
    term: &'a Argument,
    events: &mut BTreeSet<EventIdRef<'a>>,
    anonymous: &mut usize,
) {
    match term {
        Argument::Anonymous => *anonymous += 1,
        Argument::Variable(v) => {
            events.insert(EventIdRef::Var(v.as_str()));
        }
        Argument::Compound { variables, .. } if !variables.is_empty() => {
            for v in variables {
                events.insert(EventIdRef::Var(v.as_str()));
            }
        }
        other => {
            events.insert(EventIdRef::Ground(other));
        }
    }
}

/// The argument positions that hold an event, for every predicate a module
/// statement mentions.
///
/// Record predicates in `event_positions`, the verdict heads and the
/// library's outputs and hooks have fixed positions. A private predicate's
/// argument holds an event when some rule defining it puts there a variable
/// (directly or inside a compound term) that holds an event in its body;
/// this is a least fixpoint.
fn event_positions(
    input: &CheckInput,
    context: &CheckContext<'_>,
) -> BTreeMap<Pred, BTreeSet<usize>> {
    let mut positions: BTreeMap<Pred, BTreeSet<usize>> = BTreeMap::new();
    for (predicate, indices) in context.event_positions {
        positions
            .entry(predicate.clone())
            .or_default()
            .extend(indices.iter().copied());
    }
    for (predicate, index) in &context.library.event_positions {
        positions
            .entry(predicate.clone())
            .or_default()
            .insert(*index);
    }
    for verdict in VerdictHead::ALL {
        positions
            .entry(Pred::new(verdict.name(), 3))
            .or_default()
            .insert(0);
    }
    loop {
        let mut changed = false;
        for statement in module_statements(input) {
            let mut body_events: BTreeSet<&str> = BTreeSet::new();
            for literal in &statement.body {
                for term in event_terms(&literal.atom, &positions) {
                    collect_term_vars(term, &mut body_events);
                }
            }
            for head in &statement.heads {
                let predicate = head.predicate.pred();
                if is_fixed_predicate(&predicate, context) {
                    continue;
                }
                for (index, arg) in head.arguments.iter().enumerate() {
                    if term_mentions_any_var(arg, &body_events) {
                        changed |= positions
                            .entry(predicate.clone())
                            .or_default()
                            .insert(index);
                    }
                }
            }
        }
        if !changed {
            return positions;
        }
    }
}

fn event_terms<'a>(
    atom: &'a AtomOccurrence,
    positions: &BTreeMap<Pred, BTreeSet<usize>>,
) -> Vec<&'a Argument> {
    positions
        .get(&atom.predicate.pred())
        .into_iter()
        .flatten()
        .filter_map(|&i| atom.arguments.get(i))
        .collect()
}

/// One [`DiagnosticKind::WholeTrajectory`] per module statement that either
/// relates more than one event directly (outside the 1-hop `link_*` ->
/// `invoke/3` | `tool_within/2` lookup the stepper materializes) or projects
/// an event-dependent body onto a head carrying no event argument.
///
/// Decision: library outputs count as event atoms too, so `holds(E, F)`
/// is history reached at the current event while `holds(E2, F)` beside
/// `invoke(E, ...)` is a join. Each anonymous variable `_` in an event
/// argument is a distinct event, since it ranges over all of them. An
/// online engine refuses a module with any such statement (spec decision
/// 7).
#[must_use]
pub fn whole_trajectory_statements(
    input: &CheckInput,
    context: &CheckContext<'_>,
) -> Vec<CheckDiagnostic> {
    let positions = event_positions(input, context);
    let mut out = Vec::new();
    for statement in module_statements(input) {
        let one_hop = one_hop_link_targets(statement);
        let mut events: BTreeSet<EventIdRef<'_>> = BTreeSet::new();
        let mut anonymous = 0usize;
        let mut body_has_event = false;

        for head in &statement.heads {
            for term in event_terms(head, &positions) {
                record_event_term(term, &mut events, &mut anonymous);
            }
        }
        for literal in &statement.body {
            let predicate = literal.atom.predicate.pred();
            let is_record = context.record.contains(&predicate);
            let is_target_lookup = matches!(
                (
                    literal.atom.predicate.name.as_str(),
                    literal.atom.predicate.arity,
                ),
                ("invoke", 3) | ("tool_within", 2)
            );
            for &idx in positions.get(&predicate).into_iter().flatten() {
                let Some(term) = literal.atom.arguments.get(idx) else {
                    continue;
                };
                // Secondary event indices on record facts (link_* Target,
                // approval_expired Approval, review_clear Subject) are event
                // references carried on the subject event's own fact. Cross-
                // event joins on them are caught when that reference appears
                // in another event predicate or in a head.
                if is_record && idx > 0 {
                    continue;
                }
                if is_target_lookup
                    && idx == 0
                    && matches!(term, Argument::Variable(v) if one_hop.contains(v.as_str()))
                {
                    continue;
                }
                body_has_event = true;
                record_event_term(term, &mut events, &mut anonymous);
            }
        }

        if events.len() + anonymous > 1 {
            let names: Vec<String> = events.iter().copied().map(EventIdRef::display).collect();
            out.push(diagnostic(
                DiagnosticKind::WholeTrajectory,
                Some(statement),
                None,
                format!(
                    "stepwise: {} relates several events ({}{}) directly, so it runs only over \
                     a whole trajectory; to run online, carry the earlier event forward as a \
                     fluent (`initiates`) or a count (`counted`) and read `holds` or `count` at \
                     the current event",
                    describe(statement),
                    names.join(", "),
                    if anonymous > 0 { ", and `_`" } else { "" }
                ),
            ));
        } else if body_has_event
            && statement
                .heads
                .iter()
                .any(|h| event_terms(h, &positions).is_empty())
        {
            out.push(diagnostic(
                DiagnosticKind::WholeTrajectory,
                Some(statement),
                None,
                format!(
                    "stepwise: {} derives a head without an event argument from an \
                     event-dependent body, which projects across events and cannot be \
                     checkpointed; carry the state through a library fluent (`initiates`), \
                     count (`counted`), or sequence (`seq_cond`) instead",
                    describe(statement),
                ),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // A small hand-built world: record predicates, which are uncertain, and
    // which have an event first.
    fn record() -> BTreeSet<Pred> {
        [
            ("invoke", 3),
            ("tool_within", 2),
            ("arg", 3),
            ("tag", 2),
            ("context_entry", 2),
            ("approval", 4),
            ("approval_expired", 2),
            ("review_clear", 3),
            ("link", 4),
            ("link_certain", 3),
            ("link_candidate", 4),
            ("link_missing", 3),
            ("link_missing_certain", 2),
            ("event", 5),
            ("seed", 2),
        ]
        .into_iter()
        .map(|(n, a)| Pred::new(n, a))
        .collect()
    }

    fn uncertain() -> BTreeSet<Pred> {
        [("tag", 2), ("seed", 2), ("link_candidate", 4)]
            .into_iter()
            .map(|(n, a)| Pred::new(n, a))
            .collect()
    }

    fn event_positions_map() -> BTreeMap<Pred, BTreeSet<usize>> {
        [
            (("invoke", 3), &[0][..]),
            (("tool_within", 2), &[0][..]),
            (("arg", 3), &[0][..]),
            (("tag", 2), &[0][..]),
            (("context_entry", 2), &[0][..]),
            (("approval", 4), &[0][..]),
            (("approval_expired", 2), &[0, 1][..]),
            (("review_clear", 3), &[0, 1][..]),
            (("link", 4), &[0, 2][..]),
            (("link_certain", 3), &[0, 2][..]),
            (("link_candidate", 4), &[0, 2][..]),
            (("link_missing", 3), &[0][..]),
            (("link_missing_certain", 2), &[0][..]),
            (("event", 5), &[0][..]),
        ]
        .into_iter()
        .map(|((n, a), idxs)| (Pred::new(n, a), idxs.iter().copied().collect()))
        .collect()
    }

    struct World {
        record: BTreeSet<Pred>,
        uncertain: BTreeSet<Pred>,
        event_positions: BTreeMap<Pred, BTreeSet<usize>>,
        library: LibraryInterface,
        parameters: BTreeSet<Pred>,
    }

    impl World {
        fn new() -> Self {
            Self {
                record: record(),
                uncertain: uncertain(),
                event_positions: event_positions_map(),
                library: LibraryInterface::default(),
                parameters: [Pred::new("pack_allow", 2)].into(),
            }
        }

        fn context(&self) -> CheckContext<'_> {
            CheckContext {
                record: &self.record,
                uncertain: &self.uncertain,
                event_positions: &self.event_positions,
                library: &self.library,
                parameters: &self.parameters,
            }
        }
    }

    fn module(rules: &[&str]) -> PolicyModule {
        PolicyModule {
            id: "m".into(),
            rules: rules.iter().map(|r| (*r).to_owned()).collect(),
            uses: vec![],
            rationale: String::new(),
            positive_oracle: String::new(),
            negative_oracle: String::new(),
            source: String::new(),
        }
    }

    /// Splits `text` on top-level commas outside parentheses.
    fn split_top_commas(text: &str) -> Vec<&str> {
        let mut parts = Vec::new();
        let mut depth = 0i32;
        let mut start = 0;
        for (i, c) in text.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    parts.push(text[start..i].trim());
                    start = i + 1;
                }
                _ => {}
            }
        }
        parts.push(text[start..].trim());
        parts
    }

    /// Parses an argument: `"s"` is a string, an integer is a number, `_` is
    /// anonymous, an uppercase start is a variable, `f(...)` is compound,
    /// anything else is a constant.
    fn term(text: &str) -> Argument {
        if let Some(s) = text.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
            Argument::String(s.to_owned())
        } else if let Ok(i) = text.parse::<i32>() {
            Argument::Number(i)
        } else if text == "_" {
            Argument::Anonymous
        } else if text.starts_with(|c: char| c.is_ascii_uppercase() || c == '_') {
            Argument::Variable(text.to_owned())
        } else if let Some((functor, rest)) = text.split_once('(')
            && let Some(inner) = rest.strip_suffix(')')
        {
            let mut variables = BTreeSet::new();
            for sub in split_top_commas(inner) {
                match term(sub) {
                    Argument::Variable(v) => {
                        variables.insert(v);
                    }
                    Argument::Compound {
                        variables: sub_v, ..
                    } => {
                        variables.extend(sub_v);
                    }
                    _ => {}
                }
            }
            Argument::Compound {
                functor: (!functor.is_empty()).then(|| functor.to_owned()),
                variables,
            }
        } else {
            Argument::Constant(text.to_owned())
        }
    }

    /// `name(a, b)` with arguments; `-name(...)` is strong negation.
    fn atom(text: &str) -> AtomOccurrence {
        let (negated, text) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        let (name, arguments) = match text.split_once('(') {
            Some((name, rest)) => (
                name,
                split_top_commas(rest.strip_suffix(')').unwrap_or(rest))
                    .into_iter()
                    .map(term)
                    .collect::<Vec<_>>(),
            ),
            None => (text, Vec::new()),
        };
        AtomOccurrence {
            predicate: Signature {
                name: name.to_owned(),
                arity: u32::try_from(arguments.len()).expect("small"),
                negated,
            },
            arguments,
            strings: BTreeSet::new(),
            location: None,
        }
    }

    /// A body literal: `not not p(..)`, `not p(..)`, `#agg p(..)` or `p(..)`.
    fn literal(text: &str) -> BodyLiteral {
        let (sign, rest) = if let Some(r) = text.strip_prefix("not not ") {
            (LiteralSign::Negated, r)
        } else if let Some(r) = text.strip_prefix("not ") {
            (LiteralSign::Negated, r)
        } else if let Some(r) = text.strip_prefix("#agg ") {
            (LiteralSign::Aggregate { negated: false }, r)
        } else {
            (LiteralSign::Positive, text)
        };
        BodyLiteral {
            atom: atom(rest),
            sign,
        }
    }

    fn edge_kind(sign: LiteralSign) -> EdgeKind {
        match sign {
            LiteralSign::Positive => EdgeKind::Positive,
            LiteralSign::Negated => EdgeKind::Negative,
            LiteralSign::Aggregate { .. } => EdgeKind::Aggregate,
        }
    }

    /// Builds a well-formed analysis from statements written as
    /// `(origin, heads, body)`; edges follow from the statements.
    fn input(statements: &[(Origin, &[&str], &[&str])]) -> CheckInput {
        let statements: Vec<Statement> = statements
            .iter()
            .enumerate()
            .map(|(index, (origin, heads, body))| Statement {
                index,
                origin: origin.clone(),
                heads: heads.iter().map(|h| atom(h)).collect(),
                body: body.iter().map(|b| literal(b)).collect(),
                location: Some(SourceLocation {
                    line: u32::try_from(index + 1).expect("small"),
                    column: 1,
                }),
            })
            .collect();
        let edges = statements
            .iter()
            .flat_map(|s| {
                s.heads.iter().flat_map(move |h| {
                    s.body.iter().map(move |l| Edge {
                        from: h.predicate.clone(),
                        kind: edge_kind(l.sign),
                        to: l.atom.predicate.clone(),
                    })
                })
            })
            .collect();
        CheckInput {
            exact: true,
            safe: true,
            finite: true,
            unsafe_statements: vec![],
            stratified: true,
            uses_choice: false,
            uses_disjunction: false,
            constructs: vec![],
            statements,
            edges,
            declared: vec![],
            refusal: None,
        }
    }

    use Origin::Module as M;

    fn lib(name: &str) -> Origin {
        Origin::Dependency(name.to_owned())
    }

    /// The fluent library's dependency shape, enough for stratification
    /// and polarity: `holds` negatively depends on `terminates`.
    fn fluents() -> Vec<(Origin, &'static [&'static str], &'static [&'static str])> {
        vec![
            (
                lib("lib/fluents"),
                &["holds(E, F)"],
                &[
                    "initiates(E0, F)",
                    "event(E, T, P, A, B)",
                    "not lib_clipped(E0, E, F)",
                ],
            ),
            (
                lib("lib/fluents"),
                &["lib_clipped(E0, E, F)"],
                &["terminates(E1, F)", "event(E1, T, P, A, B)"],
            ),
        ]
    }

    fn with_fluents<'a>(statements: &[(Origin, &'a [&'a str], &'a [&'a str])]) -> CheckInput {
        let mut all: Vec<(Origin, &'a [&'a str], &'a [&'a str])> = fluents();
        all.extend(statements.iter().cloned());
        input(&all)
    }

    fn kinds(diagnostics: &[CheckDiagnostic]) -> Vec<DiagnosticKind> {
        diagnostics.iter().map(|d| d.kind).collect()
    }

    fn run(module: &PolicyModule, kind: ModuleKind, input: &CheckInput) -> CheckReport {
        let world = World::new();
        check(module, kind, input, &world.context())
    }

    #[test]
    fn accepts_the_trifecta_module_as_monotone_and_stepwise() {
        let input = with_fluents(&[
            (M, &["initiates(E, untrusted)"], &["context_entry(E, web)"]),
            (
                M,
                &["initiates(E, has_secret)"],
                &["tag(E, info_credentials)"],
            ),
            (
                M,
                &["deny(E, \"trifecta\", exfiltration)"],
                &[
                    "tag(E, egress)",
                    "holds(E, untrusted)",
                    "holds(E, has_secret)",
                ],
            ),
        ]);
        let report = run(&module(&["trifecta"]), ModuleKind::Policy, &input);
        assert!(report.accepted(), "{:?}", report.diagnostics);
        assert_eq!(
            report.class,
            ModuleClass {
                monotone: true,
                stepwise: true,
                loosening_syntactic: false,
                name_keyed: false,
            }
        );
    }

    #[test]
    fn refund_example_is_name_keyed_and_loosening() {
        let input = input(&[
            (
                lib("lib/counts"),
                &["count(E, K, N)"],
                &["#agg counted(E, K)"],
            ),
            (
                lib("lib/grants"),
                &["granted(E, U)"],
                &["approval(E, D, G, U)"],
            ),
            (
                M,
                &["counted(E, big_refund)"],
                &["invoke(E, _, \"refund\")", "arg(E, \"amount\", A)"],
            ),
            (
                M,
                &["defer(E, \"refund-limit\", N)"],
                &["counted(E, big_refund)", "count(E, big_refund, N)"],
            ),
            (
                M,
                &["lift(E, \"refund-limit\", payment)"],
                &["granted(E, payment)"],
            ),
        ]);
        let report = run(&module(&["refund-limit"]), ModuleKind::Policy, &input);
        assert!(report.accepted(), "{:?}", report.diagnostics);
        assert!(report.class.loosening_syntactic);
        assert!(report.class.name_keyed);
        assert!(report.class.stepwise);
    }

    #[test]
    fn analysis_that_is_only_a_projection_is_refused() {
        let mut input = input(&[(M, &["deny(E, \"r\", x)"], &["invoke(E, _, _)"])]);
        input.exact = false;
        let report = run(&module(&["r"]), ModuleKind::Policy, &input);
        assert_eq!(
            kinds(&report.diagnostics),
            [DiagnosticKind::AnalysisNotExact]
        );
    }

    #[test]
    fn every_construct_outside_the_profile_is_refused() {
        let all = [
            Construct::Choice,
            Construct::Disjunction,
            Construct::Constraint,
            Construct::Optimization,
            Construct::Include,
            Construct::External,
            Construct::Program,
            Construct::Script,
            Construct::ExternalFunction,
            Construct::TheoryAtom,
        ];
        let mut input = input(&[(M, &["deny(E, \"r\", x)"], &["invoke(E, _, _)"])]);
        input.constructs = all
            .iter()
            .map(|&construct| ConstructUse {
                construct,
                statement: Some(0),
                origin: Origin::Module,
                location: None,
            })
            .collect();
        input.uses_choice = true;
        input.uses_disjunction = true;
        let found = kinds(&check_profile(&input));
        let expected: Vec<DiagnosticKind> =
            all.iter().map(|&c| DiagnosticKind::Profile(c)).collect();
        assert_eq!(
            found, expected,
            "flags already covered by a construct add nothing"
        );
        assert!(check_profile(&input).iter().all(|d| d.location.is_some()));
    }

    #[test]
    fn choice_and_disjunction_flags_alone_are_refused() {
        let mut input = input(&[]);
        input.uses_choice = true;
        input.uses_disjunction = true;
        assert_eq!(
            kinds(&check_profile(&input)),
            [
                DiagnosticKind::Profile(Construct::Choice),
                DiagnosticKind::Profile(Construct::Disjunction)
            ]
        );
    }

    #[test]
    fn strong_negation_is_refused_in_heads_and_bodies() {
        let input = input(&[
            (M, &["-m_ok(E)"], &["invoke(E, _, _)"]),
            (
                M,
                &["deny(E, \"r\", x)"],
                &["-tag(E, safe)", "invoke(E, _, _)"],
            ),
        ]);
        let report = run(&module(&["r"]), ModuleKind::Policy, &input);
        assert_eq!(
            kinds(&report.diagnostics),
            [
                DiagnosticKind::StrongNegation,
                DiagnosticKind::StrongNegation
            ]
        );
    }

    #[test]
    fn each_unsafe_statement_is_one_diagnostic() {
        let mut input = input(&[
            (M, &["deny(E, \"r\", x)"], &[]),
            (M, &["defer(E, \"r\", y)"], &[]),
        ]);
        input.safe = false;
        input.unsafe_statements = (0..2)
            .map(|i| UnsafeStatement {
                statement: Some(i),
                location: None,
                detail: "variable `E` is unbound".into(),
            })
            .collect();
        let found = check_safety(&input);
        assert_eq!(
            kinds(&found),
            [DiagnosticKind::Unsafe, DiagnosticKind::Unsafe]
        );
        assert_eq!(found[1].statement, Some(1));
        assert_eq!(found[1].location.map(|l| l.line), Some(2));
        assert_eq!(found[1].rule.as_deref(), Some("r"));
    }

    #[test]
    fn unsafe_flag_without_statements_is_still_refused() {
        let mut input = input(&[]);
        input.safe = false;
        assert_eq!(kinds(&check_safety(&input)), [DiagnosticKind::Unsafe]);
    }

    #[test]
    fn recursion_through_negation_is_refused() {
        let input = input(&[
            (M, &["m_a(E)"], &["invoke(E, _, _)", "not m_b(E)"]),
            (M, &["m_b(E)"], &["invoke(E, _, _)", "not m_a(E)"]),
            (M, &["deny(E, \"r\", x)"], &["m_a(E)"]),
        ]);
        let found = check_stratification(&input);
        assert_eq!(
            kinds(&found),
            [DiagnosticKind::NotStratified],
            "one cycle, one diagnostic"
        );
    }

    #[test]
    fn recursion_through_an_aggregate_is_refused_even_if_stratifiable() {
        let input = input(&[(M, &["m_n(E, N)"], &["invoke(E, _, _)", "#agg m_n(E2, N2)"])]);
        assert_eq!(
            kinds(&check_stratification(&input)),
            [DiagnosticKind::NotStratified]
        );
    }

    #[test]
    fn positive_recursion_is_stratified() {
        let input = input(&[
            (M, &["m_reach(E, F)"], &["m_reach(E, G)", "m_step(G, F)"]),
            (M, &["m_step(E, F)"], &["invoke(E, F, _)"]),
        ]);
        assert!(check_stratification(&input).is_empty());
    }

    #[test]
    fn solver_reported_failure_without_visible_cycle_is_refused() {
        let mut input = input(&[]);
        input.stratified = false;
        assert_eq!(
            kinds(&check_stratification(&input)),
            [DiagnosticKind::NotStratified]
        );
    }

    #[test]
    fn reading_holds_inside_terminates_is_refused() {
        let input = with_fluents(&[(
            M,
            &["terminates(E, untrusted)"],
            &["invoke(E, _, _)", "holds(E, reviewed)"],
        )]);
        let report = run(&module(&[]), ModuleKind::Policy, &input);
        let found = kinds(&report.diagnostics);
        assert!(
            found.contains(&DiagnosticKind::HookReadsDerived),
            "{found:?}"
        );
        assert!(found.contains(&DiagnosticKind::NotStratified), "{found:?}");
    }

    #[test]
    fn counted_may_not_read_count() {
        let input = input(&[(
            M,
            &["counted(E, k)"],
            &["invoke(E, _, _)", "count(E, k, N)"],
        )]);
        let world = World::new();
        let found = check_record_only_hooks(&module(&[]), &input, &world.context());
        assert_eq!(kinds(&found), [DiagnosticKind::HookReadsDerived]);
        assert_eq!(found[0].predicate, Some(Signature::new("count", 3)));
    }

    #[test]
    fn terminates_may_read_a_private_predicate_over_the_record_only() {
        let world = World::new();
        let ok = input(&[
            (M, &["m_reviewed(E)"], &["invoke(E, _, \"review\")"]),
            (M, &["terminates(E, untrusted)"], &["m_reviewed(E)"]),
        ]);
        assert!(check_record_only_hooks(&module(&[]), &ok, &world.context()).is_empty());

        // A private chain that reaches `holds` two steps down is refused.
        let bad = with_fluents(&[
            (M, &["m_inner(E)"], &["holds(E, reviewed)"]),
            (M, &["m_outer(E)"], &["m_inner(E)", "invoke(E, _, _)"]),
            (M, &["terminates(E, untrusted)"], &["m_outer(E)"]),
        ]);
        let found = check_record_only_hooks(&module(&[]), &bad, &world.context());
        assert_eq!(kinds(&found), [DiagnosticKind::HookReadsDerived]);
        assert_eq!(found[0].predicate, Some(Signature::new("m_outer", 1)));
    }

    #[test]
    fn initiates_may_read_holds() {
        let input = with_fluents(&[
            (
                M,
                &["initiates(E, armed)"],
                &["invoke(E, _, _)", "holds(E, untrusted)"],
            ),
            (
                M,
                &["deny(E, \"r\", x)"],
                &["holds(E, armed)", "invoke(E, _, _)"],
            ),
        ]);
        let report = run(&module(&["r"]), ModuleKind::Policy, &input);
        assert!(report.accepted(), "{:?}", report.diagnostics);
    }

    #[test]
    fn reading_a_verdict_head_is_refused() {
        let input = input(&[
            (M, &["deny(E, \"a\", x)"], &["invoke(E, _, _)"]),
            (
                M,
                &["defer(E, \"b\", y)"],
                &["invoke(E, _, _)", "not deny(E, \"a\", x)"],
            ),
        ]);
        let world = World::new();
        let found = check_reads(&module(&["a", "b"]), &input, &world.context());
        assert_eq!(kinds(&found), [DiagnosticKind::ReadsVerdict]);
        assert_eq!(found[0].rule.as_deref(), Some("b"));
    }

    #[test]
    fn reading_another_modules_private_predicate_is_refused() {
        let input = input(&[(M, &["deny(E, \"r\", x)"], &["other_big(E)"])]);
        let world = World::new();
        let found = check_reads(&module(&["r"]), &input, &world.context());
        assert_eq!(kinds(&found), [DiagnosticKind::ReadsUnknown]);
        assert_eq!(found[0].predicate, Some(Signature::new("other_big", 1)));
    }

    #[test]
    fn reading_a_record_predicate_with_the_wrong_arity_is_refused() {
        let input = input(&[(M, &["deny(E, \"r\", x)"], &["invoke(E, _)"])]);
        let world = World::new();
        let found = check_reads(&module(&["r"]), &input, &world.context());
        assert_eq!(kinds(&found), [DiagnosticKind::ReadsUnknown]);
    }

    #[test]
    fn reading_an_undefined_private_predicate_is_refused() {
        let input = input(&[(M, &["deny(E, \"r\", x)"], &["invoke(E, _, _)", "m_big(E)"])]);
        let world = World::new();
        let found = check_reads(&module(&["r"]), &input, &world.context());
        assert_eq!(kinds(&found), [DiagnosticKind::UndefinedPrivate]);
    }

    #[test]
    fn heads_outside_the_contract_are_refused() {
        let input = input(&[
            (M, &["invoke(E, \"x\", \"y\")"], &["event(E, T, P, A, B)"]),
            (M, &["holds(E, f)"], &["invoke(E, _, _)"]),
            (M, &["big(E)"], &["invoke(E, _, _)"]),
            (M, &["deny(E, \"r\")"], &["invoke(E, _, _)"]),
            (M, &["m_big(E)", "initiates(E, f)"], &["invoke(E, _, _)"]),
        ]);
        let world = World::new();
        let found = check_heads(
            &module(&["r"]),
            ModuleKind::Policy,
            &input,
            &world.context(),
        );
        assert_eq!(kinds(&found), [DiagnosticKind::HeadNotAllowed; 4]);
        let names: Vec<String> = found
            .iter()
            .filter_map(|d| d.predicate.as_ref().map(ToString::to_string))
            .collect();
        assert_eq!(names, ["invoke/3", "holds/2", "big/1", "deny/2"]);
    }

    #[test]
    fn only_packs_define_tags() {
        let input = input(&[(
            M,
            &["tag(E, operation_payment)"],
            &["invoke(E, _, \"send_money\")"],
        )]);
        let world = World::new();
        let context = world.context();
        assert_eq!(
            kinds(&check_heads(
                &module(&[]),
                ModuleKind::Policy,
                &input,
                &context
            )),
            [DiagnosticKind::TagOutsidePack]
        );
        assert!(check_heads(&module(&[]), ModuleKind::Pack, &input, &context).is_empty());
    }

    #[test]
    fn rule_ids_must_be_declared_string_constants() {
        let input = input(&[
            (M, &["deny(E, R, x)"], &["invoke(E, R, _)"]),
            (M, &["deny(E, \"other\", x)"], &["invoke(E, _, _)"]),
            (M, &["defer(E, rule, x)"], &["invoke(E, _, _)"]),
            (M, &["defer(E, 7, x)"], &["invoke(E, _, _)"]),
            (M, &["deny(E, \"r\", x)"], &["invoke(E, _, _)"]),
        ]);
        assert_eq!(
            kinds(&check_rule_ids(&module(&["r"]), &input)),
            [
                DiagnosticKind::RuleIdVariable,
                DiagnosticKind::RuleIdUndeclared,
                DiagnosticKind::RuleIdNotString,
                DiagnosticKind::RuleIdNotString,
            ]
        );
    }

    #[test]
    fn a_declared_rule_with_only_a_lift_is_unused() {
        let input = input(&[(M, &["lift(E, \"r\", g)"], &["granted(E, g)"])]);
        let found = check_rule_ids(&module(&["r"]), &input);
        assert_eq!(kinds(&found), [DiagnosticKind::RuleUnused]);
        assert_eq!(found[0].rule.as_deref(), Some("r"));
        assert_eq!(found[0].severity, Severity::Warning);
        let report = CheckReport {
            diagnostics: found,
            class: classify(&input, &World::new().context()),
        };
        assert!(report.accepted(), "a warning does not refuse");
    }

    #[test]
    fn the_interface_follows_the_vocabulary_tables() {
        let library = LibraryInterface::default();
        for hook in [
            ("seq_cond", 3),
            ("seq_reset", 2),
            ("exception_ends", 1),
            ("grant_use", 1),
            ("min_grade", 1),
        ] {
            assert!(
                library.hooks.contains(&Pred::new(hook.0, hook.1)),
                "{hook:?}"
            );
        }
        assert_eq!(
            library
                .library_of
                .get(&Pred::new("holds", 2))
                .map(String::as_str),
            Some("lib/fluents")
        );
        assert_eq!(
            library
                .library_of
                .get(&Pred::new("seq_reset", 2))
                .map(String::as_str),
            Some("lib/sequences")
        );
        assert_eq!(
            library.event_positions.get(&Pred::new("seq_reset", 2)),
            Some(&0)
        );
        // Every hook a library file declares is in the table, and nothing
        // else is.
        let mut declared = BTreeSet::new();
        for (name, text) in crate::programs::library::ALL {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("#defined ") {
                    let (pred, arity) = rest.trim_end_matches('.').split_once('/').unwrap();
                    let predicate = Pred::new(pred, arity.parse().unwrap());
                    assert_eq!(
                        library.library_of.get(&predicate).map(String::as_str),
                        Some(name),
                        "{predicate:?}"
                    );
                    declared.insert(predicate);
                }
            }
        }
        assert_eq!(declared, library.hooks);
    }

    #[test]
    fn reading_a_library_output_needs_its_library() {
        let input = input(&[(M, &["deny(E, \"r\", x)"], &["holds(E, f)"])]);
        let world = World::new();
        let found = check_uses(&input, &world.context());
        assert_eq!(kinds(&found), [DiagnosticKind::MissingUse]);
        assert_eq!(found[0].library.as_deref(), Some("lib/fluents"));
        let with = with_fluents(&[(M, &["deny(E, \"r\", x)"], &["holds(E, f)"])]);
        assert!(check_uses(&with, &world.context()).is_empty());
    }

    #[test]
    fn parameters_are_read_but_never_defined_by_others() {
        let world = World::new();
        // Another pack's parameter: readable, not definable.
        let reads = input(&[(
            M,
            &["deny(E, \"r\", x)"],
            &["invoke(E, _, N)", "pack_allow(N, x)"],
        )]);
        assert!(check_reads(&module(&["r"]), &reads, &world.context()).is_empty());
        let defines = input(&[(M, &["pack_allow(a, b)"], &[])]);
        assert_eq!(
            kinds(&check_heads(
                &module(&[]),
                ModuleKind::Policy,
                &defines,
                &world.context()
            )),
            [DiagnosticKind::HeadNotAllowed]
        );
        // The module's own declared parameter counts as defined, and a
        // `terminates` body may read it.
        let mut own = input(&[(M, &["terminates(E, f)"], &["invoke(E, _, N)", "m_tool(N)"])]);
        own.declared.push(Declared {
            predicate: Pred::new("m_tool", 1),
            origin: Origin::Module,
            location: None,
        });
        assert_eq!(
            own_parameters(&module(&[]), &own),
            BTreeSet::from([Pred::new("m_tool", 1)])
        );
        assert!(check_reads(&module(&[]), &own, &world.context()).is_empty());
        assert!(check_record_only_hooks(&module(&[]), &own, &world.context()).is_empty());
    }

    #[test]
    fn an_owned_name_cannot_forge_the_record_or_the_checkpoint() {
        let mut link = module(&[]);
        link.id = "context".into();
        let input = input(&[
            (M, &["context_entry(E, web)"], &["invoke(E, _, _)"]),
            (M, &["holds_after(E, f)"], &["invoke(E, _, _)"]),
        ]);
        let world = World::new();
        assert_eq!(
            kinds(&check_heads(
                &link,
                ModuleKind::Policy,
                &input,
                &world.context()
            )),
            [DiagnosticKind::HeadNotAllowed; 2]
        );
    }

    #[test]
    fn a_refusal_no_other_rule_names_is_reported() {
        let mut input = input(&[]);
        input.refusal = Some(Refusal {
            message: "theory atoms are not supported".into(),
            origin: Origin::Module,
            location: Some(SourceLocation { line: 3, column: 1 }),
        });
        let found = check_refusal(&input);
        assert_eq!(kinds(&found), [DiagnosticKind::Refused]);
        assert_eq!(found[0].location.map(|l| l.line), Some(3));
        input.constructs.push(ConstructUse {
            construct: Construct::TheoryAtom,
            statement: None,
            origin: Origin::Module,
            location: Some(SourceLocation { line: 3, column: 1 }),
        });
        assert!(check_refusal(&input).is_empty(), "the construct names it");
    }

    #[test]
    fn audited_library_edges_are_not_followed() {
        // The grants library's seed clipping: granted -> grants_live -neg->
        // grants_seed_clipped -> seed. Without the audit an uncertain seed
        // would make every grant reader non-monotone.
        let input = input(&[
            (
                lib("lib/grants"),
                &["granted(E, U)"],
                &["grants_live(E, U)"],
            ),
            (
                lib("lib/grants"),
                &["grants_live(E, G)"],
                &["seed(T, G)", "not grants_seed_clipped(T, E, G)"],
            ),
            (
                lib("lib/grants"),
                &["grants_seed_clipped(T, E, G)"],
                &["seed(T, G)"],
            ),
            (M, &["lift(E, \"r\", g)"], &["granted(E, g)"]),
        ]);
        assert!(monotone(&input));
        let world = World {
            library: LibraryInterface {
                audited_edges: BTreeSet::new(),
                ..LibraryInterface::default()
            },
            ..World::new()
        };
        assert!(!is_monotone(&input, &world.context()));
    }

    fn monotone(input: &CheckInput) -> bool {
        let world = World::new();
        is_monotone(input, &world.context())
    }

    #[test]
    fn negating_an_uncertain_predicate_is_not_monotone() {
        assert!(!monotone(&input(&[(
            M,
            &["deny(E, \"r\", x)"],
            &["invoke(E, _, _)", "not tag(E, reviewed)"],
        )])));
    }

    #[test]
    fn negating_a_certain_predicate_is_monotone() {
        assert!(monotone(&input(&[(
            M,
            &["deny(E, \"r\", x)"],
            &["tag(E, egress)", "not approval(E, A, B, C)"],
        )])));
    }

    #[test]
    fn double_negation_is_classified_conservatively() {
        assert!(!monotone(&input(&[(
            M,
            &["deny(E, \"r\", x)"],
            &["invoke(E, _, _)", "not not tag(E, egress)"],
        )])));
    }

    #[test]
    fn negation_inside_an_aggregate_is_not_monotone() {
        assert!(!monotone(&input(&[
            (
                M,
                &["m_n(E, N)"],
                &["invoke(E, _, _)", "#agg tag(E2, egress)"]
            ),
            (M, &["deny(E, \"r\", N)"], &["m_n(E, N)"]),
        ])));
    }

    #[test]
    fn a_private_chain_reaching_an_uncertain_predicate_is_not_monotone() {
        assert!(!monotone(&input(&[
            (M, &["m_c(E)"], &["tag(E, egress)"]),
            (M, &["m_b(E)"], &["m_c(E)"]),
            (M, &["m_a(E)"], &["invoke(E, _, _)", "not m_b(E)"]),
            (M, &["deny(E, \"r\", x)"], &["m_a(E)"]),
        ])));
    }

    #[test]
    fn an_uncertain_seed_behind_the_fluent_library_is_judged_through_it() {
        // `holds` reads `terminates` under `not`; an uncertain tag that
        // ends a fluent can therefore lift a deny.
        let terminating = with_fluents(&[
            (M, &["initiates(E, armed)"], &["invoke(E, _, _)"]),
            (M, &["terminates(E, armed)"], &["tag(E, reviewed)"]),
            (M, &["deny(E, \"r\", x)"], &["holds(E, armed)"]),
        ]);
        assert!(!monotone(&terminating));
        let initiating = with_fluents(&[
            (M, &["initiates(E, armed)"], &["tag(E, untrusted)"]),
            (M, &["terminates(E, armed)"], &["invoke(E, _, \"review\")"]),
            (M, &["deny(E, \"r\", x)"], &["holds(E, armed)"]),
        ]);
        assert!(monotone(&initiating));
    }

    fn whole(input: &CheckInput) -> Vec<DiagnosticKind> {
        let world = World::new();
        kinds(&whole_trajectory_statements(input, &world.context()))
    }

    #[test]
    fn joining_two_events_is_whole_trajectory() {
        let input = input(&[(
            M,
            &["deny(E2, \"r\", x)"],
            &["invoke(E1, _, \"read\")", "invoke(E2, _, \"send\")"],
        )]);
        assert_eq!(whole(&input), [DiagnosticKind::WholeTrajectory]);
        let world = World::new();
        assert!(!classify(&input, &world.context()).stepwise);
    }

    #[test]
    fn a_join_hidden_in_a_private_predicate_is_whole_trajectory() {
        let input = input(&[
            (M, &["m_read(E)"], &["invoke(E, _, \"read\")"]),
            (
                M,
                &["deny(E2, \"r\", x)"],
                &["m_read(E1)", "invoke(E2, _, \"send\")"],
            ),
        ]);
        assert_eq!(whole(&input), [DiagnosticKind::WholeTrajectory]);
    }

    #[test]
    fn an_anonymous_event_is_another_event() {
        let input = input(&[(
            M,
            &["deny(E, \"r\", x)"],
            &["invoke(E, _, \"send\")", "invoke(_, _, \"read\")"],
        )]);
        assert_eq!(whole(&input), [DiagnosticKind::WholeTrajectory]);
    }

    #[test]
    fn holds_at_another_event_is_a_join() {
        let input = with_fluents(&[(
            M,
            &["deny(E, \"r\", x)"],
            &["invoke(E, _, _)", "holds(E2, armed)", "invoke(E2, _, _)"],
        )]);
        assert_eq!(whole(&input), [DiagnosticKind::WholeTrajectory]);
    }

    #[test]
    fn dependency_statements_do_not_decide_stepwise() {
        // The fluent library itself relates two events; only the module's
        // own statements are judged.
        let input = with_fluents(&[(M, &["deny(E, \"r\", x)"], &["holds(E, armed)"])]);
        assert!(whole(&input).is_empty());
    }

    #[test]
    fn one_hop_link_target_invoke_lookup_is_stepwise() {
        let ok = input(&[
            (
                M,
                &["m_lowers(E)"],
                &[
                    "link_certain(E, result_of, Call)",
                    "invoke(Call, _, \"web\")",
                ],
            ),
            (
                M,
                &["m_weak(E)"],
                &["link(E, result_of, Call, _)", "invoke(Call, _, \"web\")"],
            ),
            (M, &["m_doubts(E)"], &["link_candidate(E, result_of, _, _)"]),
            (
                M,
                &["terminates(E, low_integrity(Src))"],
                &["review_clear(E, Src, low_integrity)"],
            ),
        ]);
        assert!(whole(&ok).is_empty());

        // Dereferencing a linked target's `arg/3` is NOT materialized by the
        // stepper and must remain whole-trajectory.
        let bad = input(&[(
            M,
            &["deny(E, \"r\", x)"],
            &["link_certain(E, result_of, Call)", "arg(Call, \"k\", V)"],
        )]);
        assert_eq!(whole(&bad), [DiagnosticKind::WholeTrajectory]);
    }

    #[test]
    fn weak_links_cannot_reach_allow_deny_or_lift() {
        for (pred_atom, expected_sig) in [
            ("link(E, result_of, C, _)", Signature::new("link", 4)),
            (
                "link_candidate(E, result_of, C, _)",
                Signature::new("link_candidate", 4),
            ),
            (
                "link_missing(E, result_of, _)",
                Signature::new("link_missing", 3),
            ),
        ] {
            for head in [
                "allow(E, \"r\", x)",
                "deny(E, \"r\", x)",
                "lift(E, \"r\", g)",
            ] {
                let direct = input(&[(M, &[head], &[pred_atom])]);
                let found = check_weak_links(&direct);
                assert_eq!(
                    kinds(&found),
                    [DiagnosticKind::WeakLink],
                    "{head} <- {pred_atom}"
                );
                assert_eq!(found[0].rule.as_deref(), Some("r"));
                assert_eq!(found[0].predicate.as_ref(), Some(&expected_sig));

                // Transitive reach through a fluent initiated from a weak link.
                let transitive = with_fluents(&[
                    (M, &["initiates(E, bad)"], &[pred_atom]),
                    (M, &[head], &["holds(E, bad)"]),
                ]);
                let found = check_weak_links(&transitive);
                assert_eq!(
                    kinds(&found),
                    [DiagnosticKind::WeakLink],
                    "transitive {head} <- {pred_atom}"
                );
                assert_eq!(found[0].rule.as_deref(), Some("r"));
                assert_eq!(found[0].predicate.as_ref(), Some(&expected_sig));
            }
        }
    }

    #[test]
    fn weak_links_cannot_reach_any_verdict_through_negation_or_aggregate() {
        for (pred_atom, expected_sig) in [
            ("link(E, result_of, C, _)", Signature::new("link", 4)),
            (
                "link_candidate(E, result_of, C, _)",
                Signature::new("link_candidate", 4),
            ),
            (
                "link_missing(E, result_of, _)",
                Signature::new("link_missing", 3),
            ),
        ] {
            let neg_atom = format!("not {pred_atom}");
            let agg_atom = format!("#agg {pred_atom}");

            // Direct negation under defer.
            let neg_direct = input(&[(
                M,
                &["defer(E, \"r\", x)"],
                &["invoke(E, _, _)", neg_atom.as_str()],
            )]);
            let found = check_weak_links(&neg_direct);
            assert_eq!(kinds(&found), [DiagnosticKind::WeakLink], "not {pred_atom}");
            assert_eq!(found[0].rule.as_deref(), Some("r"));
            assert_eq!(found[0].predicate.as_ref(), Some(&expected_sig));

            // Negation via private predicate.
            let neg_indirect = input(&[
                (M, &["m_linked(E)"], &[pred_atom]),
                (
                    M,
                    &["defer(E, \"r\", x)"],
                    &["invoke(E, _, _)", "not m_linked(E)"],
                ),
            ]);
            let found = check_weak_links(&neg_indirect);
            assert_eq!(
                kinds(&found),
                [DiagnosticKind::WeakLink],
                "indirect not {pred_atom}"
            );
            assert_eq!(found[0].predicate.as_ref(), Some(&expected_sig));

            // Negation via fluent termination (`holds` negates `terminates`).
            let via_terminates = with_fluents(&[
                (M, &["initiates(E, bad)"], &["invoke(E, _, _)"]),
                (M, &["terminates(E, bad)"], &[pred_atom]),
                (M, &["defer(E, \"r\", x)"], &["holds(E, bad)"]),
            ]);
            let found = check_weak_links(&via_terminates);
            assert_eq!(
                kinds(&found),
                [DiagnosticKind::WeakLink],
                "terminates {pred_atom}"
            );
            assert_eq!(found[0].predicate.as_ref(), Some(&expected_sig));

            // Direct aggregate under defer.
            let agg_direct = input(&[(
                M,
                &["defer(E, \"r\", x)"],
                &["invoke(E, _, _)", agg_atom.as_str()],
            )]);
            let found = check_weak_links(&agg_direct);
            assert_eq!(kinds(&found), [DiagnosticKind::WeakLink], "agg {pred_atom}");
            assert_eq!(found[0].predicate.as_ref(), Some(&expected_sig));

            // Aggregate via private predicate / lib/counts shape.
            let agg_indirect = input(&[
                (
                    lib("lib/counts"),
                    &["count(E, K, N)"],
                    &["#agg counted(E, K)"],
                ),
                (M, &["counted(E, k)"], &[pred_atom]),
                (M, &["defer(E, \"r\", x)"], &["count(E, k, N)"]),
            ]);
            let found = check_weak_links(&agg_indirect);
            assert_eq!(
                kinds(&found),
                [DiagnosticKind::WeakLink],
                "counts {pred_atom}"
            );
            assert_eq!(found[0].predicate.as_ref(), Some(&expected_sig));
        }
    }

    #[test]
    fn weak_links_reaching_defer_positively_and_certain_links_anywhere_are_accepted() {
        // Positive weak links reaching defer/3 (directly and via initiates -> holds).
        let pos_defer = with_fluents(&[
            (M, &["initiates(E, w)"], &["link(E, result_of, C, _)"]),
            (M, &["defer(E, \"e1\", x)"], &["holds(E, w)"]),
            (
                M,
                &["defer(E, \"e2\", x)"],
                &["link_candidate(E, result_of, C, _)"],
            ),
            (
                M,
                &["defer(E, \"e3\", x)"],
                &["link_missing(E, result_of, _)"],
            ),
        ]);
        assert!(
            check_weak_links(&pos_defer).is_empty(),
            "{:?}",
            check_weak_links(&pos_defer)
        );
        let report = run(&module(&["e1", "e2", "e3"]), ModuleKind::Policy, &pos_defer);
        assert!(report.accepted(), "{:?}", report.diagnostics);

        // Certain links unrestricted: deny, lift, negate, aggregate.
        let certain = input(&[
            (
                M,
                &["deny(E, \"d1\", x)"],
                &[
                    "link_certain(E, result_of, C)",
                    "not link_missing_certain(E, produced_by)",
                ],
            ),
            (
                M,
                &["lift(E, \"d1\", g)"],
                &[
                    "link_certain(E, approves, C)",
                    "#agg link_missing_certain(E, result_of)",
                ],
            ),
            (M, &["defer(E, \"e1\", x)"], &["link(E, result_of, C, _)"]),
        ]);
        let report = run(&module(&["d1", "e1"]), ModuleKind::Policy, &certain);
        assert!(report.accepted(), "{:?}", report.diagnostics);
    }

    #[test]
    fn event_projection_and_compound_wrapped_events_are_whole_trajectory() {
        let projected = input(&[(
            M,
            &["m_saw_secret(Tr)"],
            &["event(E, Tr, _, _, _)", "tag(E, secret)"],
        )]);
        assert_eq!(whole(&projected), [DiagnosticKind::WholeTrajectory]);

        let wrapped = input(&[
            (M, &["m_wrap(ev(E))"], &["invoke(E, _, \"read\")"]),
            (
                M,
                &["deny(E2, \"r\", x)"],
                &["m_wrap(ev(E1))", "invoke(E2, _, \"send\")"],
            ),
        ]);
        assert_eq!(whole(&wrapped), [DiagnosticKind::WholeTrajectory]);
    }

    #[test]
    fn non_finite_warns_and_reserved_seed_functors_are_refused() {
        let mut non_finite = input(&[(M, &["deny(E, \"r\", x)"], &["invoke(E, _, _)"])]);
        non_finite.finite = false;
        let found = check_finiteness(&non_finite);
        assert_eq!(kinds(&found), [DiagnosticKind::NonFinite]);
        assert_eq!(found[0].severity, Severity::Warning);

        let forged_seed = with_fluents(&[(
            M,
            &["initiates(E, granted(incomplete(all)))"],
            &["event(E, _, _, _, _)"],
        )]);
        let world = World::new();
        assert_eq!(
            kinds(&check_heads(
                &module(&[]),
                ModuleKind::Policy,
                &forged_seed,
                &world.context()
            )),
            [DiagnosticKind::HeadNotAllowed]
        );
    }

    #[test]
    fn name_keyed_needs_a_string_in_invoke_or_arg() {
        let world = World::new();
        let keyed = |body: &'static [&'static str]| {
            classify(
                &input(&[(M, &["deny(E, \"r\", x)"], body)]),
                &world.context(),
            )
            .name_keyed
        };
        assert!(keyed(&["invoke(E, _, \"Bash\")"]));
        assert!(keyed(&["invoke(E, _, _)", "arg(E, \"cmd\", \"rm\")"]));
        assert!(
            !keyed(&["invoke(E, _, _)", "arg(E, \"cmd\", V)"]),
            "a path is not a name"
        );
        assert!(
            !keyed(&["invoke(E, \"mcp\", _)"]),
            "a namespace is not a name"
        );
        assert!(!keyed(&["invoke(E, _, _)", "tag(E, operation_shell)"]));
        assert!(!keyed(&["invoke(E, _, _)", "context_entry(E, \"web\")"]));
    }
}
