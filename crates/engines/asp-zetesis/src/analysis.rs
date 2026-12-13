//! [`LogicBackend::analyze`](sondera_policy_logic::LogicBackend::analyze)
//! for zetesis: the prepared formula's own analysis when zetesis admits the
//! program, themelios's analysis of the parsed program when it refuses, and
//! a description of every written statement either way.

use crate::{formula_refusal, source_location};
use sondera_policy_logic::analysis::{
    Argument, AtomOccurrence, BodyLiteral, Edge, EdgeKind, LiteralSign, ProgramAnalysis, Signature,
    StatementInfo, StatementKind, UnsafeStatement,
};
use sondera_policy_logic::{AdmissionDiagnostic, SourceLocation};
use std::collections::BTreeSet;
use zetesis_themelios::analysis::depend::DependencyKind;
use zetesis_themelios::analysis::{Analysis, Stratification, Verdict};
use zetesis_themelios::logical::program::{
    Aggregate, Atom, Body, BodyElement, Condition, ConditionalLiteral, DefaultNegation, Head,
    Literal, LiteralInner, Program, SetElement, Statement,
};
use zetesis_themelios::logical::provenance::{Origin, Provenance};
use zetesis_themelios::logical::symbol::{Sign, Symbol};
use zetesis_themelios::logical::term::{Term, Variable};
use zetesis_themelios::{AnalysisBasis, FormulaFailure, PreparedFormula};

/// The analysis of an admitted program.
pub(crate) fn admitted(
    prepared: &PreparedFormula,
    written: &Program,
    text: &str,
) -> ProgramAnalysis {
    let exact = prepared.analysis_basis() == AnalysisBasis::NormalizedProgram;
    assemble(prepared.source_analysis(), exact, None, written, text)
}

/// The analysis of a program zetesis refuses to prepare, read from the
/// parsed program; never exact.
pub(crate) fn refused(failure: &FormulaFailure, written: &Program, text: &str) -> ProgramAnalysis {
    let refusal = formula_refusal(failure, text);
    assemble(&Analysis::of(written), false, Some(refusal), written, text)
}

fn assemble(
    analysis: &Analysis,
    exact: bool,
    refusal: Option<AdmissionDiagnostic>,
    written: &Program,
    text: &str,
) -> ProgramAnalysis {
    let statements = describe(written, text);
    let graph = analysis.dependencies();
    let predicates: BTreeSet<Signature> = graph.predicates().map(signature).collect();
    let mut edges: Vec<Edge> = graph
        .predicates()
        .flat_map(|from| {
            graph.edges_from(from).map(move |(kind, to)| Edge {
                from: signature(from),
                kind: edge_kind(kind),
                to: signature(to),
            })
        })
        .collect();
    // Preserve non-positive body-literal signs (such as body conditional-literal
    // conditions, where `L : C` puts `C` in negative polarity) in the edge graph
    // so transitive checks (`check_weak_links`, `is_monotone`) see them too.
    for statement in &statements {
        for head in &statement.heads {
            if head.predicate.negated {
                continue;
            }
            for literal in &statement.body {
                match literal.sign {
                    LiteralSign::Positive => {}
                    LiteralSign::Negated => edges.push(Edge {
                        from: head.predicate.clone(),
                        kind: EdgeKind::Negative,
                        to: literal.atom.predicate.clone(),
                    }),
                    LiteralSign::Aggregate { negated } => {
                        edges.push(Edge {
                            from: head.predicate.clone(),
                            kind: EdgeKind::Aggregate,
                            to: literal.atom.predicate.clone(),
                        });
                        if negated {
                            edges.push(Edge {
                                from: head.predicate.clone(),
                                kind: EdgeKind::Negative,
                                to: literal.atom.predicate.clone(),
                            });
                        }
                    }
                }
            }
        }
    }
    edges.sort();
    edges.dedup();
    let safety = analysis.safety();
    let unsafe_statements = safety
        .unsafe_statements()
        .map(|s| {
            let location = located(s.statement().provenance(), text);
            UnsafeStatement {
                statement: location.and_then(|at| {
                    statements
                        .iter()
                        .find(|w| w.location.is_some_and(|l| l.start == at.start))
                        .map(|w| w.index)
                }),
                unbound: s.unbound().map(variable_name).collect(),
                location,
            }
        })
        .collect();
    let classes = analysis.classes();
    let (stratified, unstratified_cycle) = match classes.stratification() {
        Stratification::Stratified => (true, Vec::new()),
        Stratification::NotStratified { cycle } => {
            (false, cycle.members().map(signature).collect())
        }
    };
    ProgramAnalysis {
        exact,
        refusal,
        safe: safety.is_safe(),
        unsafe_statements,
        finite: matches!(safety.finiteness(), Verdict::Holds),
        stratified,
        unstratified_cycle,
        uses_choice: classes.uses_choice(),
        uses_disjunction: classes.uses_disjunction(),
        predicates,
        edges,
        statements,
    }
}

fn signature(s: &zetesis_themelios::logical::symbol::Signature) -> Signature {
    Signature {
        name: s.name.as_str().to_owned(),
        arity: s.arity,
        negated: s.sign == Sign::Negative,
    }
}

fn edge_kind(kind: DependencyKind) -> EdgeKind {
    match kind {
        DependencyKind::Positive => EdgeKind::Positive,
        DependencyKind::ThroughAggregate => EdgeKind::Aggregate,
        // Negative, and any kind added later: the conservative reading.
        _ => EdgeKind::Negative,
    }
}

fn variable_name(variable: &Variable) -> String {
    match variable {
        Variable::Named(name) => name.as_str().to_owned(),
        Variable::Anonymous => "_".to_owned(),
    }
}

fn located(provenance: &Provenance, text: &str) -> Option<SourceLocation> {
    provenance.origins().find_map(|origin| match origin {
        Origin::Parsed(location) => Some(source_location(*location, text)),
        _ => None,
    })
}

/// The written statements, and the atoms in each, in text order. themelios
/// keeps statements and body elements in canonical order, so they are
/// sorted by where they start.
fn describe(program: &Program, text: &str) -> Vec<StatementInfo> {
    let mut statements: Vec<StatementInfo> = program
        .statements()
        .map(|statement| {
            let mut info = StatementInfo {
                index: 0,
                kind: StatementKind::Other,
                heads: Vec::new(),
                body: Vec::new(),
                defined: None,
                location: located(statement.provenance(), text),
            };
            let mut walk = Walk {
                text,
                body: &mut info.body,
            };
            match statement.get() {
                Statement::Rule(rule) => {
                    info.kind = head(rule.head().get(), &mut info.heads, &mut walk, text);
                    if info.kind == StatementKind::Rule && rule.body().get().is_empty() {
                        info.kind = StatementKind::Fact;
                    }
                    walk.body(rule.body().get());
                }
                Statement::WeakConstraint(weak) => {
                    info.kind = StatementKind::WeakConstraint;
                    walk.body(weak.body().get());
                }
                Statement::Optimize(optimize) => {
                    info.kind = StatementKind::Optimize;
                    for element in optimize.elements() {
                        walk.condition(element.get().condition(), Former::Plain);
                    }
                }
                Statement::Show(_) => info.kind = StatementKind::Show,
                Statement::Defined(defined) => {
                    info.kind = StatementKind::Defined;
                    info.defined = Some(signature(&defined.signature));
                }
                Statement::Project(_) => info.kind = StatementKind::Project,
                Statement::External(_) => info.kind = StatementKind::External,
                Statement::Const(_) => info.kind = StatementKind::Const,
                Statement::Include(_) => info.kind = StatementKind::Include,
                Statement::Script(_) => info.kind = StatementKind::Script,
                Statement::TheoryDefinition(_) => info.kind = StatementKind::Theory,
                _ => {}
            }
            info.heads.sort_by_key(|a| text_order(a.location));
            info.body.sort_by_key(|l| text_order(l.atom.location));
            info
        })
        .collect();
    statements.sort_by_key(|s| text_order(s.location));
    for (index, statement) in statements.iter_mut().enumerate() {
        statement.index = index;
    }
    statements
}

/// Sorts by start offset; anything without a parsed location goes last.
fn text_order(location: Option<SourceLocation>) -> (bool, u32) {
    location.map_or((true, 0), |l| (false, l.start))
}

/// The atoms a head derives, its element conditions as body literals, and
/// the statement's kind.
fn head(
    head: &Head,
    heads: &mut Vec<AtomOccurrence>,
    walk: &mut Walk<'_>,
    text: &str,
) -> StatementKind {
    let mut derive = |literal: &Literal| {
        if let LiteralInner::Atom(atom) = &literal.inner {
            heads.extend(occurrences(atom.get(), atom.provenance(), text));
        }
    };
    match head {
        Head::Literal(literal) => {
            if literal.negation == DefaultNegation::None
                && matches!(literal.inner, LiteralInner::Atom(_))
            {
                derive(literal);
                StatementKind::Rule
            } else {
                StatementKind::Constraint
            }
        }
        Head::Disjunction(disjunction) => {
            for element in disjunction.elements() {
                derive(element.get().literal());
                walk.condition(element.get().condition(), Former::Plain);
            }
            StatementKind::Disjunction
        }
        Head::Choice(choice) => {
            for element in choice.elements() {
                derive(element.get().literal());
                walk.condition(element.get().condition(), Former::Plain);
            }
            StatementKind::Choice
        }
        Head::Aggregate(aggregate) => {
            for element in aggregate.elements() {
                derive(element.get().literal());
                walk.condition(
                    element.get().condition(),
                    Former::Aggregate { negated: false },
                );
            }
            StatementKind::HeadAggregate
        }
        Head::TheoryAtom(_) => StatementKind::Theory,
        Head::Falsum | Head::Verum => StatementKind::Constraint,
    }
}

/// Where a body atom sits, as themelios's dependency walk reads it.
#[derive(Clone, Copy)]
enum Former {
    Plain,
    /// The condition side of a body conditional literal `L : C`, where
    /// adding an atom to `C` can falsify the literal (negative polarity).
    ConditionalCondition,
    Aggregate {
        negated: bool,
    },
}

struct Walk<'a> {
    text: &'a str,
    body: &'a mut Vec<BodyLiteral>,
}

impl Walk<'_> {
    fn body(&mut self, body: &Body) {
        for element in body.elements() {
            match element.get() {
                BodyElement::Literal(literal) => self.literal(literal, Former::Plain),
                BodyElement::Conditional(conditional) => {
                    self.conditional(conditional, Former::Plain);
                }
                BodyElement::Aggregate {
                    negation,
                    aggregate,
                } => {
                    let former = Former::Aggregate {
                        negated: *negation != DefaultNegation::None,
                    };
                    match aggregate {
                        Aggregate::Function(function) => {
                            for element in function.elements() {
                                self.condition(element.get().condition(), former);
                            }
                        }
                        Aggregate::Set(set) => {
                            for element in set.elements() {
                                match element.get() {
                                    SetElement::Literal(literal) => self.literal(literal, former),
                                    SetElement::ConditionalLiteral(conditional) => {
                                        self.conditional(conditional, former);
                                    }
                                }
                            }
                        }
                    }
                }
                BodyElement::TheoryAtom { negation, atom } => {
                    let former = Former::Aggregate {
                        negated: *negation != DefaultNegation::None,
                    };
                    for element in atom.elements() {
                        if let Some(condition) = element.get().condition() {
                            self.condition(condition, former);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn conditional(&mut self, conditional: &ConditionalLiteral, former: Former) {
        self.literal(&conditional.literal, former);
        let condition_former = match former {
            Former::Plain | Former::ConditionalCondition => Former::ConditionalCondition,
            Former::Aggregate { .. } => Former::Aggregate { negated: true },
        };
        self.condition(&conditional.condition, condition_former);
    }

    fn condition(&mut self, condition: &Condition, former: Former) {
        for literal in condition.literals() {
            self.literal(literal.get(), former);
        }
    }

    fn literal(&mut self, literal: &Literal, former: Former) {
        let LiteralInner::Atom(atom) = &literal.inner else {
            return;
        };
        let negated = literal.negation != DefaultNegation::None;
        let sign = match former {
            Former::Plain if negated => LiteralSign::Negated,
            Former::Plain => LiteralSign::Positive,
            Former::ConditionalCondition => LiteralSign::Negated,
            Former::Aggregate { negated: outer } => LiteralSign::Aggregate {
                negated: outer || negated,
            },
        };
        for occurrence in occurrences(atom.get(), atom.provenance(), self.text) {
            self.body.push(BodyLiteral {
                atom: occurrence,
                sign,
            });
        }
    }
}

/// One occurrence per argument-list alternative: `p(a; b, c)` is `p/1`
/// and `p/2`.
fn occurrences(atom: &Atom, provenance: &Provenance, text: &str) -> Vec<AtomOccurrence> {
    let location = located(provenance, text);
    atom.alternatives()
        .map(|terms| {
            let mut strings = BTreeSet::new();
            for term in terms {
                collect_strings(term, &mut strings);
            }
            AtomOccurrence {
                predicate: Signature {
                    name: atom.name.as_str().to_owned(),
                    arity: u32::try_from(terms.len()).unwrap_or(u32::MAX),
                    negated: atom.sign == Sign::Negative,
                },
                arguments: terms.iter().map(argument).collect(),
                strings,
                location,
            }
        })
        .collect()
}

fn argument(term: &Term) -> Argument {
    match term {
        Term::Variable(variable @ Variable::Named(_)) => {
            Argument::Variable(variable_name(variable))
        }
        Term::Variable(Variable::Anonymous) => Argument::Anonymous,
        Term::Symbolic(Symbol::String(s)) => Argument::String(s.clone()),
        Term::Symbolic(Symbol::Number(n)) => Argument::Number(*n),
        Term::Symbolic(Symbol::Function {
            name, arguments, ..
        }) if arguments.is_empty() => Argument::Constant(name.as_str().to_owned()),
        Term::Function { name, arguments } if arguments.is_empty() => {
            Argument::Constant(name.as_str().to_owned())
        }
        Term::Symbolic(Symbol::Function { name, .. }) | Term::Function { name, .. } => {
            Argument::Compound {
                functor: Some(name.as_str().to_owned()),
                variables: variables(term),
            }
        }
        _ => Argument::Compound {
            functor: None,
            variables: variables(term),
        },
    }
}

fn variables(term: &Term) -> BTreeSet<String> {
    term.subterms()
        .filter_map(|t| match t {
            Term::Variable(variable @ Variable::Named(_)) => Some(variable_name(variable)),
            _ => None,
        })
        .collect()
}

fn collect_strings(term: &Term, out: &mut BTreeSet<String>) {
    for subterm in term.subterms() {
        if let Term::Symbolic(symbol) = subterm {
            let mut stack = vec![symbol];
            while let Some(symbol) = stack.pop() {
                match symbol {
                    Symbol::String(s) => {
                        out.insert(s.clone());
                    }
                    Symbol::Function { arguments, .. } | Symbol::Tuple(arguments) => {
                        stack.extend(arguments);
                    }
                    _ => {}
                }
            }
        }
    }
}
