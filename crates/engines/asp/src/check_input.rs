//! From a backend's [`ProgramAnalysis`] of a composed program to the
//! checker's [`CheckInput`].
//!
//! The checker judges one module, but the solver must analyse it composed
//! with the record vocabulary and the library files and packs the module
//! uses, because stratification and polarity are properties of the whole.
//! [`Composed`] keeps where each part starts in the composed text, so each
//! statement the solver reports is marked [`Origin::Module`] or
//! [`Origin::Dependency`] by its byte offset, and each location is given
//! relative to the part it is in: a line of the module file as its author
//! wrote it.

use crate::analysis::{ProgramAnalysis, StatementInfo, StatementKind};
use crate::checker::{
    CheckInput, Construct, ConstructUse, Declared, Origin, Refusal, SourceLocation, Statement,
    UnsafeStatement,
};
use crate::{AdmissionDiagnostic, AdmissionKind};

/// The `uses`-style name of the generated record vocabulary in a composed
/// program.
pub const VOCABULARY_PART: &str = "stf/vocabulary";
/// The `uses`-style name of the generated choice file.
pub const CHOICES_PART: &str = "stf/choices";

/// A program composed from named parts, each a whole file's text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Composed {
    text: String,
    parts: Vec<Part>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Part {
    origin: Origin,
    start: usize,
    end: usize,
}

impl Composed {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `text` as the part `origin`, on a line of its own.
    pub fn push(&mut self, origin: Origin, text: &str) {
        if !self.text.is_empty() && !self.text.ends_with('\n') {
            self.text.push('\n');
        }
        let start = self.text.len();
        self.text.push_str(text);
        let end = self.text.len();
        self.text.push('\n');
        self.parts.push(Part { origin, start, end });
    }

    /// `location` with leading whitespace and comments skipped: the
    /// solver's statement spans start where the previous statement ended.
    #[must_use]
    pub fn trimmed(&self, location: crate::SourceLocation) -> crate::SourceLocation {
        let bytes = self.text.as_bytes();
        let end = usize::try_from(location.end)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let mut at = usize::try_from(location.start).unwrap_or(usize::MAX);
        while at < end {
            match bytes[at] {
                b if b.is_ascii_whitespace() => at += 1,
                b'%' if bytes.get(at + 1) == Some(&b'*') => {
                    at = self.text[at + 2..end]
                        .find("*%")
                        .map_or(end, |i| at + 2 + i + 2);
                }
                b'%' => {
                    at = self.text[at..end].find('\n').map_or(end, |i| at + i + 1);
                }
                _ => break,
            }
        }
        let start = u32::try_from(at).unwrap_or(u32::MAX);
        crate::SourceLocation::of_range(&self.text, start, location.end.max(start))
    }

    /// The composed program text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Each part's origin and byte range in [`Self::text`], in order.
    pub fn parts(&self) -> impl Iterator<Item = (&Origin, std::ops::Range<usize>)> {
        self.parts.iter().map(|p| (&p.origin, p.start..p.end))
    }

    /// The part a location in the composed text falls in, and the location
    /// relative to that part's own text (line 1 is the part's first line).
    #[must_use]
    pub fn locate(&self, location: crate::SourceLocation) -> (Origin, SourceLocation) {
        let at = usize::try_from(location.start).unwrap_or(usize::MAX);
        let part = self
            .parts
            .iter()
            .find(|p| p.start <= at && at <= p.end)
            .or_else(|| self.parts.last());
        let Some(part) = part else {
            return (
                Origin::Dependency("composed".to_owned()),
                SourceLocation {
                    line: location.line,
                    column: location.column,
                },
            );
        };
        let text = &self.text[part.start..part.end];
        let offset = |n: u32| {
            u32::try_from(
                usize::try_from(n)
                    .unwrap_or(usize::MAX)
                    .saturating_sub(part.start),
            )
            .unwrap_or(u32::MAX)
        };
        let local =
            crate::SourceLocation::of_range(text, offset(location.start), offset(location.end));
        (
            part.origin.clone(),
            SourceLocation {
                line: local.line,
                column: local.column,
            },
        )
    }

    /// The text of the statement at `location`, trimmed, for quoting in a
    /// message.
    #[must_use]
    pub fn snippet(&self, location: crate::SourceLocation) -> &str {
        let start = usize::try_from(location.start).unwrap_or(usize::MAX);
        let end = usize::try_from(location.end).unwrap_or(usize::MAX);
        self.text.get(start..end).map_or("", str::trim)
    }
}

/// Fills the checker's input directly from the solver's [`ProgramAnalysis`] of
/// `composed`.
///
/// - **Safety** is admission: the program is unsafe only when the solver
///   refuses it for an unbound variable. themelios's own safety verdict is
///   not used, because it does not count an aggregate assignment
///   (`N = #count { .. }`) as binding `N`, which zetesis admits and solves.
/// - **Exactness**: a refused program is analysed from its parse and never
///   exact; the refusal itself is then the diagnostic, so `exact` is not
///   also reported.
#[must_use]
pub fn check_input(analysis: &ProgramAnalysis, composed: &Composed) -> CheckInput {
    let mut input = CheckInput {
        exact: analysis.exact || analysis.refusal.is_some(),
        safe: true,
        finite: analysis.finite || !analysis.exact || analysis.refusal.is_some(),
        stratified: analysis.stratified,
        uses_choice: analysis.uses_choice,
        uses_disjunction: analysis.uses_disjunction,
        edges: analysis.edges.clone(),
        ..CheckInput::default()
    };
    for info in &analysis.statements {
        let trimmed = info.location.map(|at| composed.trimmed(at));
        let (origin, location) = match trimmed {
            Some(at) => {
                let (origin, local) = composed.locate(at);
                (origin, Some(local))
            }
            None => (Origin::Dependency("composed".to_owned()), None),
        };
        if info.kind == StatementKind::Defined {
            if let Some(sig) = &info.defined {
                input.declared.push(Declared {
                    predicate: sig.pred(),
                    origin,
                    location,
                });
            }
            continue;
        }
        if let Some(construct) = construct(info.kind) {
            input.constructs.push(ConstructUse {
                construct,
                statement: Some(info.index),
                origin: origin.clone(),
                location,
            });
        }
        input.statements.push(statement(info, origin, location));
    }
    if let Some(refusal) = &analysis.refusal {
        refused(&mut input, refusal, analysis, composed);
    }
    input
}

fn refused(
    input: &mut CheckInput,
    refusal: &AdmissionDiagnostic,
    analysis: &ProgramAnalysis,
    composed: &Composed,
) {
    let (origin, location) = match refusal.location {
        Some(at) => {
            let (origin, local) = composed.locate(at);
            (origin, Some(local))
        }
        None => (Origin::Dependency("composed".to_owned()), None),
    };
    if refusal.kind == AdmissionKind::Unsafe {
        input.safe = false;
        let statement = refusal.location.and_then(|at| {
            analysis
                .statements
                .iter()
                .find(|s| {
                    s.location
                        .map(|l| composed.trimmed(l))
                        .is_some_and(|l| l.start <= at.start && at.start <= l.end)
                })
                .map(|s| s.index)
        });
        input.unsafe_statements.push(UnsafeStatement {
            statement,
            location: (origin == Origin::Module).then_some(location).flatten(),
            detail: refusal.message.clone(),
        });
        return;
    }
    input.refusal = Some(Refusal {
        message: refusal.message.clone(),
        origin,
        location,
    });
}

fn construct(kind: StatementKind) -> Option<Construct> {
    Some(match kind {
        StatementKind::Fact | StatementKind::Rule | StatementKind::Defined => return None,
        StatementKind::Choice | StatementKind::HeadAggregate => Construct::Choice,
        StatementKind::Disjunction => Construct::Disjunction,
        StatementKind::Constraint => Construct::Constraint,
        StatementKind::WeakConstraint | StatementKind::Optimize => Construct::Optimization,
        StatementKind::Include => Construct::Include,
        StatementKind::External => Construct::External,
        StatementKind::Script => Construct::Script,
        StatementKind::Theory => Construct::TheoryAtom,
        StatementKind::Show => Construct::Show,
        StatementKind::Const => Construct::Const,
        StatementKind::Project => Construct::Project,
        _ => Construct::OtherDirective,
    })
}

fn statement(info: &StatementInfo, origin: Origin, location: Option<SourceLocation>) -> Statement {
    Statement {
        index: info.index,
        origin,
        heads: info.heads.clone(),
        body: info.body.clone(),
        location,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations_are_relative_to_their_part() {
        let mut composed = Composed::new();
        composed.push(Origin::Dependency("lib/a".into()), "a.\nb.");
        composed.push(Origin::Module, "%! id: m\nc :- a.");
        let start = composed.text().find("c :-").unwrap();
        let at = crate::SourceLocation::of_range(
            composed.text(),
            u32::try_from(start).unwrap(),
            u32::try_from(start + 7).unwrap(),
        );
        let (origin, local) = composed.locate(at);
        assert_eq!(origin, Origin::Module);
        assert_eq!((local.line, local.column), (2, 1));
        assert_eq!(composed.snippet(at), "c :- a.");
        // A span that starts in the trivia before the statement.
        let header = composed.text().find("%! id").unwrap();
        let wide = crate::SourceLocation::of_range(
            composed.text(),
            u32::try_from(header - 1).unwrap(),
            u32::try_from(start + 7).unwrap(),
        );
        let (_, local) = composed.locate(composed.trimmed(wide));
        assert_eq!((local.line, local.column), (2, 1));
    }
}
