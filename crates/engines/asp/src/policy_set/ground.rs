//! Ground facts read from text into [`Fact`]s: configuration facts and
//! oracle instances.
//!
//! The grammar is a list of facts, each a constant or a compound term over
//! constants, strings and integers, ended by a period; `%` comments and
//! `%* .. *%` blocks are skipped. Anything else (a variable, a rule, a
//! directive, a pool, an interval, arithmetic) is refused with its line and
//! column, because a configuration or oracle line that could carry a rule
//! would change the program it is solved with. Each fact is rebuilt
//! through [`Term`]'s checked constructors, so it renders back to the same
//! fact and nothing more.

use crate::fact::{Fact, FactError, Term};
use std::fmt;

/// A ground fact text that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroundError {
    /// 1-based line and column in the text.
    pub line: u32,
    pub column: u32,
    pub kind: GroundErrorKind,
    pub message: String,
}

/// What stands where the grammar expects a ground fact.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GroundErrorKind {
    /// A term the checked constructors of [`Term`] refuse, or a string or
    /// an integer where a fact goes.
    Term(FactError),
    Variable,
    /// A rule or a constraint (`:-`).
    Rule,
    Directive,
    /// A pool (`;`).
    Pool,
    /// An interval (`..`).
    Interval,
    Arithmetic,
    /// A string escape other than `\"`, `\\` and `\n`.
    Escape,
    /// A string, comment or argument list the text ends inside.
    Unterminated,
    /// Terms nested deeper than the reader follows.
    TooDeep,
    /// Any other text the grammar does not expect.
    Syntax,
}

impl fmt::Display for GroundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}:{}: {}", self.line, self.column, self.message)
    }
}

impl std::error::Error for GroundError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.kind {
            GroundErrorKind::Term(err) => Some(err),
            _ => None,
        }
    }
}

/// Reads one ground term from `text`, rejecting trailing tokens.
///
/// # Errors
/// Returns [`GroundError`] if `text` is not a single ground term.
pub fn parse_term(text: &str) -> Result<Term, GroundError> {
    let mut reader = Reader {
        chars: text.char_indices().peekable(),
        line: 1,
        column: 1,
    };
    let term = reader.term(0)?;
    reader.skip_blank()?;
    if let Some(c) = reader.peek() {
        return Err(reader.error(
            GroundErrorKind::Syntax,
            &format!("unexpected trailing `{c}` after term"),
        ));
    }
    Ok(term)
}

/// One fact and the line it starts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroundFact {
    pub fact: Fact,
    pub line: u32,
}

/// Reads `text` as ground facts.
///
/// # Errors
/// The first place the text is not a ground fact list.
pub fn parse(text: &str) -> Result<Vec<GroundFact>, GroundError> {
    let mut reader = Reader {
        chars: text.char_indices().peekable(),
        line: 1,
        column: 1,
    };
    let mut out = Vec::new();
    loop {
        reader.skip_blank()?;
        if reader.peek().is_none() {
            return Ok(out);
        }
        let line = reader.line;
        let (column, term) = (reader.column, reader.term(0)?);
        let fact = Fact::from_term(term).map_err(|e| GroundError {
            line,
            column,
            kind: GroundErrorKind::Term(e),
            message: "a fact is a constant or a compound term, not a string or a number".to_owned(),
        })?;
        reader.skip_blank()?;
        match reader.peek() {
            Some('.') => {
                reader.bump();
            }
            Some(':') => {
                return Err(reader.error(
                    GroundErrorKind::Rule,
                    "only ground facts are allowed here; a rule (`:-`) is not a fact",
                ));
            }
            Some(c) => {
                return Err(reader.error(
                    GroundErrorKind::Syntax,
                    &format!("expected `.` after the fact, found `{c}`"),
                ));
            }
            None => {
                return Err(
                    reader.error(GroundErrorKind::Syntax, "expected `.` after the last fact")
                );
            }
        }
        out.push(GroundFact { fact, line });
    }
}

/// How deep terms may nest.
const MAX_DEPTH: usize = 32;

struct Reader<'a> {
    chars: std::iter::Peekable<std::str::CharIndices<'a>>,
    line: u32,
    column: u32,
}

impl Reader<'_> {
    fn peek(&mut self) -> Option<char> {
        self.chars.peek().map(|&(_, c)| c)
    }

    fn bump(&mut self) -> Option<char> {
        let (_, c) = self.chars.next()?;
        if c == '\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(c)
    }

    fn error(&self, kind: GroundErrorKind, message: &str) -> GroundError {
        GroundError {
            line: self.line,
            column: self.column,
            kind,
            message: message.to_owned(),
        }
    }

    fn term_error(&self, error: FactError) -> GroundError {
        let message = error.to_string();
        self.error(GroundErrorKind::Term(error), &message)
    }

    fn skip_blank(&mut self) -> Result<(), GroundError> {
        loop {
            match self.peek() {
                Some(c) if c.is_whitespace() => {
                    self.bump();
                }
                Some('%') => {
                    self.bump();
                    if self.peek() == Some('*') {
                        self.bump();
                        let mut star = false;
                        loop {
                            match self.bump() {
                                None => {
                                    return Err(self.error(
                                        GroundErrorKind::Unterminated,
                                        "unterminated `%*` comment",
                                    ));
                                }
                                Some('%') if star => break,
                                Some(c) => star = c == '*',
                            }
                        }
                    } else {
                        while self.peek().is_some_and(|c| c != '\n') {
                            self.bump();
                        }
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    fn term(&mut self, depth: usize) -> Result<Term, GroundError> {
        if depth > MAX_DEPTH {
            return Err(self.error(GroundErrorKind::TooDeep, "terms nest too deeply"));
        }
        self.skip_blank()?;
        match self.peek() {
            Some('"') => self.string(),
            Some(c) if c.is_ascii_digit() || c == '-' => self.integer(),
            Some(c) if c.is_ascii_lowercase() => {
                let name = self.word();
                self.skip_blank()?;
                if self.peek() != Some('(') {
                    return Term::sym(&name).map_err(|e| self.term_error(e));
                }
                self.bump();
                let mut args = Vec::new();
                loop {
                    args.push(self.term(depth + 1)?);
                    self.skip_blank()?;
                    match self.bump() {
                        Some(',') => {}
                        Some(')') => break,
                        Some(';') => {
                            return Err(self.error(
                                GroundErrorKind::Pool,
                                "a pool (`;`) is not a single ground fact",
                            ));
                        }
                        Some(c) => {
                            return Err(self.error(
                                GroundErrorKind::Syntax,
                                &format!(
                                    "expected `,` or `)` in the arguments of `{name}`, found `{c}`"
                                ),
                            ));
                        }
                        None => {
                            return Err(self.error(
                                GroundErrorKind::Unterminated,
                                "unterminated argument list",
                            ));
                        }
                    }
                }
                Term::compound(&name, args).map_err(|e| self.term_error(e))
            }
            Some(c) if c.is_ascii_uppercase() || c == '_' => Err(self.error(
                GroundErrorKind::Variable,
                "a variable is not allowed here; write a constant (lowercase), a string or a \
                 number",
            )),
            Some('#') => Err(self.error(
                GroundErrorKind::Directive,
                "a directive is not allowed here; write facts only",
            )),
            Some(':') => Err(self.error(
                GroundErrorKind::Rule,
                "a rule or constraint is not allowed here; write facts only",
            )),
            Some(c) => Err(self.error(GroundErrorKind::Syntax, &format!("unexpected `{c}`"))),
            None => Err(self.error(GroundErrorKind::Syntax, "expected a term")),
        }
    }

    fn word(&mut self) -> String {
        let mut out = String::new();
        while let Some(c) = self
            .peek()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        {
            out.push(c);
            self.bump();
        }
        out
    }

    fn integer(&mut self) -> Result<Term, GroundError> {
        let mut digits = String::new();
        if self.peek() == Some('-') {
            digits.push('-');
            self.bump();
        }
        while let Some(c) = self.peek().filter(char::is_ascii_digit) {
            digits.push(c);
            self.bump();
        }
        if self.peek() == Some('.') {
            // `1..3` is an interval; a fact's final period follows a space
            // or nothing.
            let mut ahead = self.chars.clone();
            ahead.next();
            if ahead.peek().is_some_and(|&(_, c)| c == '.') {
                return Err(self.error(
                    GroundErrorKind::Interval,
                    "an interval (`..`) is not a single ground fact",
                ));
            }
        }
        if self
            .peek()
            .is_some_and(|c| matches!(c, '+' | '*' | '/' | '\\' | '^'))
        {
            return Err(self.error(
                GroundErrorKind::Arithmetic,
                "arithmetic is not allowed here; write the value",
            ));
        }
        let Ok(value) = digits.parse::<i64>() else {
            return Err(self.error(
                GroundErrorKind::Syntax,
                &format!("`{digits}` is not an integer"),
            ));
        };
        Term::int(value).map_err(|e| self.term_error(e))
    }

    fn string(&mut self) -> Result<Term, GroundError> {
        let (start_line, start_column) = (self.line, self.column);
        self.bump();
        let mut out = String::new();
        loop {
            match self.bump() {
                None | Some('\n') => {
                    return Err(GroundError {
                        line: start_line,
                        column: start_column,
                        kind: GroundErrorKind::Unterminated,
                        message: "unterminated string".to_owned(),
                    });
                }
                Some('"') => return Ok(Term::str(out)),
                Some('\\') => match self.bump() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    _ => {
                        return Err(self.error(
                            GroundErrorKind::Escape,
                            "only the escapes \\\", \\\\ and \\n are allowed in a string",
                        ));
                    }
                },
                Some(c) => out.push(c),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(text: &str) -> Vec<String> {
        parse(text)
            .unwrap()
            .into_iter()
            .map(|f| f.fact.to_string())
            .collect()
    }

    fn error(text: &str) -> GroundError {
        parse(text).unwrap_err()
    }

    #[test]
    fn reads_ground_facts_and_renders_them_back() {
        assert_eq!(
            facts(
                "% a comment\nbaseline_flow_allow(org, credentials, vault, always).\n\
                 p(\"a \\\"q\\\" b\", -3, f(g(x), 7)). %* block\n *% q."
            ),
            [
                "baseline_flow_allow(org, credentials, vault, always).",
                "p(\"a \\\"q\\\" b\", -3, f(g(x), 7)).",
                "q.",
            ]
        );
        assert!(facts("").is_empty());
    }

    #[test]
    fn refuses_anything_but_facts() {
        for (text, kind) in [
            ("p(X).", GroundErrorKind::Variable),
            ("p(_).", GroundErrorKind::Variable),
            ("p :- q.", GroundErrorKind::Rule),
            (":- p.", GroundErrorKind::Rule),
            ("#show p/1.", GroundErrorKind::Directive),
            ("p(a; b).", GroundErrorKind::Pool),
            ("p(1..3).", GroundErrorKind::Interval),
            ("p(1+2).", GroundErrorKind::Arithmetic),
            ("p(a)", GroundErrorKind::Syntax),
            ("\"s\".", GroundErrorKind::Term(FactError::NotAnAtom)),
            ("p(\"open", GroundErrorKind::Unterminated),
            (
                "p(99999999999).",
                GroundErrorKind::Term(FactError::IntOutOfRange(99_999_999_999)),
            ),
            ("P.", GroundErrorKind::Variable),
            ("p(\"a\\tb\").", GroundErrorKind::Escape),
        ] {
            assert_eq!(error(text).kind, kind, "{text}");
        }
    }

    #[test]
    fn errors_carry_their_line() {
        let e = error("p(a).\nq(a).\nr(X).");
        assert_eq!((e.line, e.column), (3, 3));
    }

    #[test]
    fn term_errors_preserve_fact_error_source() {
        let e = error("p(99999999999).");
        assert!(std::error::Error::source(&e).is_some());
        assert_eq!(parse_term("f(a, -3)").unwrap().to_string(), "f(a, -3)");
        assert!(parse_term("a b").is_err());
    }
}
