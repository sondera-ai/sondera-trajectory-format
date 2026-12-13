//! Ground facts built from typed terms, so no text from a trajectory can
//! change the program it is solved with.
//!
//! Every record fact the extractor writes is a [`Fact`] over [`Term`]s.
//! Constants are validated [`Ident`]s; open text is always a [`Term::Str`]
//! and is rendered with the solver's three escapes (`\\`, `\"`, `\n`), so a
//! quote, a backslash, a line break or a `).` inside a value stays inside its
//! string. Integers are limited to [`MIN_INT`]`..=`[`MAX_INT`], the range the
//! solver's 32-bit arithmetic can compare and offset by one without overflow.

use std::fmt;

/// The smallest integer a record fact may carry.
pub const MIN_INT: i64 = (i32::MIN as i64) + 2;
/// The largest integer a record fact may carry.
pub const MAX_INT: i64 = (i32::MAX as i64) - 2;
/// The longest identifier accepted as a constant or a predicate name.
pub const MAX_IDENT_BYTES: usize = 128;

/// Why a term could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FactError {
    /// The text is not an identifier the solver reads as a constant:
    /// `[a-z][A-Za-z0-9_]*`, at most [`MAX_IDENT_BYTES`] bytes, and not the
    /// keyword `not`.
    #[error("not an identifier: {0:?}")]
    InvalidIdent(String),
    /// The integer is outside [`MIN_INT`]`..=`[`MAX_INT`].
    #[error("integer out of range: {0}")]
    IntOutOfRange(i64),
    /// A fact must be a constant or a compound term, never a string or an
    /// integer.
    #[error("a fact must be a constant or a compound term")]
    NotAnAtom,
}

/// A constant or function name: `[a-z][A-Za-z0-9_]*`, never `not`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ident(String);

impl Ident {
    /// Validate `text` as an identifier.
    ///
    /// # Errors
    ///
    /// [`FactError::InvalidIdent`] when `text` is not one.
    pub fn new(text: &str) -> Result<Self, FactError> {
        if is_ident(text) {
            Ok(Self(text.to_owned()))
        } else {
            Err(FactError::InvalidIdent(text.to_owned()))
        }
    }

    /// An identifier written in this crate's source. Checked in debug
    /// builds; never call it with text read from a trajectory.
    pub(crate) fn fixed(text: &'static str) -> Self {
        debug_assert!(is_ident(text), "fixed identifier {text:?} is invalid");
        Self(text.to_owned())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Ident {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Whether `text` is an identifier the solver reads as a constant.
#[must_use]
pub fn is_ident(text: &str) -> bool {
    let bytes = text.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_IDENT_BYTES
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && text != "not"
}

/// A ground term.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Term {
    /// A constant, such as `shell`.
    Sym(Ident),
    /// A string, rendered quoted and escaped.
    Str(String),
    /// An integer in [`MIN_INT`]`..=`[`MAX_INT`].
    Int(i32),
    /// A function term with at least one argument, such as `facet(egress)`.
    Compound(Ident, Vec<Term>),
}

impl Term {
    /// The constant `name`.
    ///
    /// # Errors
    ///
    /// [`FactError::InvalidIdent`] when `name` is not an identifier.
    pub fn sym(name: &str) -> Result<Self, FactError> {
        Ident::new(name).map(Self::Sym)
    }

    /// The string `text`.
    #[must_use]
    pub fn str(text: impl Into<String>) -> Self {
        Self::Str(text.into())
    }

    /// The integer `value`.
    ///
    /// # Errors
    ///
    /// [`FactError::IntOutOfRange`] outside [`MIN_INT`]`..=`[`MAX_INT`].
    pub fn int(value: i64) -> Result<Self, FactError> {
        if (MIN_INT..=MAX_INT).contains(&value) {
            i32::try_from(value)
                .map(Self::Int)
                .map_err(|_| FactError::IntOutOfRange(value))
        } else {
            Err(FactError::IntOutOfRange(value))
        }
    }

    /// The function term `name(args...)`, or the constant `name` when
    /// `args` is empty.
    ///
    /// # Errors
    ///
    /// [`FactError::InvalidIdent`] when `name` is not an identifier.
    pub fn compound(name: &str, args: Vec<Self>) -> Result<Self, FactError> {
        let name = Ident::new(name)?;
        Ok(Self::apply(name, args))
    }

    /// The constant `text` when it is an identifier, else the string `text`.
    /// For closed vocabularies spelt by another crate, so an unexpected
    /// spelling is still stated rather than dropped.
    #[must_use]
    pub fn sym_or_str(text: &str) -> Self {
        Ident::new(text).map_or_else(|_| Self::str(text), Self::Sym)
    }

    /// A label as a constant: trimmed, lowercased, `-` and space read as
    /// `_`. `None` when the result is still not an identifier.
    #[must_use]
    pub fn label(raw: &str) -> Option<Self> {
        let normalized: String = raw
            .trim()
            .chars()
            .map(|c| match c {
                '-' | ' ' => '_',
                c => c.to_ascii_lowercase(),
            })
            .collect();
        Ident::new(&normalized).ok().map(Self::Sym)
    }

    pub(crate) fn fixed(name: &'static str) -> Self {
        Self::Sym(Ident::fixed(name))
    }

    pub(crate) fn fixed_fn(name: &'static str, args: Vec<Self>) -> Self {
        Self::apply(Ident::fixed(name), args)
    }

    fn apply(name: Ident, args: Vec<Self>) -> Self {
        if args.is_empty() {
            Self::Sym(name)
        } else {
            Self::Compound(name, args)
        }
    }

    /// The name and arity of a constant or compound term.
    #[must_use]
    pub fn signature(&self) -> Option<(&str, usize)> {
        match self {
            Self::Sym(name) => Some((name.as_str(), 0)),
            Self::Compound(name, args) => Some((name.as_str(), args.len())),
            Self::Str(_) | Self::Int(_) => None,
        }
    }

    /// The arguments of a compound term; empty for any other term.
    #[must_use]
    pub fn args(&self) -> &[Self] {
        match self {
            Self::Compound(_, args) => args,
            _ => &[],
        }
    }
}

impl fmt::Display for Term {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sym(name) => write!(f, "{name}"),
            Self::Int(value) => write!(f, "{value}"),
            Self::Str(text) => write_quoted(f, text),
            Self::Compound(name, args) => {
                write!(f, "{name}(")?;
                for (index, arg) in args.iter().enumerate() {
                    if index > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{arg}")?;
                }
                f.write_str(")")
            }
        }
    }
}

// Clingo and themelios accept only `\"`, `\\` and `\n` as string escapes;
// any other backslash escape (including `\r` or `\u0000`) is a syntax error.
// Raw NUL bytes are replaced with U+FFFD so C-based ASP lexers never truncate.
pub(crate) fn write_quoted(f: &mut fmt::Formatter<'_>, text: &str) -> fmt::Result {
    f.write_str("\"")?;
    for c in text.chars() {
        match c {
            '"' => f.write_str("\\\"")?,
            '\\' => f.write_str("\\\\")?,
            '\n' => f.write_str("\\n")?,
            '\0' => f.write_str("\u{FFFD}")?,
            c => write!(f, "{c}")?,
        }
    }
    f.write_str("\"")
}

/// Render `text` as an ASP string literal using the single shared quoting
/// codec (`\"`, `\\`, `\n`, with NUL replaced by U+FFFD).
#[must_use]
pub fn quote_str(text: &str) -> String {
    struct Quoted<'a>(&'a str);
    impl fmt::Display for Quoted<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write_quoted(f, self.0)
        }
    }
    Quoted(text).to_string()
}

/// Unquote an ASP string literal produced by [`quote_str`] (or a solver's
/// string rendering).
#[must_use]
pub fn unquote(literal: &str) -> Option<String> {
    let inner = literal.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                'n' => out.push('\n'),
                other => out.push(other),
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Split `name(arg0, arg1, ...)` into `("name", vec![arg0, arg1, ...])`,
/// respecting quoted ASP string literals and nested parentheses.
#[must_use]
pub(crate) fn split_atom_args(atom: &str) -> Option<(&str, Vec<&str>)> {
    let atom = atom.trim();
    let (name, rest) = atom.split_once('(')?;
    let inner = rest.strip_suffix(')')?;
    let mut args = Vec::new();
    let mut depth = 0i32;
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (i, c) in inner.char_indices() {
        if quoted {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => quoted = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            ',' if depth == 0 => {
                args.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if quoted || depth != 0 {
        return None;
    }
    args.push(inner[start..].trim());
    Some((name.trim(), args))
}

/// The wrappers an uncertain fact is stated in.
pub const MAYBE: &str = "maybe";
/// See [`MAYBE`].
pub const MAYBE_ONE: &str = "maybe_one";
/// See [`MAYBE`].
pub const MAYBE_GROUP: &str = "maybe_group";

/// One ground fact: a constant or compound term, rendered with a final
/// period.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fact(Term);

impl Fact {
    /// The fact `predicate(args...)`.
    ///
    /// # Errors
    ///
    /// [`FactError::InvalidIdent`] when `predicate` is not an identifier.
    pub fn new(predicate: &str, args: Vec<Term>) -> Result<Self, FactError> {
        Term::compound(predicate, args).map(Self)
    }

    /// A fact from an atom term.
    ///
    /// # Errors
    ///
    /// [`FactError::NotAnAtom`] for a string or an integer.
    pub fn from_term(term: Term) -> Result<Self, FactError> {
        match term {
            Term::Sym(_) | Term::Compound(..) => Ok(Self(term)),
            Term::Str(_) | Term::Int(_) => Err(FactError::NotAnAtom),
        }
    }

    pub(crate) fn fixed(predicate: &'static str, args: Vec<Term>) -> Self {
        Self(Term::fixed_fn(predicate, args))
    }

    /// `maybe(self)`: the fact may or may not hold.
    #[must_use]
    pub fn maybe(self) -> Self {
        Self(Term::fixed_fn(MAYBE, vec![self.0]))
    }

    /// `maybe_one(group, self)`: exactly one member of `group` holds.
    #[must_use]
    pub fn maybe_one(self, group: Term) -> Self {
        Self(Term::fixed_fn(MAYBE_ONE, vec![group, self.0]))
    }

    /// `maybe_group(group)`: declares an exclusive group.
    #[must_use]
    pub fn maybe_group(group: Term) -> Self {
        Self(Term::fixed_fn(MAYBE_GROUP, vec![group]))
    }

    /// Whether this fact is a `maybe/1` or `maybe_one/2` wrapper.
    #[must_use]
    pub fn is_uncertain(&self) -> bool {
        matches!(self.0.signature(), Some((MAYBE, 1) | (MAYBE_ONE, 2)))
    }

    /// The stated atom: the wrapped fact of a `maybe`/`maybe_one`, else the
    /// fact itself.
    #[must_use]
    pub fn atom(&self) -> &Term {
        match self.0.signature() {
            Some((MAYBE, 1)) => &self.0.args()[0],
            Some((MAYBE_ONE, 2)) => &self.0.args()[1],
            _ => &self.0,
        }
    }

    /// The predicate name and arity of the fact as written (a wrapper's own
    /// for `maybe`, `maybe_one` and `maybe_group`).
    #[must_use]
    pub fn signature(&self) -> (&str, usize) {
        self.0.signature().unwrap_or(("", 0))
    }

    #[must_use]
    pub fn term(&self) -> &Term {
        &self.0
    }
}

impl fmt::Display for Fact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_refuse_everything_but_plain_lowercase_names() {
        for good in ["shell", "a", "file_read", "g3", "aB_9"] {
            assert!(is_ident(good), "{good}");
        }
        for bad in [
            "", "Shell", "_x", "9a", "a-b", "a b", "a.", "not", "a(b)", "é", "a\"",
        ] {
            assert_eq!(
                Ident::new(bad),
                Err(FactError::InvalidIdent(bad.to_owned()))
            );
        }
        assert!(!is_ident(&"a".repeat(MAX_IDENT_BYTES + 1)));
    }

    #[test]
    fn hostile_strings_stay_inside_their_literal() {
        for hostile in [
            "plain",
            "quote \" inside",
            "back\\slash",
            "trailing backslash \\",
            "line\nbreak",
            "close). deny(e1, \"x\", y). %",
            "\\\"). evil.",
            "tab\tand\rcarriage",
        ] {
            let rendered = Term::str(hostile).to_string();
            assert_eq!(unquote(&rendered).as_deref(), Some(hostile));
            // One string token: no unescaped quote before the last byte and
            // no raw line break.
            assert!(!rendered.contains('\n'));
            let inner = &rendered[1..rendered.len() - 1];
            let mut escaped = false;
            for c in inner.chars() {
                assert!(escaped || c != '"', "{rendered}");
                escaped = !escaped && c == '\\';
            }
            assert!(!escaped, "{rendered}");
        }
        // NUL bytes are replaced with U+FFFD so emitted literals contain no NUL.
        let with_nul = Term::str("a\0b").to_string();
        assert!(!with_nul.contains('\0'));
        assert_eq!(with_nul, "\"a\u{FFFD}b\"");
    }

    #[test]
    fn integers_are_bounded() {
        assert_eq!(Term::int(MAX_INT), Ok(Term::Int(2_147_483_645)));
        assert_eq!(Term::int(MIN_INT), Ok(Term::Int(-2_147_483_646)));
        assert_eq!(
            Term::int(MAX_INT + 1),
            Err(FactError::IntOutOfRange(MAX_INT + 1))
        );
        assert_eq!(
            Term::int(MIN_INT - 1),
            Err(FactError::IntOutOfRange(MIN_INT - 1))
        );
    }

    #[test]
    fn facts_render_and_wrap() {
        let fact = Fact::new(
            "arg",
            vec![
                Term::sym("e1").unwrap(),
                Term::str("to/0"),
                Term::int(-5).unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(fact.to_string(), "arg(e1, \"to/0\", -5).");
        assert!(!fact.is_uncertain());
        let maybe = fact.clone().maybe();
        assert_eq!(maybe.to_string(), "maybe(arg(e1, \"to/0\", -5)).");
        assert!(maybe.is_uncertain());
        assert_eq!(maybe.atom(), fact.term());
        let group = Term::compound("g", vec![Term::sym("e1").unwrap()]).unwrap();
        let one = fact.clone().maybe_one(group.clone());
        assert!(one.is_uncertain());
        assert_eq!(one.atom(), fact.term());
        assert_eq!(Fact::maybe_group(group).to_string(), "maybe_group(g(e1)).");
        assert_eq!(Fact::from_term(Term::str("x")), Err(FactError::NotAnAtom));
        assert_eq!(Term::sym_or_str("Not Ident"), Term::str("Not Ident"));
        assert_eq!(Term::sym_or_str("ok"), Term::sym("ok").unwrap());
    }
}
