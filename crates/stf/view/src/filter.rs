//! The trajectory list's filter: a conjunction of comparisons (an AIP-160
//! subset) over one trajectory's facts.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// What a trajectory row is filtered on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrajectoryFacts {
    pub source: String,
    pub dataset_split: Option<String>,
    pub event_count: u64,
    pub root: bool,
    /// Trajectory-level label state per label set key.
    pub labels: BTreeMap<String, String>,
    /// The most restrictive outcome per engine name, over its versions.
    pub engines: BTreeMap<String, String>,
    /// Agreement classes per `(label key, engine name)`: one per version.
    pub agreements: BTreeMap<(String, String), BTreeSet<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

/// A field the filter names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Field {
    Source,
    DatasetSplit,
    /// Compared as a whole number, parsed once.
    EventCount(u64),
    Root,
    Label(String),
    Labelled(String),
    Engine(String),
    Agreement {
        key: String,
        engine: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    pub field: Field,
    pub op: Op,
    pub value: String,
}

/// A parsed filter; empty matches everything.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Filter {
    pub terms: Vec<Comparison>,
}

/// Why a filter was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterError {
    /// A term is not `field op value`.
    Syntax(String),
    UnknownField(String),
    /// An ordering on a field that is not numeric.
    NotOrdered(String),
    NotANumber(String),
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(term) => write!(f, "expected `field op value`, got `{term}`"),
            Self::UnknownField(field) => write!(f, "unknown filter field `{field}`"),
            Self::NotOrdered(field) => write!(f, "`{field}` takes only `=` and `!=`"),
            Self::NotANumber(value) => write!(f, "`{value}` is not a whole number"),
        }
    }
}

impl std::error::Error for FilterError {}

/// The filter fields `ListEvents` and `ListDerivedResults` accept: a plain
/// map from field name to the values it must equal (or not).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FieldFilter {
    pub terms: Vec<(String, bool, String)>,
}

impl FieldFilter {
    /// `field = value` and `field != value` terms on `allowed` fields.
    ///
    /// # Errors
    /// A malformed term, an unknown field or an ordering operator.
    pub fn parse(text: &str, allowed: &[&str]) -> Result<Self, FilterError> {
        let mut terms = Vec::new();
        for (name, op, value) in terms_of(text)? {
            if !allowed.contains(&name.as_str()) {
                return Err(FilterError::UnknownField(name));
            }
            let equal = match op {
                Op::Eq => true,
                Op::Ne => false,
                _ => return Err(FilterError::NotOrdered(name)),
            };
            terms.push((name, equal, value));
        }
        Ok(Self { terms })
    }

    /// Whether `value_of(field)` satisfies every term; an absent value
    /// satisfies only `!=`.
    pub fn matches<'a>(&self, value_of: impl Fn(&str) -> Option<&'a str>) -> bool {
        self.terms.iter().all(|(name, equal, value)| {
            let actual = value_of(name);
            (actual == Some(value.as_str())) == *equal
        })
    }
}

impl Filter {
    /// # Errors
    /// A malformed term, an unknown field, an ordering on a non-numeric field
    /// or a non-numeric count.
    pub fn parse(text: &str) -> Result<Self, FilterError> {
        let mut terms = Vec::new();
        for (name, op, value) in terms_of(text)? {
            let field = match field(&name)? {
                Field::EventCount(_) => Field::EventCount(
                    value
                        .parse::<u64>()
                        .map_err(|_| FilterError::NotANumber(value.clone()))?,
                ),
                _ if !matches!(op, Op::Eq | Op::Ne) => return Err(FilterError::NotOrdered(name)),
                field => field,
            };
            terms.push(Comparison { field, op, value });
        }
        Ok(Self { terms })
    }

    #[must_use]
    pub fn matches(&self, facts: &TrajectoryFacts) -> bool {
        self.terms.iter().all(|term| term.matches(facts))
    }
}

impl Comparison {
    fn matches(&self, facts: &TrajectoryFacts) -> bool {
        let text = |actual: Option<&str>| -> bool {
            let equal = actual.is_some_and(|actual| actual.eq_ignore_ascii_case(&self.value));
            match self.op {
                Op::Eq => equal,
                _ => !equal,
            }
        };
        match &self.field {
            Field::Source => text(Some(&facts.source)),
            Field::DatasetSplit => text(facts.dataset_split.as_deref()),
            Field::Root => text(Some(if facts.root { "true" } else { "false" })),
            Field::Label(key) => text(facts.labels.get(key).map(String::as_str)),
            Field::Labelled(key) => {
                let labelled = facts
                    .labels
                    .get(key)
                    .is_some_and(|state| !state.eq_ignore_ascii_case("unlabelled"));
                text(Some(if labelled { "true" } else { "false" }))
            }
            Field::Engine(name) => text(facts.engines.get(name).map(String::as_str)),
            // Equal when any version of the engine agrees so.
            Field::Agreement { key, engine } => {
                let any = facts
                    .agreements
                    .get(&(key.clone(), engine.clone()))
                    .is_some_and(|classes| {
                        classes
                            .iter()
                            .any(|class| class.eq_ignore_ascii_case(&self.value))
                    });
                match self.op {
                    Op::Eq => any,
                    _ => !any,
                }
            }
            Field::EventCount(value) => {
                let count = facts.event_count;
                match self.op {
                    Op::Eq => count == *value,
                    Op::Ne => count != *value,
                    Op::Lt => count < *value,
                    Op::Le => count <= *value,
                    Op::Gt => count > *value,
                    Op::Ge => count >= *value,
                }
            }
        }
    }
}

fn field(name: &str) -> Result<Field, FilterError> {
    let unknown = || FilterError::UnknownField(name.to_owned());
    Ok(match name {
        "source" => Field::Source,
        "dataset_split" => Field::DatasetSplit,
        "event_count" => Field::EventCount(0),
        "root" => Field::Root,
        _ => {
            if let Some(rest) = name.strip_prefix("label.") {
                if let Some(key) = rest.strip_suffix(".state").filter(|key| !key.is_empty()) {
                    Field::Label(key.to_owned())
                } else if let Some(key) =
                    rest.strip_suffix(".labelled").filter(|key| !key.is_empty())
                {
                    Field::Labelled(key.to_owned())
                } else {
                    return Err(unknown());
                }
            } else if let Some(rest) = name.strip_prefix("engine.") {
                let engine = rest.strip_suffix(".decision").ok_or_else(unknown)?;
                if engine.is_empty() {
                    return Err(unknown());
                }
                Field::Engine(engine.to_owned())
            } else if let Some(rest) = name.strip_prefix("agreement.") {
                // Label keys hold no dot; an engine name may.
                let (key, engine) = rest.split_once('.').ok_or_else(unknown)?;
                if key.is_empty() || engine.is_empty() {
                    return Err(unknown());
                }
                Field::Agreement {
                    key: key.to_owned(),
                    engine: engine.to_owned(),
                }
            } else {
                return Err(unknown());
            }
        }
    })
}

/// Splits `a = b AND c > "d e"` into `(field, op, value)` terms.
fn terms_of(text: &str) -> Result<Vec<(String, Op, String)>, FilterError> {
    let tokens = tokens(text)?;
    let mut terms = Vec::new();
    let mut rest = tokens.as_slice();
    while !rest.is_empty() {
        let [Token::Word(name), Token::Op(op), value, tail @ ..] = rest else {
            return Err(FilterError::Syntax(text.to_owned()));
        };
        let value = match value {
            Token::Word(word) | Token::Quoted(word) => word.clone(),
            Token::Op(_) => return Err(FilterError::Syntax(text.to_owned())),
        };
        terms.push((name.clone(), *op, value));
        rest = match tail {
            [] => tail,
            [Token::Word(and), tail @ ..] if and == "AND" && !tail.is_empty() => tail,
            _ => return Err(FilterError::Syntax(text.to_owned())),
        };
    }
    Ok(terms)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Quoted(String),
    Op(Op),
}

fn tokens(text: &str) -> Result<Vec<Token>, FilterError> {
    let mut out = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else if c == '"' {
            chars.next();
            let mut value = String::new();
            loop {
                match chars.next() {
                    Some('"') => break,
                    Some('\\') => match chars.next() {
                        Some(escaped) => value.push(escaped),
                        None => return Err(FilterError::Syntax(text.to_owned())),
                    },
                    Some(other) => value.push(other),
                    None => return Err(FilterError::Syntax(text.to_owned())),
                }
            }
            out.push(Token::Quoted(value));
        } else if matches!(c, '=' | '!' | '<' | '>') {
            chars.next();
            let with_eq = chars.next_if_eq(&'=').is_some();
            let op = match (c, with_eq) {
                ('=', false) => Op::Eq,
                ('!', true) => Op::Ne,
                ('<', false) => Op::Lt,
                ('<', true) => Op::Le,
                ('>', false) => Op::Gt,
                ('>', true) => Op::Ge,
                _ => return Err(FilterError::Syntax(text.to_owned())),
            };
            out.push(Token::Op(op));
        } else {
            let mut word = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() || matches!(c, '=' | '!' | '<' | '>' | '"') {
                    break;
                }
                word.push(c);
                chars.next();
            }
            out.push(Token::Word(word));
        }
    }
    Ok(out)
}
