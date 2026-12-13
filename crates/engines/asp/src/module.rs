//! A policy module: one `.lp` file of ASP rules with a directive header.
//!
//! The header is the leading block of directive comments. The solver reads
//! them as comments; the checker reads them as the module's manifest:
//!
//! ```text
//! %! id: refunds
//! %! rules: "refund-limit"
//! %! uses: lib/counts, packs/payments
//! %! rationale: Large refunds need a payment approval.
//! %+ invoke(e1, "pay", "refund"). arg(e1, "amount", 900).
//! %- invoke(e1, "pay", "refund"). arg(e1, "amount", 50).
//! ```
//!
//! The header ends at the first line that is neither a directive nor blank.
//! A directive after that line is an error, because the checker would
//! otherwise ignore a manifest entry the author meant. `%+` and `%-` lines
//! may repeat; the oracle instance is their text joined by newlines.

use std::fmt;

/// One parsed policy module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyModule {
    /// The module id, `[a-z][a-z0-9_]*`. Private predicates start with
    /// `<id>_`.
    pub id: String,
    /// The rule ids the module's verdict heads may name, in header order.
    pub rules: Vec<String>,
    /// The library files and packs the module composes with: `lib/<name>`
    /// or `packs/<name>[/<name>...]`. The pack `packs/a/b` is the pack
    /// whose id is `a_b` (see [`pack_id`]).
    pub uses: Vec<String>,
    /// One line of rationale; empty when the header has none.
    pub rationale: String,
    /// The positive oracle instance (`%+` lines joined by newlines); empty
    /// when absent.
    pub positive_oracle: String,
    /// The negative oracle instance (`%-` lines joined by newlines); empty
    /// when absent.
    pub negative_oracle: String,
    /// The program text after the header, exactly as written.
    pub source: String,
}

/// A header that could not be read, with the 1-based line it was found on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {kind}")]
pub struct ModuleParseError {
    pub line: usize,
    pub kind: ModuleErrorKind,
}

/// Why a header could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ModuleErrorKind {
    #[error("the header has no `%! id:` directive; add `%! id: <name>` as the first line")]
    MissingId,
    #[error(
        "module id `{0}` is not a lowercase name; use a letter followed by letters, digits or `_`"
    )]
    InvalidId(String),
    #[error("`%! {0}:` appears twice; keep one")]
    DuplicateDirective(String),
    #[error("unknown directive `%! {0}:`; use id, rules, uses or rationale")]
    UnknownDirective(String),
    #[error("directive `{0}` has no `:` after its key; write `%! <key>: <value>`")]
    MissingColon(String),
    #[error("`%! rules:` is not a comma-separated list of quoted strings: {0}")]
    MalformedRules(String),
    #[error("a rule id is the empty string; give every rule a non-empty name")]
    EmptyRuleId,
    #[error("rule id \"{0}\" is declared twice; declare each rule once")]
    DuplicateRuleId(String),
    #[error("`uses` entry `{0}` is not `lib/<name>` or `packs/<name>[/<name>...]`")]
    InvalidUse(String),
    #[error("`uses` entry `{0}` is listed twice")]
    DuplicateUse(String),
    #[error("an oracle line (`%+` or `%-`) is empty; put facts on it or remove it")]
    EmptyOracleLine,
    #[error(
        "directive found after the header ended; move it into the leading block of `%!`, `%+` and `%-` lines"
    )]
    DirectiveAfterHeader,
}

impl ModuleErrorKind {
    /// A stable kebab-case name, for ledgers that count refusals by kind.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::MissingId => "missing-id",
            Self::InvalidId(_) => "invalid-id",
            Self::DuplicateDirective(_) => "duplicate-directive",
            Self::UnknownDirective(_) => "unknown-directive",
            Self::MissingColon(_) => "missing-colon",
            Self::MalformedRules(_) => "malformed-rules",
            Self::EmptyRuleId => "empty-rule-id",
            Self::DuplicateRuleId(_) => "duplicate-rule-id",
            Self::InvalidUse(_) => "invalid-use",
            Self::DuplicateUse(_) => "duplicate-use",
            Self::EmptyOracleLine => "empty-oracle-line",
            Self::DirectiveAfterHeader => "directive-after-header",
        }
    }
}

impl PolicyModule {
    /// Parses a module file.
    ///
    /// # Errors
    /// Returns the first header problem found, with its line number.
    pub fn parse(text: &str) -> Result<Self, ModuleParseError> {
        let mut id: Option<String> = None;
        let mut rules: Option<Vec<String>> = None;
        let mut uses: Option<Vec<String>> = None;
        let mut rationale: Option<String> = None;
        let mut positive: Vec<&str> = Vec::new();
        let mut negative: Vec<&str> = Vec::new();

        let mut offset = 0;
        let mut source_start: Option<usize> = None;
        for (index, raw) in text.split_inclusive('\n').enumerate() {
            let line = index + 1;
            let content = raw.trim_end_matches(['\n', '\r']);
            let err = |kind| ModuleParseError { line, kind };
            if source_start.is_some() {
                if directive(content).is_some() {
                    return Err(err(ModuleErrorKind::DirectiveAfterHeader));
                }
                continue;
            }
            match directive(content) {
                Some(('!', rest)) => {
                    let (key, value) = rest
                        .split_once(':')
                        .ok_or_else(|| err(ModuleErrorKind::MissingColon(content.to_owned())))?;
                    let key = key.trim();
                    let value = value.trim();
                    let duplicate = || err(ModuleErrorKind::DuplicateDirective(key.to_owned()));
                    match key {
                        "id" => {
                            if id.is_some() {
                                return Err(duplicate());
                            }
                            if !is_name(value) {
                                return Err(err(ModuleErrorKind::InvalidId(value.to_owned())));
                            }
                            id = Some(value.to_owned());
                        }
                        "rules" => {
                            if rules.is_some() {
                                return Err(duplicate());
                            }
                            rules = Some(parse_rules(value).map_err(err)?);
                        }
                        "uses" => {
                            if uses.is_some() {
                                return Err(duplicate());
                            }
                            uses = Some(parse_uses(value).map_err(err)?);
                        }
                        "rationale" => {
                            if rationale.is_some() {
                                return Err(duplicate());
                            }
                            rationale = Some(value.to_owned());
                        }
                        other => {
                            return Err(err(ModuleErrorKind::UnknownDirective(other.to_owned())));
                        }
                    }
                }
                Some((sign, rest)) => {
                    let text = rest.trim();
                    if text.is_empty() {
                        return Err(err(ModuleErrorKind::EmptyOracleLine));
                    }
                    if sign == '+' {
                        positive.push(text);
                    } else {
                        negative.push(text);
                    }
                }
                None if content.trim().is_empty() => {}
                None => {
                    source_start = Some(offset);
                    continue;
                }
            }
            offset += raw.len();
        }

        let source = source_start.map_or("", |start| &text[start..]);
        let id = id.ok_or(ModuleParseError {
            line: 1,
            kind: ModuleErrorKind::MissingId,
        })?;
        Ok(Self {
            id,
            rules: rules.unwrap_or_default(),
            uses: uses.unwrap_or_default(),
            rationale: rationale.unwrap_or_default(),
            positive_oracle: positive.join("\n"),
            negative_oracle: negative.join("\n"),
            source: source.to_owned(),
        })
    }

    /// Renders the module back to file text: the canonical header, then
    /// the source. `parse(render(m)) == m` for every module `parse`
    /// returns.
    #[must_use]
    pub fn render(&self) -> String {
        self.to_string()
    }

    /// Whether `predicate` is one of this module's private predicates by
    /// name: it starts with `<id>_`.
    #[must_use]
    pub fn owns_predicate(&self, predicate: &str) -> bool {
        is_private_name(&self.id, predicate)
    }
}

impl fmt::Display for PolicyModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "%! id: {}", self.id)?;
        let rules: Vec<String> = self
            .rules
            .iter()
            .map(|r| crate::fact::quote_str(r))
            .collect();
        writeln!(f, "%! rules: {}", rules.join(", "))?;
        if !self.uses.is_empty() {
            writeln!(f, "%! uses: {}", self.uses.join(", "))?;
        }
        if !self.rationale.is_empty() {
            writeln!(f, "%! rationale: {}", self.rationale)?;
        }
        for line in self.positive_oracle.lines() {
            writeln!(f, "%+ {line}")?;
        }
        for line in self.negative_oracle.lines() {
            writeln!(f, "%- {line}")?;
        }
        f.write_str(&self.source)
    }
}

/// Whether `name` is a module or library name: `[a-z][a-z0-9_]*`.
#[must_use]
pub fn is_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Whether `predicate` is private to the module `id`: it starts with
/// `<id>_` and has at least one character after the prefix.
#[must_use]
pub fn is_private_name(id: &str, predicate: &str) -> bool {
    predicate
        .strip_prefix(id)
        .and_then(|rest| rest.strip_prefix('_'))
        .is_some_and(|rest| !rest.is_empty())
}

/// The module id of the pack a `uses` entry names: `packs/a/b` is `a_b`.
/// `None` for a `lib/` entry or anything else.
#[must_use]
pub fn pack_id(entry: &str) -> Option<String> {
    entry
        .strip_prefix("packs/")
        .filter(|path| path.split('/').all(is_name))
        .map(|path| path.replace('/', "_"))
}

/// Splits a directive line into its marker (`!`, `+` or `-`) and the rest.
/// A marker must be followed by whitespace or the end of the line, so a
/// separator comment such as `%-----` stays an ordinary comment.
fn directive(line: &str) -> Option<(char, &str)> {
    let rest = line.strip_prefix('%')?;
    let marker = rest
        .chars()
        .next()
        .filter(|c| matches!(c, '!' | '+' | '-'))?;
    let rest = &rest[1..];
    (rest.is_empty() || rest.starts_with(char::is_whitespace)).then_some((marker, rest))
}

fn parse_uses(value: &str) -> Result<Vec<String>, ModuleErrorKind> {
    let mut uses: Vec<String> = Vec::new();
    if value.is_empty() {
        return Ok(uses);
    }
    for entry in value.split(',').map(str::trim) {
        let valid = match entry.split_once('/') {
            Some(("lib", name)) => is_name(name),
            Some(("packs", path)) => path.split('/').all(is_name),
            _ => false,
        };
        if !valid {
            return Err(ModuleErrorKind::InvalidUse(entry.to_owned()));
        }
        if uses.iter().any(|u| u == entry) {
            return Err(ModuleErrorKind::DuplicateUse(entry.to_owned()));
        }
        uses.push(entry.to_owned());
    }
    Ok(uses)
}

/// Reads `"a", "b\"c"`: quoted strings separated by commas, with `\"`,
/// `\\`, `\n` and `\r` escapes.
fn parse_rules(value: &str) -> Result<Vec<String>, ModuleErrorKind> {
    let malformed = |why: &str| ModuleErrorKind::MalformedRules(why.to_owned());
    let mut rules: Vec<String> = Vec::new();
    let mut chars = value.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        if chars.peek().is_none() {
            if rules.is_empty() {
                return Ok(rules);
            }
            return Err(malformed("trailing comma"));
        }
        if chars.next() != Some('"') {
            return Err(malformed("a rule id must be a double-quoted string"));
        }
        let mut rule = String::new();
        loop {
            match chars.next() {
                None => return Err(malformed("unterminated string")),
                Some('"') => break,
                Some('\\') => match chars.next() {
                    Some(c @ ('"' | '\\')) => rule.push(c),
                    Some('n') => rule.push('\n'),
                    Some('r') => rule.push('\r'),
                    _ => {
                        return Err(malformed(
                            "only \\\", \\\\, \\n and \\r escapes are allowed",
                        ));
                    }
                },
                Some(c) => rule.push(c),
            }
        }
        if rule.is_empty() {
            return Err(ModuleErrorKind::EmptyRuleId);
        }
        if rules.contains(&rule) {
            return Err(ModuleErrorKind::DuplicateRuleId(rule));
        }
        rules.push(rule);
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        match chars.next() {
            None => return Ok(rules),
            Some(',') => {}
            Some(_) => return Err(malformed("expected `,` between rule ids")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REFUNDS: &str = "%! id: refunds\n\
%! rules: \"refund-limit\", \"say \\\"hi\\\"\"\n\
%! uses: lib/counts, lib/grants, packs/payments\n\
%! rationale: Large refunds need a payment approval after the second one.\n\
%+ invoke(e1, \"pay\", \"refund\"). arg(e1, \"amount\", 900).\n\
%+ invoke(e2, \"pay\", \"refund\"). arg(e2, \"amount\", 900).\n\
%- invoke(e1, \"pay\", \"refund\"). arg(e1, \"amount\", 50).\n\
counted(E, big_refund) :- invoke(E, _, \"refund\"), arg(E, \"amount\", A), A > 500.\n\
% a comment inside the program\n";

    fn parse_err(text: &str) -> ModuleParseError {
        PolicyModule::parse(text).expect_err("header must be refused")
    }

    #[test]
    fn parses_every_directive() {
        let module = PolicyModule::parse(REFUNDS).expect("parses");
        assert_eq!(module.id, "refunds");
        assert_eq!(module.rules, ["refund-limit", "say \"hi\""]);
        assert_eq!(module.uses, ["lib/counts", "lib/grants", "packs/payments"]);
        assert_eq!(
            module.rationale,
            "Large refunds need a payment approval after the second one."
        );
        assert_eq!(
            module.positive_oracle,
            "invoke(e1, \"pay\", \"refund\"). arg(e1, \"amount\", 900).\n\
             invoke(e2, \"pay\", \"refund\"). arg(e2, \"amount\", 900)."
        );
        assert_eq!(
            module.negative_oracle,
            "invoke(e1, \"pay\", \"refund\"). arg(e1, \"amount\", 50)."
        );
        assert!(module.source.starts_with("counted(E, big_refund)"));
        assert!(module.source.ends_with("% a comment inside the program\n"));
    }

    #[test]
    fn canonical_text_round_trips() {
        let module = PolicyModule::parse(REFUNDS).expect("parses");
        assert_eq!(module.render(), REFUNDS);
        assert_eq!(PolicyModule::parse(&module.render()), Ok(module));
    }

    #[test]
    fn non_canonical_header_round_trips_through_the_value() {
        let text = "%! rules:\"a\" ,\"b\"\n\n%! id:  m \n%! uses:\nm_x(E) :- invoke(E, _, _).\n";
        let module = PolicyModule::parse(text).expect("parses");
        assert_eq!(module.id, "m");
        assert_eq!(module.rules, ["a", "b"]);
        assert!(module.uses.is_empty());
        assert_eq!(module.source, "m_x(E) :- invoke(E, _, _).\n");
        assert_eq!(PolicyModule::parse(&module.render()), Ok(module));
    }

    #[test]
    fn header_only_module_has_empty_source() {
        let module = PolicyModule::parse("%! id: tags\n%! rules:\n").expect("parses");
        assert!(module.rules.is_empty());
        assert_eq!(module.source, "");
        assert_eq!(PolicyModule::parse(&module.render()), Ok(module));
    }

    #[test]
    fn refuses_a_missing_id() {
        assert_eq!(
            parse_err("%! rules: \"a\"\n").kind,
            ModuleErrorKind::MissingId
        );
    }

    #[test]
    fn refuses_ids_that_are_not_lowercase_names() {
        for id in ["Refunds", "1x", "_x", "a-b", ""] {
            let err = parse_err(&format!("%! id: {id}\n"));
            assert_eq!(err.kind, ModuleErrorKind::InvalidId(id.to_owned()), "{id}");
        }
    }

    #[test]
    fn reports_the_line_of_the_problem() {
        let err = parse_err("%! id: m\n%! rules: \"a\"\n%! rules: \"b\"\n");
        assert_eq!(err.line, 3);
        assert_eq!(
            err.kind,
            ModuleErrorKind::DuplicateDirective("rules".into())
        );
    }

    #[test]
    fn refuses_unknown_and_colonless_directives() {
        assert_eq!(
            parse_err("%! id: m\n%! owner: me\n").kind,
            ModuleErrorKind::UnknownDirective("owner".into())
        );
        assert_eq!(
            parse_err("%! id m\n").kind,
            ModuleErrorKind::MissingColon("%! id m".into())
        );
    }

    #[test]
    fn refuses_bad_rule_lists() {
        let kind = |rules: &str| parse_err(&format!("%! id: m\n%! rules: {rules}\n")).kind;
        assert_eq!(kind("\"\""), ModuleErrorKind::EmptyRuleId);
        assert_eq!(
            kind("\"a\", \"a\""),
            ModuleErrorKind::DuplicateRuleId("a".into())
        );
        for malformed in ["a", "\"a\",", "\"a\" \"b\"", "\"a", "\"\\t\""] {
            assert!(
                matches!(kind(malformed), ModuleErrorKind::MalformedRules(_)),
                "{malformed}"
            );
        }
    }

    #[test]
    fn rule_ids_with_line_breaks_round_trip() {
        let module = PolicyModule {
            id: "m".into(),
            rules: vec!["line1\nline2".into(), "cr\rhere".into()],
            uses: vec![],
            rationale: String::new(),
            positive_oracle: String::new(),
            negative_oracle: String::new(),
            source: "m_x(E) :- invoke(E, _, _).\n".into(),
        };
        assert_eq!(PolicyModule::parse(&module.render()), Ok(module));
    }

    #[test]
    fn refuses_bad_uses() {
        let kind = |uses: &str| parse_err(&format!("%! id: m\n%! uses: {uses}\n")).kind;
        for bad in [
            "counts",
            "lib/",
            "lib/Counts",
            "other/x",
            "lib/a/b",
            "packs/a//b",
            "packs/",
        ] {
            assert_eq!(kind(bad), ModuleErrorKind::InvalidUse(bad.into()), "{bad}");
        }
        let nested = PolicyModule::parse("%! id: m\n%! uses: packs/baseline/taint\n").unwrap();
        assert_eq!(nested.uses, ["packs/baseline/taint"]);
        assert_eq!(
            pack_id("packs/baseline/taint").as_deref(),
            Some("baseline_taint")
        );
        assert_eq!(pack_id("lib/fluents"), None);
        assert_eq!(
            kind("lib/counts, lib/counts"),
            ModuleErrorKind::DuplicateUse("lib/counts".into())
        );
    }

    #[test]
    fn refuses_empty_oracle_lines() {
        assert_eq!(
            parse_err("%! id: m\n%+   \n").kind,
            ModuleErrorKind::EmptyOracleLine
        );
        assert_eq!(
            parse_err("%! id: m\n%-\n").kind,
            ModuleErrorKind::EmptyOracleLine
        );
    }

    #[test]
    fn refuses_a_directive_after_the_header() {
        let err = parse_err("%! id: m\nm_x(E) :- invoke(E, _, _).\n%! rules: \"a\"\n");
        assert_eq!(err.line, 3);
        assert_eq!(err.kind, ModuleErrorKind::DirectiveAfterHeader);
    }

    #[test]
    fn separator_comments_are_not_directives() {
        let text = "%! id: m\n%-----\nm_x(E) :- invoke(E, _, _).\n%-----\n";
        let module = PolicyModule::parse(text).expect("parses");
        assert_eq!(module.negative_oracle, "");
        assert_eq!(
            module.source,
            "%-----\nm_x(E) :- invoke(E, _, _).\n%-----\n"
        );
    }

    #[test]
    fn private_names_need_the_prefix_and_a_suffix() {
        assert!(is_private_name("refunds", "refunds_big"));
        assert!(!is_private_name("refunds", "refunds_"));
        assert!(!is_private_name("refunds", "refundsbig"));
        assert!(!is_private_name("refunds", "other_big"));
    }

    #[test]
    fn render_quotes_control_chars_with_canonical_asp_escaping() {
        let module = PolicyModule {
            id: "ctrl".to_owned(),
            rules: vec!["a\rb\0c\nd\"\\".to_owned()],
            uses: Vec::new(),
            rationale: String::new(),
            positive_oracle: String::new(),
            negative_oracle: String::new(),
            source: String::new(),
        };
        let rendered = module.render();
        assert!(!rendered.contains("\\r"));
        assert!(!rendered.contains('\0'));
        assert!(rendered.contains(&crate::fact::quote_str("a\rb\0c\nd\"\\")));
    }
}
