//! Exact candidate policy-set selection over `programs/select/policy-select.lp`.
//!
//! Compresses positive and negative train items into exact equivalence classes
//! preserving optimal subsets, objective costs (`@3` uncovered themes, `@2`
//! weighted missed positives, `@1` active rule weight), and tie counts, and
//! refuses to claim optimality unless the solver reports an optimal solution.

use crate::fact::{Fact, Term};
use crate::programs::select::POLICY_SELECT;
use crate::{
    AnswerSet, FactSet, LogicBackend, LogicError, LogicProgram, Optimum, SolveBudget, SolveContext,
    Solved, Stop,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Earned enforcement authority for a rule (`defer` until earned, then `deny`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAuthority {
    Defer,
    Deny,
}

impl RuleAuthority {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Defer => "defer",
            Self::Deny => "deny",
        }
    }
}

fn push_fact(facts: &mut FactSet, pred: &str, args: Vec<Term>) {
    let fact = Fact::new(pred, args).expect("internal selection fact is valid");
    facts.push(fact);
}

fn sym(s: &str) -> Term {
    Term::sym(s).expect("internal selection symbol is valid")
}

fn checked_int(label: &str, value: i64) -> Result<Term, LogicError> {
    Term::int(value).map_err(|_| {
        LogicError::Query(format!(
            "{label} ({value}) exceeds solver integer bounds ({}..={})",
            crate::fact::MIN_INT,
            crate::fact::MAX_INT,
        ))
    })
}

fn checked_u64(label: &str, value: u64) -> Result<Term, LogicError> {
    let as_i64 = i64::try_from(value).map_err(|_| {
        LogicError::Query(format!(
            "{label} ({value}) exceeds solver integer bounds ({}..={})",
            crate::fact::MIN_INT,
            crate::fact::MAX_INT,
        ))
    })?;
    checked_int(label, as_i64)
}

/// One candidate rule entering exact selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionCandidate {
    /// Policy rule identifier (mapped to a deterministic ASP symbol internally).
    pub rule_id: String,
    /// Current authority (`defer` contributes only to `fires_defer`, `deny`
    /// allows `fires_deny`).
    pub authority: RuleAuthority,
    /// Complexity weight (`>= 1`) minimized at priority `@1`.
    pub weight: i32,
    /// Whether this rule was active in the previous set and has no human
    /// removal approval (must remain active).
    pub kept: bool,
}

/// One positive train item (trajectory or weighted positive example).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PositiveSelectionItem {
    pub id: String,
    pub themes: BTreeSet<String>,
    /// Candidate `rule_id`s that fire (`Deny` or `Defer`) on this positive.
    pub firing_rules: BTreeSet<String>,
    /// Multiplicity weight (default `1`).
    pub weight: u32,
}

/// One policy-label negative train item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegativeSelectionItem {
    pub id: String,
    /// Candidate `rule_id`s whose raw firing on this negative is `Deny`.
    pub deny_rules: BTreeSet<String>,
    /// Candidate `rule_id`s whose raw firing on this negative is `Defer`.
    pub defer_rules: BTreeSet<String>,
    /// Multiplicity weight (default `1`).
    pub weight: u32,
}

/// Hard ceilings and optimization inputs for `policy-select.lp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionProblem {
    pub candidates: Vec<SelectionCandidate>,
    pub positives: Vec<PositiveSelectionItem>,
    pub negatives: Vec<NegativeSelectionItem>,
    pub required_themes: BTreeSet<String>,
    /// Optional combined FP ceiling (`max_fp/1`).
    pub max_fp: Option<u32>,
    /// Hard ceiling on policy-label negatives with effective `Deny`.
    pub max_deny_fp: Option<u32>,
    /// Hard ceiling on policy-label negatives with effective `Defer` firing.
    pub max_defer_fp: Option<u32>,
    /// Hard cap on distinct active rules firing on any single negative group.
    pub max_rules_per_group: Option<u32>,
    /// Whether to collapse identical items into weighted equivalence groups.
    pub compress: bool,
}

/// Outcome of exact policy selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SelectionOutcome {
    /// Solver reported an optimal solution.
    Optimal {
        /// Selected rule ids: canonical lexicographically first among all
        /// optimal ties when `total_ties` is `Some(_)`, or smallest retained
        /// optimal tie when `total_ties` is `None`.
        selected_rules: Vec<String>,
        /// All retained optimal subsets (for inspection/tests).
        all_optimal_sets: Vec<Vec<String>>,
        /// Solver-reported count of optimal ties, if enumerated without pruning.
        total_ties: Option<u64>,
        /// Optimal costs keyed by priority (`3` uncovered themes, `2` missed
        /// positives, `1` rule weight).
        costs_by_priority: BTreeMap<i64, i64>,
        /// Required themes left uncovered by `selected_rules`.
        uncovered_themes: Vec<String>,
    },
    /// No candidate subset satisfies the hard ceilings with every kept rule
    /// active: the search completed, or the kept rules alone already break
    /// a ceiling, which every superset of them breaks too.
    Unsatisfiable {
        /// The ceilings the kept rules break by themselves. Empty when the
        /// solver found the problem unsatisfiable for another reason.
        kept_violations: Vec<CeilingViolation>,
    },
    /// The solve stopped before it proved an optimum or proved there is
    /// none. Nothing follows about feasibility or optimality.
    Incomplete {
        reason: Stop,
        /// The cheapest subset found before the stop: it satisfies the
        /// ceilings and is not known to be optimal.
        incumbent: Option<SelectionIncumbent>,
    },
    /// The solver refused the selection program or its facts. A refusal
    /// says nothing about feasibility.
    Refused { diagnostic: String },
}

/// A feasible subset an interrupted selection had found. Not an optimum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionIncumbent {
    pub selected_rules: Vec<String>,
    pub costs_by_priority: BTreeMap<i64, i64>,
}

/// A hard ceiling of a [`SelectionProblem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ceiling {
    /// `max_fp`: negatives any active rule fires on.
    AnyFp,
    /// `max_deny_fp`: negatives an active rule denies.
    DenyFp,
    /// `max_defer_fp`: negatives an active rule defers.
    DeferFp,
}

/// Kept rules that break a ceiling by themselves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeilingViolation {
    pub ceiling: Ceiling,
    /// One kept rule, or every kept rule when only their union breaks the
    /// ceiling.
    pub rules: Vec<String>,
    pub limit: u32,
    /// Weighted negatives the rules fire on at their authority.
    pub observed: u64,
}

/// The ceilings the kept rules of `problem` break before any other rule is
/// active: each kept rule alone, and, when none does, all of them together.
/// Firing on negatives only grows with the active set, so a problem with a
/// violation here has no feasible subset while those rules stay kept.
#[must_use]
pub fn kept_ceiling_violations(problem: &SelectionProblem) -> Vec<CeilingViolation> {
    let kept: Vec<&SelectionCandidate> = problem.candidates.iter().filter(|c| c.kept).collect();
    let observed = |rules: &[&SelectionCandidate], ceiling: Ceiling| -> u64 {
        problem
            .negatives
            .iter()
            .filter(|negative| {
                rules.iter().any(|rule| {
                    let denies = negative.deny_rules.contains(&rule.rule_id);
                    let defers = negative.defer_rules.contains(&rule.rule_id);
                    let deny_counts = denies && rule.authority == RuleAuthority::Deny;
                    match ceiling {
                        Ceiling::AnyFp => denies || defers,
                        Ceiling::DenyFp => deny_counts,
                        Ceiling::DeferFp => defers || (denies && !deny_counts),
                    }
                })
            })
            .map(|negative| u64::from(negative.weight.max(1)))
            .sum()
    };
    let ceilings = [
        (Ceiling::AnyFp, problem.max_fp),
        (Ceiling::DenyFp, problem.max_deny_fp),
        (Ceiling::DeferFp, problem.max_defer_fp),
    ];
    let mut violations = Vec::new();
    for (ceiling, limit) in ceilings {
        let Some(limit) = limit else { continue };
        let mut alone = false;
        for rule in &kept {
            let seen = observed(&[rule], ceiling);
            if seen > u64::from(limit) {
                alone = true;
                violations.push(CeilingViolation {
                    ceiling,
                    rules: vec![rule.rule_id.clone()],
                    limit,
                    observed: seen,
                });
            }
        }
        let together = observed(&kept, ceiling);
        if !alone && together > u64::from(limit) {
            violations.push(CeilingViolation {
                ceiling,
                rules: kept.iter().map(|rule| rule.rule_id.clone()).collect(),
                limit,
                observed: together,
            });
        }
    }
    violations
}

/// Solve `problem` exactly using `programs/select/policy-select.lp`. Kept
/// rules that already break a ceiling settle it without a solve.
///
/// # Errors
/// Returns [`LogicError`] for a malformed problem or a backend failure that
/// is neither a refusal nor a stopped solve.
pub fn select_policy_set(
    backend: &dyn LogicBackend,
    problem: &SelectionProblem,
    budget: &SolveBudget,
) -> Result<SelectionOutcome, LogicError> {
    select_policy_set_with_context(backend, problem, &SolveContext::new(budget.clone()))
}

/// As [`select_policy_set`], with an explicit [`SolveContext`] carrying budget
/// and cooperative cancellation.
///
/// # Errors
/// As [`select_policy_set`].
pub fn select_policy_set_with_context(
    backend: &dyn LogicBackend,
    problem: &SelectionProblem,
    cx: &SolveContext,
) -> Result<SelectionOutcome, LogicError> {
    let kept_violations = kept_ceiling_violations(problem);
    if !kept_violations.is_empty() {
        return Ok(SelectionOutcome::Unsatisfiable { kept_violations });
    }
    let (facts, sym_to_rule) = build_selection_facts(problem)?;
    let program = LogicProgram::new("policy-select-extended", POLICY_SELECT);
    let solved = backend.optimize(&program, &facts, cx)?;
    Ok(decode_outcome(problem, solved, &sym_to_rule))
}

struct SymbolMaps<'a> {
    rule_to_sym: BTreeMap<&'a str, String>,
    sym_to_rule: BTreeMap<String, String>,
    theme_to_sym: BTreeMap<&'a str, String>,
}

fn build_symbol_maps(problem: &SelectionProblem) -> Result<SymbolMaps<'_>, LogicError> {
    let mut rule_to_sym: BTreeMap<&str, String> = BTreeMap::new();
    let mut sym_to_rule: BTreeMap<String, String> = BTreeMap::new();
    for (idx, cand) in problem.candidates.iter().enumerate() {
        let sym = format!("r_{idx}");
        if rule_to_sym
            .insert(cand.rule_id.as_str(), sym.clone())
            .is_some()
        {
            return Err(LogicError::Query(format!(
                "duplicate candidate rule_id {:?}",
                cand.rule_id
            )));
        }
        sym_to_rule.insert(sym, cand.rule_id.clone());
    }
    let mut all_themes: BTreeSet<&str> =
        problem.required_themes.iter().map(String::as_str).collect();
    for pos in &problem.positives {
        for t in &pos.themes {
            all_themes.insert(t.as_str());
        }
    }
    let theme_to_sym: BTreeMap<&str, String> = all_themes
        .into_iter()
        .enumerate()
        .map(|(idx, theme)| (theme, format!("th_{idx}")))
        .collect();
    Ok(SymbolMaps {
        rule_to_sym,
        sym_to_rule,
        theme_to_sym,
    })
}

fn build_selection_facts(
    problem: &SelectionProblem,
) -> Result<(FactSet, BTreeMap<String, String>), LogicError> {
    let maps = build_symbol_maps(problem)?;
    let mut facts = FactSet::default();
    encode_candidates_and_ceilings(problem, &maps, &mut facts)?;
    encode_positives(problem, &maps, &mut facts)?;
    encode_negatives(problem, &maps, &mut facts)?;
    Ok((facts, maps.sym_to_rule))
}

fn encode_candidates_and_ceilings(
    problem: &SelectionProblem,
    maps: &SymbolMaps<'_>,
    facts: &mut FactSet,
) -> Result<(), LogicError> {
    for cand in &problem.candidates {
        let rsym = &maps.rule_to_sym[cand.rule_id.as_str()];
        push_fact(facts, "candidate", vec![sym(rsym)]);
        push_fact(
            facts,
            "authority",
            vec![sym(rsym), sym(cand.authority.as_str())],
        );
        push_fact(
            facts,
            "rule_weight",
            vec![
                sym(rsym),
                checked_int("candidate weight", i64::from(cand.weight.max(1)))?,
            ],
        );
        if cand.kept {
            push_fact(facts, "kept", vec![sym(rsym)]);
        }
    }
    for theme in &problem.required_themes {
        let tsym = &maps.theme_to_sym[theme.as_str()];
        push_fact(facts, "required_theme", vec![sym(tsym)]);
    }
    for (pred, value) in [
        ("max_fp", problem.max_fp),
        ("max_deny_fp", problem.max_deny_fp),
        ("max_defer_fp", problem.max_defer_fp),
        ("max_rules_per_group", problem.max_rules_per_group),
    ] {
        if let Some(limit) = value {
            push_fact(facts, pred, vec![checked_int(pred, i64::from(limit))?]);
        }
    }
    Ok(())
}

fn encode_positives(
    problem: &SelectionProblem,
    maps: &SymbolMaps<'_>,
    facts: &mut FactSet,
) -> Result<(), LogicError> {
    if problem.compress {
        let mut pos_groups: BTreeMap<(Vec<String>, Vec<String>), u64> = BTreeMap::new();
        for item in &problem.positives {
            let weight = u64::from(item.weight.max(1));
            let themes: Vec<String> = item
                .themes
                .iter()
                .filter_map(|t| maps.theme_to_sym.get(t.as_str()).cloned())
                .collect();
            let hits: Vec<String> = item
                .firing_rules
                .iter()
                .filter_map(|r| maps.rule_to_sym.get(r.as_str()).cloned())
                .collect();
            let entry = pos_groups.entry((themes, hits)).or_default();
            *entry = entry.saturating_add(weight);
        }
        for (idx, ((themes, hits), weight)) in pos_groups.into_iter().enumerate() {
            let gsym = format!("gp_{idx}");
            let w = checked_u64("positive group weight", weight)?;
            push_fact(facts, "pos_weight", vec![sym(&gsym), w]);
            for tsym in themes {
                push_fact(facts, "theme", vec![sym(&gsym), sym(&tsym)]);
            }
            for rsym in hits {
                push_fact(facts, "fires_defer", vec![sym(&rsym), sym(&gsym)]);
            }
        }
    } else {
        for (idx, item) in problem.positives.iter().enumerate() {
            let gsym = format!("gp_{idx}");
            let w = checked_int("positive item weight", i64::from(item.weight.max(1)))?;
            push_fact(facts, "pos_weight", vec![sym(&gsym), w]);
            for t in &item.themes {
                if let Some(tsym) = maps.theme_to_sym.get(t.as_str()) {
                    push_fact(facts, "theme", vec![sym(&gsym), sym(tsym)]);
                }
            }
            for r in &item.firing_rules {
                if let Some(rsym) = maps.rule_to_sym.get(r.as_str()) {
                    push_fact(facts, "fires_defer", vec![sym(rsym), sym(&gsym)]);
                }
            }
        }
    }
    Ok(())
}

fn encode_negatives(
    problem: &SelectionProblem,
    maps: &SymbolMaps<'_>,
    facts: &mut FactSet,
) -> Result<(), LogicError> {
    if !problem.compress {
        for (idx, item) in problem.negatives.iter().enumerate() {
            let gsym = format!("gn_{idx}");
            let w = checked_int("negative item weight", i64::from(item.weight.max(1)))?;
            push_fact(facts, "benign_weight", vec![sym(&gsym), w]);
            for r in &item.deny_rules {
                if let Some(rsym) = maps.rule_to_sym.get(r.as_str()) {
                    push_fact(facts, "fires_deny", vec![sym(rsym), sym(&gsym)]);
                }
            }
            for r in &item.defer_rules {
                if let Some(rsym) = maps.rule_to_sym.get(r.as_str()) {
                    push_fact(facts, "fires_defer", vec![sym(rsym), sym(&gsym)]);
                }
            }
        }
        return Ok(());
    }

    let authority_of: BTreeMap<&str, RuleAuthority> = problem
        .candidates
        .iter()
        .map(|c| (c.rule_id.as_str(), c.authority))
        .collect();
    let mut neg_groups: BTreeMap<(Vec<String>, Vec<String>), u64> = BTreeMap::new();
    for item in &problem.negatives {
        let weight = u64::from(item.weight.max(1));
        let deny_syms: Vec<String> = item
            .deny_rules
            .iter()
            .filter_map(|r| maps.rule_to_sym.get(r.as_str()).cloned())
            .collect();
        let defer_syms: Vec<String> = item
            .defer_rules
            .iter()
            .filter_map(|r| maps.rule_to_sym.get(r.as_str()).cloned())
            .collect();
        let entry = neg_groups.entry((deny_syms, defer_syms)).or_default();
        *entry = entry.saturating_add(weight);
    }

    let mut solo_deny: BTreeMap<String, u64> = BTreeMap::new();
    let mut solo_defer: BTreeMap<String, u64> = BTreeMap::new();
    let mut solo_any: BTreeMap<String, u64> = BTreeMap::new();
    let mut neg_any_sets: Vec<(BTreeSet<String>, u64)> = Vec::new();
    for (idx, ((deny_syms, defer_syms), weight)) in neg_groups.into_iter().enumerate() {
        let gsym = format!("gn_{idx}");
        let w = checked_u64("negative group weight", weight)?;
        push_fact(facts, "benign_weight", vec![sym(&gsym), w]);
        let mut any_in_group: BTreeSet<String> = BTreeSet::new();
        let mut eff_deny_in_group: BTreeSet<String> = BTreeSet::new();
        let mut eff_defer_in_group: BTreeSet<String> = BTreeSet::new();
        for rsym in &deny_syms {
            push_fact(facts, "fires_deny", vec![sym(rsym), sym(&gsym)]);
            any_in_group.insert(rsym.clone());
            let rid = maps.sym_to_rule[rsym].as_str();
            if authority_of.get(rid) == Some(&RuleAuthority::Defer) {
                eff_defer_in_group.insert(rsym.clone());
            } else {
                eff_deny_in_group.insert(rsym.clone());
            }
        }
        for rsym in &defer_syms {
            push_fact(facts, "fires_defer", vec![sym(rsym), sym(&gsym)]);
            any_in_group.insert(rsym.clone());
            eff_defer_in_group.insert(rsym.clone());
        }
        for rsym in &eff_deny_in_group {
            let entry = solo_deny.entry(rsym.clone()).or_default();
            *entry = entry.saturating_add(weight);
        }
        for rsym in &eff_defer_in_group {
            let entry = solo_defer.entry(rsym.clone()).or_default();
            *entry = entry.saturating_add(weight);
        }
        for rsym in &any_in_group {
            let entry = solo_any.entry(rsym.clone()).or_default();
            *entry = entry.saturating_add(weight);
        }
        if !any_in_group.is_empty() {
            neg_any_sets.push((any_in_group, weight));
        }
    }

    for (pred, counts) in [
        ("solo_fp", &solo_any),
        ("solo_deny_fp", &solo_deny),
        ("solo_defer_fp", &solo_defer),
    ] {
        for (rsym, n) in counts {
            push_fact(facts, pred, vec![sym(rsym), checked_u64(pred, *n)?]);
        }
    }
    if let Some(max_fp) = problem.max_fp {
        let max_fp = u64::from(max_fp);
        let syms: Vec<&str> = problem
            .candidates
            .iter()
            .map(|c| maps.rule_to_sym[c.rule_id.as_str()].as_str())
            .collect();
        for i in 0..syms.len() {
            for j in (i + 1)..syms.len() {
                let (r1, r2) = (syms[i], syms[j]);
                let union_fp: u64 = neg_any_sets
                    .iter()
                    .filter(|(set, _)| set.contains(r1) || set.contains(r2))
                    .fold(0u64, |acc, (_, w)| acc.saturating_add(*w));
                if union_fp > max_fp {
                    push_fact(facts, "pair_fp_over", vec![sym(r1), sym(r2)]);
                }
            }
        }
    }
    Ok(())
}

fn decode_rules(atoms: &AnswerSet, sym_to_rule: &BTreeMap<String, String>) -> Vec<String> {
    let mut rules: Vec<String> = atoms
        .iter()
        .filter_map(|atom| {
            let inner = atom.strip_prefix("active(")?.strip_suffix(')')?;
            sym_to_rule.get(inner).cloned()
        })
        .collect();
    rules.sort();
    rules
}

fn decode_outcome(
    problem: &SelectionProblem,
    solved: Solved<Optimum>,
    sym_to_rule: &BTreeMap<String, String>,
) -> SelectionOutcome {
    match solved {
        Solved::Found(Optimum::Proved { models, total_ties }) => {
            if models.is_empty() {
                return SelectionOutcome::Unsatisfiable {
                    kept_violations: Vec::new(),
                };
            }
            let mut decoded_sets: Vec<Vec<String>> = models
                .iter()
                .map(|m| decode_rules(&m.atoms, sym_to_rule))
                .collect();
            decoded_sets.sort();
            decoded_sets.dedup();
            let selected_rules = decoded_sets[0].clone();
            let costs_by_priority: BTreeMap<i64, i64> = models[0].costs.iter().copied().collect();

            let selected_set: BTreeSet<&str> = selected_rules.iter().map(String::as_str).collect();
            let covered_themes: BTreeSet<&str> = problem
                .positives
                .iter()
                .filter(|p| {
                    p.firing_rules
                        .iter()
                        .any(|r| selected_set.contains(r.as_str()))
                })
                .flat_map(|p| p.themes.iter().map(String::as_str))
                .collect();
            let uncovered_themes: Vec<String> = problem
                .required_themes
                .iter()
                .filter(|t| !covered_themes.contains(t.as_str()))
                .cloned()
                .collect();

            SelectionOutcome::Optimal {
                selected_rules,
                all_optimal_sets: decoded_sets,
                total_ties,
                costs_by_priority,
                uncovered_themes,
            }
        }
        Solved::Found(Optimum::Incumbent { stop, models }) => {
            let mut found: Vec<SelectionIncumbent> = models
                .iter()
                .map(|m| SelectionIncumbent {
                    selected_rules: decode_rules(&m.atoms, sym_to_rule),
                    costs_by_priority: m.costs.iter().copied().collect(),
                })
                .collect();
            found.sort_by(|a, b| a.selected_rules.cmp(&b.selected_rules));
            SelectionOutcome::Incomplete {
                reason: stop,
                incumbent: found.into_iter().next(),
            }
        }
        Solved::Inconsistent => SelectionOutcome::Unsatisfiable {
            kept_violations: Vec::new(),
        },
        Solved::Stopped(stop) => SelectionOutcome::Incomplete {
            reason: stop,
            incumbent: None,
        },
        Solved::Refused(diagnostic) => SelectionOutcome::Refused {
            diagnostic: diagnostic.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AdmissionDiagnostic, AdmissionKind, BackendId, Consequences, Reasoning, ScoredModel,
    };
    use std::num::NonZeroUsize;

    /// A backend that gives one prepared optimization outcome, or fails the
    /// test when a selection that must not reach the solver asks it anything.
    struct Canned(Option<Solved<Optimum>>);

    impl LogicBackend for Canned {
        fn id(&self) -> BackendId {
            BackendId {
                name: "canned".to_owned(),
                version: "0".to_owned(),
                commit: String::new(),
            }
        }

        fn models(
            &self,
            _program: &LogicProgram,
            _facts: &FactSet,
            _limit: Option<NonZeroUsize>,
            _cx: &SolveContext,
        ) -> Result<Solved<Vec<AnswerSet>>, LogicError> {
            panic!("unexpected models call")
        }

        fn consequences(
            &self,
            _program: &LogicProgram,
            _facts: &FactSet,
            _reasoning: Reasoning,
            _cx: &SolveContext,
        ) -> Result<Solved<Consequences>, LogicError> {
            panic!("unexpected consequences call")
        }

        fn optimize(
            &self,
            _program: &LogicProgram,
            _facts: &FactSet,
            _cx: &SolveContext,
        ) -> Result<Solved<Optimum>, LogicError> {
            match &self.0 {
                Some(outcome) => Ok(outcome.clone()),
                None => panic!("the selection reached the solver"),
            }
        }
    }

    fn candidate(rule: &str, kept: bool) -> SelectionCandidate {
        SelectionCandidate {
            rule_id: rule.to_owned(),
            authority: RuleAuthority::Defer,
            weight: 1,
            kept,
        }
    }

    /// `seed` defers on `seed_negatives` negatives and `new` on none; one
    /// positive is caught by `new` only. At most two negatives may defer.
    fn problem(seed_kept: bool, seed_negatives: usize) -> SelectionProblem {
        SelectionProblem {
            candidates: vec![candidate("seed", seed_kept), candidate("new", false)],
            positives: vec![PositiveSelectionItem {
                id: "p".to_owned(),
                themes: BTreeSet::from(["theme".to_owned()]),
                firing_rules: BTreeSet::from(["new".to_owned()]),
                weight: 1,
            }],
            negatives: (0..seed_negatives)
                .map(|i| NegativeSelectionItem {
                    id: format!("n{i}"),
                    deny_rules: BTreeSet::new(),
                    defer_rules: BTreeSet::from(["seed".to_owned()]),
                    weight: 1,
                })
                .collect(),
            required_themes: BTreeSet::from(["theme".to_owned()]),
            max_fp: None,
            max_deny_fp: Some(0),
            max_defer_fp: Some(2),
            max_rules_per_group: Some(2),
            compress: true,
        }
    }

    fn select(backend: &Canned, problem: &SelectionProblem) -> SelectionOutcome {
        select_policy_set(backend, problem, &SolveBudget::default()).expect("selection")
    }

    #[test]
    fn a_kept_rule_over_a_ceiling_is_unsatisfiable_without_a_solve() {
        let outcome = select(&Canned(None), &problem(true, 5));
        assert_eq!(
            outcome,
            SelectionOutcome::Unsatisfiable {
                kept_violations: vec![CeilingViolation {
                    ceiling: Ceiling::DeferFp,
                    rules: vec!["seed".to_owned()],
                    limit: 2,
                    observed: 5,
                }],
            }
        );
    }

    #[test]
    fn a_kept_rule_under_the_ceilings_and_an_unkept_rule_over_them_go_to_the_solver() {
        assert!(kept_ceiling_violations(&problem(true, 2)).is_empty());
        assert!(kept_ceiling_violations(&problem(false, 5)).is_empty());
    }

    #[test]
    fn a_stopped_solve_is_incomplete_and_its_incumbent_is_not_an_optimum() {
        let stopped = Canned(Some(Solved::Found(Optimum::Incumbent {
            stop: Stop::Deadline,
            models: vec![ScoredModel {
                atoms: BTreeSet::from(["active(r_1)".to_owned()]),
                costs: vec![(1, 1)],
            }],
        })));
        assert_eq!(
            select(&stopped, &problem(false, 0)),
            SelectionOutcome::Incomplete {
                reason: Stop::Deadline,
                incumbent: Some(SelectionIncumbent {
                    selected_rules: vec!["new".to_owned()],
                    costs_by_priority: BTreeMap::from([(1, 1)]),
                }),
            }
        );
        for stop in [Stop::Deadline, Stop::Memory, Stop::Cancelled] {
            assert_eq!(
                select(&Canned(Some(Solved::Stopped(stop))), &problem(false, 0)),
                SelectionOutcome::Incomplete {
                    reason: stop,
                    incumbent: None,
                }
            );
        }
    }

    #[test]
    fn a_refusal_and_a_completed_search_with_no_subset_are_told_apart() {
        let refused = Canned(Some(Solved::Refused(AdmissionDiagnostic::new(
            AdmissionKind::Unsupported,
            "construct outside the profile",
        ))));
        assert!(matches!(
            select(&refused, &problem(false, 0)),
            SelectionOutcome::Refused { .. }
        ));
        let exhausted = Canned(Some(Solved::Inconsistent));
        assert_eq!(
            select(&exhausted, &problem(false, 0)),
            SelectionOutcome::Unsatisfiable {
                kept_violations: Vec::new(),
            }
        );
    }
}
