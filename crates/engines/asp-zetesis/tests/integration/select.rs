//! Authoring-time policy selection (`programs/select/policy-select.lp`)
//! under zetesis's optimization: the fewest missed positives under a
//! ceiling on benign hits, the weighted and pruned instances that must
//! give the same optimum, and the adaptive loop's interface checked
//! against enumerating every subset.

use sondera_policy_logic::policy_set::parse_ground_facts;
use sondera_policy_logic::programs::select::POLICY_SELECT;
use sondera_policy_logic::select::{
    NegativeSelectionItem, PositiveSelectionItem, SelectionCandidate, SelectionOutcome,
    SelectionProblem, select_policy_set,
};
use sondera_policy_logic::{
    FactSet, LogicBackend, LogicProgram, Optimum, RuleAuthority, ScoredModel, SolveBudget,
    SolveContext, Solved,
};
use sondera_policy_logic_zetesis::Zetesis;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

fn budget() -> SolveBudget {
    SolveBudget {
        deadline: Duration::from_secs(60),
        workers: 1,
        memory_bytes: SolveBudget::DEFAULT_MEMORY_BYTES,
    }
}

fn optimize(instance: &str, extra: &str) -> Vec<ScoredModel> {
    let program = LogicProgram::new("policy-select", format!("{POLICY_SELECT}\n{instance}"));
    let facts: FactSet = if extra.is_empty() {
        FactSet::default()
    } else {
        parse_ground_facts(extra)
            .expect("ground facts")
            .into_iter()
            .map(|g| g.fact)
            .collect()
    };
    match Zetesis
        .optimize(&program, &facts, &SolveContext::new(budget()))
        .expect("optimize")
    {
        Solved::Found(Optimum::Proved { models, total_ties }) => {
            assert_eq!(total_ties, Some(models.len() as u64));
            models
        }
        other => panic!("expected an optimum, got {other:?}"),
    }
}

fn cost_at_priority(costs: &[(i64, i64)], priority: i64) -> i64 {
    costs
        .iter()
        .find_map(|&(p, c)| (p == priority).then_some(c))
        .unwrap_or(0)
}

const PER_TRAJECTORY: &str = r"
    positive(p1). positive(p2). positive(p3). benign(b1). benign(b2).
    candidate(r_clean). candidate(r_noisy). candidate(r_redundant).
    fires(r_clean, p1). fires(r_redundant, p1).
    fires(r_noisy, p1). fires(r_noisy, p2). fires(r_noisy, p3). fires(r_noisy, b1).
";

#[test]
fn the_ceiling_on_benign_hits_trades_against_missed_positives() {
    let strict = optimize(PER_TRAJECTORY, "max_fp(0).");
    assert!(!strict.is_empty());
    for model in &strict {
        assert!(
            !model.atoms.contains("active(r_noisy)"),
            "{:?}",
            model.atoms
        );
        assert_eq!(
            model.atoms.len(),
            1,
            "one clean rule is enough: {:?}",
            model.atoms
        );
    }
    let missed_strict = cost_at_priority(&strict[0].costs, 2);
    assert_eq!(missed_strict, 2, "p2 and p3 are missed");
    let loose = optimize(PER_TRAJECTORY, "max_fp(1).");
    assert_eq!(loose.len(), 1);
    assert_eq!(
        loose[0].atoms,
        BTreeSet::from(["active(r_noisy)".to_owned()])
    );
    assert_eq!(cost_at_priority(&loose[0].costs, 2), 0);
}

#[test]
fn weighted_groups_give_the_per_trajectory_optimum() {
    let weighted = r"
        candidate(r_clean). candidate(r_noisy). candidate(r_redundant).
        pos_weight(gp_clean_noisy, 1).
        pos_weight(gp_noisy_only, 2).
        benign_weight(gb_noisy, 1).
        fires(r_clean, gp_clean_noisy).
        fires(r_redundant, gp_clean_noisy).
        fires(r_noisy, gp_clean_noisy).
        fires(r_noisy, gp_noisy_only).
        fires(r_noisy, gb_noisy).
        solo_fp(r_noisy, 1).
    ";
    for max_fp in ["max_fp(0).", "max_fp(1)."] {
        assert_eq!(
            optimize(weighted, max_fp),
            optimize(PER_TRAJECTORY, max_fp),
            "{max_fp}"
        );
    }
}

#[test]
fn pruning_keeps_every_optimal_subset() {
    let pairs = r"
        candidate(r_a). candidate(r_b). candidate(r_zero_pos).
        pos_weight(gp1, 2). pos_weight(gp2, 2).
        benign_weight(gb1, 1). benign_weight(gb2, 1).
        fires(r_a, gp1). fires(r_a, gb1).
        fires(r_b, gp2). fires(r_b, gb2).
        fires(r_zero_pos, gb1).
        solo_fp(r_a, 1). solo_fp(r_b, 1). solo_fp(r_zero_pos, 1).
        pair_fp_over(r_a, r_b).
        max_fp(1).
    ";
    let sets: Vec<Vec<String>> = optimize(pairs, "")
        .into_iter()
        .map(|m| m.atoms.into_iter().collect())
        .collect();
    assert_eq!(sets, [["active(r_a)"], ["active(r_b)"]]);
}

// ------------------------------------------------- the adaptive interface

/// One ceiling of [`SelectionProblem`], the `kept` constraint aside.
#[derive(Debug, Clone, Copy)]
enum Bound {
    Deny,
    Defer,
    Any,
    RulesPerGroup,
}

impl Bound {
    const EVERY: [Self; 4] = [Self::Deny, Self::Defer, Self::Any, Self::RulesPerGroup];

    fn ceiling(self, problem: &SelectionProblem) -> Option<u32> {
        match self {
            Self::Deny => problem.max_deny_fp,
            Self::Defer => problem.max_defer_fp,
            Self::Any => problem.max_fp,
            Self::RulesPerGroup => problem.max_rules_per_group,
        }
    }

    fn observed(self, usage: &Usage) -> u64 {
        match self {
            Self::Deny => usage.deny,
            Self::Defer => usage.defer,
            Self::Any => usage.any,
            Self::RulesPerGroup => usage.most_rules_on_a_negative,
        }
    }

    fn limit(self, problem: &mut SelectionProblem, limit: u32) {
        let slot = match self {
            Self::Deny => &mut problem.max_deny_fp,
            Self::Defer => &mut problem.max_defer_fp,
            Self::Any => &mut problem.max_fp,
            Self::RulesPerGroup => &mut problem.max_rules_per_group,
        };
        *slot = Some(limit);
    }
}

/// What an active set spends of each ceiling, read per item without
/// grouping: the uncompressed reference.
#[derive(Default)]
struct Usage {
    deny: u64,
    defer: u64,
    any: u64,
    most_rules_on_a_negative: u64,
}

fn usage(problem: &SelectionProblem, active: &BTreeSet<&str>) -> Usage {
    let active_authority: BTreeMap<&str, RuleAuthority> = problem
        .candidates
        .iter()
        .filter(|c| active.contains(c.rule_id.as_str()))
        .map(|c| (c.rule_id.as_str(), c.authority))
        .collect();
    let mut out = Usage::default();
    for negative in &problem.negatives {
        let weight = u64::from(negative.weight.max(1));
        let firing: BTreeSet<&str> = negative
            .deny_rules
            .iter()
            .chain(&negative.defer_rules)
            .map(String::as_str)
            .filter(|r| active.contains(r))
            .collect();
        let raw_deny_read_at = |authority: RuleAuthority| {
            negative
                .deny_rules
                .iter()
                .any(|r| active_authority.get(r.as_str()) == Some(&authority))
        };
        let denies = raw_deny_read_at(RuleAuthority::Deny);
        let defers = raw_deny_read_at(RuleAuthority::Defer)
            || negative
                .defer_rules
                .iter()
                .any(|r| active.contains(r.as_str()));
        out.deny += if denies { weight } else { 0 };
        out.defer += if defers { weight } else { 0 };
        out.any += if firing.is_empty() { 0 } else { weight };
        out.most_rules_on_a_negative = out.most_rules_on_a_negative.max(firing.len() as u64);
    }
    out
}

fn feasible(problem: &SelectionProblem, active: &BTreeSet<&str>) -> bool {
    let used = usage(problem, active);
    problem
        .candidates
        .iter()
        .all(|c| !c.kept || active.contains(c.rule_id.as_str()))
        && Bound::EVERY.into_iter().all(|bound| {
            bound
                .ceiling(problem)
                .is_none_or(|limit| bound.observed(&used) <= u64::from(limit))
        })
}

/// Required themes no caught positive carries.
fn uncovered(problem: &SelectionProblem, active: &BTreeSet<&str>) -> Vec<String> {
    let covered: BTreeSet<&String> = problem
        .positives
        .iter()
        .filter(|p| p.firing_rules.iter().any(|r| active.contains(r.as_str())))
        .flat_map(|p| &p.themes)
        .collect();
    problem
        .required_themes
        .iter()
        .filter(|t| !covered.contains(t))
        .cloned()
        .collect()
}

/// Cost at priorities 3, 2 and 1, so arrays compare lexicographically:
/// uncovered themes, weighted missed positives, active rule weight.
fn cost(problem: &SelectionProblem, active: &BTreeSet<&str>) -> [i64; 3] {
    let missed: i64 = problem
        .positives
        .iter()
        .filter(|p| !p.firing_rules.iter().any(|r| active.contains(r.as_str())))
        .map(|p| i64::from(p.weight.max(1)))
        .sum();
    let weight: i64 = problem
        .candidates
        .iter()
        .filter(|c| active.contains(c.rule_id.as_str()))
        .map(|c| i64::from(c.weight.max(1)))
        .sum();
    let themes = uncovered(problem, active).len() as i64;
    [themes, missed, weight]
}

/// The least cost and every subset of rules that attains it.
type Optima = ([i64; 3], Vec<Vec<String>>);

/// Every feasible subset of the candidates, enumerated, and the cheapest
/// ones; `None` when none is feasible.
fn brute_force(problem: &SelectionProblem) -> Option<Optima> {
    let rules: Vec<&str> = problem
        .candidates
        .iter()
        .map(|c| c.rule_id.as_str())
        .collect();
    let mut priced: Vec<([i64; 3], Vec<String>)> = Vec::new();
    for mask in 0u32..(1 << rules.len()) {
        let active: BTreeSet<&str> = rules
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, r)| *r)
            .collect();
        if feasible(problem, &active) {
            let set = active.iter().map(|r| (*r).to_owned()).collect();
            priced.push((cost(problem, &active), set));
        }
    }
    let least = priced.iter().map(|(c, _)| *c).min()?;
    let mut sets: Vec<Vec<String>> = priced
        .into_iter()
        .filter(|(c, _)| *c == least)
        .map(|(_, set)| set)
        .collect();
    sets.sort();
    Some((least, sets))
}

fn candidate(rule: &str, authority: RuleAuthority, weight: i32) -> SelectionCandidate {
    SelectionCandidate {
        rule_id: rule.to_owned(),
        authority,
        weight,
        kept: false,
    }
}

fn positive(id: &str, theme: &str, rules: &[&str]) -> PositiveSelectionItem {
    PositiveSelectionItem {
        id: id.to_owned(),
        themes: BTreeSet::from([theme.to_owned()]),
        firing_rules: rules.iter().map(|r| (*r).to_owned()).collect(),
        weight: 1,
    }
}

fn negative(id: &str, deny: &[&str], defer: &[&str]) -> NegativeSelectionItem {
    NegativeSelectionItem {
        id: id.to_owned(),
        deny_rules: deny.iter().map(|r| (*r).to_owned()).collect(),
        defer_rules: defer.iter().map(|r| (*r).to_owned()).collect(),
        weight: 1,
    }
}

/// Two optimal subsets without ceilings (`{a, b, c}` and `{a, d}`), each
/// spending every ceiling; duplicate items that compression merges; a
/// `defer` rule whose raw `Deny` counts against the defer ceiling; a
/// theme no rule covers.
fn firing_matrix() -> SelectionProblem {
    let positives = vec![
        positive("p1", "t1", &["a"]),
        positive("p2", "t1", &["a"]),
        positive("p3", "t2", &["b", "d"]),
        positive("p4", "t3", &["c", "d"]),
        positive("p5", "t4", &[]),
    ];
    SelectionProblem {
        candidates: vec![
            candidate("a", RuleAuthority::Deny, 1),
            candidate("b", RuleAuthority::Defer, 1),
            candidate("c", RuleAuthority::Deny, 1),
            candidate("d", RuleAuthority::Defer, 2),
        ],
        required_themes: positives.iter().flat_map(|p| p.themes.clone()).collect(),
        positives,
        negatives: vec![
            negative("n1", &["a"], &[]),
            negative("n2", &["a"], &[]),
            negative("n3", &["c"], &["d"]),
            negative("n4", &["b"], &[]),
            negative("n5", &[], &["d"]),
            negative("n6", &["a"], &["b", "d"]),
        ],
        max_fp: None,
        max_deny_fp: None,
        max_defer_fp: None,
        max_rules_per_group: None,
        compress: false,
    }
}

/// The selector on `problem`, compressed and not, agrees with
/// [`brute_force`] on the optimal subsets, their cost, the tie count, the
/// subset it names and that subset's uncovered themes.
fn assert_agrees_with_enumeration(problem: &SelectionProblem, label: &str) {
    let expected = brute_force(problem);
    for compress in [false, true] {
        let problem = SelectionProblem {
            compress,
            ..problem.clone()
        };
        let outcome = select_policy_set(&Zetesis, &problem, &budget()).expect("selection");
        let label = format!("{label}, compress={compress}");
        match (&expected, outcome) {
            (
                Some((costs, sets)),
                SelectionOutcome::Optimal {
                    selected_rules,
                    all_optimal_sets,
                    total_ties,
                    costs_by_priority,
                    uncovered_themes,
                },
            ) => {
                assert_eq!(&all_optimal_sets, sets, "{label}");
                assert_eq!(total_ties, Some(sets.len() as u64), "{label}");
                let by_priority =
                    [3, 2, 1].map(|p| costs_by_priority.get(&p).copied().unwrap_or(0));
                assert_eq!(&by_priority, costs, "{label}");
                assert!(sets.contains(&selected_rules), "{label}");
                let active: BTreeSet<&str> = selected_rules.iter().map(String::as_str).collect();
                assert_eq!(uncovered_themes, uncovered(&problem, &active), "{label}");
            }
            (None, SelectionOutcome::Unsatisfiable { .. }) => {}
            (expected, outcome) => {
                panic!("{label}: enumeration gives {expected:?}, the selector {outcome:?}")
            }
        }
    }
}

#[test]
fn the_extended_selector_agrees_with_enumeration_and_enforces_every_ceiling() {
    let loose = firing_matrix();
    let (_, optimal) = brute_force(&loose).expect("the loose problem is feasible");
    assert!(
        optimal.len() > 1,
        "the fixture has tied optima: {optimal:?}"
    );
    assert_agrees_with_enumeration(&loose, "no ceiling");

    // Each ceiling set one below what the cheapest loose optimum spends of
    // it: every loose optimum breaks it, so the optimum moves.
    for bound in Bound::EVERY {
        let tightest = optimal
            .iter()
            .map(|set| {
                let active: BTreeSet<&str> = set.iter().map(String::as_str).collect();
                bound.observed(&usage(&loose, &active))
            })
            .min()
            .expect("an optimum");
        assert!(
            tightest > 0,
            "{bound:?}: the loose optima spend nothing of it"
        );
        let mut bound_problem = loose.clone();
        bound.limit(
            &mut bound_problem,
            u32::try_from(tightest - 1).expect("small"),
        );
        assert!(
            brute_force(&bound_problem).is_some(),
            "{bound:?}: some subset stays within the ceiling"
        );
        assert_agrees_with_enumeration(&bound_problem, &format!("{bound:?} binds"));
    }

    // A kept rule leaves only the optima that contain it.
    let mut kept = loose.clone();
    kept.candidates[3].kept = true;
    assert_agrees_with_enumeration(&kept, "d kept");

    // A kept rule over a ceiling by itself: no subset is feasible.
    kept.max_defer_fp = Some(0);
    assert!(brute_force(&kept).is_none());
    assert_agrees_with_enumeration(&kept, "d kept over the defer ceiling");
}
