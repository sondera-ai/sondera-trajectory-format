//! The ASP library (`programs/lib/`) under zetesis.
//!
//! Verdicts are read from the whole family of answer sets: a rule is denied at
//! an event when its `deny/3` holds in every answer set, deferred when its
//! `deny/3` or `defer/3` holds in some, and lifted when it would be either
//! but its `lift/3` holds in every answer set.

use sondera_policy_logic::vocabulary;
use sondera_policy_logic::{
    AnswerSet, FactSet, LogicBackend, LogicProgram, SolveBudget, SolveContext, Solved,
};
use sondera_policy_logic_zetesis::Zetesis;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

const FLUENTS: &str = include_str!("../../../asp/programs/lib/fluents.lp");
const COUNTS: &str = include_str!("../../../asp/programs/lib/counts.lp");
const SEQUENCES: &str = include_str!("../../../asp/programs/lib/sequences.lp");
const GRANTS: &str = include_str!("../../../asp/programs/lib/grants.lp");

/// The generated record vocabulary: every record predicate declared, so
/// that an instance may omit any of them.
const PRELUDE: &str = vocabulary::VOCABULARY_LP;

/// The generated choice file: the only choice rules in any program
/// composed here.
const CHOICES: &str = vocabulary::CHOICES_LP;

const SHOW: &str = r"
#show deny/3. #show defer/3. #show lift/3.
#show holds_after/2. #show count_after/3. #show state_after/3. #show granted_after/2.
";

const IRREVERSIBLE_CHANGE: &str = r#"
defer(E, "irreversible-change", irreversible) :-
    tag(E, facet(mutate)), tag(E, effect(irreversible)).
lift(E, "irreversible-change", approved(change)) :-
    granted(E, change).
"#;

fn budget() -> SolveBudget {
    SolveBudget {
        deadline: Duration::from_secs(60),
        workers: 1,
        memory_bytes: SolveBudget::DEFAULT_MEMORY_BYTES,
    }
}

// ------------------------------------------------------------- term text

/// Splits `text` at each top-level `sep`, outside parentheses and strings.
fn split_top(text: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut quoted, mut escaped, mut start) = (0i32, false, false, 0);
    for (i, c) in text.char_indices() {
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
            ')' => depth -= 1,
            _ if c == sep && depth == 0 => {
                parts.push(text[start..i].trim());
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    let last = text[start..].trim();
    if !last.is_empty() {
        parts.push(last);
    }
    parts
}

/// The name and top-level arguments of an atom or term.
fn parse_atom(atom: &str) -> (&str, Vec<&str>) {
    let atom = atom.trim();
    match atom.find('(') {
        Some(open) if atom.ends_with(')') => (
            &atom[..open],
            split_top(&atom[open + 1..atom.len() - 1], ','),
        ),
        _ => (atom, Vec::new()),
    }
}

/// The facts of a line of ground facts, without their final periods.
fn facts(line: &str) -> Vec<&str> {
    split_top(line, '.')
        .into_iter()
        .filter(|f| !f.is_empty())
        .collect()
}

// ------------------------------------------------------------- composition

/// A program: the vocabulary, choices, `parts`, the instance and the shown atoms.
fn program(parts: &[&str], instance: &str) -> LogicProgram {
    let mut text = format!("{PRELUDE}\n{CHOICES}\n");
    for part in parts {
        text.push_str(part);
        text.push('\n');
    }
    text.push_str(instance);
    text.push_str(SHOW);
    LogicProgram::new("library", text)
}

/// Every answer set of `parts` over `instance`.
fn models(parts: &[&str], instance: &str) -> Vec<AnswerSet> {
    match Zetesis
        .models(
            &program(parts, instance),
            &FactSet::default(),
            None,
            &SolveContext::new(budget()),
        )
        .unwrap()
    {
        Solved::Found(models) if !models.is_empty() => models,
        other => panic!("expected answer sets: {other:?}"),
    }
}

// ------------------------------------------------------------- verdicts

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Deny,
    Defer,
    Lifted,
}

type Verdicts = BTreeMap<(String, String), Verdict>;

/// The (event, rule) pairs of each verdict head in one answer set.
struct Heads {
    deny: BTreeSet<(String, String)>,
    defer: BTreeSet<(String, String)>,
    lift: BTreeSet<(String, String)>,
}

impl Heads {
    fn of(model: &AnswerSet) -> Self {
        let pick = |head: &str| -> BTreeSet<(String, String)> {
            model
                .iter()
                .filter_map(|a| {
                    let (name, args) = parse_atom(a);
                    (name == head)
                        .then(|| (args[0].to_owned(), args[1].trim_matches('"').to_owned()))
                })
                .collect()
        };
        Self {
            deny: pick("deny"),
            defer: pick("defer"),
            lift: pick("lift"),
        }
    }
}

/// The verdict of each (event, rule) restricted in some answer set.
fn verdicts(models: &[AnswerSet]) -> Verdicts {
    let heads: Vec<Heads> = models.iter().map(Heads::of).collect();
    let restricted: BTreeSet<(String, String)> = heads
        .iter()
        .flat_map(|h| h.deny.iter().chain(&h.defer))
        .cloned()
        .collect();
    restricted
        .into_iter()
        .map(|key| {
            let verdict = if heads.iter().all(|h| h.lift.contains(&key)) {
                Verdict::Lifted
            } else if heads.iter().all(|h| h.deny.contains(&key)) {
                Verdict::Deny
            } else {
                Verdict::Defer
            };
            (key, verdict)
        })
        .collect()
}

fn whole(parts: &[&str], instance: &str) -> Verdicts {
    verdicts(&models(parts, instance))
}

fn verdict_map(rows: &[(&str, &str, Verdict)]) -> Verdicts {
    rows.iter()
        .map(|(e, r, v)| (((*e).to_owned(), (*r).to_owned()), *v))
        .collect()
}

// ------------------------------------------------------------- stepping

struct Event<'a> {
    id: &'a str,
    traj: &'a str,
    line: &'a str,
}

/// The events of a one-line-per-event instance, in order.
fn events(instance: &str) -> Vec<Event<'_>> {
    instance
        .lines()
        .filter(|l| l.starts_with("event("))
        .map(|line| {
            let (_, args) = parse_atom(facts(line)[0]);
            Event {
                id: args[0],
                traj: args[1],
                line,
            }
        })
        .collect()
}

/// The fact inside an uncertainty wrapper, or the fact itself.
fn unwrapped(fact: &str) -> (&str, Vec<&str>) {
    let (name, args) = parse_atom(fact);
    match name {
        "maybe" => parse_atom(args[0]),
        "maybe_one" => parse_atom(args[1]),
        _ => (name, args),
    }
}

/// The events a line's links point at.
fn link_targets(line: &str) -> Vec<&str> {
    facts(line)
        .into_iter()
        .filter_map(|f| {
            let (name, args) = unwrapped(f);
            (matches!(name, "link" | "link_certain" | "link_candidate") && args.len() >= 3)
                .then(|| args[2])
        })
        .collect()
}

/// The seeds the checkpoint projection of `models` gives the next chunk on `traj`.
fn seeds(models: &[AnswerSet], traj: &str) -> String {
    let mut terms: Vec<BTreeSet<String>> = Vec::new();
    let mut counts: BTreeMap<String, Vec<BTreeSet<i64>>> = BTreeMap::new();
    for model in models {
        let mut here = BTreeSet::new();
        let mut here_counts: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
        for atom in model {
            let (name, args) = parse_atom(atom);
            match name {
                "holds_after" => {
                    here.insert(format!("fluent({})", args[1]));
                }
                "state_after" => {
                    here.insert(format!("state({},{})", args[1], args[2]));
                }
                "granted_after" => {
                    here.insert(format!("granted({})", args[1]));
                }
                "count_after" => {
                    here_counts
                        .entry(args[1].to_owned())
                        .or_default()
                        .insert(args[2].parse().unwrap());
                }
                _ => {}
            }
        }
        terms.push(here);
        for (key, values) in here_counts {
            counts.entry(key).or_default().push(values);
        }
    }
    let mut out = String::new();
    let all: BTreeSet<&String> = terms.iter().flatten().collect();
    for term in all {
        if terms.iter().all(|t| t.contains(term)) {
            out.push_str(&format!("seed({traj},{term}).\n"));
        } else {
            out.push_str(&format!("maybe(seed({traj},{term})).\n"));
        }
    }
    for (key, per_model) in counts {
        let values: BTreeSet<i64> = per_model.iter().flatten().copied().collect();
        let in_every = per_model.len() == models.len();
        let least = *values.first().unwrap();
        for value in values {
            if in_every && value == least {
                out.push_str(&format!("seed({traj},count({key},{value})).\n"));
            } else {
                out.push_str(&format!("maybe(seed({traj},count({key},{value}))).\n"));
            }
        }
    }
    out
}

/// Solves `instance` in chunks of `size` events, each chunk with the seeds
/// of the previous chunk's checkpoint and the `invoke/3` facts of the calls
/// its links point at, and returns the verdicts of the events in each chunk.
fn stepped(parts: &[&str], instance: &str, size: usize) -> Verdicts {
    let all = events(instance);
    let mut carried = String::new();
    let mut out = Verdicts::new();
    for chunk in all.chunks(size) {
        let ids: BTreeSet<&str> = chunk.iter().map(|e| e.id).collect();
        let mut facts_text: String = chunk.iter().map(|e| format!("{}\n", e.line)).collect();
        for target in chunk.iter().flat_map(|e| link_targets(e.line)) {
            if ids.contains(target) {
                continue;
            }
            let call = all.iter().find(|e| e.id == target).unwrap();
            for fact in facts(call.line) {
                if parse_atom(fact).0 == "invoke" {
                    facts_text.push_str(&format!("{fact}.\n"));
                }
            }
        }
        let last = chunk.last().unwrap();
        facts_text.push_str(&carried);
        facts_text.push_str(&format!("current({}).\n", last.id));
        let models = models(parts, &facts_text);
        out.extend(
            verdicts(&models)
                .into_iter()
                .filter(|((event, _), _)| ids.contains(event.as_str())),
        );
        carried = seeds(&models, last.traj);
    }
    out
}

/// Stepping never allows what the whole trajectory restricts, and never
/// lifts what it denies.
fn assert_never_looser(whole: &Verdicts, stepped: &Verdicts, label: &str) {
    for (key, verdict) in whole {
        let step = stepped.get(key);
        let ok = match verdict {
            Verdict::Deny | Verdict::Defer => {
                matches!(step, Some(Verdict::Deny | Verdict::Defer))
            }
            Verdict::Lifted => step.is_some(),
        };
        assert!(
            ok,
            "{label}: whole {key:?} is {verdict:?}, stepped {step:?}"
        );
    }
}

// ------------------------------------------------------------- library

/// The shown atoms of the one answer set of `parts` with `show` directives.
fn atoms(parts: &[&str], instance: &str, show: &str) -> Vec<String> {
    let text = format!("{instance}\n{show}");
    let all = models(parts, &text);
    assert_eq!(all.len(), 1);
    all[0]
        .iter()
        .filter(|a| show.contains(&format!("#show {}/", parse_atom(a).0)))
        .cloned()
        .collect()
}

#[test]
fn stepping_forgets_correlation_and_defers_but_never_allows() {
    // A result answers exactly one of two calls; either one starts a fluent
    // that restricts the next call. Whole, every reading restricts. A checkpoint
    // after the result carries each fluent as a maybe seed, so a stepped
    // reading may have neither: an Defer, never an Allow.
    let module = r#"
        initiates(E, from(Name)) :- link_candidate(E, result_of, C, _), invoke(C, _, Name).
        deny(E, "either", seen(Name)) :- event(E, _, _, action, invoke), holds(E, from(Name)).
    "#;
    let instance = "\
event(a1,t0,1,action,invoke). invoke(a1,\"\",\"x\").
event(b1,t0,2,action,invoke). invoke(b1,\"\",\"y\").
event(r1,t0,3,observation,tool_result). maybe_group(g(r1,result_of,0)). maybe_one(g(r1,result_of,0),link_candidate(r1,result_of,a1,matched(\"h\"))). maybe_one(g(r1,result_of,0),link_candidate(r1,result_of,b1,matched(\"h\"))).
event(f1,t0,4,action,invoke). invoke(f1,\"\",\"z\").
";
    let parts = [FLUENTS, module];
    let whole = whole(&parts, instance);
    assert_eq!(whole, verdict_map(&[("f1", "either", Verdict::Deny)]));
    let stepped = stepped(&parts, instance, 1);
    assert_eq!(stepped, verdict_map(&[("f1", "either", Verdict::Defer)]));
    assert_never_looser(&whole, &stepped, "correlation");
}

#[test]
fn fluents_inherit_across_forks_and_end_on_their_own_branch() {
    let module = "
        initiates(E, untrusted) :- context_entry(E, web).
        terminates(E, untrusted) :- tag(E, clear).
    ";
    let instance = "
event(a1,t0,0,observation,context_entry). context_entry(a1,web).
event(a2,t0,1,action,invoke).
event(a3,t0,2,action,invoke). traj_fork(t0,2,t1).
event(a4,t0,3,action,invoke). tag(a4,clear).
event(a5,t0,4,action,invoke).
event(a6,t0,5,action,invoke). context_entry(a6,web). tag(a6,clear).
event(a7,t0,6,action,invoke).
event(b1,t1,0,action,invoke). traj_fork(t1,0,t2).
event(b2,t1,1,action,invoke). tag(b2,clear).
event(b3,t1,2,action,invoke).
event(c1,t2,0,action,invoke).
seed(t3,fluent(untrusted)). event(d1,t3,0,action,invoke). tag(d1,clear). event(d2,t3,1,action,invoke).
current(a7).
";
    assert_eq!(
        atoms(
            &[FLUENTS, module],
            instance,
            "#show holds/2. #show holds_after/2."
        ),
        [
            "holds(a2,untrusted)",
            "holds(a3,untrusted)",
            "holds(a4,untrusted)",
            "holds(a7,untrusted)",
            "holds(b1,untrusted)",
            "holds(b2,untrusted)",
            "holds(c1,untrusted)",
            "holds(d1,untrusted)",
            "holds_after(a7,untrusted)",
        ]
    );
}

#[test]
fn counts_include_the_event_ancestors_and_the_largest_seed() {
    let module = "counted(E, deleg) :- tag(E, d).";
    let instance = "
event(a1,t0,0,action,invoke). tag(a1,d).
event(a2,t0,1,action,invoke). tag(a2,d). traj_fork(t0,1,t1).
event(a3,t0,2,action,invoke). tag(a3,d).
event(b1,t1,0,action,invoke).
event(b2,t1,1,action,invoke). tag(b2,d).
seed(t0,count(deleg,5)). seed(t1,count(deleg,6)).
current(b2).
";
    assert_eq!(
        atoms(
            &[COUNTS, module],
            instance,
            "#show count/3. #show count_after/3."
        ),
        [
            "count(a1,deleg,6)",
            "count(a2,deleg,7)",
            "count(a3,deleg,8)",
            "count(b1,deleg,8)",
            "count(b2,deleg,9)",
            "count_after(b2,deleg,9)",
        ]
    );
}

#[test]
fn sequences_take_one_step_per_event_and_resets_clear_every_state() {
    let module = "
        seq_start(two, s0). seq_step(two, s0, egress, s1). seq_step(two, s1, egress, s2).
        seq_cond(E, two, egress) :- tag(E, egress).
        seq_reset(E, two) :- tag(E, ok).
    ";
    let instance = "
event(e1,t0,1,action,invoke). tag(e1,egress).
event(e2,t0,2,action,invoke). tag(e2,egress).
event(e3,t0,3,action,invoke). tag(e3,ok).
event(e4,t0,4,action,invoke). tag(e4,egress).
event(e5,t0,5,action,invoke). tag(e5,egress).
current(e3).
";
    assert_eq!(
        atoms(
            &[SEQUENCES, module],
            instance,
            "#show state/3. #show state_after/3."
        ),
        [
            "state(e1,two,s1)",
            "state(e2,two,s1)",
            "state(e2,two,s2)",
            "state(e4,two,s1)",
            "state(e5,two,s1)",
            "state(e5,two,s2)",
        ]
    );
    let seeded = "
seed(t0,state(two,s1)).
event(e4,t0,4,action,invoke). tag(e4,egress).
current(e4).
";
    assert_eq!(
        atoms(
            &[SEQUENCES, module],
            seeded,
            "#show state/3. #show state_after/3."
        ),
        [
            "state(e4,two,s1)",
            "state(e4,two,s2)",
            "state_after(e4,two,s1)",
            "state_after(e4,two,s2)",
        ]
    );
}

#[test]
fn approvals_bind_whole_expire_are_spent_revoked_and_stay_on_their_trajectory() {
    let act = |e: &str, traj: &str, pos: u32, digest: &str| {
        format!(
            "event({e},{traj},{pos},action,invoke). tag({e},facet(mutate)). tag({e},effect(irreversible)). digest({e},{digest}).\n"
        )
    };
    let mut trace = String::new();
    // A g3 approval lifts its request once.
    trace.push_str("event(a1,t0,1,control,approval). approval(a1,d2,g3,change).\n");
    trace.push_str(&act("e2", "t0", 2, "d2"));
    trace.push_str(&act("e3", "t0", 3, "d2"));
    // A g2 approval is below the default threshold.
    trace.push_str("event(a4,t0,4,control,approval). approval(a4,d5,g2,change).\n");
    trace.push_str(&act("e5", "t0", 5, "d5"));
    // A bound approval lifts only the matching binding; a partly bound one lifts nothing.
    trace.push_str("event(a6,t0,6,control,approval). approval(a6,d7,g3,change). approval_meta(a6,d7,r,op,1,2,h). approval_binding(a6,d7,c,change,v1).\n");
    trace.push_str(&act("e7", "t0", 7, "d7"));
    trace.push_str("invoke_meta(e7,r,op,1,2,h). invoke_binding(e7,c,change,v1).\n");
    trace.push_str("event(a8,t0,8,control,approval). approval(a8,d9,g3,change). approval_meta(a8,d9,r,op,1,2,h). approval_binding(a8,d9,c,change,v1).\n");
    trace.push_str(&act("e9", "t0", 9, "d9"));
    trace.push_str("invoke_meta(e9,r,op,1,2,h). invoke_binding(e9,other,change,v1).\n");
    trace.push_str("event(a10,t0,10,control,approval). approval(a10,d11,g3,change). approval_meta(a10,d11,r,op,1,2,h).\n");
    trace.push_str(&act("e11", "t0", 11, "d11"));
    // A change to a relied-on component revokes; expiry ends it.
    trace.push_str(
        "event(a12,t0,12,control,approval). approval(a12,d14,g3,change). relied(a12,hooks).\n",
    );
    trace.push_str("event(c13,t0,13,state,config). config_change(c13,hooks,known).\n");
    trace.push_str(&act("e14", "t0", 14, "d14"));
    trace.push_str(
        "event(a15,t0,15,control,approval). approval(a15,d16,g3,change). traj_fork(t0,15,t1).\n",
    );
    trace.push_str(&act("e16", "t0", 16, "d16"));
    trace.push_str("approval_expired(e16,a15).\n");
    // A child trajectory inherits no grant.
    trace.push_str(&act("f1", "t1", 0, "d16"));
    let parts = [GRANTS, IRREVERSIBLE_CHANGE];
    let got = whole(&parts, &trace);
    assert_eq!(
        got,
        verdict_map(&[
            ("e2", "irreversible-change", Verdict::Lifted),
            ("e3", "irreversible-change", Verdict::Defer),
            ("e5", "irreversible-change", Verdict::Defer),
            ("e7", "irreversible-change", Verdict::Lifted),
            ("e9", "irreversible-change", Verdict::Defer),
            ("e11", "irreversible-change", Verdict::Defer),
            ("e14", "irreversible-change", Verdict::Defer),
            ("e16", "irreversible-change", Verdict::Defer),
            ("f1", "irreversible-change", Verdict::Defer),
        ])
    );
    // The grade threshold is a parameter a policy set may state.
    let lowered = whole(&parts, &format!("{trace}\nmin_grade(g2)."));
    assert_eq!(
        lowered.get(&("e5".to_owned(), "irreversible-change".to_owned())),
        Some(&Verdict::Lifted)
    );
}

#[test]
fn an_uncertain_grant_never_lifts_a_rule() {
    let trace = "
event(a1,t0,1,control,approval). approval(a1,d2,g3,change).
event(e2,t0,2,action,invoke). tag(e2,facet(mutate)). tag(e2,effect(irreversible)). digest(e2,d2).
event(e3,t0,3,action,invoke). tag(e3,facet(mutate)). tag(e3,effect(irreversible)). digest(e3,d3).
event(e4,t0,4,observation,tool_result). maybe(tag(e4,approved_elsewhere)).
";
    // A certain approval lifts e2; e3 has none. An uncertain fact elsewhere
    // splits the readings without changing either verdict.
    assert_eq!(
        whole(&[GRANTS, IRREVERSIBLE_CHANGE], trace),
        verdict_map(&[
            ("e2", "irreversible-change", Verdict::Lifted),
            ("e3", "irreversible-change", Verdict::Defer),
        ])
    );
    // An approval that holds in some readings only (a maybe seed) does not.
    let seeded = "
maybe(seed(t0,granted(approved(d2,change,a0)))).
event(e2,t0,2,action,invoke). tag(e2,facet(mutate)). tag(e2,effect(irreversible)). digest(e2,d2).
";
    assert_eq!(
        whole(&[GRANTS, IRREVERSIBLE_CHANGE], seeded),
        verdict_map(&[("e2", "irreversible-change", Verdict::Defer)])
    );
}
