//! `programs/demo/`: each numbered step, solved by `zetesis solve <step>
//! --all --json`, gives the verdicts, counts and route `expected.txt` lists.

use super::cli::{self, Run, predicate};
use sondera_policy_logic::SolveRoute;
use sondera_policy_logic::fact::Term;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const EXPECTED: &str = include_str!("../../../asp/programs/demo/expected.txt");

fn demo_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../asp/programs/demo")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Verdict {
    Allow,
    Lifted,
    Defer,
    Deny,
}

impl Verdict {
    fn parse(word: &str) -> Self {
        match word {
            "allow" => Self::Allow,
            "lifted" => Self::Lifted,
            "defer" => Self::Defer,
            "deny" => Self::Deny,
            other => panic!("unknown verdict {other}"),
        }
    }
}

/// The verdict of each event some verdict head names, read from the answer
/// sets as `expected.txt` states.
fn verdicts(run: &Run) -> BTreeMap<String, Verdict> {
    let sets = &run.answer_sets;
    let key = |t: &Term| (t.args()[0].to_string(), t.args()[1].to_string());
    let heads = |name: &'static str| {
        move |set: &BTreeSet<Term>| -> BTreeSet<(String, String)> {
            set.iter()
                .filter(|t| predicate(t) == name && t.args().len() == 3)
                .map(key)
                .collect()
        }
    };
    let every = |name: &'static str| -> BTreeSet<(String, String)> {
        let mut sets = sets.iter().map(heads(name));
        let first = sets.next().unwrap_or_default();
        sets.fold(first, |all, set| &all & &set)
    };
    let some = |name: &'static str| -> BTreeSet<(String, String)> {
        sets.iter().flat_map(heads(name)).collect()
    };
    let (denied, lifted) = (every("deny"), every("lift"));
    let mut out: BTreeMap<String, Verdict> = BTreeMap::new();
    for pair in &some("deny") | &some("defer") {
        let verdict = if lifted.contains(&pair) {
            Verdict::Lifted
        } else if denied.contains(&pair) {
            Verdict::Deny
        } else {
            Verdict::Defer
        };
        let event = out.entry(pair.0).or_insert(verdict);
        *event = (*event).max(verdict);
    }
    out
}

fn count(run: &Run, field: &str) -> u64 {
    run.outcome[field]
        .as_u64()
        .unwrap_or_else(|| panic!("{field}"))
}

#[test]
fn each_demo_step_gives_its_expected_verdicts_counts_and_route() {
    let mut steps: BTreeMap<&str, Vec<Vec<&str>>> = BTreeMap::new();
    for line in EXPECTED.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        steps.entry(words[0]).or_default().push(words[1..].to_vec());
    }
    let on_disk: BTreeSet<String> = std::fs::read_dir(demo_dir())
        .expect("the demo directory")
        .map(|entry| entry.expect("an entry").file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".lp") && name.starts_with(|c: char| c.is_ascii_digit()))
        .collect();
    let listed: BTreeSet<String> = steps.keys().map(|s| (*s).to_owned()).collect();
    assert_eq!(listed, on_disk, "every step has expectations");

    for (step, facts) in steps {
        let run = cli::solve(&[&demo_dir().join(step)], &["--all"]);
        assert_eq!(run.outcome["completion"], "exhausted", "{step}");
        let mut expected_verdicts = BTreeMap::new();
        for fact in facts {
            match fact.as_slice() {
                ["route", route] => {
                    let route: SolveRoute = serde_json::from_value((*route).into()).unwrap();
                    assert_eq!(run.route.map(|r| r.route), Some(route), "{step}");
                }
                ["readings", n] => {
                    assert_eq!(
                        count(&run, "verified_models"),
                        n.parse::<u64>().unwrap(),
                        "{step}"
                    );
                }
                ["answer_sets", n] => {
                    assert_eq!(
                        count(&run, "published_models"),
                        n.parse::<u64>().unwrap(),
                        "{step}"
                    );
                }
                ["optima", n] => {
                    let optimization = &run.outcome["optimization"];
                    assert_eq!(optimization["optimal"], true, "{step}");
                    assert_eq!(
                        optimization["tied_models"].as_u64(),
                        Some(n.parse::<u64>().unwrap()),
                        "{step}"
                    );
                }
                ["verdict", event, verdict] => {
                    expected_verdicts.insert((*event).to_owned(), Verdict::parse(verdict));
                }
                other => panic!("{step}: unknown expectation {other:?}"),
            }
        }
        let got = verdicts(&run);
        for event in got.keys().chain(expected_verdicts.keys()) {
            let verdict =
                |map: &BTreeMap<String, Verdict>| map.get(event).copied().unwrap_or(Verdict::Allow);
            assert_eq!(verdict(&got), verdict(&expected_verdicts), "{step} {event}");
        }
    }
}
