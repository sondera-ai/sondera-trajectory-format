//! `zetesis solve <FILE>... <FLAGS>` through the command line's own library:
//! its argument parser, its loader of files with `#include`, and its
//! `--json` document.

use serde_json::Value;
use sondera_policy_logic::QueryRoute;
use sondera_policy_logic::fact::Term;
use sondera_policy_logic_zetesis::route_of;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::Path;
use zetesis_algebra::Cancellation;
use zetesis_cli::{Invocation, run_bundle_finalized_with_diagnostics};
use zetesis_themelios::SourceBundle;

/// What one run published.
pub(crate) struct Run {
    /// The shown atoms of each published answer set, in order.
    pub(crate) answer_sets: Vec<BTreeSet<Term>>,
    /// The document's `outcome` object.
    pub(crate) outcome: Value,
    /// The route the run took, as `--stats` names it.
    pub(crate) route: Option<QueryRoute>,
}

pub(crate) fn solve(files: &[&Path], flags: &[&str]) -> Run {
    let arguments: Vec<OsString> = ["zetesis", "solve"]
        .into_iter()
        .map(OsString::from)
        .chain(files.iter().map(|f| f.as_os_str().to_owned()))
        .chain(flags.iter().map(OsString::from))
        .chain([OsString::from("--json")])
        .collect();
    let Ok(Invocation::Solve(options)) = Invocation::try_parse_from(&arguments) else {
        panic!("zetesis does not read {arguments:?} as a solve");
    };
    let bundle = SourceBundle::load_many(
        std::iter::once(&options.input).chain(&options.additional_inputs),
        options.resources().bundle_limits(),
    )
    .unwrap_or_else(|e| panic!("zetesis cannot load {files:?}: {e}"));
    let mut json = Vec::new();
    let published = run_bundle_finalized_with_diagnostics(
        bundle,
        &options,
        &mut json,
        &mut std::io::sink(),
        &Cancellation::default(),
    )
    .unwrap_or_else(|e| panic!("zetesis solve {files:?}: {e:?}"));
    let document: Value = serde_json::from_slice(&json).expect("one --json document");
    Run {
        answer_sets: answer_sets(&document),
        outcome: document["outcome"].clone(),
        route: route_of(published.semantic()),
    }
}

/// The shown atoms of each model record. The document spells each atom
/// once: its atom table is every record's `atoms`, in order, and a record's
/// `shown.atom_indices` index that table.
fn answer_sets(document: &Value) -> Vec<BTreeSet<Term>> {
    let mut table = Vec::new();
    let mut sets = Vec::new();
    for record in document["models"].as_array().expect("models") {
        let model = &record["model"];
        for atom in model["atoms"].as_array().expect("atoms") {
            table.push(atom_term(atom));
        }
        let shown = model["shown"]["atom_indices"].as_array().expect("shown");
        sets.push(
            shown
                .iter()
                .map(|i| table[usize::try_from(i.as_u64().expect("index")).unwrap()].clone())
                .collect(),
        );
    }
    sets
}

fn atom_term(atom: &Value) -> Term {
    assert_eq!(atom["sign"], "positive", "{atom}");
    let name = atom["predicate"].as_str().expect("predicate");
    let args: Vec<Term> = atom["arguments"]
        .as_array()
        .expect("arguments")
        .iter()
        .map(|nodes| {
            let mut nodes = nodes.as_array().expect("value nodes").iter();
            let term = value_term(&mut nodes);
            assert!(nodes.next().is_none(), "one value per argument");
            term
        })
        .collect();
    if args.is_empty() {
        Term::sym(name).expect("a constant")
    } else {
        Term::compound(name, args).expect("a function term")
    }
}

/// One value from its nodes in prefix order: a function node is followed
/// by its arguments.
fn value_term<'a>(nodes: &mut impl Iterator<Item = &'a Value>) -> Term {
    let node = nodes.next().expect("a value node");
    let text = |field: &str| node[field].as_str().expect("a text field").to_owned();
    match node["kind"].as_str().expect("kind") {
        "symbol" => Term::sym(&text("value")).expect("a constant"),
        "string" => Term::str(text("value")),
        "number" => Term::int(node["value"].as_i64().expect("an integer")).expect("in range"),
        "function" => {
            assert_eq!(node["sign"], "positive", "{node}");
            let arity = node["arity"].as_u64().expect("arity");
            let args = (0..arity).map(|_| value_term(nodes)).collect();
            Term::compound(&text("name"), args).expect("a function term")
        }
        kind => panic!("no term in the record vocabulary is a {kind}"),
    }
}

/// The predicate name of `term`.
pub(crate) fn predicate(term: &Term) -> &str {
    term.signature().map_or("", |(name, _)| name)
}
