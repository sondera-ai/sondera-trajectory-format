//! The checker end to end: module text, through zetesis's analysis, to
//! the diagnostics and classes of [`PolicySet::check`].

use sondera_policy_logic::checker::{
    Construct, DiagnosticKind, ModuleClass, Severity, SourceLocation,
};
use sondera_policy_logic::policy_set::{
    CheckedPolicySet, ConfigProblem, OracleFailure, PolicySet, PolicySetError, SetDiagnostic,
    SetDiagnosticKind,
};
use sondera_policy_logic::vocabulary::{Arg, ArgType, ModuleVocabulary, Predicate, Vocabulary};
use sondera_policy_logic::{LogicBackend, LogicProgram, Pred, SolveBudget, SolveContext, Solved};
use sondera_policy_logic_zetesis::Zetesis;
use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::time::Duration;

fn budget() -> SolveBudget {
    SolveBudget {
        deadline: Duration::from_secs(60),
        workers: 1,
        memory_bytes: SolveBudget::DEFAULT_MEMORY_BYTES,
    }
}

/// A module `m` with one rule `"r"`, the given `uses`, oracles that suit a
/// rule firing on an invoke of `"bad"`, and `body` as its program.
fn module(uses: &str, body: &str) -> String {
    format!(
        "%! id: m\n\
         %! rules: \"r\"\n\
         %! uses: {uses}\n\
         %! rationale: test module.\n\
         %+ event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"bad\").\n\
         %- event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"good\").\n\
         {body}"
    )
}

fn check(modules: &[&str]) -> Result<CheckedPolicySet, PolicySetError> {
    let mut builder = PolicySet::builder();
    for m in modules {
        builder = builder.module(*m);
    }
    builder.check(&Zetesis, &budget())
}

fn refused(modules: &[&str]) -> PolicySetError {
    match check(modules) {
        Ok(_) => panic!("accepted: {modules:?}"),
        Err(e) => e,
    }
}

fn accepted(modules: &[&str]) -> CheckedPolicySet {
    check(modules).unwrap_or_else(|e| panic!("{e}"))
}

fn kinds(error: &PolicySetError) -> Vec<SetDiagnosticKind> {
    error.errors().map(|d| d.kind.clone()).collect()
}

fn check_kind(kind: DiagnosticKind) -> SetDiagnosticKind {
    SetDiagnosticKind::Check(kind)
}

fn find(error: &PolicySetError, kind: &SetDiagnosticKind) -> SetDiagnostic {
    error
        .diagnostics
        .iter()
        .find(|d| &d.kind == kind)
        .cloned()
        .unwrap_or_else(|| panic!("no {kind:?} in\n{error}"))
}

const FIRES: &str = "deny(E, \"r\", bad) :- invoke(E, _, \"bad\").\n";

// ------------------------------------------------------------- accepted

#[test]
fn a_plain_module_is_accepted_and_classified() {
    let checked = accepted(&[&module("", FIRES)]);
    assert_eq!(
        checked.modules()[0].class,
        ModuleClass {
            monotone: true,
            stepwise: true,
            loosening_syntactic: false,
            name_keyed: true,
        }
    );
    assert!(checked.is_monotone() && checked.is_stepwise());
    assert_eq!(checked.rule_ids(), &BTreeSet::from(["r".to_owned()]));
    // The program is the vocabulary, the choices and the module.
    assert!(checked.program().contains("#defined event/5."));
    assert!(
        checked
            .program()
            .contains("{ tag(X1, X2) } :- maybe(tag(X1, X2)).")
    );
    assert!(checked.program().contains(FIRES));
}

#[test]
fn an_aggregate_assignment_is_safe() {
    // themelios's own safety verdict calls N unbound; zetesis admits and
    // solves it, and the checker follows zetesis.
    let body = "deny(E, \"r\", count(N)) :- invoke(E, _, \"bad\"), \
                N = #count { E2 : event(E2, _, _, action, invoke) }, N >= 1.\n";
    let Solved::Found(analysis) = Zetesis
        .analyze(
            &LogicProgram::new(
                "unsafe-by-themelios",
                format!(
                    "{}\n{body}",
                    sondera_policy_logic::vocabulary::VOCABULARY_LP
                ),
            ),
            &SolveContext::new(budget()),
        )
        .unwrap()
    else {
        panic!("expected analysis");
    };
    assert!(
        !analysis.safe,
        "themelios's verdict, which the checker does not use"
    );
    assert!(analysis.refusal.is_none());
    accepted(&[&module("", body)]);
}

// ------------------------------------------------------------- refusals

#[test]
fn a_syntax_error_is_located_in_the_module() {
    let error = refused(&[&module("", "deny(E, \"r\", x) :- invoke(E, _, \"bad\")\n")]);
    let d = find(&error, &check_kind(DiagnosticKind::Syntax));
    assert_eq!(d.module.as_deref(), Some("m"));
    // The missing period is found where the next statement would start.
    assert!(matches!(d.location.map(|l| l.line), Some(7 | 8)), "{d}");
}

#[test]
fn an_unbound_variable_is_unsafe() {
    let error = refused(&[&module(
        "",
        &format!("{FIRES}deny(E, \"r\", X) :- invoke(E, _, \"bad\").\n"),
    )]);
    let d = find(&error, &check_kind(DiagnosticKind::Unsafe));
    assert_eq!(d.location.map(|l| l.line), Some(8), "{d}");
    assert_eq!(d.severity, Severity::Error);
    assert_eq!(d.module.as_deref(), Some("m"));
    assert_eq!(
        d.statement.as_deref(),
        Some("deny(E, \"r\", X) :- invoke(E, _, \"bad\")."),
        "{d}"
    );
}

#[test]
fn constructs_outside_the_profile_are_refused() {
    for (body, construct) in [
        ("{ m_a(E) } :- invoke(E, _, _).", Construct::Choice),
        (
            "m_a(E) ; m_b(E) :- invoke(E, _, _).",
            Construct::Disjunction,
        ),
        (":- invoke(E, _, \"bad\").", Construct::Constraint),
        (
            "#minimize { 1,E : invoke(E, _, _) }.",
            Construct::Optimization,
        ),
        ("#show deny/3.", Construct::Show),
        ("#const k = 3.", Construct::Const),
    ] {
        let error = refused(&[&module("", &format!("{FIRES}{body}\n"))]);
        let d = find(&error, &check_kind(DiagnosticKind::Profile(construct)));
        assert_eq!(d.location.map(|l| l.line), Some(8), "{body}: {d}");
    }
}

#[test]
fn a_solver_refusal_is_reported() {
    let error = refused(&[&module(
        "",
        "deny(E, \"r\", @f(E)) :- invoke(E, _, \"bad\").\n",
    )]);
    let all = kinds(&error);
    assert!(
        all.iter().any(|k| matches!(
            k,
            SetDiagnosticKind::Check(DiagnosticKind::Refused | DiagnosticKind::Syntax)
        )),
        "{error}"
    );
}

#[test]
fn strong_negation_is_refused() {
    let error = refused(&[&module(
        "",
        &format!("{FIRES}-m_ok(E) :- invoke(E, _, \"good\").\n"),
    )]);
    find(&error, &check_kind(DiagnosticKind::StrongNegation));
}

#[test]
fn recursion_through_negation_is_refused() {
    let error = refused(&[&module(
        "",
        &format!(
            "{FIRES}m_a(E) :- invoke(E, _, _), not m_b(E).\nm_b(E) :- invoke(E, _, _), not m_a(E).\n"
        ),
    )]);
    let d = find(&error, &check_kind(DiagnosticKind::NotStratified));
    assert_eq!(d.severity, Severity::Error);
    assert_eq!(d.module.as_deref(), Some("m"));
}

#[test]
fn terminates_may_not_read_holds() {
    let error = refused(&[&module(
        "lib/fluents",
        &format!(
            "{FIRES}initiates(E, f) :- invoke(E, _, \"bad\").\n\
             terminates(E, f) :- invoke(E, _, _), holds(E, g).\n"
        ),
    )]);
    let all = kinds(&error);
    assert!(
        all.contains(&check_kind(DiagnosticKind::HookReadsDerived)),
        "{error}"
    );
    assert!(
        all.contains(&check_kind(DiagnosticKind::NotStratified)),
        "{error}"
    );
}

#[test]
fn reads_and_heads_outside_the_contract_are_refused() {
    for (body, kind) in [
        (
            "defer(E, \"r\", y) :- invoke(E, _, _), not deny(E, \"r\", bad).",
            DiagnosticKind::ReadsVerdict,
        ),
        (
            "deny(E, \"r\", y) :- other_big(E).",
            DiagnosticKind::ReadsUnknown,
        ),
        (
            "deny(E, \"r\", y) :- invoke(E, _, _), m_big(E).",
            DiagnosticKind::UndefinedPrivate,
        ),
        (
            "invoke(E, \"a\", \"b\") :- event(E, _, _, _, _).",
            DiagnosticKind::HeadNotAllowed,
        ),
        (
            "tag(E, operation(x)) :- invoke(E, _, \"y\").",
            DiagnosticKind::TagOutsidePack,
        ),
        (
            "deny(E, R, y) :- invoke(E, R, _).",
            DiagnosticKind::RuleIdVariable,
        ),
        (
            "deny(E, \"other\", y) :- invoke(E, _, _).",
            DiagnosticKind::RuleIdUndeclared,
        ),
        (
            "deny(E, r, y) :- invoke(E, _, _).",
            DiagnosticKind::RuleIdNotString,
        ),
        (
            "deny(E, \"r\", y) :- holds(E, f).",
            DiagnosticKind::MissingUse,
        ),
    ] {
        let error = refused(&[&module("", &format!("{FIRES}{body}\n"))]);
        let d = find(&error, &check_kind(kind));
        assert_eq!(d.location.map(|l| l.line), Some(8), "{body}: {d}");
        assert_eq!(d.severity, Severity::Error);
    }
}

const SIGNATURE: ModuleVocabulary = ModuleVocabulary::new(
    "Signature",
    NonZeroU32::MIN,
    "signature",
    &[
        Predicate::module(
            "mod_signature_triggered",
            &[Arg::new("E", ArgType::Event)],
            "a signature matched",
        ),
        Predicate::module(
            "mod_signature_unread",
            &[
                Arg::new("E", ArgType::Event),
                Arg::new("Field", ArgType::Text),
            ],
            "unread",
        ),
    ],
);

/// A read of a module predicate is checked against the run's vocabulary:
/// unknown, it is refused; withheld, the rule is admitted with a warning
/// naming it; projected, nothing to warn about.
#[test]
fn a_read_of_a_withheld_module_is_a_warning_naming_the_rule() {
    let reader = module(
        "",
        &format!(
            "{FIRES}defer(E, \"r\", flagged) :- invoke(E, _, _), mod_signature_triggered(E).\n"
        ),
    );
    let over = |projected: &[ModuleVocabulary], withheld: &[ModuleVocabulary]| {
        PolicySet::builder()
            .vocabulary(
                Vocabulary::compose(projected.iter().copied(), withheld.iter().copied())
                    .expect("fixture vocabularies compose"),
            )
            .module(reader.as_str())
            .check(&Zetesis, &budget())
    };

    let unknown = over(&[], &[]).expect_err("an unknown module predicate is refused");
    find(&unknown, &check_kind(DiagnosticKind::ReadsUnknown));

    let withheld = over(&[], &[SIGNATURE]).unwrap_or_else(|e| panic!("{e}"));
    let warnings: Vec<_> = withheld
        .warnings()
        .iter()
        .map(|w| (w.kind.clone(), w.severity, w.rule.clone()))
        .collect();
    assert_eq!(
        warnings,
        [(
            SetDiagnosticKind::WithheldModule {
                module: "Signature",
                predicate: Pred::new("mod_signature_triggered", 1),
            },
            Severity::Warning,
            Some("r".to_owned()),
        )]
    );

    let projected = over(&[SIGNATURE], &[]).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        projected.warnings().is_empty(),
        "{:?}",
        projected.warnings()
    );
}

#[test]
fn a_rule_only_lifted_is_a_warning_and_dropped_when_another_restricts_it() {
    let grants_only = "%! id: grant_only\n%! rules: \"r\"\n%! uses: lib/grants\n\
                       lift(E, \"r\", approved) :- granted(E, any_use).\n";
    let checked = accepted(&[grants_only]);
    let warning = &checked.warnings()[0];
    assert_eq!(warning.severity, Severity::Warning);
    assert_eq!(
        warning.kind,
        SetDiagnosticKind::Check(DiagnosticKind::RuleUnused)
    );
    assert!(checked.modules()[0].class.loosening_syntactic);
    // With the restricting module beside it, nothing to warn about.
    let both = accepted(&[&module("", FIRES), grants_only]);
    assert!(both.warnings().is_empty(), "{:?}", both.warnings());
}

#[test]
fn a_rule_id_defined_by_two_modules_is_refused() {
    let allows = "allow(E, \"r\", ok) :- invoke(E, _, \"bad\").\n";
    for (first, other) in [(FIRES, FIRES), (FIRES, allows), (allows, allows)] {
        let other = module("", other).replace("%! id: m\n", "%! id: n\n");
        let error = refused(&[&module("", first), &other]);
        assert_eq!(kinds(&error), [SetDiagnosticKind::RuleId], "{first}{other}");
    }
}

#[test]
fn ids_must_be_unique_and_not_own_each_other() {
    let error = refused(&[&module("", FIRES), &module("", FIRES)]);
    assert!(kinds(&error).contains(&SetDiagnosticKind::Id), "{error}");
    let pack_a = "%! id: alpha_one\n%! rules:\n%! rationale: p1.\n\
                  tag(E, class(one)) :- invoke(E, _, \"a\").\n";
    let pack_b = "%! id: alpha_two\n%! rules:\n%! rationale: p2.\n\
                  tag(E, class(two)) :- invoke(E, _, \"b\").\n";
    let owner = module("", FIRES).replace("%! id: m\n", "%! id: alpha\n");
    let error = PolicySet::builder()
        .pack(pack_a)
        .pack(pack_b)
        .module(owner)
        .check(&Zetesis, &budget())
        .unwrap_err();
    let id_errors: Vec<_> = error.errors().collect();
    assert_eq!(id_errors.len(), 2, "{error}");
    assert!(
        id_errors.iter().all(|d| {
            d.kind == SetDiagnosticKind::Id
                && d.severity == Severity::Error
                && d.module.as_deref() == Some("alpha")
        }),
        "{error}"
    );
    let library = module("", FIRES).replace("%! id: m\n", "%! id: fluents\n");
    assert_eq!(kinds(&refused(&[&library])), [SetDiagnosticKind::Id]);
}

#[test]
fn a_whole_pack_or_one_of_its_modules_may_be_used() {
    // `packs/alpha/taint` is the pack `alpha_taint`; `packs/alpha` is all
    // packs whose id starts with `alpha_`.
    let alpha_taint = "%! id: alpha_taint\n%! rules:\n%! uses: lib/fluents\n%! rationale: taint.\n\
                       #defined alpha_taint_channel/1.\n\
                       initiates(E, low_integrity(E)) :- context_entry(E, C), alpha_taint_channel(C).\n";
    let alpha_extra = "%! id: alpha_extra\n%! rules:\n%! rationale: extra.\n\
                       tag(E, class(extra)) :- invoke(E, _, \"extra\").\n";
    let reader = |uses: &str| {
        module(
            uses,
            "deny(E, \"r\", low) :- invoke(E, _, \"bad\"), holds(E, low_integrity(_)).\n",
        )
        .replace(
            "%+ event(e1, t0, 1, action, invoke).",
            "%+ alpha_taint_channel(web). event(e0, t0, 0, observation, \
             context_entry). context_entry(e0, web). event(e1, t0, 1, action, invoke).",
        )
    };
    for uses in [
        "packs/alpha/taint",
        "packs/alpha",
        "lib/fluents, packs/alpha",
    ] {
        PolicySet::builder()
            .pack(alpha_taint)
            .pack(alpha_extra)
            .module(reader(uses))
            .check(&Zetesis, &budget())
            .unwrap_or_else(|e| panic!("{uses}: {e}"));
    }
}

#[test]
fn uses_must_name_a_pack_of_the_set() {
    let error = refused(&[&module("packs/payments", FIRES)]);
    assert_eq!(kinds(&error), [SetDiagnosticKind::Uses]);
    let d = find(&error, &SetDiagnosticKind::Uses);
    assert_eq!(d.severity, Severity::Error);
    assert_eq!(d.module.as_deref(), Some("m"));
}

// ------------------------------------------------------------- parameters

const PACK: &str = "%! id: tools\n%! rules:\n%! rationale: tool classes.\n\
                    #defined tools_blocked/1.\n\
                    tag(E, class(blocked)) :- invoke(E, _, N), tools_blocked(N).\n";

#[test]
fn a_module_reads_a_pack_parameter_the_set_supplies() {
    let reader = "%! id: m\n%! rules: \"r\"\n%! uses: packs/tools\n%! rationale: test.\n\
                  %+ tools_blocked(\"rm\"). event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"x\"). arg(e1, \"cmd\", \"rm\").\n\
                  %- tools_blocked(\"rm\"). event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"x\"). arg(e1, \"cmd\", \"ls\").\n\
                  deny(E, \"r\", blocked(C)) :- arg(E, \"cmd\", C), tools_blocked(C).\n";
    let checked = PolicySet::builder()
        .pack(PACK)
        .module(reader)
        .config_lp("tools_blocked(\"rm\").")
        .check(&Zetesis, &budget())
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        checked.program().ends_with("tools_blocked(\"rm\").\n\n"),
        "{}",
        checked.program()
    );
    // A derived private predicate of another module stays invisible.
    let derived = "%! id: n\n%! rules: \"s\"\n%! uses: packs/tools\n%! rationale: test.\n\
                   deny(E, \"s\", x) :- invoke(E, _, _), m_hidden(E).\n";
    let error = PolicySet::builder()
        .pack(PACK)
        .module(derived)
        .check(&Zetesis, &budget())
        .unwrap_err();
    assert_eq!(
        kinds(&error),
        [check_kind(DiagnosticKind::ReadsUnknown)],
        "{error}"
    );
    // Configuration names only parameters.
    let error = PolicySet::builder()
        .pack(PACK)
        .config_lp("tools_allowed(\"ls\").")
        .check(&Zetesis, &budget())
        .unwrap_err();
    let config = SetDiagnosticKind::Config(ConfigProblem::NotParameter);
    assert_eq!(kinds(&error), std::slice::from_ref(&config));
    let d = find(&error, &config);
    assert_eq!(d.severity, Severity::Error);
    assert_eq!(d.module, None);
}

// ------------------------------------------------------------- oracles

#[test]
fn oracles_must_fire_and_hold_back() {
    let silent = module("", "deny(E, \"r\", x) :- invoke(E, _, \"worse\").\n");
    assert_eq!(
        kinds(&refused(&[&silent])),
        [SetDiagnosticKind::Oracle(OracleFailure::PositiveSilent)]
    );
    let eager = module("", "deny(E, \"r\", x) :- invoke(E, _, _).\n");
    let error = refused(&[&eager]);
    assert_eq!(
        kinds(&error),
        [SetDiagnosticKind::Oracle(OracleFailure::NegativeFires)]
    );
    let d = find(
        &error,
        &SetDiagnosticKind::Oracle(OracleFailure::NegativeFires),
    );
    assert_eq!(d.severity, Severity::Error);
    assert_eq!(d.module.as_deref(), Some("m"));
    // An allow on the negative oracle is the case holding back, not a firing.
    let allows_good = module(
        "",
        &format!("{FIRES}allow(E, \"r\", needed) :- invoke(E, _, \"good\").\n"),
    );
    accepted(&[&allows_good]);
    // A defer there is still a restriction.
    let defers_good = module(
        "",
        &format!("{FIRES}defer(E, \"r\", review) :- invoke(E, _, \"good\").\n"),
    );
    assert_eq!(
        kinds(&refused(&[&defers_good])),
        [SetDiagnosticKind::Oracle(OracleFailure::NegativeFires)]
    );
    let none = "%! id: m\n%! rules: \"r\"\n%! rationale: test.\n".to_owned() + FIRES;
    assert_eq!(
        kinds(&refused(&[&none])),
        [
            SetDiagnosticKind::Oracle(OracleFailure::Missing),
            SetDiagnosticKind::Oracle(OracleFailure::Missing)
        ]
    );
    let uncertain = module("", FIRES).replace(
        "%+ event(e1, t0, 1, action, invoke).",
        "%+ event(e1, t0, 1, action, invoke). maybe(tag(e1, x)).",
    );
    assert_eq!(
        kinds(&refused(&[&uncertain])),
        [SetDiagnosticKind::Oracle(OracleFailure::Fact)]
    );
}

// ------------------------------------------------------------- classes

#[test]
fn monotonicity_follows_the_uncertain_record() {
    // Negating an uncertain tag: not monotone.
    let negates = module(
        "",
        "deny(E, \"r\", x) :- invoke(E, _, \"bad\"), not tag(E, reviewed).\n",
    );
    let checked = accepted(&[&negates]);
    assert!(!checked.modules()[0].class.monotone && !checked.is_monotone());
    assert!(checked.reachable_uncertain().contains(&Pred::new("tag", 2)));

    // Reading holds over an uncertain tag: monotone through lib/fluents.
    let trifecta = "%! id: trifecta\n%! rules: \"trifecta\"\n%! uses: lib/fluents\n%! rationale: test.\n\
                    %+ event(e0, t0, 0, observation, context_entry). context_entry(e0, web).\n\
                    %+ event(e1, t0, 1, observation, tool_result). tag(e1, info(credentials)).\n\
                    %+ event(e2, t0, 2, action, invoke). tag(e2, facet(egress)).\n\
                    %- event(e2, t0, 2, action, invoke). tag(e2, facet(egress)).\n\
                    initiates(E, untrusted) :- context_entry(E, web).\n\
                    initiates(E, has_secret) :- tag(E, info(credentials)).\n\
                    deny(E, \"trifecta\", exfil) :- tag(E, facet(egress)), holds(E, untrusted), holds(E, has_secret).\n";
    let checked = accepted(&[trifecta]);
    assert!(checked.is_monotone(), "{:?}", checked.modules());
    assert!(
        checked
            .reachable_uncertain()
            .contains(&Pred::new("seed", 2))
    );

    // A terminates over an uncertain tag in another module makes the set
    // non-monotone though each module alone is monotone.
    let ender = "%! id: ender\n%! rules:\n%! uses: lib/fluents\n%! rationale: test.\n\
                 terminates(E, has_secret) :- tag(E, scrubbed).\n";
    let checked = accepted(&[trifecta, ender]);
    assert!(checked.modules().iter().all(|m| m.class.monotone));
    assert!(!checked.is_monotone());

    // An exclusive group reached at all: not monotone, and 1-hop target
    // invoke lookup stays stepwise.
    let flagged = "%! id: flagged\n%! rules: \"flagged\"\n%! uses: lib/fluents\n%! rationale: test.\n\
                   %+ event(e0, t0, 0, action, invoke). invoke(e0, \"\", \"lookup\").\n\
                   %+ event(e1, t0, 1, observation, tool_result). link_candidate(e1, result_of, e0, matched(\"position\")).\n\
                   %+ event(e2, t0, 2, action, invoke). invoke(e2, \"\", \"refund\").\n\
                   %- event(e2, t0, 2, action, invoke). invoke(e2, \"\", \"refund\").\n\
                   initiates(E, flagged_call) :- link_candidate(E, result_of, Call, _), invoke(Call, _, \"lookup\").\n\
                   defer(E, \"flagged\", review) :- invoke(E, _, \"refund\"), holds(E, flagged_call).\n";
    let checked = accepted(&[flagged]);
    assert!(
        checked
            .reachable_uncertain()
            .contains(&Pred::new("link_candidate", 4))
    );
    assert!(!checked.is_monotone());
    assert!(
        checked.is_stepwise(),
        "one-hop link target invoke lookups are stepwise"
    );

    // Nothing uncertain reached: nothing to choose.
    let checked = accepted(&[&module("", FIRES)]);
    assert!(checked.reachable_uncertain().is_empty());
}

#[test]
fn library_seeds_are_judged_by_meaning_where_audited_and_by_edges_elsewhere() {
    // lib/fluents: only uncertain tags, reaching the verdict positively
    // through `initiates` and `holds`. The seed filter `fluents_seed ->
    // not fluents_meta` is audited, so the module is monotone.
    let fluent = module(
        "lib/fluents",
        "initiates(E, seen) :- tag(E, info(secret)).\n\
         deny(E, \"r\", x) :- invoke(E, _, \"bad\"), holds(E, seen).\n",
    )
    .replace(
        "%+ event(e1, t0, 1, action, invoke).",
        "%+ event(e0, t0, 0, observation, tool_result). tag(e0, info(secret)). \
         event(e1, t0, 1, action, invoke).",
    );
    let checked = accepted(&[&fluent]);
    assert!(checked.is_monotone(), "{:?}", checked.modules());
    assert!(checked.reachable_uncertain().contains(&Pred::new("tag", 2)));

    // lib/counts is not exempted: a seed or a counted tag replaces
    // count(E, K, N) by count(E, K, N') with N' > N, so `N < L` turns false
    // where it held. That is not monotone in the atoms, only in reads
    // bounded below, which the predicate graph cannot tell apart.
    let counting = module(
        "lib/counts",
        "counted(E, k) :- tag(E, info(secret)).\n\
         deny(E, \"r\", x) :- invoke(E, _, \"bad\"), count(E, k, N), N >= 0.\n",
    )
    .replace(
        "%+ event(e1, t0, 1, action, invoke).",
        "%+ event(e1, t0, 1, action, invoke). tag(e1, info(secret)).",
    );
    let checked = accepted(&[&counting]);
    assert!(!checked.is_monotone());
}

#[test]
fn a_join_of_two_events_is_whole_trajectory() {
    let body = "deny(E2, \"r\", x) :- invoke(E2, _, \"bad\"), invoke(E1, _, \"read\"), \
                event(E1, T, P1, _, _), event(E2, T, P2, _, _), P1 < P2.\n";
    let text = module("", body).replace(
        "%+ event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"bad\").",
        "%+ event(e0, t0, 0, action, invoke). invoke(e0, \"\", \"read\"). event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"bad\").",
    );
    let checked = accepted(&[&text]);
    assert!(!checked.modules()[0].class.stepwise);
    assert!(!checked.is_stepwise());
}

#[test]
fn the_audited_library_edges_exist() {
    use sondera_policy_logic::checker::AUDITED_EDGES;
    use sondera_policy_logic::programs::library;
    let text = format!(
        "{}\n{}\n{}",
        sondera_policy_logic::vocabulary::VOCABULARY_LP,
        library::FLUENTS,
        library::GRANTS
    );
    let cx = SolveContext::new(budget());
    let Solved::Found(analysis) = Zetesis
        .analyze(&LogicProgram::new("library", text), &cx)
        .unwrap()
    else {
        panic!("expected library analysis");
    };
    assert!(analysis.exact && analysis.refusal.is_none());
    for ((from, a), (to, b)) in AUDITED_EDGES {
        assert!(
            analysis.edges.iter().any(|e| e.from.name == from
                && e.from.arity == a
                && e.to.name == to
                && e.to.arity == b),
            "{from}/{a} -> {to}/{b} is not an edge of the library any more; re-audit \
             checker::AUDITED_EDGES"
        );
    }
    // Every library output is derived by its library file.
    for (name, arity, file) in [
        ("holds", 2, library::FLUENTS),
        ("count", 3, library::COUNTS),
        ("state", 3, library::SEQUENCES),
        ("granted", 2, library::GRANTS),
    ] {
        let Solved::Found(analysis) = Zetesis
            .analyze(
                &LogicProgram::new(
                    "library",
                    format!(
                        "{}\n{file}",
                        sondera_policy_logic::vocabulary::VOCABULARY_LP
                    ),
                ),
                &cx,
            )
            .unwrap()
        else {
            panic!("expected library output analysis");
        };
        assert!(
            analysis
                .statements
                .iter()
                .flat_map(|s| &s.heads)
                .any(|h| h.predicate.name == name && h.predicate.arity == arity),
            "{name}/{arity}"
        );
    }
}

#[test]
fn reserved_engine_id_and_internal_predicates_are_refused() {
    let engine_id = module("", FIRES).replace("%! id: m\n", "%! id: engine\n");
    let error = refused(&[&engine_id]);
    assert_eq!(kinds(&error), [SetDiagnosticKind::Id]);
    let d = find(&error, &SetDiagnosticKind::Id);
    assert_eq!(d.severity, Severity::Error);
    assert_eq!(d.module.as_deref(), Some("engine"));

    let head = refused(&[&module(
        "",
        &format!("{FIRES}engine_lift(E, \"r\") :- invoke(E, _, \"bad\").\n"),
    )]);
    let d = find(&head, &check_kind(DiagnosticKind::HeadNotAllowed));
    assert_eq!(d.severity, Severity::Error);
    assert_eq!(d.module.as_deref(), Some("m"));
    assert_eq!(d.location.map(|l| l.line), Some(8));

    let body = refused(&[&module(
        "",
        &format!("{FIRES}deny(E, \"r\", y) :- invoke(E, _, \"bad\"), engine_lift(E, \"r\").\n"),
    )]);
    let d = find(&body, &check_kind(DiagnosticKind::ReadsUnknown));
    assert_eq!(d.severity, Severity::Error);
    assert_eq!(d.module.as_deref(), Some("m"));
    assert_eq!(d.location.map(|l| l.line), Some(8));
}

#[test]
fn comparison_and_negated_heads_are_refused_as_constraints() {
    for stmt in [
        "1 = 2 :- invoke(E, _, \"bad\").",
        "not m_flag(E) :- invoke(E, _, \"bad\").",
    ] {
        let error = refused(&[&module("", &format!("{FIRES}{stmt}\n"))]);
        let d = find(
            &error,
            &check_kind(DiagnosticKind::Profile(Construct::Constraint)),
        );
        assert_eq!(d.severity, Severity::Error);
        assert_eq!(d.module.as_deref(), Some("m"));
        assert_eq!(d.location.map(|l| l.line), Some(8), "{stmt}: {d}");
    }
}

#[test]
fn reserved_seed_functors_in_fluent_hooks_are_refused() {
    for stmt in [
        "initiates(E, granted(pay)) :- invoke(E, _, \"bad\").",
        "initiates(E, count(k, 1)) :- invoke(E, _, \"bad\").",
        "initiates(E, state(s, t)) :- invoke(E, _, \"bad\").",
        "terminates(E, fluent(x)) :- invoke(E, _, \"bad\").",
    ] {
        let error = refused(&[&module("lib/fluents", &format!("{FIRES}{stmt}\n"))]);
        let d = find(&error, &check_kind(DiagnosticKind::HeadNotAllowed));
        assert_eq!(d.severity, Severity::Error);
        assert_eq!(d.module.as_deref(), Some("m"));
        assert_eq!(d.location.map(|l| l.line), Some(8), "{stmt}: {d}");
    }
}

#[test]
fn non_finite_recursion_is_a_warning() {
    let body = format!(
        "{FIRES}m_wrap(E) :- invoke(E, _, \"bad\").\n\
         m_wrap(f(X)) :- m_wrap(X).\n"
    );
    // Not refused for finiteness: the warning names the module, and the
    // backend refuses the growing term when the module's oracle is solved.
    let error = refused(&[&module("", &body)]);
    let d = find(&error, &check_kind(DiagnosticKind::NonFinite));
    assert_eq!(d.severity, Severity::Warning);
    assert_eq!(d.module.as_deref(), Some("m"));
    assert!(
        error
            .diagnostics
            .iter()
            .all(|d| d.severity == Severity::Warning || d.kind == SetDiagnosticKind::Backend),
        "{error}"
    );
}

#[test]
fn event_dropping_private_projection_is_whole_trajectory() {
    let body = "m_saw(Tr) :- event(E, Tr, _, _, _), tag(E, info(credentials)).\n\
                deny(E, \"r\", leak) :- invoke(E, _, \"bad\"), event(E, Tr, _, _, _), m_saw(Tr).\n";
    let text = module("", body).replace(
        "%+ event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"bad\").",
        "%+ event(e0, t0, 0, observation, tool_result). tag(e0, info(credentials)). \
         event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"bad\").",
    );
    let checked = accepted(&[&text]);
    assert!(!checked.modules()[0].class.stepwise);
    assert!(!checked.is_stepwise());
}

#[test]
fn restrict_only_checker_enforces_weak_link_rules_end_to_end() {
    let weak_module = |uses: &str, oracle_pos: &str, body: &str| {
        format!(
            "%! id: m\n\
             %! rules: \"r\"\n\
             %! uses: {uses}\n\
             %! rationale: weak-link check.\n\
             %+ {oracle_pos}\n\
             %- event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"ok\").\n\
             {body}"
        )
    };

    // Refused: lift/3 over link/4.
    let except_link = weak_module(
        "",
        "event(e0, t0, 0, action, invoke). event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"bad\").",
        "deny(E, \"r\", x) :- invoke(E, _, \"bad\").\n\
         lift(E, \"r\", g) :- link(E, approves, _, _).\n",
    );
    let err = refused(&[&except_link]);
    let d = find(&err, &check_kind(DiagnosticKind::WeakLink));
    assert_eq!(d.rule.as_deref(), Some("r"));

    // Refused: deny/3 over link/4.
    let deny_link = weak_module(
        "",
        "event(e0, t0, 0, action, invoke). event(e1, t0, 1, observation, tool_result). link(e1, result_of, e0, matched(\"echo\")).",
        "deny(E, \"r\", x) :- link(E, result_of, _, _).\n",
    );
    let err = refused(&[&deny_link]);
    let d = find(&err, &check_kind(DiagnosticKind::WeakLink));
    assert_eq!(d.rule.as_deref(), Some("r"));

    // Refused: defer/3 reaching link/4 under not.
    let neg_link = weak_module(
        "",
        "event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"bad\").",
        "defer(E, \"r\", x) :- invoke(E, _, \"bad\"), not link(E, produced_by, _, _).\n",
    );
    let err = refused(&[&neg_link]);
    find(&err, &check_kind(DiagnosticKind::WeakLink));

    // Refused: conditional literal whose condition reads a weak link predicate.
    let cond_link = weak_module(
        "",
        "event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"bad\").",
        "defer(E, \"r\", x) :- invoke(E, _, _), invoke(C, _, \"ok\") : link(E, result_of, C, _).\n",
    );
    let err = refused(&[&cond_link]);
    let d = find(&err, &check_kind(DiagnosticKind::WeakLink));
    assert_eq!(d.rule.as_deref(), Some("r"));

    // Refused: conditional literal over a weak link wrapped in a helper predicate.
    let cond_helper_link = weak_module(
        "",
        "event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"bad\").",
        "m_all_ok(E) :- invoke(E, _, _), invoke(C, _, \"ok\") : link(E, result_of, C, _).\n\
         defer(E, \"r\", x) :- m_all_ok(E).\n",
    );
    let err = refused(&[&cond_helper_link]);
    let d = find(&err, &check_kind(DiagnosticKind::WeakLink));
    assert_eq!(d.rule.as_deref(), Some("r"));

    // Refused: defer/3 reaching link/4 through an aggregate.
    let agg_link = weak_module(
        "",
        "event(e0, t0, 0, action, invoke). event(e1, t0, 1, observation, tool_result). link(e1, result_of, e0, matched(\"echo\")).",
        "m_links(E, N) :- event(E, _, _, _, _), N = #count { C : link(E, result_of, C, _) }.\n\
         defer(E, \"r\", N) :- m_links(E, N), N > 0.\n",
    );
    let err = refused(&[&agg_link]);
    find(&err, &check_kind(DiagnosticKind::WeakLink));

    // Refused: lift/3 over link_missing/3 and negation over link_missing/3.
    let except_missing = weak_module(
        "",
        "event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"bad\").",
        "deny(E, \"r\", x) :- invoke(E, _, \"bad\").\n\
         lift(E, \"r\", g) :- link_missing(E, result_of, _).\n",
    );
    let err = refused(&[&except_missing]);
    find(&err, &check_kind(DiagnosticKind::WeakLink));

    let neg_missing = weak_module(
        "",
        "event(e1, t0, 1, action, invoke). invoke(e1, \"\", \"bad\").",
        "defer(E, \"r\", x) :- invoke(E, _, \"bad\"), not link_missing(E, result_of, _).\n",
    );
    let err = refused(&[&neg_missing]);
    find(&err, &check_kind(DiagnosticKind::WeakLink));

    // Refused: cross-module path (one module initiates a fluent from link/4,
    // another denies on holds/2).
    let weak_init = "%! id: weak_init\n%! rules:\n%! uses: lib/fluents\n%! rationale: init.\n\
                     initiates(E, weak_flag) :- link(E, result_of, _, _).\n";
    let cross_deny = "%! id: cross_deny\n%! rules: \"r\"\n%! uses: lib/fluents\n%! rationale: deny.\n\
                      %+ event(e0, t0, 0, observation, context_entry). seed(t0, fluent(weak_flag)). event(e1, t0, 1, action, invoke).\n\
                      %- event(e1, t0, 1, action, invoke).\n\
                      deny(E, \"r\", x) :- event(E, _, _, action, invoke), holds(E, weak_flag).\n";
    let err = refused(&[weak_init, cross_deny]);
    find(&err, &check_kind(DiagnosticKind::WeakLink));

    // Accepted: positive defer/3 over link/4.
    let esc_link = weak_module(
        "",
        "event(e0, t0, 0, action, invoke). event(e1, t0, 1, observation, tool_result). link(e1, result_of, e0, matched(\"echo\")).",
        "defer(E, \"r\", x) :- link(E, result_of, _, _).\n",
    );
    accepted(&[&esc_link]);

    // Accepted: deny/3, lift/3, negation, and aggregate over link_certain/3
    // and link_missing_certain/2.
    let certain_all = "%! id: cert\n\
                       %! rules: \"r\"\n\
                       %! rationale: certain links are unrestricted.\n\
                       %+ event(e0, t0, 0, action, invoke). event(e1, t0, 1, observation, tool_result). link_certain(e1, result_of, e0).\n\
                       %- event(e1, t0, 1, observation, tool_result). link_missing_certain(e1, result_of).\n\
                       cert_cnt(E, N) :- event(E, _, _, _, _), N = #count { C : link_certain(E, result_of, C) }.\n\
                       deny(E, \"r\", x) :- link_certain(E, result_of, _), cert_cnt(E, N), N > 0, not link_missing_certain(E, result_of).\n\
                       lift(E, \"r\", g) :- link_certain(E, approves, _).\n";
    accepted(&[certain_all]);
}

#[test]
fn every_diagnostic_carries_structured_metadata() {
    let error = refused(&[&module(
        "",
        &format!("{FIRES}deny(E, \"r\", y) :- other_big(E).\n"),
    )]);
    let errors: Vec<_> = error.errors().collect();
    assert_eq!(errors.len(), 1);
    let d = errors[0];
    assert_eq!(d.kind, check_kind(DiagnosticKind::ReadsUnknown));
    assert_eq!(d.severity, Severity::Error);
    assert_eq!(d.module.as_deref(), Some("m"));
    assert_eq!(d.location, Some(SourceLocation { line: 8, column: 1 }));
    assert_eq!(
        d.statement.as_deref(),
        Some("deny(E, \"r\", y) :- other_big(E).")
    );
    assert!(!d.message.is_empty());
}
