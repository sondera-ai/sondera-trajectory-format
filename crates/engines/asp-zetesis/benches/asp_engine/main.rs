//! What the ASP engine costs over a range of program shapes; see
//! `README.md` beside this file.
//!
//! `cargo bench` first prints one JSON line per case (outcome, verdict
//! counts, solver queries and time), then times a few fast cases under
//! Criterion, which compares each run with the previous one.

mod shape;

use criterion::Criterion;
use serde_json::{Value, json};
use shape::{
    COUNTS_MODULE, FLUENTS_MODULE, GRANTS_MODULE, SEQUENCES_MODULE, Shape, full_set, policy_set,
};
use sondera_policy_logic::engine::{
    ChoiceSolve, SteppingMode, TrajectoryEvaluation, evaluate_record_by,
};
use sondera_policy_logic::policy_set::CheckedPolicySet;
use sondera_policy_logic::programs::library;
use sondera_policy_logic::programs::select::POLICY_SELECT;
use sondera_policy_logic::{
    FactSet, LogicBackend, LogicProgram, Optimum, SolveBudget, SolveContext, Solved,
};
use sondera_policy_logic_zetesis::{ZETESIS_COMMIT, ZETESIS_VERSION, Zetesis};
use sondera_trajectory_record::Decision;
use std::hint::black_box;
use std::time::{Duration, Instant};

/// Long enough that no case meant to decide stops on it.
const AMPLE: Duration = Duration::from_secs(60);

fn budget(deadline: Duration, memory_bytes: u64) -> SolveBudget {
    SolveBudget {
        deadline,
        workers: 1,
        memory_bytes,
    }
}

/// One measured evaluation.
struct Case<'a> {
    group: &'static str,
    name: String,
    set: &'a CheckedPolicySet,
    shape: Shape,
    mode: SteppingMode,
    choice: ChoiceSolve,
    budget: SolveBudget,
    samples: usize,
}

/// What a case decided, for comparing two ways of solving one record: each
/// event with its decision's rank and every rule hit behind it.
type Decisions = Vec<(String, u8, String)>;

fn decisions(evaluation: &TrajectoryEvaluation) -> Decisions {
    evaluation
        .verdicts
        .iter()
        .map(|v| {
            let hits = format!("{:?} {:?} {:?}", v.denied_rules, v.deferred_rules, v.lifted);
            (v.symbol.clone(), v.decision.restrictiveness(), hits)
        })
        .collect()
}

/// FNV-1a, so a digest means the same from one toolchain to the next.
fn fnv1a(text: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

/// The identity every line carries.
fn identity() -> Value {
    json!({
        "zetesis_version": ZETESIS_VERSION,
        "zetesis_commit": ZETESIS_COMMIT,
        "optimized": !cfg!(debug_assertions),
        "workers": 1,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
    })
}

/// Runs `case`, prints its line, and returns what it decided when every
/// solve finished. A case that does not decide is sampled once: it is a
/// result to report, not a time.
fn measure(case: &Case<'_>) -> Option<Decisions> {
    let record = case.shape.record();
    let mut times: Vec<Duration> = Vec::new();
    let mut first = None;
    for _ in 0..case.samples.max(1) {
        let started = Instant::now();
        let result = evaluate_record_by(
            &Zetesis,
            case.set,
            &record,
            case.mode,
            &case.budget,
            case.choice,
        );
        times.push(started.elapsed());
        let decided = result.as_ref().is_ok_and(|e| outcome(e) == "decided");
        if first.is_none() {
            first = Some(result);
        }
        if !decided {
            break;
        }
    }
    times.sort();
    let median = times[times.len() / 2];
    let mut line = json!({
        "bench": "asp_engine",
        "group": case.group,
        "case": case.name,
        "events": case.shape.events,
        "uncertain": case.shape.uncertain,
        "exclusive_groups": case.shape.exclusive,
        "extra_args": case.shape.extra_args,
        "mode": format!("{:?}", case.mode),
        "choice": format!("{:?}", case.choice),
        "deadline_ms": millis(case.budget.deadline),
        "memory_bytes": case.budget.memory_bytes,
        "program_digest": fnv1a(case.set.program()),
        "samples": times.len(),
        "median_ms": millis(median),
        "min_ms": millis(times[0]),
        "max_ms": millis(times[times.len() - 1]),
        "per_event_us": millis(median) * 1000.0 / case.shape.events.max(1) as f64,
        "identity": identity(),
    });
    let decided = match first.expect("at least one sample") {
        Ok(evaluation) => {
            let count = |decision: Decision| {
                evaluation
                    .verdicts
                    .iter()
                    .filter(|v| v.decision == decision)
                    .count()
            };
            let paths = evaluation.paths;
            line["outcome"] = json!(outcome(&evaluation));
            line["verdicts"] = json!({
                "allow": count(Decision::Allow),
                "defer": count(Decision::Defer),
                "deny": count(Decision::Deny),
            });
            line["solves"] = json!({
                "single": paths.single.solves,
                "shortcut": paths.shortcut.solves,
                "choice": paths.choice.solves,
                "refined": paths.choice.refined,
            });
            line["queries"] =
                json!(paths.single.queries + paths.shortcut.queries + paths.choice.queries);
            line["stopped_on_budget"] = json!(evaluation.solver_budget_exceeded);
            line["refused"] = json!(evaluation.solver_refusals);
            line["whole_fallback"] = json!(evaluation.whole_fallback);
            line["chunk_fallbacks"] = json!(evaluation.chunk_fallbacks);
            (outcome(&evaluation) == "decided").then(|| decisions(&evaluation))
        }
        Err(error) => {
            line["outcome"] = json!("error");
            line["error"] = json!(error.to_string());
            None
        }
    };
    println!("{line}");
    decided
}

/// `decided` when every solve finished; otherwise why the first kind of
/// failure deferred events.
fn outcome(evaluation: &TrajectoryEvaluation) -> &'static str {
    if evaluation.solver_budget_exceeded > 0 {
        "undecided"
    } else if evaluation.solver_refusals > 0 {
        "refused"
    } else if evaluation.solver_inconsistent > 0 {
        "inconsistent"
    } else {
        "decided"
    }
}

fn case<'a>(
    group: &'static str,
    name: String,
    set: &'a CheckedPolicySet,
    shape: Shape,
    samples: usize,
) -> Case<'a> {
    Case {
        group,
        name,
        set,
        shape,
        mode: SteppingMode::WholeTrajectory,
        choice: ChoiceSolve::Auto,
        budget: budget(AMPLE, SolveBudget::DEFAULT_MEMORY_BYTES),
        samples,
    }
}

/// Solves `shape` by enumeration and by refinement and fails when both
/// decide differently: a time counts only for a right answer.
fn both_ways(group: &'static str, label: &str, set: &CheckedPolicySet, shape: Shape) {
    let by = |choice: ChoiceSolve| {
        measure(&Case {
            choice,
            ..case(group, format!("{label}/{choice:?}"), set, shape, 3)
        })
    };
    let enumerated = by(ChoiceSolve::Enumerate);
    let refined = by(ChoiceSolve::Refine);
    if let (Some(enumerated), Some(refined)) = (enumerated, refined) {
        assert_eq!(enumerated, refined, "{group}/{label}: methods disagree");
    }
}

/// The JSON report: every case once, grouped by what it stresses.
fn report() {
    let full = full_set();
    let round = Shape {
        approvals: true,
        ..Shape::default()
    };

    // The decision path with no uncertain fact: by length, then by the
    // facts stated per event.
    for events in [16, 60, 240] {
        let shape = Shape { events, ..round };
        measure(&case(
            "stratified",
            format!("events={events}"),
            &full,
            shape,
            5,
        ));
    }
    for extra_args in [8, 32] {
        let shape = Shape {
            events: 60,
            extra_args,
            ..round
        };
        measure(&case(
            "stratified",
            format!("events=60/extra_args={extra_args}"),
            &full,
            shape,
            5,
        ));
    }

    // Each library alone with its module, at one length and at four times
    // it, so a slowdown names its file.
    let libraries = [
        ("fluents", library::FLUENTS, FLUENTS_MODULE),
        ("counts", library::COUNTS, COUNTS_MODULE),
        ("sequences", library::SEQUENCES, SEQUENCES_MODULE),
        ("grants", library::GRANTS, GRANTS_MODULE),
    ];
    for (name, lib, module) in libraries {
        let set = policy_set(&[lib], &[module]);
        for events in [60, 240] {
            for clears in [0, 8] {
                let shape = Shape {
                    events,
                    clears,
                    ..round
                };
                measure(&case(
                    "library",
                    format!("{name}/events={events}/clears={clears}"),
                    &set,
                    shape,
                    5,
                ));
            }
        }
    }

    // Choice programs: independent uncertain facts, enumerated and refined
    // while enumeration is affordable, then refined alone.
    for uncertain in [4, 8, 12] {
        let shape = Shape {
            events: 16,
            uncertain,
            ..round
        };
        both_ways("choice", &format!("uncertain={uncertain}"), &full, shape);
    }
    for uncertain in [16, 40] {
        let shape = Shape {
            events: 16,
            uncertain,
            ..round
        };
        measure(&Case {
            choice: ChoiceSolve::Refine,
            ..case(
                "choice",
                format!("uncertain={uncertain}/Refine"),
                &full,
                shape,
                5,
            )
        });
    }
    for exclusive in [1, 4, 8] {
        let shape = Shape {
            events: 32,
            exclusive,
            ..round
        };
        both_ways("exclusive", &format!("groups={exclusive}"), &full, shape);
    }

    // Stepping: one trajectory whole, in chunks and event by event, and a
    // long one whose uncertain checkpoint atoms accumulate from chunk to
    // chunk.
    let long = Shape {
        events: 240,
        ..round
    };
    let whole = measure(&case(
        "stepping",
        "events=240/whole".to_owned(),
        &full,
        long,
        3,
    ));
    for (label, mode) in [
        ("chunks=16", SteppingMode::Chunked { events: 16 }),
        ("single_event", SteppingMode::SingleEvent),
    ] {
        let stepped = measure(&Case {
            mode,
            ..case("stepping", format!("events=240/{label}"), &full, long, 3)
        });
        if let (Some(whole), Some(stepped)) = (&whole, &stepped) {
            for ((event, whole, _), (_, stepped, _)) in whole.iter().zip(stepped) {
                assert!(
                    *stepped >= (*whole).min(1),
                    "stepping/{label}: {event} is looser stepped than whole"
                );
            }
        }
    }
    for uncertain in [16, 40] {
        let shape = Shape {
            events: 160,
            uncertain,
            ..round
        };
        measure(&Case {
            mode: SteppingMode::Chunked { events: 16 },
            ..case(
                "stepping",
                format!("events=160/chunks=16/uncertain={uncertain}"),
                &full,
                shape,
                3,
            )
        });
    }

    // The edges: a dense choice program (uncertain facts and exclusive
    // groups together) on a 5 s deadline, and a memory allowance too small
    // for the program, which the solver refuses.
    let dense = Shape {
        events: 32,
        uncertain: 33,
        exclusive: 8,
        clears: 2,
        ..round
    };
    measure(&Case {
        budget: budget(Duration::from_secs(5), SolveBudget::DEFAULT_MEMORY_BYTES),
        ..case("hard", "dense_choice".to_owned(), &full, dense, 1)
    });
    measure(&Case {
        budget: budget(AMPLE, 64 * 1024),
        ..case(
            "hard",
            "memory=64KiB".to_owned(),
            &full,
            Shape {
                events: 60,
                ..round
            },
            1,
        )
    });

    for candidates in [8, 16, 24] {
        select(candidates);
    }
}

/// Authoring-time selection: `candidates` rules, each firing on two
/// positives and every second one on a benign trajectory, under a ceiling
/// of a quarter of them.
fn select(candidates: usize) {
    let mut instance = String::new();
    for i in 0..candidates {
        let next = (i + 1) % candidates;
        instance.push_str(&format!(
            "candidate(r{i}). positive(p{i}). fires(r{i},p{i}). fires(r{i},p{next}).\n"
        ));
        if i.is_multiple_of(2) {
            instance.push_str(&format!("benign(b{i}). fires(r{i},b{i}).\n"));
        }
    }
    instance.push_str(&format!("max_fp({}).\n", candidates / 4));
    let program = LogicProgram::new("policy-select", format!("{POLICY_SELECT}\n{instance}"));
    let budget = budget(Duration::from_secs(20), SolveBudget::DEFAULT_MEMORY_BYTES);
    let started = Instant::now();
    let answer = Zetesis.optimize(
        &program,
        &FactSet::default(),
        &SolveContext::new(budget.clone()),
    );
    let elapsed = started.elapsed();
    let (outcome, optima) = match &answer {
        Ok(Solved::Found(Optimum::Proved { models, .. })) => ("optimal", models.len()),
        Ok(Solved::Found(Optimum::Incumbent { .. }) | Solved::Stopped(_)) => ("undecided", 0),
        Ok(Solved::Inconsistent) => ("inconsistent", 0),
        Ok(Solved::Refused(_)) => ("refused", 0),
        Ok(_) => ("unexpected", 0),
        Err(_) => ("error", 0),
    };
    println!(
        "{}",
        json!({
            "bench": "asp_engine",
            "group": "select",
            "case": format!("candidates={candidates}"),
            "outcome": outcome,
            "optima": optima,
            "samples": 1,
            "median_ms": millis(elapsed),
            "deadline_ms": millis(budget.deadline),
            "program_digest": fnv1a(program.source()),
            "identity": identity(),
        })
    );
}

/// The cases stable and quick enough for Criterion's night-over-night
/// comparison.
fn timed(criterion: &mut Criterion) {
    let full = full_set();
    let budget = budget(AMPLE, SolveBudget::DEFAULT_MEMORY_BYTES);
    let round = Shape {
        approvals: true,
        ..Shape::default()
    };
    let cases = [
        (
            "whole_16_events",
            Shape {
                events: 16,
                ..round
            },
            SteppingMode::WholeTrajectory,
        ),
        (
            "whole_60_events",
            Shape {
                events: 60,
                ..round
            },
            SteppingMode::WholeTrajectory,
        ),
        (
            "single_event_steps_16_events",
            Shape {
                events: 16,
                ..round
            },
            SteppingMode::SingleEvent,
        ),
        (
            "refined_16_uncertain",
            Shape {
                events: 16,
                uncertain: 16,
                ..round
            },
            SteppingMode::WholeTrajectory,
        ),
    ];
    let mut group = criterion.benchmark_group("asp_engine");
    group.sample_size(20);
    for (name, shape, mode) in cases {
        let record = shape.record();
        group.bench_function(name, |b| {
            b.iter(|| {
                black_box(
                    evaluate_record_by(&Zetesis, &full, &record, mode, &budget, ChoiceSolve::Auto)
                        .expect("evaluation"),
                )
            });
        });
    }
    group.finish();
}

fn main() {
    // Clippy and `cargo test --benches` build this target, and the latter
    // runs it without `--bench`: only `cargo bench` measures.
    if !std::env::args().any(|arg| arg == "--bench") {
        return;
    }
    report();
    let mut criterion = Criterion::default().configure_from_args();
    timed(&mut criterion);
    criterion.final_summary();
}
