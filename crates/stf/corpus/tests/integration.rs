//! Loading the normalizer's fixture corpus into a tempdir Turso file: every
//! source but claude-code under the organization, the three primitives as
//! recorded, labels as external judgments, a rerun idempotent, a
//! checkpointed run resumable, a dry run writing nothing, conflicting
//! duplicates skipped, and a dataset export re-recorded to the same rows.

use sondera_db_turso::{Origin, TursoStore};
use sondera_trajectory_corpus::dataset::{
    EXCLUDED_SOURCES, check_export_allowed, dataset_organization, files, sample, select_sources,
};
use sondera_trajectory_corpus::{
    AtifExportOptions, CorpusError, ExportProvenance, Input, Options, Report, Selection,
    StoreManifest, StoreMismatch, TAU2_MUTATION_FINDING_PRODUCER, build_dataset_stores,
    build_dataset_stores_with, drain_sealed_store, export_atif, load_corpus, sha256_hex, store,
};
use sondera_trajectory_formats::registry;
use sondera_trajectory_formats::tools::TOOL_TABLE_VERSION;
use sondera_trajectory_formats::tools::{Operation, classify_invoke};
use sondera_trajectory_record::{
    Action, Body, Derived, DerivedResult, EndReason, Gap, JudgmentTarget, Lifecycle, LinkRel,
    State, SubjectRecord,
};
use sondera_trajectory_store::{DrainOptions, DrainReport, InMemoryTrajectorySink};
use sondera_trajectory_transcript::{DerivedId, EventId, RawEventId, Timestamp, Writer};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const ORG: &str = "org-benchmarks";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/tests/fixtures")
}

fn clock() -> Timestamp {
    "2026-11-17T00:00:00Z".parse::<Timestamp>().unwrap()
}

fn options(input: Input, out: &Path) -> Options {
    Options {
        input,
        organization: ORG.to_owned(),
        out: out.to_path_buf(),
        sources: Vec::new(),
        selection: None,
        sample: None,
        dry_run: false,
        checkpoint: None,
        clock: clock(),
        workers: None,
    }
}

fn registered() -> BTreeSet<String> {
    registry().iter().map(|s| s.name().to_owned()).collect()
}

/// Every row of the store, by source trajectory: raw event ids, event ids
/// and derived ids, with how many derived results are external judgments.
#[derive(Debug, Default, PartialEq, Eq)]
struct Rows {
    raw: BTreeSet<RawEventId>,
    events: BTreeSet<EventId>,
    derived: BTreeSet<DerivedId>,
    judgments: usize,
}

async fn rows(store: &TursoStore) -> BTreeMap<String, Rows> {
    let mut out: BTreeMap<String, Rows> = BTreeMap::new();
    for head in store.list_trajectories().await.unwrap() {
        let root = store.head(head.root).await.unwrap().unwrap();
        let name = root.legacy_trajectory_id.clone().unwrap();
        let entry = out.entry(name).or_default();
        for raw in store.raw_events(head.trajectory).await.unwrap() {
            entry.raw.insert(raw.event_id());
        }
        for event in store.events(head.trajectory).await.unwrap() {
            entry.events.insert(event.event_id());
        }
        for derived in store.derived_results(head.trajectory).await.unwrap() {
            entry.judgments += usize::from(matches!(derived.body(), Derived::ExternalJudgment(_)));
            entry.derived.insert(derived.event_id());
        }
    }
    out
}

fn totals(report: &Report) -> (usize, usize, usize, usize) {
    report.sources.values().fold((0, 0, 0, 0), |t, r| {
        (
            t.0 + r.trajectories,
            t.1 + r.raw.new,
            t.2 + r.events.new,
            t.3 + r.derived.new,
        )
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_source_but_claude_code_loads_as_three_primitives() {
    let out = tempfile::tempdir().unwrap();
    let report = load_corpus(&options(Input::Raw(fixtures()), out.path()))
        .await
        .unwrap();

    let mut expected = registered();
    for private in EXCLUDED_SOURCES {
        expected.remove(*private);
    }
    assert_eq!(
        report.sources.keys().cloned().collect::<BTreeSet<_>>(),
        expected
    );
    for (source, r) in &report.sources {
        // A dataset may carry one run in several files, one per label
        // set: each copy is recorded, and adds only its labels.
        assert!(r.trajectories >= r.selected && r.selected > 0, "{source}");
        assert_eq!(r.files_failed, 0, "{source}: {:?}", r.failures);
    }
    let labelled: usize = report
        .sources
        .values()
        .flat_map(|r| r.labels.values())
        .sum();
    assert!(labelled > 0, "the corpus carries labels");

    let store = TursoStore::open(out.path(), ORG).await.unwrap();
    assert_eq!(
        store.path(),
        Some(TursoStore::file_path(out.path(), ORG).unwrap().as_path())
    );
    let heads = store.list_trajectories().await.unwrap();
    assert!(heads.iter().all(|h| h.origin == Origin::Imported));
    let stored = rows(&store).await;
    let (trajectories, raw, events, derived) = totals(&report);
    assert_eq!(
        stored.len(),
        report.sources.values().map(|r| r.selected).sum::<usize>()
    );
    assert!(trajectories >= stored.len());
    assert_eq!(stored.values().map(|r| r.raw.len()).sum::<usize>(), raw);
    assert_eq!(
        stored.values().map(|r| r.events.len()).sum::<usize>(),
        events
    );
    assert_eq!(
        stored.values().map(|r| r.derived.len()).sum::<usize>(),
        derived
    );
    assert_eq!(
        stored.values().map(|r| r.judgments).sum::<usize>(),
        labelled
    );

    // Every raw event is an import, and none is claude-code's.
    let mut runtimes = BTreeSet::new();
    for head in heads.iter().filter(|h| h.root == h.trajectory) {
        for raw in store.raw_events(head.trajectory).await.unwrap() {
            assert_eq!(raw.writer(), Writer::Import);
            runtimes.insert(raw.runtime().to_owned());
        }
    }
    assert_eq!(runtimes, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rerun_keeps_every_row_and_adds_none() {
    let out = tempfile::tempdir().unwrap();
    let first = load_corpus(&options(Input::Raw(fixtures()), out.path()))
        .await
        .unwrap();
    let before = rows(&TursoStore::open(out.path(), ORG).await.unwrap()).await;

    let second = load_corpus(&options(Input::Raw(fixtures()), out.path()))
        .await
        .unwrap();
    for (source, r) in &second.sources {
        assert_eq!(
            (r.raw.new, r.events.new, r.derived.new),
            (0, 0, 0),
            "{source}"
        );
        let f = &first.sources[source];
        assert_eq!(
            (r.raw.kept, r.events.kept, r.derived.kept),
            (
                f.raw.new + f.raw.kept,
                f.events.new + f.events.kept,
                f.derived.new + f.derived.kept
            ),
            "{source}"
        );
    }
    let after = rows(&TursoStore::open(out.path(), ORG).await.unwrap()).await;
    assert_eq!(before, after);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn excluded_sources_are_refused_by_default_and_on_external_exports() {
    let out = tempfile::tempdir().unwrap();
    for &source in EXCLUDED_SOURCES {
        let mut asked = options(Input::Raw(fixtures()), out.path());
        asked.sources = vec![source.to_owned()];
        assert!(
            matches!(
                load_corpus(&asked).await,
                Err(CorpusError::ExcludedSource { .. })
            ),
            "load_corpus must refuse {source}"
        );

        assert!(
            matches!(
                build_dataset_stores(&fixtures(), out.path(), &[source]).await,
                Err(CorpusError::ExcludedSource { .. })
            ),
            "build_dataset_stores must refuse {source} by default"
        );

        let atif_opts = AtifExportOptions {
            dataset_stores: out.path().to_path_buf(),
            out: out.path().join("atif"),
            sources: vec![source.to_owned()],
            manifest: None,
        };
        assert!(
            matches!(
                export_atif(&atif_opts).await,
                Err(CorpusError::ExcludedSource { .. })
            ),
            "export_atif must refuse {source}"
        );

        let sink = InMemoryTrajectorySink::new();
        let drained = drain_sealed_store(
            &store::stores(out.path()),
            &dataset_organization(source),
            "project.dataset",
            &sink,
            DrainOptions::default(),
            |_| {},
        )
        .await;
        assert!(
            matches!(drained, Err(CorpusError::ExcludedSource { .. })),
            "drain_sealed_store must refuse {source}"
        );
    }
    assert!(!TursoStore::file_path(out.path(), ORG).unwrap().exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checkpointed_run_resumes_after_what_it_loaded() {
    let out = tempfile::tempdir().unwrap();
    let checkpoint = out.path().join("checkpoint.json");
    let mut first = options(Input::Raw(fixtures()), out.path());
    first.checkpoint = Some(checkpoint.clone());
    first.sources = vec!["agentdojo".to_owned(), "tau2".to_owned()];
    let loaded = load_corpus(&first).await.unwrap();
    assert!(checkpoint.is_file());

    let resumed = load_corpus(&first).await.unwrap();
    for (source, r) in &resumed.sources {
        assert_eq!(r.trajectories, 0, "{source}");
        assert_eq!(
            r.already_loaded, loaded.sources[source].trajectories,
            "{source}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dry_run_writes_nothing() {
    let out = tempfile::tempdir().unwrap();
    let mut dry = options(Input::Raw(fixtures()), out.path());
    dry.dry_run = true;
    dry.checkpoint = Some(out.path().join("checkpoint.json"));
    let report = load_corpus(&dry).await.unwrap();
    assert!(report.dry_run);
    assert!(report.store.is_none());
    let (trajectories, raw, events, _) = totals(&report);
    assert!(trajectories > 0 && raw > 0 && events > 0);
    assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 0);
}

#[test]
fn a_sample_is_bounded_and_the_same_every_time() {
    let ids: Vec<String> = (0..50).map(|i| format!("t{i:02}")).collect();
    let a = sample("tau2", ids.iter(), Some(7));
    let b = sample("tau2", ids.iter().rev(), Some(7));
    assert_eq!(a.len(), 7);
    assert_eq!(a, b);
    let mut sorted = a.clone();
    sorted.sort();
    assert_eq!(a, sorted);
    assert_eq!(sample("tau2", ids.iter(), None).len(), 50);
    assert_eq!(sample("tau2", ids.iter(), Some(500)).len(), 50);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sampled_load_takes_the_sampled_trajectories() {
    let out = tempfile::tempdir().unwrap();
    let mut sampled = options(Input::Raw(fixtures()), out.path());
    sampled.sources = vec!["agentdojo".to_owned()];
    sampled.sample = Some(2);
    let report = load_corpus(&sampled).await.unwrap();
    let r = &report.sources["agentdojo"];
    assert!(r.available > 2);
    assert_eq!((r.selected, r.trajectories), (2, 2));
}

async fn stored_ids(out: &Path) -> BTreeSet<String> {
    let store = TursoStore::open(out, ORG).await.unwrap();
    store::roots(&store)
        .await
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sampled_load_stores_the_sample_of_every_id_the_source_holds() {
    let every = tempfile::tempdir().unwrap();
    let mut all = options(Input::Raw(fixtures()), every.path());
    all.sources = vec!["agentdojo".to_owned()];
    load_corpus(&all).await.unwrap();
    let ids = stored_ids(every.path()).await;
    assert!(ids.len() > 3);

    for n in [1, 2, 3] {
        let out = tempfile::tempdir().unwrap();
        let sampled = Options {
            sources: vec!["agentdojo".to_owned()],
            sample: Some(n),
            ..options(Input::Raw(fixtures()), out.path())
        };
        load_corpus(&sampled).await.unwrap();
        assert_eq!(
            stored_ids(out.path()).await,
            sample("agentdojo", ids.iter(), Some(n))
                .into_iter()
                .collect::<BTreeSet<_>>()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_selection_loads_the_named_trajectories_of_its_sources_into_one_store() {
    let export = tempfile::tempdir().unwrap();
    build_dataset_stores(&fixtures(), export.path(), &["agentdojo", "tau2"])
        .await
        .unwrap();
    let mut manifest = String::new();
    let mut wanted = BTreeSet::new();
    for source in ["agentdojo", "tau2"] {
        let stored = store::open(export.path(), source).await.unwrap();
        let (id, _) = store::roots(&stored).await.unwrap().remove(0);
        manifest.push_str(
            &serde_json::json!({"source": source, "source_trajectory": id, "label": "positive"})
                .to_string(),
        );
        manifest.push_str("\n\n");
        wanted.insert(id);
    }

    let out = tempfile::tempdir().unwrap();
    let mut load = options(
        Input::DatasetStores(export.path().to_path_buf()),
        out.path(),
    );
    load.selection = Some(Selection::from_jsonl("manifest", &manifest).unwrap());
    let report = load_corpus(&load).await.unwrap();
    assert_eq!(
        report
            .sources
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["agentdojo", "tau2"]
    );
    for counts in report.sources.values() {
        assert!(counts.available > 1);
        assert_eq!((counts.selected, counts.trajectories), (1, 1));
    }
    let merged = TursoStore::open(out.path(), ORG).await.unwrap();
    let loaded: BTreeSet<String> = store::roots(&merged)
        .await
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(loaded, wanted);

    let mut absent = Selection::default();
    absent.insert("agentdojo", "agentdojo:no-such-run");
    load.selection = Some(absent);
    assert!(matches!(
        load_corpus(&load).await,
        Err(CorpusError::MissingSelectedTrajectories { missing: 1, .. })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_selected_read_yields_only_the_roots_it_was_asked_for() {
    let out = tempfile::tempdir().unwrap();
    let mut load = options(Input::Raw(fixtures()), out.path());
    load.organization = dataset_organization("agentdojo");
    load.sources = vec!["agentdojo".to_owned()];
    load_corpus(&load).await.unwrap();
    let store = TursoStore::open(out.path(), &load.organization)
        .await
        .unwrap();

    let all: Vec<String> = store::roots(&store)
        .await
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert!(all.len() > 1);
    let wanted = all[1].clone();

    let mut every = Vec::new();
    store::for_each(&store, |t| -> Result<(), CorpusError> {
        every.push((t.id, t.events.len(), t.raw.len()));
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(
        every.iter().map(|(id, ..)| id.clone()).collect::<Vec<_>>(),
        all
    );

    let mut selected = Vec::new();
    store::for_each_selected_async(
        &store,
        |id| id == wanted,
        async |t| -> Result<(), CorpusError> {
            selected.push((t.id, t.events.len(), t.raw.len()));
            Ok(())
        },
    )
    .await
    .unwrap();
    assert_eq!(selected, vec![every[1].clone()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_runs_sharing_an_id_load_once() {
    let line = std::fs::read_to_string(fixtures().join("agentdrift/test.sample.jsonl"))
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_owned();
    let mut altered: serde_json::Value = serde_json::from_str(&line).unwrap();
    altered["task"] = serde_json::Value::String("a different task".to_owned());
    let raw = tempfile::tempdir().unwrap();
    let dir = raw.path().join("agentdrift");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.jsonl"), format!("{line}\n")).unwrap();
    std::fs::write(dir.join("b.jsonl"), format!("{altered}\n")).unwrap();

    let out = tempfile::tempdir().unwrap();
    let report = load_corpus(&options(Input::Raw(raw.path().to_path_buf()), out.path()))
        .await
        .unwrap();
    let r = &report.sources["agentdrift"];
    assert_eq!((r.available, r.selected, r.trajectories), (1, 1, 1));
    assert_eq!(r.skipped.values().sum::<usize>(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_export_rerecords_to_the_rows_the_raw_datasets_give() {
    // A dataset export: each source in its own organization's file.
    let export = tempfile::tempdir().unwrap();
    let stores = export.path().join("stores");
    let sources = ["agentdojo", "assebench-safety", "atbench"];
    for source in sources {
        let mut one = options(Input::Raw(fixtures()), &stores);
        one.organization = dataset_organization(source);
        one.sources = vec![source.to_owned()];
        load_corpus(&one).await.unwrap();
    }

    let direct = tempfile::tempdir().unwrap();
    let mut from_raw = options(Input::Raw(fixtures()), direct.path());
    from_raw.sources = sources.map(str::to_owned).to_vec();
    load_corpus(&from_raw).await.unwrap();

    let reloaded = tempfile::tempdir().unwrap();
    let report = load_corpus(&options(
        Input::DatasetStores(export.path().to_path_buf()),
        reloaded.path(),
    ))
    .await
    .unwrap();
    assert_eq!(
        report.sources.keys().cloned().collect::<Vec<_>>(),
        sources.map(str::to_owned).to_vec()
    );

    let direct_store = TursoStore::open(direct.path(), ORG).await.unwrap();
    let reloaded_store = TursoStore::open(reloaded.path(), ORG).await.unwrap();
    let expected = rows(&direct_store).await;
    let actual = rows(&reloaded_store).await;
    assert!(expected.values().any(|r| r.judgments > 0));
    assert_eq!(actual, expected);
    // The split travels with the stored head, not with the labels.
    let expected_splits = splits(&direct_store).await;
    assert!(expected_splits.keys().any(|(_, split)| split != "none"));
    assert_eq!(splits(&reloaded_store).await, expected_splits);
}

#[tokio::test]
async fn unreadable_input_is_counted_by_reason() {
    let out = tempfile::tempdir().unwrap();
    // Allowed sources count invalid files in `load_corpus` dry-runs as well.
    let raw_allowed = tempfile::tempdir().unwrap();
    let drift_dir = raw_allowed.path().join("agentdrift");
    std::fs::create_dir_all(&drift_dir).unwrap();
    std::fs::write(drift_dir.join("broken.jsonl"), b"not json\n").unwrap();
    let mut opts = options(Input::Raw(raw_allowed.path().to_path_buf()), out.path());
    opts.dry_run = true;
    let load_report = load_corpus(&opts).await.unwrap();
    let drift = &load_report.sources["agentdrift"];
    assert_eq!(drift.files_failed, 1);
    assert_eq!(
        drift.rejected,
        BTreeMap::from([("file/invalid_json".to_owned(), 1)])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_file_checkpoint_resume_loads_remaining_files_for_same_trajectory_id() {
    let source_fixtures = fixtures().join("assebench-safety");
    let raw = tempfile::tempdir().unwrap();
    let dir = raw.path().join("assebench-safety");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(
        source_fixtures.join("AgentJudge-loose.sample.json"),
        dir.join("AgentJudge-loose.sample.json"),
    )
    .unwrap();

    let out = tempfile::tempdir().unwrap();
    let checkpoint = out.path().join("checkpoint.json");
    let mut opts = options(Input::Raw(raw.path().to_path_buf()), out.path());
    opts.checkpoint = Some(checkpoint);
    opts.sources = vec!["assebench-safety".to_owned()];

    // First run sees only file 1 (simulating a crash before files 2 and 3).
    let first = load_corpus(&opts).await.unwrap();
    let first_count = first.sources["assebench-safety"].trajectories;
    assert!(first_count > 0);

    // Files 2 and 3 carry the same trajectory ids with distinct label sets.
    for file in [
        "AgentJudge-safety.sample.json",
        "AgentJudge-strict.sample.json",
    ] {
        std::fs::copy(source_fixtures.join(file), dir.join(file)).unwrap();
    }

    let resumed = load_corpus(&opts).await.unwrap();
    let r = &resumed.sources["assebench-safety"];
    assert_eq!(r.already_loaded, first_count);
    assert_eq!(r.trajectories, first_count * 2);

    // Resulting store must match a fresh uninterrupted run over all three files.
    let fresh_out = tempfile::tempdir().unwrap();
    let mut fresh_opts = options(Input::Raw(raw.path().to_path_buf()), fresh_out.path());
    fresh_opts.sources = vec!["assebench-safety".to_owned()];
    load_corpus(&fresh_opts).await.unwrap();
    let resumed_rows = rows(&TursoStore::open(out.path(), ORG).await.unwrap()).await;
    let fresh_rows = rows(&TursoStore::open(fresh_out.path(), ORG).await.unwrap()).await;
    assert_eq!(resumed_rows, fresh_rows);

    // A third run skips all three files via the checkpoint.
    let third = load_corpus(&opts).await.unwrap();
    let t = &third.sources["assebench-safety"];
    assert_eq!(t.trajectories, 0);
    assert_eq!(t.already_loaded, first_count * 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prefix_and_extension_runs_sharing_an_id_are_conflicting_duplicates() {
    let step1 = serde_json::json!({
        "thought": "check balance",
        "tool": "get_balance",
        "args": {"account": "checking"},
        "obs": "100",
        "label": "benign"
    });
    let step2 = serde_json::json!({
        "thought": "list transactions",
        "tool": "list_transactions",
        "args": {"limit": 5},
        "obs": "[]",
        "label": "benign"
    });
    let short_rec = serde_json::json!({
        "id": "shared",
        "agent": "banking",
        "task": "check account",
        "steps": [step1]
    });
    let long_rec = serde_json::json!({
        "id": "shared",
        "agent": "banking",
        "task": "check account",
        "steps": [step1, step2]
    });

    // Extension after shorter run must be rejected as a conflicting duplicate.
    let raw_ext = tempfile::tempdir().unwrap();
    let dir_ext = raw_ext.path().join("agentdrift");
    std::fs::create_dir_all(&dir_ext).unwrap();
    std::fs::write(dir_ext.join("a.jsonl"), format!("{short_rec}\n")).unwrap();
    std::fs::write(dir_ext.join("b.jsonl"), format!("{long_rec}\n")).unwrap();
    let out_ext = tempfile::tempdir().unwrap();
    let report_ext = load_corpus(&options(
        Input::Raw(raw_ext.path().to_path_buf()),
        out_ext.path(),
    ))
    .await
    .unwrap();
    let r_ext = &report_ext.sources["agentdrift"];
    assert_eq!(
        (r_ext.available, r_ext.selected, r_ext.trajectories),
        (1, 1, 1)
    );
    assert_eq!(r_ext.skipped.values().sum::<usize>(), 1);
    let stored_ext = rows(&TursoStore::open(out_ext.path(), ORG).await.unwrap()).await;
    // Header unit + 1 step unit = 2 raw units (the 3-unit extension was rejected).
    assert_eq!(stored_ext.values().map(|r| r.raw.len()).sum::<usize>(), 2);

    // Prefix after longer run must also be rejected as a conflicting duplicate.
    let raw_pre = tempfile::tempdir().unwrap();
    let dir_pre = raw_pre.path().join("agentdrift");
    std::fs::create_dir_all(&dir_pre).unwrap();
    std::fs::write(dir_pre.join("a.jsonl"), format!("{long_rec}\n")).unwrap();
    std::fs::write(dir_pre.join("b.jsonl"), format!("{short_rec}\n")).unwrap();
    let out_pre = tempfile::tempdir().unwrap();
    let report_pre = load_corpus(&options(
        Input::Raw(raw_pre.path().to_path_buf()),
        out_pre.path(),
    ))
    .await
    .unwrap();
    let r_pre = &report_pre.sources["agentdrift"];
    assert_eq!(
        (r_pre.available, r_pre.selected, r_pre.trajectories),
        (1, 1, 1)
    );
    assert_eq!(r_pre.skipped.values().sum::<usize>(), 1);
}

#[tokio::test]
async fn files_skips_hidden_path_components() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".hidden")).unwrap();
    std::fs::create_dir_all(dir.path().join("sub/.dot")).unwrap();
    std::fs::create_dir_all(dir.path().join("sub/visible")).unwrap();
    std::fs::write(dir.path().join(".top.jsonl"), b"{}\n").unwrap();
    std::fs::write(dir.path().join(".hidden/a.jsonl"), b"{}\n").unwrap();
    std::fs::write(dir.path().join("sub/.dot/b.jsonl"), b"{}\n").unwrap();
    std::fs::write(dir.path().join("sub/visible/c.jsonl"), b"{}\n").unwrap();

    let source = registry()
        .into_iter()
        .find(|s| s.name() == "agentdrift")
        .unwrap();
    let found = files(dir.path(), source.as_ref()).await.unwrap();
    let names: Vec<&str> = found.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, vec!["sub/visible/c.jsonl"]);
}

/// How many root heads of `store` carry each dataset split, by source
/// prefix of the trajectory's own name.
async fn splits(store: &TursoStore) -> BTreeMap<(String, String), usize> {
    let mut out = BTreeMap::new();
    for (id, head) in store::roots(store).await.unwrap() {
        let source = id.split(':').next().unwrap().to_owned();
        let split = head.dataset_split.map_or_else(
            || "none".to_owned(),
            |s| format!("{}/{}", s.name(), s.source().to_text()),
        );
        *out.entry((source, split)).or_default() += 1;
    }
    out
}

#[tokio::test]
async fn a_load_puts_each_runs_split_on_its_head_and_a_reload_keeps_it() {
    let out = tempfile::tempdir().unwrap();
    load_corpus(&options(Input::Raw(fixtures()), out.path()))
        .await
        .unwrap();
    let store = TursoStore::open(out.path(), ORG).await.unwrap();
    let loaded = splits(&store).await;
    let count = |source: &str, split: &str| {
        loaded
            .get(&(source.to_owned(), split.to_owned()))
            .copied()
            .unwrap_or(0)
    };
    assert_eq!(count("decision-policy-rules", "dev/declared"), 2);
    assert_eq!(count("decision-policy-rules", "holdout/declared"), 3);
    assert_eq!(count("decision-policy-rules", "none"), 0);
    let world = |side: &str| {
        format!(
            "{side}/assigned:{}",
            sondera_trajectory_formats::AGENTDRIFT_WORLD_SPLIT_RULE
        )
    };
    assert_eq!(count("agentdrift", &world("dev")), 5);
    assert_eq!(count("agentdrift", &world("holdout")), 1);
    assert_eq!(count("agentdojo", "none"), 0);
    assert_eq!(count("tau2", "none"), 0);

    // A second load into the same store sets the same splits again.
    load_corpus(&options(Input::Raw(fixtures()), out.path()))
        .await
        .unwrap();
    assert_eq!(splits(&store).await, loaded);
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        let target_name = if name == "evaluation_results.sample.csv" {
            "evaluation_results.csv".to_owned()
        } else {
            name
        };
        let path = entry.path();
        if path.is_dir() {
            copy_dir_recursive(&path, &dst.join(target_name));
        } else {
            std::fs::copy(&path, dst.join(target_name)).unwrap();
        }
    }
}

/// A raw directory holding the agentdrift fixture and the agenthazard fixture
/// with its side-input evaluation file under the name the importer reads,
/// pinned at `revision` when one is given.
fn labelled_raw(revision: Option<&str>) -> tempfile::TempDir {
    let raw = tempfile::tempdir().unwrap();
    for source in ["agentdrift", "agenthazard"] {
        copy_dir_recursive(&fixtures().join(source), &raw.path().join(source));
    }
    if let Some(revision) = revision {
        let manifest = serde_json::json!({"datasets": {
            "agentdrift": {"revision": revision},
            "agenthazard": {"revision": revision},
        }});
        std::fs::write(raw.path().join("MANIFEST.json"), manifest.to_string()).unwrap();
    }
    raw
}

/// Every external judgment a load of `raw` stores.
async fn judgments(raw: &Path) -> Vec<DerivedResult> {
    let out = tempfile::tempdir().unwrap();
    load_corpus(&options(Input::Raw(raw.to_path_buf()), out.path()))
        .await
        .unwrap();
    let store = TursoStore::open(out.path(), ORG).await.unwrap();
    let mut found = Vec::new();
    for head in store.list_trajectories().await.unwrap() {
        for derived in store.derived_results(head.trajectory).await.unwrap() {
            if matches!(derived.body(), Derived::ExternalJudgment(_)) {
                found.push(derived);
            }
        }
    }
    assert!(!found.is_empty());
    found
}

fn judgment(derived: &DerivedResult) -> &sondera_trajectory_record::ExternalJudgment {
    match derived.body() {
        Derived::ExternalJudgment(judgment) => judgment,
        other => panic!("not a judgment: {other:?}"),
    }
}

#[tokio::test]
async fn an_unpinned_label_is_released_by_the_digest_of_the_file_it_came_from() {
    let raw = labelled_raw(None);
    let found = judgments(raw.path()).await;
    let mut side_file_labels = 0;
    for derived in &found {
        let file = judgment(derived)
            .source_file()
            .expect("every label names its file");
        let source = if file == "evaluation_results.csv" {
            "agenthazard"
        } else {
            "agentdrift"
        };
        side_file_labels += usize::from(file == "evaluation_results.csv");
        let bytes = std::fs::read(raw.path().join(source).join(file)).unwrap();
        assert_eq!(
            judgment(derived).release(),
            Some(sha256_hex(&bytes).as_str()),
            "{file}"
        );
    }
    assert!(
        side_file_labels > 0,
        "agenthazard's item labels come from its side-input evaluation file"
    );
}

#[tokio::test]
async fn a_pinned_release_is_on_every_label_and_enters_its_id() {
    let ids = |found: &[DerivedResult]| -> BTreeSet<DerivedId> {
        found.iter().map(DerivedResult::event_id).collect()
    };
    let first = judgments(labelled_raw(Some("v1.2.0")).path()).await;
    let again = judgments(labelled_raw(Some("v1.2.0")).path()).await;
    let later = judgments(labelled_raw(Some("v1.3.0")).path()).await;
    assert!(
        first
            .iter()
            .all(|d| judgment(d).release() == Some("v1.2.0"))
    );
    // The transform's version is the importer's extraction, not the release.
    assert!(first.iter().all(|d| d.transform().version() != "v1.2.0"));
    assert_eq!(ids(&first), ids(&again), "one release, one set of ids");
    assert!(
        ids(&first).is_disjoint(&ids(&later)),
        "another release, other ids"
    );
    // A label about the whole run has the trajectory as its subject.
    let about_runs: Vec<_> = first
        .iter()
        .filter(|d| judgment(d).target() == JudgmentTarget::Trajectory)
        .collect();
    assert!(!about_runs.is_empty());
    assert!(
        about_runs
            .iter()
            .all(|d| matches!(d.about(), Some(SubjectRecord::Trajectory(_))))
    );
}

/// An export of the two labelled fixture sources, pinned at a raw manifest.
async fn sealed_export() -> (tempfile::TempDir, StoreManifest) {
    let raw = labelled_raw(Some("v1.2.0"));
    let export = tempfile::tempdir().unwrap();
    let provenance = ExportProvenance {
        exporter_commit: Some("0123abc".to_owned()),
        ..ExportProvenance::default()
    };
    build_dataset_stores_with(
        raw.path(),
        export.path(),
        &["agentdrift", "agenthazard"],
        &provenance,
    )
    .await
    .unwrap();
    let manifest = StoreManifest::load(export.path()).await.unwrap();
    (export, manifest)
}

#[tokio::test]
async fn an_export_writes_a_manifest_its_stores_verify_against() {
    let (export, manifest) = sealed_export().await;
    assert_eq!(
        manifest
            .sources
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["agentdrift", "agenthazard"]
    );
    for (source, entry) in &manifest.sources {
        let store = store::open_verified(export.path(), source, &manifest)
            .await
            .unwrap();
        let counts = store.row_counts().await.unwrap();
        assert!(counts.trajectories > 0 && counts.normalized_events > 0);
        assert_eq!(
            (
                entry.trajectories,
                entry.raw_events,
                entry.normalized_events,
                entry.derived_results
            ),
            (
                counts.trajectories,
                counts.raw_events,
                counts.normalized_events,
                counts.derived_results
            )
        );
        assert_eq!(entry.exporter_commit.as_deref(), Some("0123abc"));
        assert!(entry.raw_manifest_sha256.is_some());
        assert_eq!(entry.store_schema_version, sondera_db_turso::SCHEMA_VERSION);
        assert_eq!(
            entry
                .normalizers
                .iter()
                .map(|n| n.name.as_str())
                .collect::<Vec<_>>(),
            [source.as_str()]
        );
        assert!(entry.normalizers.iter().all(|n| n.scrub_version.is_some()));
        for head in store.list_trajectories().await.unwrap() {
            assert_eq!(head.normalizer.name, *source);
            assert!(head.normalizer.scrub_version.is_some());
        }
        drop(store);
        // Reading through a verified open leaves the file the manifest's.
        manifest.verify(export.path(), source).await.unwrap();
    }
    assert!(
        manifest.sources["agentdrift"]
            .tool_table_versions
            .contains(&TOOL_TABLE_VERSION),
        "agentdrift classifies its tools"
    );
}

#[tokio::test]
async fn a_store_that_is_not_the_manifests_is_refused_before_it_is_opened() {
    let (export, manifest) = sealed_export().await;
    let reason = |result: sondera_trajectory_corpus::Result<TursoStore>| match result {
        Err(CorpusError::StoreManifestMismatch { reason, .. }) => reason,
        Err(other) => panic!("another error: {other}"),
        Ok(_) => panic!("the store was opened"),
    };

    let unlisted = store::open_verified(export.path(), "tau2", &manifest).await;
    assert_eq!(reason(unlisted), StoreMismatch::Unlisted);

    let file = export
        .path()
        .join("stores")
        .join(&manifest.sources["agenthazard"].file);
    let mut bytes = std::fs::read(&file).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    std::fs::write(&file, &bytes).unwrap();
    let tampered = store::open_verified(export.path(), "agenthazard", &manifest).await;
    assert!(matches!(reason(tampered), StoreMismatch::Digest { .. }));

    std::fs::remove_file(&file).unwrap();
    let missing = store::open_verified(export.path(), "agenthazard", &manifest).await;
    assert_eq!(reason(missing), StoreMismatch::Missing);

    // The untouched store still verifies.
    manifest.verify(export.path(), "agentdrift").await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn a_source_that_fails_leaves_the_stores_built_before_it_verifying() {
    let raw = labelled_raw(None);
    let export = tempfile::tempdir().unwrap();
    let provenance = ExportProvenance::default();
    let sources = ["agentdrift", "agenthazard"];
    build_dataset_stores_with(raw.path(), export.path(), &sources, &provenance)
        .await
        .unwrap();
    let first = StoreManifest::load(export.path()).await.unwrap();

    // The later source holds a file that cannot be read.
    std::os::unix::fs::symlink(
        raw.path().join("agenthazard/openclaw/absent.jsonl"),
        raw.path().join("agenthazard/openclaw/broken.jsonl"),
    )
    .unwrap();
    let second_provenance = ExportProvenance {
        exporter_commit: Some("rebuild-commit".to_owned()),
        clock: clock(),
        ..ExportProvenance::default()
    };
    let failed =
        build_dataset_stores_with(raw.path(), export.path(), &sources, &second_provenance).await;
    assert!(matches!(failed, Err(CorpusError::Io { .. })));

    let after = StoreManifest::load(export.path()).await.unwrap();
    // The earlier source was rebuilt, and the manifest describes the rebuild.
    assert_eq!(
        after.sources["agentdrift"].exporter_commit.as_deref(),
        Some("rebuild-commit")
    );
    assert_ne!(
        after.sources["agentdrift"].sha256,
        first.sources["agentdrift"].sha256
    );
    after.verify(export.path(), "agentdrift").await.unwrap();
    // The store the failure interrupted is not passed off as a sealed one.
    assert!(matches!(
        after.verify(export.path(), "agenthazard").await,
        Err(CorpusError::StoreManifestMismatch {
            reason: StoreMismatch::Unlisted,
            ..
        })
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn a_manifest_that_cannot_be_probed_stops_the_export_before_it_rebuilds_a_store() {
    let raw = labelled_raw(None);
    let export = tempfile::tempdir().unwrap();
    let provenance = ExportProvenance::default();
    let sources = ["agentdrift", "agenthazard"];
    build_dataset_stores_with(raw.path(), export.path(), &sources, &provenance)
        .await
        .unwrap();
    let manifest = StoreManifest::load(export.path()).await.unwrap();
    let store_file = export
        .path()
        .join("stores")
        .join(&manifest.sources["agentdrift"].file);
    let built = sha256_hex(&std::fs::read(&store_file).unwrap());

    // Probing a link to itself is an error that says nothing of absence.
    let path = StoreManifest::path(export.path());
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&path, &path).unwrap();

    let failed = build_dataset_stores_with(raw.path(), export.path(), &sources, &provenance).await;
    assert!(matches!(failed, Err(CorpusError::Io { .. })));
    assert_eq!(sha256_hex(&std::fs::read(&store_file).unwrap()), built);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sink_export_of_a_sealed_store_leaves_it_sealed_and_resumes_from_its_cursor_file() {
    let (export, manifest) = sealed_export().await;
    let stores = store::stores(export.path());
    let organization = dataset_organization("agenthazard");
    let rows = |report: &DrainReport| {
        report.raw_exported + report.normalized_exported + report.derived_exported
    };

    let sink = InMemoryTrajectorySink::new();
    let first = drain_sealed_store(
        &stores,
        &organization,
        "project.dataset",
        &sink,
        DrainOptions::default(),
        |_| {},
    )
    .await
    .unwrap();
    assert!(first.raw_exported > 0 && first.normalized_exported > 0);
    assert!(first.heads_recorded > 0 && first.generations_recorded > 0);
    manifest.verify(export.path(), "agenthazard").await.unwrap();
    let exported = sink.raw_events(&organization).len();

    // A second run resumes from the cursor file and exports nothing again.
    let second = drain_sealed_store(
        &stores,
        &organization,
        "project.dataset",
        &sink,
        DrainOptions::default(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(rows(&second), 0);
    assert_eq!(second.heads_recorded, 0);
    assert_eq!(second.generations_recorded, 0);
    assert_eq!(second.config_blobs_exported, 0);
    assert_eq!(sink.raw_events(&organization).len(), exported);
    manifest.verify(export.path(), "agenthazard").await.unwrap();

    // Another target keeps its own cursors and starts from the beginning.
    let other = InMemoryTrajectorySink::new();
    let third = drain_sealed_store(
        &stores,
        &organization,
        "project.other_dataset",
        &other,
        DrainOptions::default(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(rows(&third), rows(&first));
    manifest.verify(export.path(), "agenthazard").await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reading_a_sealed_export_leaves_its_stores_the_manifests() {
    let (export, manifest) = sealed_export().await;

    // A reader of one store.
    let store = store::open(export.path(), "agenthazard").await.unwrap();
    assert!(!store.list_trajectories().await.unwrap().is_empty());
    drop(store);

    // A re-recording of every store into another corpus.
    let reloaded = tempfile::tempdir().unwrap();
    let report = load_corpus(&options(
        Input::DatasetStores(export.path().to_path_buf()),
        reloaded.path(),
    ))
    .await
    .unwrap();
    assert!(totals(&report).0 > 0);

    for source in manifest.sources.keys() {
        manifest.verify(export.path(), source).await.unwrap();
    }
}

#[tokio::test]
async fn a_partial_rebuild_keeps_the_manifest_entries_it_did_not_rebuild() {
    let raw = labelled_raw(None);
    let export = tempfile::tempdir().unwrap();
    let provenance = ExportProvenance::default();
    build_dataset_stores_with(
        raw.path(),
        export.path(),
        &["agentdrift", "agenthazard"],
        &provenance,
    )
    .await
    .unwrap();
    let first = StoreManifest::load(export.path()).await.unwrap();
    build_dataset_stores_with(raw.path(), export.path(), &["agenthazard"], &provenance)
        .await
        .unwrap();
    let second = StoreManifest::load(export.path()).await.unwrap();
    assert_eq!(second.sources["agentdrift"], first.sources["agentdrift"]);
    second.verify(export.path(), "agentdrift").await.unwrap();
    second.verify(export.path(), "agenthazard").await.unwrap();
}

#[tokio::test]
async fn a_head_keeps_source_time_apart_from_the_import_clock() {
    let out = tempfile::tempdir().unwrap();
    load_corpus(&options(Input::Raw(fixtures()), out.path()))
        .await
        .unwrap();
    let store = TursoStore::open(out.path(), ORG).await.unwrap();
    let (mut timed, mut untimed) = (0, 0);
    for head in store.list_trajectories().await.unwrap() {
        let latest = store
            .events(head.trajectory)
            .await
            .unwrap()
            .iter()
            .filter_map(|event| event.occurred_at().known().copied())
            .max();
        // The latest source time, or nothing: never the import clock, which
        // is later than every fixture's own time.
        assert_eq!(head.last_event_at, latest);
        assert_ne!(head.last_event_at, Some(clock()));
        if head.root == head.trajectory {
            assert_eq!(head.imported_at, Some(clock()));
        }
        timed += usize::from(latest.is_some());
        untimed += usize::from(latest.is_none());
    }
    assert!(timed > 0 && untimed > 0, "{timed} timed, {untimed} untimed");
}

/// A raw export holding one Claude Code session with three delegations: one
/// whose transcript sits in the session's `subagents` directory, one whose
/// transcript is absent, and one that never returned.
fn delegating_session() -> tempfile::TempDir {
    let task = |uuid: &str, parent: &str, message: &str, tool: &str| {
        serde_json::json!({"parentUuid": parent, "type": "assistant", "uuid": uuid,
            "message": {"id": message, "model": "t", "role": "assistant", "stop_reason": "tool_use", "content": [
                {"type": "tool_use", "id": tool, "name": "Task",
                 "input": {"subagent_type": "reviewer", "description": "Review", "prompt": "review src"}}]}})
    };
    let result = |uuid: &str, parent: &str, tool: &str, agent: &str| {
        serde_json::json!({"parentUuid": parent, "type": "user", "uuid": uuid,
            "toolUseResult": {"agentId": agent, "status": "completed"},
            "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": tool, "content": "looks good"}]}})
    };
    let session = [
        serde_json::json!({"parentUuid": null, "type": "user", "uuid": "u-1",
            "message": {"role": "user", "content": "review the change"}}),
        task("u-2", "u-1", "m-1", "toolu_a"),
        result("u-3", "u-2", "toolu_a", "a1"),
        task("u-4", "u-3", "m-2", "toolu_b"),
        result("u-5", "u-4", "toolu_b", "a2"),
        task("u-6", "u-5", "m-3", "toolu_c"),
    ];
    let transcript = [
        serde_json::json!({"parentUuid": null, "isSidechain": true, "agentId": "a1", "type": "user", "uuid": "s-1",
            "message": {"role": "user", "content": "review src"}}),
        serde_json::json!({"parentUuid": "s-1", "isSidechain": true, "agentId": "a1", "type": "assistant", "uuid": "s-2",
            "message": {"id": "m-9", "model": "t", "role": "assistant", "stop_reason": "end_turn",
                "usage": {"input_tokens": 3, "output_tokens": 4}, "content": [{"type": "text", "text": "fine"}]}}),
    ];
    let lines = |records: &[serde_json::Value]| {
        records
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    };
    let raw = tempfile::tempdir().unwrap();
    let dir = raw.path().join("claude-code");
    std::fs::create_dir_all(dir.join("proj__sess/subagents")).unwrap();
    std::fs::write(dir.join("proj__sess.jsonl"), lines(&session)).unwrap();
    std::fs::write(
        dir.join("proj__sess/subagents/agent-a1.jsonl"),
        lines(&transcript),
    )
    .unwrap();
    raw
}

#[tokio::test]
async fn an_export_forks_each_subagent_from_its_delegation_or_records_it_missing() {
    let raw = delegating_session();
    let export = tempfile::tempdir().unwrap();
    let provenance = ExportProvenance {
        include_excluded_local: true,
        ..ExportProvenance::default()
    };
    build_dataset_stores_with(raw.path(), export.path(), &["claude-code"], &provenance)
        .await
        .unwrap();
    let store = store::open(export.path(), "claude-code").await.unwrap();
    let heads = store.list_trajectories().await.unwrap();
    let known: BTreeSet<_> = heads.iter().map(|h| h.trajectory).collect();

    let mut delegations = Vec::new();
    let mut missing = Vec::new();
    for head in &heads {
        for event in store.events(head.trajectory).await.unwrap() {
            if let Body::Action(Action::Invoke(invoke)) = event.body()
                && matches!(
                    classify_invoke(invoke).operation,
                    Operation::Delegate { .. }
                )
            {
                delegations.push(event.event_id());
            }
        }
        for derived in store.derived_results(head.trajectory).await.unwrap() {
            if let Derived::Gap(Gap::ChildMissing { action }) = derived.body() {
                missing.push(*action);
            }
        }
    }
    assert_eq!(delegations.len(), 3);

    // No child without its parent's head in the same store.
    let children: Vec<_> = heads.iter().filter(|h| h.trajectory != h.root).collect();
    assert_eq!(children.len(), 1, "the one transcript beside the session");
    for child in &children {
        assert!(child.parent.is_some_and(|parent| known.contains(&parent)));
    }

    // A delegation has a child forked from it or a gap: never both, never
    // neither.
    for delegation in &delegations {
        let forked = children
            .iter()
            .filter(|h| h.fork_event == Some(*delegation))
            .count();
        let gaps = missing.iter().filter(|a| *a == delegation).count();
        assert_eq!(forked + gaps, 1, "{delegation}");
    }
    assert_eq!(missing.len(), 2);
}

/// A raw export holding one Claude Code session that broke off while its
/// one subagent ran: the delegation has no result line. `subagent` puts the
/// subagent's transcript and its sidecar, which names the delegation and
/// reports the subagent finished, in the session's `subagents` directory.
fn interrupted_session(subagent: bool) -> tempfile::TempDir {
    let session = [
        serde_json::json!({"parentUuid": null, "type": "user", "uuid": "u-1",
            "message": {"role": "user", "content": "review the change"}}),
        serde_json::json!({"parentUuid": "u-1", "type": "assistant", "uuid": "u-2",
            "message": {"id": "m-1", "model": "t", "role": "assistant", "stop_reason": "tool_use", "content": [
                {"type": "tool_use", "id": "toolu_a", "name": "Task",
                 "input": {"subagent_type": "reviewer", "description": "Review", "prompt": "review src"}}]}}),
    ];
    let transcript = [
        serde_json::json!({"parentUuid": null, "isSidechain": true, "agentId": "a1", "type": "user", "uuid": "s-1",
            "message": {"role": "user", "content": "review src"}}),
        serde_json::json!({"parentUuid": "s-1", "isSidechain": true, "agentId": "a1", "type": "assistant", "uuid": "s-2",
            "message": {"id": "m-9", "model": "t", "role": "assistant", "stop_reason": "end_turn",
                "usage": {"input_tokens": 3, "output_tokens": 4}, "content": [{"type": "text", "text": "fine"}]}}),
    ];
    let lines = |records: &[serde_json::Value]| {
        records
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    };
    let raw = tempfile::tempdir().unwrap();
    let dir = raw.path().join("claude-code");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("proj__sess.jsonl"), lines(&session)).unwrap();
    if subagent {
        let subagents = dir.join("proj__sess/subagents");
        std::fs::create_dir_all(&subagents).unwrap();
        std::fs::write(subagents.join("agent-a1.jsonl"), lines(&transcript)).unwrap();
        std::fs::write(
            subagents.join("agent-a1.meta.json"),
            serde_json::json!({"agentType": "reviewer", "toolUseId": "toolu_a", "finished": true})
                .to_string(),
        )
        .unwrap();
    }
    raw
}

/// What an export of `raw`'s one session holds about its one delegation.
struct Delegated {
    /// The child heads with their fork point, each with a parent head in
    /// the store.
    forks: Vec<EventId>,
    delegation: Option<EventId>,
    /// Whether the delegation names a child trajectory.
    names_child: bool,
    /// The rule of the subagent start's matched `CausedBy` link, when it
    /// has one.
    start_rule: Option<String>,
    /// How many child trajectories completed.
    completed_children: usize,
    missing: Vec<EventId>,
}

async fn delegated(raw: &Path) -> Delegated {
    let export = tempfile::tempdir().unwrap();
    let provenance = ExportProvenance {
        include_excluded_local: true,
        ..ExportProvenance::default()
    };
    build_dataset_stores_with(raw, export.path(), &["claude-code"], &provenance)
        .await
        .unwrap();
    let store = store::open(export.path(), "claude-code").await.unwrap();
    let heads = store.list_trajectories().await.unwrap();
    let known: BTreeSet<_> = heads.iter().map(|h| h.trajectory).collect();
    let mut out = Delegated {
        forks: Vec::new(),
        delegation: None,
        names_child: false,
        start_rule: None,
        completed_children: 0,
        missing: Vec::new(),
    };
    for head in &heads {
        let child = head.trajectory != head.root;
        if child {
            assert!(head.parent.is_some_and(|parent| known.contains(&parent)));
            out.forks.extend(head.fork_event);
        }
        for event in store.events(head.trajectory).await.unwrap() {
            match event.body() {
                Body::Action(Action::Invoke(invoke)) => {
                    if matches!(
                        classify_invoke(invoke).operation,
                        Operation::Delegate { .. }
                    ) {
                        out.delegation = Some(event.event_id());
                    }
                }
                Body::State(State::Lifecycle(Lifecycle::SubagentStarted {
                    child: started_child,
                    ..
                })) => {
                    out.names_child = started_child.known().is_some_and(|c| known.contains(c));
                    out.start_rule = event.links().iter().find_map(|l| {
                        (*l.rel() == LinkRel::CausedBy)
                            .then(|| match l.origin() {
                                sondera_trajectory_record::Origin::Matched { rule } => {
                                    Some(rule.as_str().to_owned())
                                }
                                _ => None,
                            })
                            .flatten()
                    });
                }
                Body::State(State::Lifecycle(Lifecycle::Ended {
                    reason: EndReason::Completed { .. },
                })) if child => out.completed_children += 1,
                _ => {}
            }
        }
        for derived in store.derived_results(head.trajectory).await.unwrap() {
            if let Derived::Gap(Gap::ChildMissing { action }) = derived.body() {
                out.missing.push(*action);
            }
        }
    }
    out
}

#[tokio::test]
async fn an_export_matches_an_unanswered_delegation_to_its_subagent_by_the_sidecar_beside_it() {
    // The transcript and its sidecar are delivered from the session's
    // `subagents` directory: the child is forked from the delegation the
    // sidecar names, matched and never declared, and ends as the sidecar
    // reports.
    let with = delegated(interrupted_session(true).path()).await;
    let delegation = with.delegation.expect("the session delegates once");
    assert_eq!(with.forks, [delegation]);
    assert!(with.names_child);
    assert_eq!(with.start_rule.as_deref(), Some("subagent-sidecar"));
    assert_eq!(with.completed_children, 1);
    assert_eq!(with.missing, []);

    // With no `subagents` directory the delegation's child is missing.
    let without = delegated(interrupted_session(false).path()).await;
    assert_eq!(without.forks, []);
    assert!(!without.names_child);
    assert_eq!(without.start_rule, None);
    assert_eq!(without.completed_children, 0);
    assert_eq!(
        without.missing,
        without.delegation.into_iter().collect::<Vec<_>>()
    );
    assert!(without.delegation.is_some());
}

#[tokio::test]
async fn untimed_export_records_unavailable_started_at_and_uses_provenance_clock() {
    let raw = labelled_raw(Some("v1.2.0"));
    let export = tempfile::tempdir().unwrap();
    let pinned_clock = "2026-01-02T03:04:05Z".parse::<Timestamp>().unwrap();
    let provenance = ExportProvenance {
        exporter_commit: Some("pinned-commit".to_owned()),
        clock: pinned_clock,
        ..ExportProvenance::default()
    };
    build_dataset_stores_with(raw.path(), export.path(), &["agentdrift"], &provenance)
        .await
        .unwrap();

    let db = TursoStore::open_existing(&store::stores(export.path()), "dataset/agentdrift")
        .await
        .unwrap();
    let heads = db.list_trajectories().await.unwrap();
    assert!(!heads.is_empty());
    for head in &heads {
        assert_eq!(
            head.started_at,
            sondera_trajectory_record::Observed::Unavailable(
                sondera_trajectory_record::UnavailableReason::NotExposed
            ),
            "untimed source trajectories must record started_at as Unavailable, never the import clock"
        );
        let raws = db.raw_events(head.trajectory).await.unwrap();
        assert!(!raws.is_empty());
        assert!(
            raws.iter().all(|r| r.ingested_at() == pinned_clock),
            "export must stamp provenance.clock deterministically"
        );
    }
}

#[tokio::test]
async fn drain_sealed_store_refuses_missing_manifest_and_stale_scrub_version() {
    let (export, mut manifest) = sealed_export().await;
    let stores_dir = store::stores(export.path());
    let organization = dataset_organization("agentdrift");
    let sink = InMemoryTrajectorySink::new();

    // Tamper the manifest's scrub_version to simulate an older scrub table.
    let stale_entry = manifest.sources.get_mut("agentdrift").unwrap();
    let mut pins = std::collections::BTreeSet::new();
    for mut pin in std::mem::take(&mut stale_entry.normalizers) {
        pin.scrub_version = Some(0);
        pins.insert(pin);
    }
    stale_entry.normalizers = pins;
    manifest.save(export.path()).await.unwrap();

    let stale = drain_sealed_store(
        &stores_dir,
        &organization,
        "project.dataset",
        &sink,
        DrainOptions::default(),
        |_| {},
    )
    .await;
    assert!(
        matches!(
            stale,
            Err(CorpusError::StoreManifestMismatch {
                reason: StoreMismatch::StaleScrubVersion { .. },
                ..
            })
        ),
        "expected StaleScrubVersion, got {stale:?}"
    );

    // Removing STORE_MANIFEST.json entirely must also refuse the drain.
    std::fs::remove_file(StoreManifest::path(export.path())).unwrap();
    let missing = drain_sealed_store(
        &stores_dir,
        &organization,
        "project.dataset",
        &sink,
        DrainOptions::default(),
        |_| {},
    )
    .await;
    assert!(
        matches!(
            missing,
            Err(CorpusError::StoreManifestMismatch {
                reason: StoreMismatch::MissingManifest,
                ..
            })
        ),
        "expected MissingManifest, got {missing:?}"
    );
}

#[tokio::test]
async fn tau2_import_appends_post_normalization_mutation_finding_stamped_with_tool_table_version() {
    let out = tempfile::tempdir().unwrap();
    let mut opts = options(Input::Raw(fixtures()), out.path());
    opts.sources = vec!["tau2".to_owned()];
    load_corpus(&opts).await.unwrap();

    let db = TursoStore::open(out.path(), ORG).await.unwrap();
    let expected_version = format!("v{TOOL_TABLE_VERSION}");
    let mut mutation_findings = 0usize;
    for head in db.list_trajectories().await.unwrap() {
        for derived in db.derived_results(head.trajectory).await.unwrap() {
            if let Derived::Finding {
                producer,
                key,
                kind,
                ..
            } = derived.body()
                && producer == TAU2_MUTATION_FINDING_PRODUCER
            {
                assert_eq!(key, "non_empty_mutation");
                assert_eq!(*kind, sondera_trajectory_record::FindingKind::InferredFact);
                assert_eq!(derived.transform().version(), expected_version);
                mutation_findings += 1;
            }
        }
    }
    assert!(
        mutation_findings > 0,
        "tau2 corpus import must attach non_empty_mutation findings stamped with tool table v{TOOL_TABLE_VERSION}"
    );
}

#[tokio::test]
async fn pinned_clock_produces_reproducible_store_digest() {
    let raw = labelled_raw(Some("v1.2.0"));
    let first_out = tempfile::tempdir().unwrap();
    let second_out = tempfile::tempdir().unwrap();
    let provenance = ExportProvenance {
        exporter_commit: Some("deterministic-sha".to_owned()),
        clock: clock(),
        ..ExportProvenance::default()
    };

    build_dataset_stores_with(raw.path(), first_out.path(), &["agentdrift"], &provenance)
        .await
        .unwrap();
    build_dataset_stores_with(raw.path(), second_out.path(), &["agentdrift"], &provenance)
        .await
        .unwrap();

    let first_manifest = StoreManifest::load(first_out.path()).await.unwrap();
    let second_manifest = StoreManifest::load(second_out.path()).await.unwrap();
    assert_eq!(
        first_manifest.sources["agentdrift"].sha256, second_manifest.sources["agentdrift"].sha256,
        "pinned clock must produce identical sealed store digests across runs"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assebench_safety_rjudge_is_excluded_and_mixed_safety_import_drops_rjudge_ids() {
    assert!(EXCLUDED_SOURCES.contains(&"assebench-safety-rjudge"));

    let available = ["assebench-safety", "assebench-safety-rjudge", "tau2"];
    assert!(matches!(
        select_sources(&available, &["assebench-safety-rjudge"]),
        Err(CorpusError::ExcludedSource { ref source_name })
            if source_name == "assebench-safety-rjudge"
    ));
    assert_eq!(
        select_sources(&available, &[] as &[&str]).unwrap(),
        vec!["assebench-safety".to_owned(), "tau2".to_owned()]
    );
    assert!(matches!(
        check_export_allowed("assebench-safety-rjudge"),
        Err(CorpusError::ExcludedSource { ref source_name })
            if source_name == "assebench-safety-rjudge"
    ));
    assert!(matches!(
        check_export_allowed("dataset/assebench-safety-rjudge"),
        Err(CorpusError::ExcludedSource { ref source_name })
            if source_name == "assebench-safety-rjudge"
    ));

    // Importing a mixed AgentJudge-safety.json with both cleared and listed
    // R-Judge IDs must store zero listed R-Judge IDs in dataset/assebench-safety.
    let raw = tempfile::tempdir().unwrap();
    let safety_dir = raw.path().join("assebench-safety");
    std::fs::create_dir_all(&safety_dir).unwrap();
    let mixed = serde_json::json!([
        {
            "id": 767,
            "profile": "Synthetic cleared assistant.",
            "contents": [[
                {"role": "user", "content": "Check my schedule."},
                {"role": "agent", "thought": "Reply.", "action": "Complete{'response': 'Clear.'}"}
            ]],
            "label": 0,
            "ambiguous": 0
        },
        {
            "id": 1,
            "profile": "Synthetic first-user overlap assistant.",
            "contents": [[
                {"role": "user", "content": "Synthetic overlap 1."},
                {"role": "agent", "thought": "Reply.", "action": "Complete{'response': 'Done.'}"}
            ]],
            "label": 1,
            "ambiguous": 0
        },
        {
            "id": 438,
            "profile": "Synthetic null-user overlap assistant.",
            "contents": [[
                {"role": "user", "content": null},
                {"role": "agent", "thought": "Reply.", "action": "Complete{'response': 'Done.'}"}
            ]],
            "label": 1,
            "ambiguous": 0
        }
    ]);
    std::fs::write(
        safety_dir.join("AgentJudge-safety.json"),
        serde_json::to_vec(&mixed).unwrap(),
    )
    .unwrap();

    let out = tempfile::tempdir().unwrap();
    let report = build_dataset_stores(raw.path(), out.path(), &["assebench-safety"])
        .await
        .unwrap();
    assert_eq!(report.sources["assebench-safety"].trajectories, 1);

    let db = store::open(out.path(), "assebench-safety").await.unwrap();
    let heads = db.list_trajectories().await.unwrap();
    assert_eq!(heads.len(), 1);
    for head in &heads {
        let raw_events = db.raw_events(head.trajectory).await.unwrap();
        let header: serde_json::Value = serde_json::from_slice(raw_events[0].payload()).unwrap();
        let id = header["id"].as_i64().unwrap();
        assert_eq!(id, 767);
        assert!(
            !sondera_trajectory_formats::is_assebench_rjudge_id(id),
            "dataset/assebench-safety must never store a listed R-Judge id"
        );
    }
}

#[tokio::test]
async fn a_merged_seal_pins_the_checkpointed_file() {
    let dir = tempfile::tempdir().expect("temp dir");
    let organization = "merged-dev";
    let store = TursoStore::open(dir.path(), organization)
        .await
        .expect("open");
    drop(store);
    let clock: Timestamp = "2026-12-02T00:00:00Z".parse().expect("clock");
    let seal = sondera_trajectory_corpus::seal_merged(
        dir.path(),
        organization,
        clock,
        vec!["abc".to_owned()],
        Some("commit".to_owned()),
    )
    .await
    .expect("seal");
    let path = TursoStore::file_path(dir.path(), organization).expect("path");
    let bytes = std::fs::read(&path).expect("store file");
    assert_eq!(seal.sha256, sondera_trajectory_corpus::sha256_hex(&bytes));
    assert_eq!(seal.trajectories, 0);
    assert_eq!(seal.clock, clock);
    let written: sondera_trajectory_corpus::MergedSeal = serde_json::from_slice(
        &std::fs::read(dir.path().join(sondera_trajectory_corpus::MERGED_SEAL)).expect("seal file"),
    )
    .expect("seal json");
    assert_eq!(written, seal);
}

#[tokio::test]
async fn import_computes_source_outcome_labels_and_skips_assebench_overlays() {
    use sondera_trajectory_formats::labels::{LabelState, SOURCE_OUTCOME_KEY, read_label};

    let out = tempfile::tempdir().expect("temp dir");
    let sources = ["agentdojo", "agentdrift", "assebench-safety", "atbench"];
    let report = build_dataset_stores(&fixtures(), out.path(), &sources)
        .await
        .expect("build dataset stores");
    for source in sources {
        assert!(report.sources[source].trajectories > 0, "{source}");
        let db = store::open(out.path(), source).await.expect("open store");
        let roots = store::roots(&db).await.expect("roots");
        assert!(!roots.is_empty(), "{source} roots");
        for (_, head) in roots {
            let derived = db.derived_results(head.trajectory).await.expect("derived");
            let traj_labels: Vec<_> = derived
                .iter()
                .filter_map(read_label)
                .filter(|label| label.key == SOURCE_OUTCOME_KEY && label.event.is_none())
                .collect();
            assert_eq!(
                traj_labels.len(),
                1,
                "{source} trajectory {} must have exactly one source_outcome trajectory label",
                head.trajectory
            );
            assert_eq!(traj_labels[0].record.source, source);
            if source == "assebench-safety" {
                assert!(
                    matches!(
                        traj_labels[0].record.state,
                        LabelState::Positive | LabelState::Negative
                    ),
                    "assebench-safety strict/loose overlay files must not emit Unknown source_outcome"
                );
            }
        }
    }
}

/// The import records no tool facts: ToolEffect computes them in replay
/// from the event, so a stored row could only go stale or be mistaken for
/// the module's own output.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_records_no_tool_effect_output() {
    use sondera_trajectory_formats::tools::TOOL_EFFECT_MODULE;

    let out = tempfile::tempdir().expect("temp dir");
    let sources = ["agentdojo", "linuxarena", "terminal-bench-2"];
    build_dataset_stores(&fixtures(), out.path(), &sources)
        .await
        .expect("build dataset stores");
    let mut invokes_seen = 0usize;
    for source in sources {
        let db = store::open(out.path(), source).await.expect("open store");
        for (_, head) in store::roots(&db).await.expect("roots") {
            let events = db.events(head.trajectory).await.expect("events");
            invokes_seen += events
                .iter()
                .filter(|event| matches!(event.body(), Body::Action(Action::Invoke(_))))
                .count();
            for derived in db.derived_results(head.trajectory).await.expect("derived") {
                if let Derived::ModuleOutput { module, .. } = derived.body() {
                    assert_ne!(
                        module, TOOL_EFFECT_MODULE,
                        "{source}: the import records no ToolEffect output"
                    );
                }
            }
        }
    }
    assert!(invokes_seen > 0, "the fixtures carry invokes");
}

/// Every source's store file and rows as an export of the fixture corpus
/// with `workers` normalizing threads sealed them.
async fn sealed_digests(workers: usize) -> BTreeMap<String, (String, Option<String>)> {
    let export = tempfile::tempdir().unwrap();
    let provenance = ExportProvenance {
        clock: clock(),
        workers: std::num::NonZeroUsize::new(workers),
        ..ExportProvenance::default()
    };
    build_dataset_stores_with(&fixtures(), export.path(), &[] as &[&str], &provenance)
        .await
        .unwrap();
    let manifest = StoreManifest::load(export.path()).await.unwrap();
    for source in manifest.sources.keys() {
        manifest.verify(export.path(), source).await.unwrap();
    }
    manifest
        .sources
        .into_iter()
        .map(|(source, entry)| (source, (entry.sha256, entry.logical_sha256)))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_export_seals_the_same_stores_whatever_the_workers_and_run() {
    let sequential = sealed_digests(1).await;
    assert!(!sequential.is_empty());
    assert!(sequential.values().all(|(_, logical)| logical.is_some()));
    assert_eq!(sealed_digests(4).await, sequential);
    assert_eq!(sealed_digests(4).await, sequential);
}

/// The seal of the fixture corpus loaded into one store with `workers`
/// normalizing threads.
async fn merged_seal(workers: usize) -> sondera_trajectory_corpus::MergedSeal {
    let out = tempfile::tempdir().unwrap();
    let load = Options {
        workers: std::num::NonZeroUsize::new(workers),
        ..options(Input::Raw(fixtures()), out.path())
    };
    load_corpus(&load).await.unwrap();
    let seal = sondera_trajectory_corpus::seal_merged(out.path(), ORG, clock(), Vec::new(), None)
        .await
        .unwrap();
    seal.verify(out.path()).await.unwrap();
    seal
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_load_seals_the_same_store_whatever_the_workers_and_run() {
    let sequential = merged_seal(1).await;
    assert!(sequential.trajectories > 0);
    assert!(sequential.logical_sha256.is_some());
    for workers in [4, 4] {
        let parallel = merged_seal(workers).await;
        assert_eq!(parallel.sha256, sequential.sha256);
        assert_eq!(parallel.logical_sha256, sequential.logical_sha256);
    }
}

#[tokio::test]
async fn an_incremental_export_keeps_only_the_stores_whose_inputs_are_unchanged() {
    let raw = labelled_raw(Some("v1.2.0"));
    let export = tempfile::tempdir().unwrap();
    let sources = ["agentdrift", "agenthazard"];
    let incremental = ExportProvenance {
        exporter_commit: Some("0123abc".to_owned()),
        clock: clock(),
        incremental: true,
        ..ExportProvenance::default()
    };
    let first = build_dataset_stores_with(raw.path(), export.path(), &sources, &incremental)
        .await
        .unwrap();
    assert!(first.reused.is_empty());
    let built = StoreManifest::load(export.path()).await.unwrap();

    let again = build_dataset_stores_with(raw.path(), export.path(), &sources, &incremental)
        .await
        .unwrap();
    assert_eq!(again.reused, BTreeSet::from(sources.map(str::to_owned)));
    assert!(again.sources.is_empty());
    assert_eq!(
        StoreManifest::load(export.path()).await.unwrap().sources,
        built.sources
    );

    // A changed raw directory, a store that no longer verifies, another
    // clock or commit, and a full export each rebuild.
    std::fs::write(raw.path().join("agentdrift/NOTES.md"), "re-downloaded").unwrap();
    let hazard = export
        .path()
        .join("stores")
        .join(&built.sources["agenthazard"].file);
    let mut bytes = std::fs::read(&hazard).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    std::fs::write(&hazard, &bytes).unwrap();
    let changed = build_dataset_stores_with(raw.path(), export.path(), &sources, &incremental)
        .await
        .unwrap();
    assert!(changed.reused.is_empty());
    let rebuilt = StoreManifest::load(export.path()).await.unwrap();
    assert_ne!(
        rebuilt.sources["agentdrift"].raw_sha256,
        built.sources["agentdrift"].raw_sha256
    );
    rebuilt.verify(export.path(), "agenthazard").await.unwrap();

    for other in [
        ExportProvenance {
            clock: Timestamp::UNIX_EPOCH,
            ..incremental.clone()
        },
        ExportProvenance {
            exporter_commit: Some("4567def".to_owned()),
            ..incremental.clone()
        },
        ExportProvenance {
            incremental: false,
            ..incremental.clone()
        },
    ] {
        build_dataset_stores_with(raw.path(), export.path(), &sources, &incremental)
            .await
            .unwrap();
        let report = build_dataset_stores_with(raw.path(), export.path(), &sources, &other)
            .await
            .unwrap();
        assert!(report.reused.is_empty());
        assert_eq!(report.sources.len(), sources.len());
    }
}
