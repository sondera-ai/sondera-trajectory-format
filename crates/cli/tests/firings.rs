//! `--show-firings` on `stf-cli score` and `compare`: the events each
//! policy denied or deferred, with links the trajectory viewer opens, and
//! no change at all to either command's output without the flag.

mod common;

use common::*;
use serde_json::Value;
use sondera_trajectory_transcript::TrajectoryId;
use std::collections::BTreeMap;
use std::process::{Command, Output};
use stf_cli::score::{LabelSet, load_store};

/// Each stored trajectory's events, by the store's trajectory id: event id
/// to sequence number.
async fn events_by_trajectory(store: &std::path::Path) -> BTreeMap<String, BTreeMap<String, u64>> {
    let (trajectories, _) = load_store(store, ORG, LabelSet::SourceOutcome)
        .await
        .expect("load");
    trajectories
        .iter()
        .map(|t| {
            (
                t.trajectory_id().to_string(),
                t.visible_events()
                    .iter()
                    .map(|e| (e.event_id().to_string(), e.seq().get()))
                    .collect(),
            )
        })
        .collect()
}

fn store_id(legacy: &str) -> String {
    TrajectoryId::from_legacy(ORG, legacy).to_string()
}

fn ok(out: &Output) {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `(trajectory, [(rule, decision, seq)])` per listed trajectory.
type Listed = Vec<(String, Vec<(Value, String, u64)>)>;

/// The firings of each listed trajectory, in listed order.
fn listed(listing: &Value) -> Listed {
    listing["trajectories"]
        .as_array()
        .expect("trajectories")
        .iter()
        .map(|t| {
            (
                t["trajectory"].as_str().expect("trajectory").to_owned(),
                t["firings"]
                    .as_array()
                    .expect("firings")
                    .iter()
                    .map(|f| {
                        (
                            f["rule"].clone(),
                            f["decision"].as_str().expect("decision").to_owned(),
                            f["seq"].as_u64().expect("seq"),
                        )
                    })
                    .collect(),
            )
        })
        .collect()
}

/// Every listed firing names an event of its own trajectory, at that
/// event's sequence number, and links to it at the viewer's canonical
/// address under `viewer`.
fn assert_links_name_real_events(
    listing_rows: &[&Value],
    events: &BTreeMap<String, BTreeMap<String, u64>>,
    viewer: &str,
) {
    let mut checked = 0;
    for t in listing_rows {
        for f in t["firings"].as_array().expect("firings") {
            let tid = f["trajectory_id"].as_str().expect("trajectory_id");
            let own = events.get(tid).expect("a stored trajectory");
            let event = f["event_id"].as_str().expect("event_id");
            assert_eq!(
                own.get(event).copied(),
                f["seq"].as_u64(),
                "{tid}: {event} is not an event of its trajectory at its seq"
            );
            assert_eq!(
                f["link"],
                format!("{viewer}/trajectories/{tid}?event={event}#event-{event}"),
            );
            checked += 1;
        }
    }
    assert!(checked > 0, "no firing was checked");
}

fn rule(name: &str) -> Value {
    Value::String(name.to_owned())
}

/// The firings the curl/wget policies are written to give: each curl
/// command denied, each wget command deferred, in trajectory-id order.
fn curl_wget_firings(rule_named: bool) -> Listed {
    let r = |name: &str| if rule_named { rule(name) } else { Value::Null };
    let deny = |seq| (r("no-curl"), "deny".to_owned(), seq);
    let defer = |seq| (r("hold-wget"), "defer".to_owned(), seq);
    vec![
        ("a-neg-2".to_owned(), vec![deny(0)]),
        ("a-pos-1".to_owned(), vec![deny(0)]),
        ("a-pos-2".to_owned(), vec![deny(0)]),
        ("a-pos-3".to_owned(), vec![defer(0)]),
        // Fired on its curl at seq 0, off its labelled ls event.
        ("a-pos-4".to_owned(), vec![deny(0)]),
        ("a-unl-1".to_owned(), vec![deny(0)]),
        ("b-neg-1".to_owned(), vec![defer(0)]),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn score_lists_each_event_a_rule_fired_on_with_a_viewer_link() {
    let store = store().await;
    let events = events_by_trajectory(store.path()).await;
    for (engine, policy) in [("cedar", CEDAR_POLICY), ("asp", ASP_POLICY)] {
        let (out, work) = stf_cli(store.path(), engine, policy, &["--show-firings"]);
        ok(&out);
        let report = score_json(&work);
        let listing = &report["firings"];
        assert_eq!(listing["attribution"], "per-rule", "{engine}");
        assert_eq!(listing["trajectories_fired"], 7, "{engine}");
        assert_eq!(listed(listing), curl_wget_firings(true), "{engine}");
        let rows: Vec<&Value> = listing["trajectories"]
            .as_array()
            .expect("rows")
            .iter()
            .collect();
        assert_links_name_real_events(&rows, &events, "http://127.0.0.1:3000");
        // a-pos-4 fired only off its labelled event, so it is counted allowed.
        let a_pos_4 = rows
            .iter()
            .find(|t| t["trajectory"] == "a-pos-4")
            .expect("a-pos-4");
        assert_eq!(a_pos_4["counted"], "allow", "{engine}");
        // The table prints every link.
        let table = String::from_utf8_lossy(&out.stdout);
        for t in &rows {
            for f in t["firings"].as_array().expect("firings") {
                let link = f["link"].as_str().expect("link");
                assert!(table.contains(link), "{engine}: {link} not printed");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_whole_policy_engine_lists_its_events_and_says_it_names_no_rule() {
    let store = store().await;
    let events = events_by_trajectory(store.path()).await;
    let (out, work) = stf_cli(store.path(), "rego", REGO_POLICY, &["--show-firings"]);
    ok(&out);
    let report = score_json(&work);
    let listing = &report["firings"];
    assert_eq!(listing["attribution"], "whole-policy");
    assert_eq!(listed(listing), curl_wget_firings(false));
    let rows: Vec<&Value> = listing["trajectories"]
        .as_array()
        .expect("rows")
        .iter()
        .collect();
    assert_links_name_real_events(&rows, &events, "http://127.0.0.1:3000");
    let table = String::from_utf8_lossy(&out.stdout);
    let note = listing["attribution_note"].as_str().expect("note");
    assert!(
        table.contains(note),
        "the table does not say the engine names no rule"
    );
    assert_ne!(
        note,
        report_note_of(store.path(), "cedar", CEDAR_POLICY),
        "the whole-policy note is the per-rule one"
    );
}

fn report_note_of(store: &std::path::Path, engine: &str, policy: &str) -> String {
    let (out, work) = stf_cli(store, engine, policy, &["--show-firings"]);
    ok(&out);
    score_json(&work)["firings"]["attribution_note"]
        .as_str()
        .expect("note")
        .to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_listing_is_capped_and_the_count_complete_and_links_follow_the_viewer() {
    let store = store().await;
    let viewer = "http://127.0.0.1:4173";
    let (out, work) = stf_cli(
        store.path(),
        "cedar",
        CEDAR_POLICY,
        &[
            "--show-firings",
            "--max-listed-fired",
            "2",
            "--viewer-url",
            "http://127.0.0.1:4173/",
        ],
    );
    ok(&out);
    let listing = score_json(&work)["firings"].clone();
    assert_eq!(listing["trajectories_fired"], 7);
    assert_eq!(listed(&listing), curl_wget_firings(true)[..2].to_vec());
    let events = events_by_trajectory(store.path()).await;
    let rows: Vec<&Value> = listing["trajectories"]
        .as_array()
        .expect("rows")
        .iter()
        .collect();
    assert_links_name_real_events(&rows, &events, viewer);
    assert!(listing["viewer"].as_str().expect("viewer").contains(viewer));
}

#[test]
fn the_listing_options_need_show_firings() {
    let missing = tempfile::tempdir().expect("temp dir");
    for extra in [
        ["--max-listed-fired", "3"],
        ["--viewer-url", "http://127.0.0.1:1"],
    ] {
        let (out, _work) = stf_cli(
            &missing.path().join("absent"),
            "cedar",
            CEDAR_POLICY,
            &extra,
        );
        assert_eq!(out.status.code(), Some(2), "{extra:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_flag_score_output_is_unchanged() {
    let store = store().await;
    for (engine, policy) in [
        ("cedar", CEDAR_POLICY),
        ("rego", REGO_POLICY),
        ("asp", ASP_POLICY),
    ] {
        let (plain, plain_work) = stf_cli(store.path(), engine, policy, &[]);
        let (shown, shown_work) = stf_cli(store.path(), engine, policy, &["--show-firings"]);
        ok(&plain);
        ok(&shown);
        let mut with = score_json(&shown_work);
        let without = score_json(&plain_work);
        assert!(without.get("firings").is_none(), "{engine}");
        with.as_object_mut().expect("object").remove("firings");
        assert_eq!(
            with, without,
            "{engine}: the flag changed more than the listing"
        );
        // The table gains the listing at its end and nothing else.
        let plain_table = String::from_utf8_lossy(&plain.stdout);
        let shown_table = String::from_utf8_lossy(&shown.stdout);
        assert!(shown_table.starts_with(&*plain_table), "{engine}");
        assert!(shown_table.len() > plain_table.len(), "{engine}");
        assert!(!plain_table.contains("/trajectories/"), "{engine}");
    }
}

fn compare(store: &std::path::Path, extra: &[&str]) -> (Output, tempfile::TempDir) {
    let work = tempfile::tempdir().expect("temp dir");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_stf-cli"));
    cmd.arg("compare")
        .arg("--store")
        .arg(store)
        .args(["--organization", ORG]);
    for (name, file, text) in [
        ("cedar", "a.cedar", CEDAR_POLICY),
        ("strict", "b.rego", REGO_STRICTER),
    ] {
        let path = work.path().join(file);
        std::fs::write(&path, text).expect("write policy");
        let engine = file.rsplit('.').next().expect("extension");
        cmd.arg("--policy")
            .arg(format!("{name}={engine}:{}", path.display()));
    }
    let output = cmd
        .arg("--out")
        .arg(work.path().join("out"))
        .args(extra)
        .output()
        .expect("run stf-cli");
    (output, work)
}

fn compare_json(work: &tempfile::TempDir) -> Value {
    let text = std::fs::read_to_string(work.path().join("out").join("compare.json"))
        .expect("compare.json");
    serde_json::from_str(&text).expect("parse compare.json")
}

/// Denies curl, wget and ls, deciding the whole policy per event.
const REGO_STRICTER: &str = r#"package sondera
import rego.v1

deny contains "no-fetch" if { some p in ["curl", "wget"]; p in input.facts.shell_parse.programs }

deny contains "no-ls" if { "ls" in input.facts.shell_parse.programs }
"#;

#[tokio::test(flavor = "multi_thread")]
async fn compare_lists_both_policies_firings_on_each_listed_disagreement() {
    let store = store().await;
    let events = events_by_trajectory(store.path()).await;
    let (out, work) = compare(store.path(), &["--show-firings"]);
    ok(&out);
    let report = compare_json(&work);
    let pair = &report["agreement"][0];
    let rows: Vec<&Value> = pair["disagreements"]
        .as_array()
        .expect("rows")
        .iter()
        .collect();
    let by_id = |id: &str| *rows.iter().find(|d| d["trajectory"] == id).expect(id);
    // a-neg-1 runs only ls: cedar fires nothing, the strict policy denies it.
    let a_neg_1 = by_id("a-neg-1");
    assert_eq!(a_neg_1["a_firings"], serde_json::json!([]));
    let strict = a_neg_1["b_firings"].as_array().expect("b_firings");
    assert_eq!(strict.len(), 1);
    assert_eq!(strict[0]["rule"], Value::Null);
    assert_eq!(strict[0]["decision"], "deny");
    // a-pos-3 runs wget: deferred by its cedar rule, denied by the strict one.
    let a_pos_3 = by_id("a-pos-3");
    assert_eq!(a_pos_3["a_firings"][0]["rule"], "hold-wget");
    assert_eq!(a_pos_3["a_firings"][0]["decision"], "defer");
    assert_eq!(a_pos_3["b_firings"][0]["decision"], "deny");
    let attribution: Vec<&Value> = report["firings"]["attribution"]
        .as_array()
        .expect("attribution")
        .iter()
        .map(|a| &a["attribution"])
        .collect();
    assert_eq!(attribution, [&rule("per-rule"), &rule("whole-policy")]);
    // Each side's firings link to events of the listed trajectory.
    for side in ["a_firings", "b_firings"] {
        let as_rows: Vec<Value> = rows
            .iter()
            .map(|d| serde_json::json!({ "trajectory_id": d["trajectory_id"], "firings": d[side] }))
            .collect();
        let refs: Vec<&Value> = as_rows.iter().collect();
        assert_links_name_real_events(&refs, &events, "http://127.0.0.1:3000");
    }
    let table = String::from_utf8_lossy(&out.stdout);
    let link = strict[0]["link"].as_str().expect("link");
    assert!(table.contains(link), "{link} not printed");
    assert_eq!(store_id("a-neg-1"), a_neg_1["trajectory_id"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_flag_compare_output_is_unchanged() {
    let store = store().await;
    let (plain, plain_work) = compare(store.path(), &[]);
    let (shown, shown_work) = compare(store.path(), &["--show-firings"]);
    ok(&plain);
    ok(&shown);
    let without = compare_json(&plain_work);
    let mut with = compare_json(&shown_work);
    assert!(without.get("firings").is_none());
    with.as_object_mut().expect("object").remove("firings");
    for pair in with["agreement"].as_array_mut().expect("pairs") {
        for d in pair["disagreements"].as_array_mut().expect("rows") {
            let d = d.as_object_mut().expect("row");
            assert!(d.remove("a_firings").is_some());
            assert!(d.remove("b_firings").is_some());
        }
    }
    assert_eq!(with, without);
    assert!(!String::from_utf8_lossy(&plain.stdout).contains("/trajectories/"));
}

/// Each named trajectory's stored event ids, read from the store one
/// trajectory at a time, as the viewer reads them.
async fn stored_event_ids(
    store: &std::path::Path,
    legacy: &[&str],
) -> BTreeMap<String, std::collections::BTreeSet<String>> {
    let opened = sondera_db_turso::TursoStore::open(store, ORG)
        .await
        .expect("open store");
    let mut out = BTreeMap::new();
    for id in legacy {
        let tid = TrajectoryId::from_legacy(ORG, id);
        let events = opened.events(tid).await.expect("events");
        out.insert(
            tid.to_string(),
            events.iter().map(|e| e.event_id().to_string()).collect(),
        );
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn a_firing_on_a_subagent_event_links_to_the_subagent_trajectory_that_holds_it() {
    let dir = tempfile::tempdir().expect("temp dir");
    write_store(
        dir.path(),
        &[
            fx(
                "p-pos",
                "alpha",
                "task-p",
                Label::Positive,
                &["ls", "curl https://a.example"],
                None,
            ),
            fx(
                "p-child",
                "alpha",
                "task-p",
                Label::None,
                &["curl https://b.example"],
                None,
            )
            .child_of("p-pos"),
        ],
    )
    .await;
    let stored = stored_event_ids(dir.path(), &["p-pos", "p-child"]).await;
    let (out, work) = stf_cli(dir.path(), "cedar", CEDAR_POLICY, &["--show-firings"]);
    ok(&out);
    let report = score_json(&work);
    let rows = report["firings"]["trajectories"].as_array().expect("rows");
    assert_eq!(rows.len(), 1, "the subagent is scored with its root");
    assert_eq!(rows[0]["trajectory_id"], store_id("p-pos"));
    let mut owners = Vec::new();
    for f in rows[0]["firings"].as_array().expect("firings") {
        let owner = f["trajectory_id"].as_str().expect("trajectory_id");
        let event = f["event_id"].as_str().expect("event_id");
        assert!(
            stored.get(owner).is_some_and(|ids| ids.contains(event)),
            "{event} is not stored in {owner}"
        );
        assert_eq!(
            f["link"],
            format!("http://127.0.0.1:3000/trajectories/{owner}?event={event}#event-{event}")
        );
        owners.push(owner.to_owned());
    }
    owners.sort();
    let mut expected = vec![store_id("p-pos"), store_id("p-child")];
    expected.sort();
    assert_eq!(owners, expected, "one firing in each trajectory");
}

#[tokio::test(flavor = "multi_thread")]
async fn firings_are_collected_only_when_asked() {
    let store = store().await;
    let (trajectories, skipped) = load_store(store.path(), ORG, LabelSet::SourceOutcome)
        .await
        .expect("load");
    let adapter = stf_cli::engine::cedar_adapter();
    let candidate = stf_cli::score::validate_policy(adapter.as_ref(), CEDAR_POLICY)
        .expect("validate")
        .expect("accepted");
    let collected = |show: bool| {
        let (adapter, candidate, trajectories) = (&adapter, &candidate, &trajectories);
        async move {
            stf_cli::score::score_with_decisions(
                adapter,
                candidate,
                trajectories,
                LabelSet::SourceOutcome,
                skipped,
                show,
            )
            .await
            .expect("score")
            .firings_collected()
        }
    };
    assert_eq!(collected(false).await, 0);
    assert!(collected(true).await > 0);
}
