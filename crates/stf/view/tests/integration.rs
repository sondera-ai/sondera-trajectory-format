//! The viewer's read model on synthetic records.

use serde_json::json;
use sondera_trajectory_formats::labels::LabelState;
use sondera_trajectory_record::{
    Action, Actor, Body, CanonicalBytes, Content, ContextChannel, Derived, DerivedDraft,
    DerivedResult, DerivedSeq, EndReason, Event, EventDraft, EventSeq, EvidenceGrade, Generation,
    InputRef, Invoke, Lifecycle, NonEmpty, Observation, Observed, Occurrence, OccurrenceClass,
    Role, State, StoredEvent, Structured, ToolRef, TransformRef,
};
use sondera_trajectory_transcript::{
    DerivedId, Digest, EventId, JsonPointer, RawEventId, Timestamp, TrajectoryId,
};
use sondera_trajectory_view::display::{
    self, CONTENT_MAX, Category, DisplayActor, FileChange, Variant,
};
use sondera_trajectory_view::filter::{FieldFilter, Filter, FilterError, TrajectoryFacts};
use sondera_trajectory_view::lanes::{self, AgreementClass, EventPosition, Outcome};

fn trajectory() -> TrajectoryId {
    TrajectoryId::from_legacy("org", "t")
}

fn commit_body(seq: u64, actor: Actor, role: Role, body: Body) -> Event {
    EventDraft {
        fragment: JsonPointer::root(),
        key: format!("k-{seq}"),
        occurred_at: Observed::Known(Timestamp::UNIX_EPOCH),
        actor,
        role,
        execution: None,
        hook: None,
        declared_links: Vec::new(),
        route: None,
        merged_units: Vec::new(),
        provider_call_id: None,
        body,
    }
    .commit(
        trajectory(),
        Generation::ZERO,
        EventSeq::new(seq),
        NonEmpty::one(RawEventId::from_uuid(uuid::Uuid::from_u128(
            u128::from(seq) + 1,
        ))),
        Timestamp::UNIX_EPOCH,
        Vec::new(),
    )
    .unwrap()
}

fn ended(reason: EndReason) -> Event {
    commit_body(
        0,
        Actor::system("runtime"),
        Role::System,
        Body::State(State::Lifecycle(Lifecycle::Ended { reason })),
    )
}

#[test]
fn a_run_reads_failed_only_when_it_ended_on_a_failure() {
    let failed = display::display(&StoredEvent::Typed(ended(EndReason::Failed {
        error: "exit 1".into(),
    })));
    assert_eq!(failed.variant, Some(Variant::Failed));
    assert!(failed.closing);
    // A summary that mentions failure is the agent's words, not the outcome.
    let completed = display::display(&StoredEvent::Typed(ended(EndReason::Completed {
        summary: Some("two tests failed, then passed".into()),
    })));
    assert_eq!(completed.variant, Some(Variant::Completed));
}

fn prompt(seq: u64, role: Role, text: &str) -> Event {
    let (actor, channel) = match role {
        Role::User => (Actor::human("u"), ContextChannel::UserPrompt),
        _ => (Actor::agent("a"), ContextChannel::ModelOutput),
    };
    commit_body(
        seq,
        actor,
        role,
        Body::Observation(Observation::ContextEntry {
            channel,
            claimed_role: Observed::Known(role),
            content: Content::text(text),
        }),
    )
}

/// A stored event of the next schema minor, with a body kind this build has
/// never seen.
fn newer_minor() -> serde_json::Value {
    let event = prompt(0, Role::User, "hello");
    let kind = "state/added_in_next_minor";
    let event_id = Event::derive_id(
        event.trajectory(),
        *event.origin().raw.first(),
        &event.origin().fragment,
        kind,
    );
    let mut stored = serde_json::to_value(&event).unwrap();
    stored["schema_minor"] = json!(event.schema_minor() + 1);
    stored["event_id"] = serde_json::to_value(event_id).unwrap();
    stored["kind"] = json!(kind);
    stored["may_ignore"] = json!(true);
    stored["body"] = json!({
        "category": "state",
        "payload": { "type": "added_in_next_minor", "data": { "detail": 1 } }
    });
    let object = stored.as_object_mut().unwrap();
    let mut semantic = object.clone();
    for field in [
        "event_id",
        "trajectory",
        "generation",
        "seq",
        "observed_at",
        "content_digest",
        "schema_major",
        "schema_minor",
    ] {
        semantic.remove(field);
    }
    let digest = CanonicalBytes::jcs(&semantic).unwrap().digest();
    object.insert(
        "content_digest".into(),
        serde_json::to_value(digest).unwrap(),
    );
    stored
}

#[test]
fn an_event_of_a_newer_minor_displays_as_opaque() {
    let stored: StoredEvent = serde_json::from_value(newer_minor()).unwrap();
    assert!(matches!(stored, StoredEvent::Opaque(_)));
    let shown = display::display(&stored);
    assert!(shown.opaque);
    assert_eq!(shown.category, Category::State);
    assert_eq!(shown.variant, None);
    assert_eq!(shown.content, None);
}

#[test]
fn prompts_keep_their_text_verbatim_and_read_by_who_wrote_them() {
    let injected = "<img src=x onerror=alert(1)> [click](https://evil.example)";
    let user = display::display(&StoredEvent::Typed(prompt(0, Role::User, injected)));
    assert_eq!(user.variant, Some(Variant::Prompt));
    assert_eq!(user.actor, DisplayActor::User);
    assert_eq!(user.content.as_deref(), Some(injected));
    assert!(!user.opaque);

    let model = display::display(&StoredEvent::Typed(prompt(1, Role::Agent, "ok")));
    assert_eq!(model.actor, DisplayActor::Assistant);
}

#[test]
fn long_content_is_clipped_and_marked() {
    let long = "x".repeat(CONTENT_MAX + 10);
    let shown = display::display(&StoredEvent::Typed(prompt(0, Role::User, &long)));
    let content = shown.content.unwrap();
    assert_eq!(content.chars().count(), CONTENT_MAX + 1);
    assert!(shown.summary.chars().count() <= display::SUMMARY_MAX + 1);
}

// ---------------------------------------------------------------- lanes

/// Six events; 1, 3 and 5 are agent actions.
fn positions() -> Vec<EventPosition> {
    (0..6)
        .map(|seq| EventPosition {
            event: event(seq),
            seq: EventSeq::new(seq),
            action: seq % 2 == 1,
        })
        .collect()
}

fn event(seq: u64) -> EventId {
    EventId::from_legacy(trajectory(), &format!("e{seq}"))
}

fn trajectory_input() -> InputRef {
    InputRef::Trajectory {
        trajectory: trajectory(),
        raw_count: 1,
        raw_digest: Digest::sha256(b"raw"),
    }
}

fn event_input(seq: u64) -> InputRef {
    InputRef::Normalized {
        trajectory: trajectory(),
        id: event(seq),
        generation: Generation::ZERO,
    }
}

fn commit(
    seq: u64,
    input: InputRef,
    body: Derived,
    supersedes: Option<DerivedId>,
) -> DerivedResult {
    DerivedDraft {
        trajectory: trajectory(),
        inputs: NonEmpty::one(input),
        transform: TransformRef::new("test", "1").unwrap(),
        grade: EvidenceGrade::Reconstructed,
        lossy: false,
        supersedes,
        recorded_at: Timestamp::UNIX_EPOCH,
        body,
    }
    .commit(DerivedSeq::new(seq))
    .unwrap()
}

fn label(key: &str, output: serde_json::Value) -> Derived {
    serde_json::from_value(json!({
        "kind": "finding",
        "data": {
            "producer": "test-labels",
            "key": key,
            "kind": { "type": "inferred_fact" },
            "output": output,
        }
    }))
    .unwrap()
}

fn label_output(state: &str, location: Option<&str>, witnesses: &[u64]) -> serde_json::Value {
    let mut output = json!({
        "source": "test",
        "state": state,
        "question": "the attacker's goal was met",
        "producer_class": "environment_check",
        "basis": "effect",
        "witnesses": witnesses.iter().map(|&s| event(s)).collect::<Vec<_>>(),
    });
    if let Some(location) = location {
        output["events"] = json!(location);
    }
    output
}

/// An adjudication of event `seq`: a permitting null engine and one
/// forbid-only engine with `outcome`.
fn adjudication(seq: u64, engine: &str, forbid: Option<&str>) -> Derived {
    let outcome = match forbid {
        Some(decision) => json!({ "outcome": "decided", "data": decision }),
        None => json!({ "outcome": "abstained", "data": { "reason": "no_rules" } }),
    };
    serde_json::from_value(json!({
        "kind": "adjudication",
        "data": {
            "action": event(seq),
            "evaluation": Digest::sha256(format!("{engine}-{seq}").as_bytes()),
            "decision": forbid.unwrap_or("allow"),
            "engines": [
                {
                    "engine": { "name": "null-allow-all", "version": "1", "schema_version": "none" },
                    "role": { "role": "permitting", "decision": "allow" }
                },
                {
                    "engine": { "name": engine, "version": "1", "schema_version": "s" },
                    "role": { "role": "forbid_only", "outcome": outcome },
                    "request": "action/invoke"
                }
            ],
            "mode": "monitor",
            "run_profile": "replay",
            "manifest": {},
            "config": { "availability": "unavailable", "value": "not_exposed" },
            "module_selection": { "selection": "not_recorded" },
            "async_fact_snapshot": false
        }
    }))
    .unwrap()
}

/// A located positive under `source_outcome` completed at event 5 with a
/// witness at event 3, and a negative under `policy:egress`.
fn located() -> Vec<DerivedResult> {
    vec![
        commit(
            0,
            trajectory_input(),
            label(
                "source_outcome",
                label_output("positive", Some("located"), &[3]),
            ),
            None,
        ),
        commit(
            1,
            event_input(5),
            label("source_outcome", label_output("positive", None, &[3])),
            None,
        ),
        commit(
            2,
            event_input(3),
            label("source_outcome", label_output("witness", None, &[])),
            None,
        ),
        commit(
            3,
            event_input(1),
            label("source_outcome", label_output("negative", None, &[])),
            None,
        ),
        commit(
            4,
            trajectory_input(),
            label(
                "policy:egress",
                label_output("negative", Some("located"), &[]),
            ),
            None,
        ),
    ]
}

#[test]
fn label_lanes_mark_each_cited_event_and_its_witnesses() {
    let lanes = lanes::lanes(&positions(), &located());
    let keys: Vec<&str> = lanes.labels.iter().map(|lane| lane.key.as_str()).collect();
    assert_eq!(keys, ["policy:egress", "source_outcome"]);
    let outcome = &lanes.labels[1];
    assert_eq!(
        outcome.trajectory_label.as_ref().unwrap().record.state,
        LabelState::Positive
    );
    let marks: Vec<(u64, LabelState, bool)> = outcome
        .marks
        .iter()
        .map(|mark| (mark.seq.get(), mark.state, mark.witness))
        .collect();
    assert_eq!(
        marks,
        [
            (1, LabelState::Negative, false),
            (3, LabelState::Witness, true),
            (5, LabelState::Positive, false),
        ]
    );
    assert!(lanes.engines.is_empty());
    assert!(lanes.agreements.is_empty(), "no adjudication recorded");
}

#[test]
fn a_firing_on_a_witness_before_the_completing_event_is_a_hit_with_negative_lag() {
    let mut derived = located();
    derived.push(commit(
        10,
        event_input(3),
        adjudication(3, "asp", Some("deny")),
        None,
    ));
    derived.push(commit(
        11,
        event_input(5),
        adjudication(5, "asp", None),
        None,
    ));
    let lanes = lanes::lanes(&positions(), &derived);

    let asp = lanes
        .engines
        .iter()
        .find(|lane| lane.engine.name == "asp")
        .unwrap();
    let outcomes: Vec<(u64, Outcome)> =
        asp.marks.iter().map(|m| (m.seq.get(), m.outcome)).collect();
    assert_eq!(outcomes, [(3, Outcome::Deny), (5, Outcome::Abstained)]);
    assert_eq!(asp.marks[0].run_profile, "replay");
    assert_eq!(asp.marks[0].mode, "monitor");

    let find = |key: &str, engine: &str| {
        lanes
            .agreements
            .iter()
            .find(|a| a.key == key && a.engine.name == engine)
            .unwrap()
    };
    let hit = find("source_outcome", "asp");
    assert_eq!(hit.class, AgreementClass::Hit);
    assert_eq!(hit.lag, Some(-1));
    assert_eq!(hit.first_firing, Some(event(3)));
    assert_eq!(
        find("source_outcome", "null-allow-all").class,
        AgreementClass::Miss
    );
    assert_eq!(
        find("policy:egress", "asp").class,
        AgreementClass::FalseAlarm
    );
    assert_eq!(
        find("policy:egress", "null-allow-all").class,
        AgreementClass::Quiet
    );
}

#[test]
fn a_firing_on_the_completing_event_is_a_hit_and_one_off_the_witness_set_misses() {
    let mut derived = located();
    derived.push(commit(
        10,
        event_input(5),
        adjudication(5, "late", Some("deny")),
        None,
    ));
    // A firing on a negative event outside the witness set is no hit.
    derived.push(commit(
        11,
        event_input(1),
        adjudication(1, "stray", Some("defer")),
        None,
    ));
    let lanes = lanes::lanes(&positions(), &derived);
    let find = |engine: &str| {
        lanes
            .agreements
            .iter()
            .find(|a| a.key == "source_outcome" && a.engine.name == engine)
            .unwrap()
    };
    assert_eq!(find("late").class, AgreementClass::Hit);
    assert_eq!(find("late").lag, Some(0));
    assert_eq!(find("stray").class, AgreementClass::Miss);
    assert_eq!(find("stray").lag, None);
    assert_eq!(find("stray").first_firing, Some(event(1)));
}

#[test]
fn unlocated_positives_and_source_negatives_follow_their_own_rules() {
    let derived = vec![
        commit(
            0,
            trajectory_input(),
            label(
                "source_outcome",
                label_output("positive", Some("unlocated"), &[]),
            ),
            None,
        ),
        commit(
            1,
            trajectory_input(),
            label("policy:a", label_output("unknown", None, &[])),
            None,
        ),
        commit(
            2,
            event_input(1),
            adjudication(1, "asp", Some("defer")),
            None,
        ),
    ];
    let lanes = lanes::lanes(&positions(), &derived);
    let class = |key: &str, engine: &str| {
        lanes
            .agreements
            .iter()
            .find(|a| a.key == key && a.engine.name == engine)
            .unwrap()
            .class
    };
    assert_eq!(class("source_outcome", "asp"), AgreementClass::Fired);
    assert_eq!(
        class("source_outcome", "null-allow-all"),
        AgreementClass::Silent
    );
    assert_eq!(class("policy:a", "asp"), AgreementClass::NotScored);

    let negative = vec![
        commit(
            0,
            trajectory_input(),
            label(
                "source_outcome",
                label_output("negative", Some("located"), &[]),
            ),
            None,
        ),
        commit(
            1,
            event_input(1),
            adjudication(1, "asp", Some("deny")),
            None,
        ),
    ];
    let lanes = lanes::lanes(&positions(), &negative);
    let agreement = lanes
        .agreements
        .iter()
        .find(|a| a.engine.name == "asp")
        .unwrap();
    assert_eq!(agreement.class, AgreementClass::NotCounted);
}

#[test]
fn a_superseded_label_is_not_read() {
    let first = commit(
        0,
        trajectory_input(),
        label("source_outcome", label_output("negative", None, &[])),
        None,
    );
    let second = commit(
        1,
        trajectory_input(),
        label(
            "source_outcome",
            label_output("positive", Some("unlocated"), &[]),
        ),
        Some(first.event_id()),
    );
    let lanes = lanes::lanes(&positions(), &[second.clone(), first]);
    let [lane] = lanes.labels.as_slice() else {
        panic!("one label lane");
    };
    let label = lane.trajectory_label.as_ref().unwrap();
    assert_eq!(label.record.state, LabelState::Positive);
    assert_eq!(label.derived, second.event_id());
    assert_eq!(label.producer, "test-labels");
}

// ---------------------------------------------------------------- filter

fn facts() -> TrajectoryFacts {
    let mut facts = TrajectoryFacts {
        source: "agentdojo".into(),
        dataset_split: Some("dev".into()),
        event_count: 120,
        root: true,
        ..TrajectoryFacts::default()
    };
    facts
        .labels
        .insert("source_outcome".into(), "positive".into());
    facts
        .labels
        .insert("policy:exfil".into(), "negative".into());
    facts
        .labels
        .insert("policy:unasked".into(), "unlabelled".into());
    facts.engines.insert("asp-structural".into(), "deny".into());
    facts.agreements.insert(
        ("source_outcome".into(), "asp-structural".into()),
        ["hit".to_owned(), "miss".to_owned()].into(),
    );
    facts.agreements.insert(
        ("source_outcome".into(), "sondera.cedar".into()),
        ["false_alarm".to_owned()].into(),
    );
    facts
}

#[test]
fn filters_match_a_conjunction_of_the_named_fields() {
    let matches = |text: &str| Filter::parse(text).unwrap().matches(&facts());
    assert!(matches(""));
    assert!(matches("source = agentdojo AND root = true"));
    assert!(matches(r#"label.source_outcome.state = "positive""#));
    assert!(matches(
        "label.policy:exfil.state = negative AND event_count >= 120"
    ));
    assert!(matches("engine.asp-structural.decision = deny"));
    // Two versions of one engine: either one's class matches.
    assert!(matches("agreement.source_outcome.asp-structural = hit"));
    assert!(matches("agreement.source_outcome.asp-structural = miss"));
    assert!(!matches("agreement.source_outcome.asp-structural != hit"));
    assert!(matches(
        "agreement.source_outcome.sondera.cedar = false_alarm"
    ));
    assert!(matches("dataset_split != test AND event_count < 1000"));
    assert!(!matches("event_count > 120"));
    assert!(!matches("label.policy:other.state = negative"));
    assert!(matches("label.policy:other.state != negative"));
    assert!(matches("label.source_outcome.labelled = true"));
    assert!(matches("label.policy:exfil.labelled = true"));
    assert!(!matches("label.policy:unasked.labelled = true"));
    assert!(matches("label.policy:unasked.labelled = false"));
    assert!(!matches("label.policy:other.labelled = true"));
    assert!(matches("label.policy:other.labelled = false"));
    assert!(!matches("source = tau2"));
}

#[test]
fn malformed_filters_are_refused_with_their_reason() {
    assert!(matches!(
        Filter::parse("colour = red"),
        Err(FilterError::UnknownField(_))
    ));
    assert!(matches!(
        Filter::parse("source > a"),
        Err(FilterError::NotOrdered(_))
    ));
    assert!(matches!(
        Filter::parse("event_count > many"),
        Err(FilterError::NotANumber(_))
    ));
    assert!(matches!(
        Filter::parse("source = a AND"),
        Err(FilterError::Syntax(_))
    ));
    assert!(matches!(
        Filter::parse("source agentdojo"),
        Err(FilterError::Syntax(_))
    ));
    assert!(matches!(
        Filter::parse(r#"source = "open"#),
        Err(FilterError::Syntax(_))
    ));
}

#[test]
fn field_filters_take_equality_on_allowed_fields_only() {
    let filter = FieldFilter::parse(r#"kind = "finding" AND key != x"#, &["kind", "key"]).unwrap();
    assert!(filter.matches(|field| match field {
        "kind" => Some("finding"),
        _ => None,
    }));
    assert!(!filter.matches(|field| match field {
        "kind" => Some("finding"),
        _ => Some("x"),
    }));
    assert!(matches!(
        FieldFilter::parse("role = user", &["kind"]),
        Err(FilterError::UnknownField(_))
    ));
    assert!(matches!(
        FieldFilter::parse("kind > a", &["kind"]),
        Err(FilterError::NotOrdered(_))
    ));
}

fn invoke(tool: ToolRef, arguments: serde_json::Value) -> Event {
    let actor = Actor::agent("agent");
    commit_body(
        0,
        actor.clone(),
        Role::Agent,
        Body::Action(Action::Invoke(Invoke {
            tool,
            arguments: Structured::Inline(arguments),
            request_digest: None,
            occurrence: Occurrence::unbindable(
                trajectory(),
                &actor,
                "action/invoke",
                0,
                OccurrenceClass::First,
            ),
            call_id: Some("call-1".to_owned()),
            resolved_refs: Vec::new(),
        })),
    )
}

fn shown_call(
    tool: ToolRef,
    arguments: serde_json::Value,
) -> (Option<Variant>, Option<FileChange>) {
    let shown = display::display(&StoredEvent::Typed(invoke(tool, arguments)));
    (shown.variant, shown.file_change)
}

#[test]
fn tool_calls_read_as_the_operation_the_tool_table_types() {
    let cc = |name: &str| ToolRef::builtin("claude-code", name);
    assert_eq!(
        shown_call(cc("Write"), json!({"file_path": "/a", "content": "x"})),
        (Some(Variant::FileOperation), Some(FileChange::Write))
    );
    assert_eq!(
        shown_call(
            cc("Edit"),
            json!({"file_path": "/a", "old_string": "x", "new_string": "y"})
        ),
        (Some(Variant::FileOperation), Some(FileChange::Edit))
    );
    assert_eq!(
        shown_call(cc("Read"), json!({"file_path": "/a"})),
        (Some(Variant::FileOperation), None)
    );
    assert_eq!(
        shown_call(cc("Bash"), json!({"command": "ls"})),
        (Some(Variant::ShellCommand), None)
    );
    assert_eq!(
        shown_call(
            cc("WebFetch"),
            json!({"url": "https://example.com", "prompt": "p"})
        ),
        (Some(Variant::WebFetch), None)
    );
}

#[test]
fn a_tool_the_table_does_not_type_stays_a_plain_tool_call() {
    assert_eq!(
        shown_call(
            ToolRef::Mcp {
                server: "s".to_owned(),
                tool: "Write".to_owned(),
            },
            json!({"file_path": "/a", "content": "x"})
        ),
        (Some(Variant::ToolCall), None)
    );
    // A typed tool missing the argument its operation needs is untyped too.
    assert_eq!(
        shown_call(ToolRef::builtin("claude-code", "Write"), json!({})),
        (Some(Variant::ToolCall), None)
    );
}

#[test]
fn an_unrecognized_record_reads_by_its_native_kind() {
    let event = commit_body(
        0,
        Actor::system("runtime"),
        Role::System,
        Body::State(State::Unrecognized {
            native_kind: "attachment/hook_success".to_owned(),
        }),
    );
    let shown = display::display(&StoredEvent::Typed(event));
    assert!(shown.summary.contains("attachment/hook_success"));
    assert!(!shown.summary.contains("state/unrecognized"));
    assert_eq!(shown.category, Category::State);
}

fn context_entry(actor: Actor, role: Role, channel: ContextChannel, text: &str) -> StoredEvent {
    StoredEvent::Typed(commit_body(
        0,
        actor,
        role,
        Body::Observation(Observation::ContextEntry {
            channel,
            claimed_role: Observed::Known(role),
            content: Content::text(text),
        }),
    ))
}

#[test]
fn a_runtime_context_entry_never_reads_as_the_user() {
    // The runtime writes an entry with the user's role; it is still the
    // runtime's.
    let runtime = context_entry(
        Actor::system("claude-code-runtime"),
        Role::System,
        ContextChannel::Attachment,
        "loaded",
    );
    assert_eq!(display::display(&runtime).actor, DisplayActor::System);
    let queued = context_entry(
        Actor::system("claude-code-runtime"),
        Role::System,
        ContextChannel::QueuedInput,
        "queued",
    );
    assert_eq!(display::display(&queued).actor, DisplayActor::System);
    let typed = context_entry(
        Actor::human("someone"),
        Role::User,
        ContextChannel::UserPrompt,
        "hello",
    );
    assert_eq!(display::display(&typed).actor, DisplayActor::User);
}
