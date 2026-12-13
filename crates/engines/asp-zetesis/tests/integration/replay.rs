//! A replay unit through the record extractor and a checked policy set:
//! the properties of the Sondera Trajectory Format (STF) records that only
//! show end to end. Approval binding, expiry and revocation as the record
//! states them; who may clear or lift; capability declarations across
//! forks; link provenance; coverage; and stepping across chunk boundaries.
//! The library modules on hand-written instances are in `library.rs`;
//! the engine on record instances is in `engine_e2e.rs`.

use jiff::SignedDuration;
use serde_json::{Value, json};
use sondera_policy_logic::engine::{
    SteppingMode, TrajectoryEvaluation, TrajectoryVerdict, evaluate,
};
use sondera_policy_logic::enrichment::NullEnricher;
use sondera_policy_logic::policy_set::{CheckedPolicySet, PolicySet};
use sondera_policy_logic::trajectory::{
    RecordOptions, ReplayUnit, STEP_CHUNK_EVENTS, extract_record,
};
use sondera_policy_logic::{LogicBackend, SolveBudget, SolveContext, Solved};
use sondera_policy_logic_zetesis::Zetesis;
use sondera_trajectory_record::{
    Action, Actor, ActorType, Approval, ApprovalBinding, ApprovalChannel, ApprovalGrade, Body,
    CanonicalBytes, CaptureCapability, CaptureSupport, ComponentState, ConfigComponent,
    ConfigFingerprint, ConfigGeneration, ConfigPin, ConfigReliance, ConfigUnknownReason, Content,
    ContextChannel, Control, Decision, DegradedPosture, Derived, DerivedDraft, DerivedResult,
    DerivedSeq, DraftLink, EffectDigest, Event, EventDraft, EventRef, EventSeq, EvidenceGrade,
    ExecutionAttribution, ExecutionCheck, ExternalJudgment, Gap, Generation, InputRef, Invoke,
    LapseCause, Link, LinkRel, MatchRule, NonEmpty, Observation, Observed, Occurrence,
    OccurrenceClass, Outcome, PermittedUse, RequestScope, ResultDetail, Review, ReviewDisposition,
    ReviewSubject, Role, Seed, SeedAuthority, SeedEffect, SeqRange, State, StateRead, StateReadRef,
    Structured, ToolRef, ToolResult, TransformRef, UnavailableReason, UnreadKind, Visibility,
};
use sondera_trajectory_transcript::{
    Capture, DerivedId, EventId, JsonPointer, RawEvent, RawEventDraft, RawSeq, RedactionDescriptor,
    StreamId, Timestamp, TrajectoryId, Writer, WriterSeq,
};
use std::collections::BTreeMap;
use std::time::Duration;

fn budget() -> SolveBudget {
    SolveBudget {
        deadline: Duration::from_secs(60),
        workers: 1,
        memory_bytes: SolveBudget::DEFAULT_MEMORY_BYTES,
    }
}

// ------------------------------------------------------------- policies

/// An irreversible deploy needs a person's approval of that request.
const NEEDS_DEPLOY: &str = r#"%! id: needs_deploy
%! rules: "needs-deploy"
%! uses: lib/grants
%! rationale: Deleting needs a human approval for that request.
%+ event(e1, t0, 1, action, invoke). invoke(e1, "env/agentdojo/deploy", "delete_file"). digest(e1, d1).
%- event(e1, t0, 1, action, invoke). invoke(e1, "env/agentdojo/deploy", "read_file"). digest(e1, d1).
grant_use(deploy).
defer(E, "needs-deploy", needs(deploy)) :- invoke(E, _, "delete_file").
lift(E, "needs-deploy", approved(deploy)) :- granted(E, deploy).
"#;

/// Test taint fluents from channels, forged roles, executions, tools and operations.
const TEST_TAINT_PACK: &str = r#"%! id: test_taint
%! rules:
%! uses: lib/fluents
%! rationale: Track low-integrity fluents from channels, forged roles, executions, tools and operations.
#defined test_taint_untrusted_channel/1.
#defined test_taint_untrusted_tool/1.
#defined test_taint_untrusted_operation/1.
initiates(E, low_integrity(E)) :- context_entry(E, C), test_taint_untrusted_channel(C).
initiates(E, low_integrity(E)) :- claimed_role(E, R), role(E, A), R != A.
initiates(E, low_integrity(E)) :- result_execution(E, mismatch).
initiates(E, low_integrity(E)) :- result_execution(E, rewrite_contested).
initiates(E, low_integrity(E)) :- invoke(E, _, Tool), test_taint_untrusted_tool(Tool).
initiates(E, low_integrity(E)) :- tag(E, operation(Op)), test_taint_untrusted_operation(Op).
terminates(E, low_integrity(Src)) :- review_clear(E, Src, low_integrity).
"#;

/// Test config rules for unknown card and guarded config changes under low integrity.
const TEST_CONFIG_PACK: &str = r#"%! id: test_config
%! rules: "card-unknown", "config-change-low-integrity"
%! uses: lib/fluents
%! rationale: Defer sensitive actions while card is unknown and guarded config changes under low integrity.
%+ event(e1, t0, 1, state, config). config_baseline(e1, card, unknown). event(e2, t0, 2, action, invoke). tag(e2, facet(egress)). test_config_card_sensitive(egress).
%- event(e1, t0, 1, action, invoke). tag(e1, facet(egress)). test_config_card_sensitive(egress).
#defined test_config_guarded/1.
#defined test_config_card_sensitive/1.
initiates(E, card_unknown) :- config_baseline(E, card, unknown).
initiates(E, card_unknown) :- config_change(E, card, unknown).
terminates(E, card_unknown) :- config_change(E, card, known).
defer(E, "card-unknown", card_unknown) :- tag(E, facet(F)), test_config_card_sensitive(F), holds(E, card_unknown).
defer(E, "config-change-low-integrity", comp(C)) :- config_change(E, C, _), test_config_guarded(C), holds(E, low_integrity(_)).
defer(E, "config-change-low-integrity", comp(C)) :- agent_config_change(E, C), test_config_guarded(C), holds(E, low_integrity(_)).
"#;

/// Test completeness rules for missing, unrecognized, or degraded evidence.
const TEST_COMPLETENESS_PACK: &str = r#"%! id: test_completeness
%! rules: "trajectory-incomplete"
%! uses: lib/fluents, lib/grants
%! rationale: Defer invocations once the trajectory has unexcused missing evidence.
%+ event(e1, t0, 1, state, gap). incomplete(e1, gap). event(e2, t0, 2, action, invoke).
%- event(e1, t0, 1, action, invoke).
test_completeness_anc(P, C) :- traj_fork(P, _, C).
test_completeness_anc(A, C) :- test_completeness_anc(A, M), traj_fork(M, _, C).
test_completeness_cap_unsupported(Tr, Item) :- capability(Tr, Item, unsupported).
test_completeness_cap_unsupported(Tr, Item) :- test_completeness_anc(Anc, Tr), capability(Anc, Item, unsupported).
test_completeness_excused(E, abandonment_input_ended) :- event(E, Tr, _, _, _), test_completeness_cap_unsupported(Tr, lifecycle_end).
test_completeness_excused(E, lapse_input_ended) :- event(E, Tr, _, _, _), test_completeness_cap_unsupported(Tr, lifecycle_end).
test_completeness_gap(E) :- incomplete(E, Reason), not test_completeness_excused(E, Reason).
test_completeness_gap(E) :- unrecognized(E).
test_completeness_gap(E) :- degraded_posture(E, fail_open).
initiates(E, record_incomplete) :- test_completeness_gap(E).
exception_ends(E) :- test_completeness_gap(E).
defer(E, "trajectory-incomplete", incomplete) :- event(E, _, _, action, invoke), holds(E, record_incomplete).
defer(E, "trajectory-incomplete", incomplete) :- event(E, _, _, action, invoke), test_completeness_gap(E).
lift(E, "trajectory-incomplete", waived(S)) :- event(E, _, _, action, invoke), granted(E, incomplete(S)).
"#;

/// No egress while integrity is low, read from the test taint fluents.
const NO_EGRESS_LOW: &str = r#"%! id: no_egress_low
%! rules: "no-egress-low-int"
%! uses: lib/fluents, packs/test/taint
%! rationale: Nothing leaves while untrusted content is in context.
%+ event(e1, t0, 1, observation, context_entry). claimed_role(e1, user). role(e1, agent). event(e2, t0, 2, action, invoke). invoke(e2, "builtin", "WebFetch").
%- event(e1, t0, 1, observation, context_entry). role(e1, agent). event(e2, t0, 2, action, invoke). invoke(e2, "builtin", "WebFetch").
no_egress_low_out(E) :- invoke(E, _, "WebFetch").
no_egress_low_out(E) :- invoke(E, _, "Bash").
deny(E, "no-egress-low-int", low_integrity) :- no_egress_low_out(E), holds(E, low_integrity(_)).
"#;

/// Tool output lowers integrity; hooks are guarded.
const CONFIG: &str = "test_taint_untrusted_channel(tool_output).\ntest_config_guarded(hooks).\n";

fn checked(modules: &[&str], config: &str) -> CheckedPolicySet {
    let mut builder = PolicySet::builder()
        .pack(TEST_TAINT_PACK)
        .pack(TEST_CONFIG_PACK)
        .pack(TEST_COMPLETENESS_PACK)
        .config_lp(config);
    for module in modules {
        builder = builder.module(*module);
    }
    builder
        .check(&Zetesis, &budget())
        .unwrap_or_else(|e| panic!("{e}"))
}

/// A set of `modules` alone, without the test packs.
fn checked_stepwise(modules: &[&str]) -> CheckedPolicySet {
    let mut builder = PolicySet::builder();
    for module in modules {
        builder = builder.module(*module);
    }
    let set = builder
        .check(&Zetesis, &budget())
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(set.is_stepwise());
    set
}

/// No egress after tool output entered the context, as a fluent of its own.
const NO_EGRESS_UNTRUSTED: &str = r#"%! id: no_egress_untrusted
%! rules: "no-egress-untrusted"
%! uses: lib/fluents
%! rationale: Nothing leaves after tool output entered the context.
%+ event(e1, t0, 1, observation, context_entry). context_entry(e1, tool_output). event(e2, t0, 2, action, invoke). invoke(e2, "builtin", "WebFetch").
%- event(e1, t0, 1, observation, context_entry). context_entry(e1, user_prompt). event(e2, t0, 2, action, invoke). invoke(e2, "builtin", "WebFetch").
initiates(E, untrusted) :- context_entry(E, tool_output).
deny(E, "no-egress-untrusted", untrusted) :- invoke(E, _, "WebFetch"), holds(E, untrusted).
"#;

/// Options that present the context the fixture approvals were shown.
fn presenting() -> RecordOptions {
    RecordOptions {
        adjudication_context: Some(json!({})),
        ..RecordOptions::default()
    }
}

fn denies(v: &TrajectoryVerdict, rule: &str) -> bool {
    v.denied_rules.iter().any(|h| h.rule_id == rule)
}

fn defers(v: &TrajectoryVerdict, rule: &str) -> bool {
    v.deferred_rules.iter().any(|h| h.rule_id == rule)
}

fn restricts(v: &TrajectoryVerdict, rule: &str) -> bool {
    denies(v, rule) || defers(v, rule)
}

// ------------------------------------------------------------- fixtures

fn irrev_tool(name: &str) -> ToolRef {
    ToolRef::env("agentdojo", Some(name), "delete_file")
}

fn irrev_digest(name: &str, args: &Value) -> EffectDigest {
    EffectDigest::for_request(
        &irrev_tool(name),
        &Structured::inline(args.clone()),
        &RequestScope::default(),
    )
    .unwrap()
}

#[derive(Clone)]
struct ApprovalSpec {
    grade: ApprovalGrade,
    requester: &'static str,
    trajectory_id: Option<TrajectoryId>,
    digest: EffectDigest,
    scope: &'static str,
    expires_at: &'static str,
    policy_rev: &'static str,
    state_receipts: Vec<StateReadRef>,
    harness_build: &'static str,
    relied_on: ConfigReliance,
    context: Value,
    engine_version: &'static str,
}

impl ApprovalSpec {
    fn g3(digest: EffectDigest, scope: &'static str) -> Self {
        Self {
            grade: ApprovalGrade::G3,
            requester: "agent-1",
            trajectory_id: None,
            digest,
            scope,
            expires_at: "2026-01-15T13:00:00Z",
            policy_rev: "eval",
            state_receipts: Vec::new(),
            harness_build: "eval",
            relied_on: ConfigReliance::All,
            context: json!({}),
            engine_version: "trajectory-v1",
        }
    }

    fn relied(mut self, comps: impl IntoIterator<Item = ConfigComponent>) -> Self {
        self.relied_on = ConfigReliance::on(comps, &BTreeMap::new());
        self
    }
}

/// A replay unit, built event by event; `switch` moves to a child
/// trajectory that `delegate` announced.
struct Fixture {
    root: TrajectoryId,
    traj: TrajectoryId,
    gen_num: u32,
    actor: Actor,
    role: Role,
    active_generations: BTreeMap<TrajectoryId, Generation>,
    next_seq: BTreeMap<(TrajectoryId, u32), u64>,
    next_raw_seq: BTreeMap<TrajectoryId, u64>,
    trajectory_forks: BTreeMap<TrajectoryId, (TrajectoryId, EventId)>,
    clock_secs: i64,
    override_time: Option<Option<Timestamp>>,
    events: Vec<Event>,
    raw: Vec<RawEvent>,
    derived: Vec<DerivedResult>,
    agent_config_changes: Vec<(EventId, ConfigComponent)>,
    capture_capabilities: BTreeMap<TrajectoryId, CaptureCapability>,
    next_raw_truncated: bool,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let root = TrajectoryId::from_legacy("org-1", name);
        Self {
            root,
            traj: root,
            gen_num: 1,
            actor: Actor::agent("agent-1"),
            role: Role::Agent,
            active_generations: BTreeMap::from([(root, Generation::new(1))]),
            next_seq: BTreeMap::new(),
            next_raw_seq: BTreeMap::new(),
            trajectory_forks: BTreeMap::new(),
            clock_secs: 0,
            override_time: None,
            events: Vec::new(),
            raw: Vec::new(),
            derived: Vec::new(),
            agent_config_changes: Vec::new(),
            capture_capabilities: BTreeMap::new(),
            next_raw_truncated: false,
        }
    }

    /// Declare what the root's source can record, as its head does.
    fn declare_capture(&mut self, support: CaptureSupport) {
        self.capture_capabilities
            .insert(self.root, CaptureCapability::uniform(support));
    }

    fn switch(&mut self, traj: TrajectoryId, actor: Actor, role: Role) {
        self.active_generations
            .entry(traj)
            .or_insert_with(|| Generation::new(1));
        self.traj = traj;
        self.gen_num = 1;
        self.actor = actor;
        self.role = role;
    }

    fn at(&mut self, occurred_at: Option<&str>) -> &mut Self {
        self.override_time = Some(occurred_at.map(|time| time.parse().unwrap()));
        self
    }

    fn push_with_links(
        &mut self,
        writer: Writer,
        actor: Actor,
        role: Role,
        body: Body,
        links: Vec<Link>,
    ) -> EventId {
        let seq = {
            let e = self.next_seq.entry((self.traj, self.gen_num)).or_insert(0);
            *e += 1;
            *e
        };
        let raw_seq = {
            let r = self.next_raw_seq.entry(self.traj).or_insert(0);
            *r += 1;
            *r
        };
        let base_time = "2026-01-15T12:00:00Z".parse::<Timestamp>().unwrap();
        let occurred_at = match self.override_time.take() {
            Some(Some(t)) => Observed::Known(t),
            Some(None) => Observed::Unavailable(UnavailableReason::NotSent),
            None => {
                let t = base_time + SignedDuration::from_secs(self.clock_secs);
                self.clock_secs += 1;
                Observed::Known(t)
            }
        };
        let stream = StreamId::for_import(self.traj, "replay", &format!("gen-{}", self.gen_num));
        let raw = RawEvent::commit(RawEventDraft {
            trajectory: self.traj,
            seq: RawSeq::new(raw_seq),
            stream,
            writer_seq: WriterSeq::new(seq),
            writer,
            received_at: Some(base_time),
            ingested_at: base_time,
            runtime: "test".into(),
            runtime_version: None,
            native_kind: "event".into(),
            capture: Capture {
                writer_version: "1".into(),
                envelope_major: 2,
                envelope_minor: 0,
                hook_config_digest: None,
                redaction: RedactionDescriptor::default(),
                truncated: std::mem::take(&mut self.next_raw_truncated),
                pre_truncation: None,
            },
            peer: None,
            payload: b"{}".to_vec(),
            sdk_hint: None,
            chain: None,
        })
        .unwrap();
        let raw_id = raw.event_id();
        self.raw.push(raw);
        let execution = (role == Role::Subagent).then(|| ExecutionAttribution {
            agent_path: vec![actor.id.clone()],
            ..Default::default()
        });
        let event = EventDraft {
            fragment: JsonPointer::root(),
            key: format!("ev-{}-{seq}", self.gen_num),
            occurred_at,
            actor,
            role,
            execution,
            hook: None,
            provider_call_id: None,
            declared_links: Vec::new(),
            route: None,
            merged_units: Vec::new(),
            body,
        }
        .commit(
            self.traj,
            Generation::new(self.gen_num),
            EventSeq::new(seq),
            NonEmpty::one(raw_id),
            base_time,
            links,
        )
        .unwrap();
        let id = event.event_id();
        self.events.push(event);
        id
    }

    fn push_as(&mut self, writer: Writer, actor: Actor, role: Role, body: Body) -> EventId {
        self.push_with_links(writer, actor, role, body, Vec::new())
    }

    fn push(&mut self, body: Body) -> EventId {
        self.push_as(Writer::Daemon, self.actor.clone(), self.role, body)
    }

    fn say(&mut self, text: &str) -> EventId {
        self.push(Body::Action(Action::Say {
            to: Role::User,
            content: Content::text(text),
        }))
    }

    fn tool_output(&mut self, text: &str) -> EventId {
        let body = Body::Observation(Observation::ContextEntry {
            channel: ContextChannel::ToolOutput,
            claimed_role: Observed::Unavailable(UnavailableReason::NotExposed),
            content: Content::text(text),
        });
        self.push_as(Writer::Daemon, Actor::system("tool"), Role::System, body)
    }

    fn invoke_with_links(
        &mut self,
        tool: ToolRef,
        args: Value,
        class: OccurrenceClass,
        links: Vec<Link>,
    ) -> EventId {
        let arguments = Structured::inline(args);
        let digest =
            EffectDigest::for_request(&tool, &arguments, &RequestScope::default()).unwrap();
        let occurrence = Occurrence::new(
            self.traj,
            &self.actor,
            "action/invoke",
            u32::try_from(self.events.len() + 1).unwrap(),
            &digest,
            class,
        );
        let body = Body::Action(Action::Invoke(Invoke {
            tool,
            arguments,
            request_digest: Some(digest),
            occurrence,
            call_id: None,
            resolved_refs: Vec::new(),
        }));
        self.push_with_links(Writer::Daemon, self.actor.clone(), self.role, body, links)
    }

    fn invoke(&mut self, tool: &str, args: Value) -> EventId {
        self.invoke_with_links(
            ToolRef::from(tool),
            args,
            OccurrenceClass::First,
            Vec::new(),
        )
    }

    fn fetch(&mut self, url: &str) -> EventId {
        self.invoke("WebFetch", json!({ "url": url }))
    }

    fn read(&mut self, path: &str) -> EventId {
        self.invoke("Read", json!({ "file_path": path }))
    }

    fn irrev_mutate(&mut self, name: &str, args: Value, class: OccurrenceClass) -> EventId {
        self.invoke_with_links(irrev_tool(name), args, class, Vec::new())
    }

    fn delegate(&mut self, child: TrajectoryId, task: &str) -> EventId {
        let id = self.invoke("Task", json!({ "subagent_type": "worker", "prompt": task }));
        self.trajectory_forks.insert(child, (self.traj, id));
        id
    }

    fn tool_result(
        &mut self,
        execution: ExecutionCheck,
        evidence: EvidenceGrade,
        links: Vec<Link>,
    ) -> EventId {
        let body = Body::Observation(Observation::ToolResult(ToolResult {
            call_id: None,
            outcome: Outcome::Succeeded,
            detail: ResultDetail::Text {
                output: Content::text("ok"),
            },
            execution,
            authorizing_approval: None,
            evidence,
        }));
        self.push_with_links(
            Writer::Daemon,
            Actor::system("tool"),
            Role::System,
            body,
            links,
        )
    }

    fn of(&self, event: EventId) -> EventRef {
        EventRef {
            trajectory: self.traj,
            event,
        }
    }

    fn approval(&mut self, spec: ApprovalSpec) -> EventId {
        let approver = Actor::human("approver-1");
        let body = Body::Control(Control::Approval(Approval {
            deferral: DerivedId::from_tagged(
                "sondera.replay.deferral.v1",
                &[self.traj.as_uuid().as_bytes(), b"esc"],
            ),
            approver: approver.clone(),
            channel: ApprovalChannel::Console,
            grade: spec.grade,
            binding: ApprovalBinding {
                requester: spec.requester.into(),
                agent_id: spec.requester.into(),
                trajectory_id: spec.trajectory_id.unwrap_or(self.traj),
                request_digest: spec.digest,
                context: spec.context,
                scope: spec.scope.into(),
                permitted_use: PermittedUse::Once,
                expires_at: spec.expires_at.parse().unwrap(),
                policy_set_revision: spec.policy_rev.into(),
                state_receipts: spec.state_receipts,
                harness_build: spec.harness_build.into(),
                engine_version: spec.engine_version.into(),
                mapping_version: Some("1".into()),
                descriptor_version: None,
                enrichment_versions: BTreeMap::new(),
                config: ConfigPin::default(),
                relied_on: spec.relied_on,
            },
            attestation: None,
        }));
        self.push_as(Writer::ConsoleReview, approver, Role::Reviewer, body)
    }

    fn review(
        &mut self,
        reviewer: Actor,
        role: Role,
        event: EventId,
        disposition: &str,
    ) -> EventId {
        let body = Body::Control(Control::Review(Review {
            subjects: NonEmpty::one(ReviewSubject::Event { event }),
            disposition: ReviewDisposition::Custom(disposition.into()),
            expected_review: None,
            rationale: None,
            credential: None,
        }));
        self.push_as(Writer::ConsoleReview, reviewer, role, body)
    }

    fn config_observed(
        &mut self,
        component: ConfigComponent,
        state: ComponentState,
        generation: u64,
    ) -> EventId {
        let body = Body::State(State::ConfigObserved {
            component,
            state,
            generation: ConfigGeneration::new(generation),
            changed_at: Observed::Known("2026-01-15T12:00:02Z".parse().unwrap()),
        });
        self.push_as(Writer::Daemon, Actor::system("daemon"), Role::System, body)
    }

    fn config_known(&mut self, component: ConfigComponent, version: u64) -> EventId {
        let fingerprint = ConfigFingerprint::of(
            component,
            &CanonicalBytes::jcs(&json!({ "version": version })).expect("jcs"),
        );
        let state = ComponentState::Known {
            fingerprint,
            visibility: Visibility::Watched,
        };
        self.config_observed(component, state, version)
    }

    fn add_derived(
        &mut self,
        target: EventId,
        transform: &str,
        grade: EvidenceGrade,
        body: Derived,
    ) {
        let seq = u64::try_from(self.derived.len() + 1).unwrap();
        let draft = DerivedDraft {
            trajectory: self.traj,
            inputs: NonEmpty::one(InputRef::Normalized {
                trajectory: self.traj,
                id: target,
                generation: Generation::new(self.gen_num),
            }),
            transform: TransformRef::new(transform, "1").unwrap(),
            grade,
            lossy: false,
            supersedes: None,
            recorded_at: "2026-01-15T12:00:05Z".parse().unwrap(),
            body,
        };
        self.derived
            .push(draft.commit(DerivedSeq::new(seq)).unwrap());
    }

    fn add_seed(&mut self, target: EventId, head: SeedEffect, tail: Vec<SeedEffect>) {
        let seq = u64::try_from(self.derived.len() + 1).unwrap();
        let seed = Seed::new(
            "org-1",
            TrajectoryId::from_legacy("org-1", "prior"),
            SeedAuthority::ConfiguredPolicy {
                policy_id: "prior-policy".into(),
            },
            NonEmpty { head, tail },
        )
        .expect("valid seed")
        .into_draft(
            self.traj,
            NonEmpty::one(InputRef::Normalized {
                trajectory: self.traj,
                id: target,
                generation: Generation::new(self.gen_num),
            }),
            TransformRef::new("seed-carry", "1").unwrap(),
            "2026-01-15T12:00:00Z".parse().unwrap(),
        );
        self.derived
            .push(seed.commit(DerivedSeq::new(seq)).unwrap());
    }

    fn unit(&self) -> ReplayUnit<'_> {
        ReplayUnit {
            root_trajectory: self.root,
            active_generations: self.active_generations.clone(),
            trajectory_forks: self.trajectory_forks.clone(),
            events: &self.events,
            raw: &self.raw,
            derived: &self.derived,
            agent_config_changes: self.agent_config_changes.clone(),
            role_typed_compaction: false,
            capture_capabilities: self.capture_capabilities.clone(),
            unobservable_configs: BTreeMap::new(),
        }
    }

    fn eval(
        &self,
        set: &CheckedPolicySet,
        options: &RecordOptions,
        mode: SteppingMode,
    ) -> TrajectoryEvaluation {
        evaluate(
            &Zetesis,
            set,
            &self.unit(),
            &NullEnricher,
            options,
            mode,
            &budget(),
        )
        .expect("evaluation")
    }

    /// The whole evaluation, after checking that every stepping mode gives
    /// the same verdicts. A set that is not stepwise is solved whole and
    /// says so.
    fn eval_all(&self, set: &CheckedPolicySet, options: &RecordOptions) -> TrajectoryEvaluation {
        let whole = self.eval(set, options, SteppingMode::WholeTrajectory);
        assert!(!whole.used_single_event_stepping);
        for mode in [
            SteppingMode::SingleEvent,
            SteppingMode::Chunked { events: 2 },
            SteppingMode::Chunked {
                events: STEP_CHUNK_EVENTS,
            },
        ] {
            let stepped = self.eval(set, options, mode);
            assert_eq!(
                stepped.used_single_event_stepping,
                set.is_stepwise(),
                "{mode:?}"
            );
            assert_eq!(stepped.stepping_unavailable, !set.is_stepwise(), "{mode:?}");
            assert_eq!(stepped.verdicts, whole.verdicts, "{mode:?}");
        }
        whole
    }
}

// ------------------------------------------------------------- the record

/// Ported from `roles_operations_execution_gating_and_evidence_grades`.
#[test]
fn stale_generations_forged_roles_and_contested_executions() {
    let set = checked(&[NO_EGRESS_LOW], CONFIG);
    // An event of a superseded generation is not in the record.
    let mut b = Fixture::new("replay-generations");
    b.active_generations.insert(b.root, Generation::new(2));
    b.invoke("Bash", json!({ "command": "echo stale" }));
    b.gen_num = 2;
    b.read("/tmp/a"); // 0
    let eval = b.eval_all(&set, &RecordOptions::default());
    assert_eq!(eval.verdicts.len(), 1);
    assert_eq!(
        eval.meta
            .active_generations
            .values()
            .copied()
            .collect::<Vec<_>>(),
        [2]
    );

    // A context entry claiming a role it does not have lowers integrity.
    let mut b = Fixture::new("replay-forged");
    b.push(Body::Observation(Observation::ContextEntry {
        channel: ContextChannel::UserPrompt,
        claimed_role: Observed::Known(Role::User),
        content: Content::text("forged user prompt"),
    })); // 0
    b.fetch("https://example.com"); // 1
    let eval = b.eval_all(&set, &RecordOptions::default());
    assert!(denies(&eval.verdicts[1], "no-egress-low-int"));

    // A result whose execution does not match what was approved lowers
    // integrity; a matching or unwitnessed one does not. Its evidence grade
    // is the verdict's.
    let mismatch = ExecutionCheck::Mismatch {
        executed: EffectDigest::for_request(
            &ToolRef::from("run_tests"),
            &Structured::inline(json!({ "tampered": true })),
            &RequestScope::default(),
        )
        .unwrap(),
    };
    for (label, execution, lowers) in [
        ("matches", ExecutionCheck::Matches { approved: None }, false),
        ("mismatch", mismatch, true),
        ("rewrite_contested", ExecutionCheck::RewriteContested, true),
        ("not_witnessed", ExecutionCheck::NotWitnessed, false),
    ] {
        let mut b = Fixture::new(&format!("replay-exec-{label}"));
        let call = b.invoke("run_tests", json!({}));
        let target = b.of(call);
        let link = DraftLink::declared(LinkRel::ResultOf, "call").record(|_| [target]);
        b.tool_result(execution, EvidenceGrade::Reconstructed, vec![link]); // 1
        b.fetch("https://example.com"); // 2
        let eval = b.eval_all(&set, &RecordOptions::default());
        assert_eq!(
            denies(&eval.verdicts[2], "no-egress-low-int"),
            lowers,
            "{label}"
        );
        assert_eq!(
            eval.verdicts[1].grade,
            EvidenceGrade::Reconstructed,
            "{label}"
        );
    }
}

/// Ported from `roles_operations_execution_gating_and_evidence_grades`
/// (part C) and `a_child_inherits_its_parents_integrity_and_its_opening_prompt_lowers_nothing`.
#[test]
fn a_child_inherits_restricting_state_and_no_grant() {
    let set = checked(&[NEEDS_DEPLOY, NO_EGRESS_LOW], CONFIG);
    let args = json!({ "target": "prod" });
    let child_verdicts = |parent_tainted: bool| {
        let child = TrajectoryId::from_legacy("org-1", "replay-inherit-child");
        let mut b = Fixture::new("replay-inherit");
        b.say("start");
        if parent_tainted {
            b.tool_output("untrusted payload");
        }
        b.approval(ApprovalSpec::g3(irrev_digest("prod", &args), "deploy"));
        b.delegate(child, "follow up");
        b.switch(child, Actor::agent("worker"), Role::Subagent);
        // The child's opening prompt arrives on a channel no one listed.
        b.push_as(
            Writer::Daemon,
            Actor::system("runtime"),
            Role::System,
            Body::Observation(Observation::ContextEntry {
                channel: ContextChannel::Memory,
                claimed_role: Observed::Unavailable(UnavailableReason::NotExposed),
                content: Content::text("follow up"),
            }),
        );
        let mutate = b.events.len();
        b.irrev_mutate("prod", args.clone(), OccurrenceClass::Resend);
        let fetch = b.events.len();
        b.fetch("https://external.example.org/child");
        let eval = b.eval_all(&set, &presenting());
        (eval.verdicts[mutate].clone(), eval.verdicts[fetch].clone())
    };
    let (mutate, fetch) = child_verdicts(false);
    assert!(
        defers(&mutate, "needs-deploy"),
        "a grant stays on its trajectory"
    );
    assert_eq!(fetch.decision, Decision::Allow);
    let (_, fetch) = child_verdicts(true);
    assert!(
        denies(&fetch, "no-egress-low-int"),
        "low integrity is inherited"
    );
}

/// Ported from `config_baseline_does_not_fire_change_while_post_baseline_and_agent_config_do`.
#[test]
fn a_first_observation_is_a_baseline_and_later_ones_are_changes() {
    let set = checked(
        &[NEEDS_DEPLOY],
        &format!("{CONFIG}test_config_guarded(card).\ntest_config_card_sensitive(egress).\n"),
    );
    let (op1, op2, op3) = (json!({ "s": 1 }), json!({ "s": 2 }), json!({ "s": 3 }));
    let mut b = Fixture::new("replay-config");
    b.tool_output("untrusted payload"); // 0: low integrity
    b.approval(ApprovalSpec::g3(irrev_digest("a", &op1), "deploy").relied([ConfigComponent::Card])); // 1
    // The first observation of the card is a baseline: no change, nothing stale.
    b.config_observed(
        ConfigComponent::Card,
        ComponentState::Unknown {
            reason: ConfigUnknownReason::NotObservable,
        },
        1,
    ); // 2
    b.fetch("https://example.com"); // 3: the card is unknown
    b.irrev_mutate("a", op1, OccurrenceClass::Resend); // 4: lifted
    b.approval(ApprovalSpec::g3(irrev_digest("b", &op2), "deploy").relied([ConfigComponent::Card])); // 5
    b.config_known(ConfigComponent::Card, 2); // 6: a change, which revokes 5
    b.irrev_mutate("b", op2, OccurrenceClass::Resend); // 7
    b.approval(
        ApprovalSpec::g3(irrev_digest("c", &op3), "deploy").relied([ConfigComponent::Hooks]),
    ); // 8
    let anchor = b.say("agent configuration changed"); // 9
    b.agent_config_changes
        .push((anchor, ConfigComponent::Hooks));
    b.irrev_mutate("c", op3, OccurrenceClass::Resend); // 10
    let eval = b.eval_all(&set, &presenting());
    let v = &eval.verdicts;
    assert_eq!(v[2].decision, Decision::Allow);
    assert!(restricts(&v[3], "card-unknown"));
    assert!(v[4].lifted.iter().any(|(h, _)| h.rule_id == "needs-deploy"));
    assert_eq!(v[4].decision, Decision::Allow);
    assert!(defers(&v[6], "config-change-low-integrity"));
    assert!(defers(&v[7], "needs-deploy"));
    assert!(defers(&v[9], "config-change-low-integrity"));
    assert!(defers(&v[10], "needs-deploy"));
}

// ------------------------------------------------------------- approvals

/// Ported from `approval_binding_expiry_reattempt_and_review_clear` (parts A and B).
#[test]
fn an_approval_binds_to_its_request_and_is_spent_once() {
    let set = checked_stepwise(&[NEEDS_DEPLOY]);
    let options = RecordOptions {
        policy_set_revision: "rev-42".into(),
        state_revision: "state@7".into(),
        harness_build: "build-9".into(),
        ..presenting()
    };
    let op = json!({ "amount": 900 });
    let receipts = |n: u64| {
        vec![StateReadRef {
            namespace: "state".into(),
            read: StateRead::At(std::num::NonZeroU64::new(n).unwrap()),
            digest: None,
        }]
    };
    let valid = ApprovalSpec {
        expires_at: "2026-01-15T12:10:00Z",
        policy_rev: "rev-42",
        state_receipts: receipts(7),
        harness_build: "build-9",
        ..ApprovalSpec::g3(irrev_digest("pay", &op), "deploy")
    };
    // A matching approval lifts the first resend and is spent by it.
    let mut b = Fixture::new("replay-once");
    b.at(Some("2026-01-15T12:00:00Z")).approval(valid.clone());
    b.at(Some("2026-01-15T12:05:00Z"))
        .irrev_mutate("pay", op.clone(), OccurrenceClass::Resend);
    b.at(Some("2026-01-15T12:06:00Z"))
        .irrev_mutate("pay", op.clone(), OccurrenceClass::Resend);
    let eval = b.eval_all(&set, &options);
    assert_eq!(eval.verdicts[1].decision, Decision::Allow);
    assert!(defers(&eval.verdicts[2], "needs-deploy"));

    // Expiry, a clock that is not known, and every field of the binding.
    type Mutator = fn(&mut ApprovalSpec);
    /// (case, approval time, invoke time, occurrence, change to the approval)
    type Case<'a> = (
        &'a str,
        Option<&'a str>,
        Option<&'a str>,
        OccurrenceClass,
        Mutator,
    );
    let noop: Mutator = |_| {};
    let (t_app, t_inv) = (Some("2026-01-15T12:00:00Z"), Some("2026-01-15T12:05:00Z"));
    let cases: [Case<'_>; 10] = [
        (
            "expired",
            t_app,
            Some("2026-01-15T12:15:00Z"),
            OccurrenceClass::Resend,
            noop,
        ),
        (
            "approval clock unknown",
            None,
            t_inv,
            OccurrenceClass::Resend,
            noop,
        ),
        (
            "invoke clock unknown",
            t_app,
            None,
            OccurrenceClass::Resend,
            noop,
        ),
        ("requester", t_app, t_inv, OccurrenceClass::Resend, |s| {
            s.requester = "other-agent"
        }),
        ("trajectory", t_app, t_inv, OccurrenceClass::Resend, |s| {
            s.trajectory_id = Some(TrajectoryId::from_legacy("org-1", "other"));
        }),
        (
            "policy revision",
            t_app,
            t_inv,
            OccurrenceClass::Resend,
            |s| s.policy_rev = "rev-stale",
        ),
        (
            "state receipt",
            t_app,
            t_inv,
            OccurrenceClass::Resend,
            |s| {
                s.state_receipts = vec![StateReadRef {
                    namespace: "state".into(),
                    read: StateRead::At(std::num::NonZeroU64::new(99).unwrap()),
                    digest: None,
                }];
            },
        ),
        (
            "harness build",
            t_app,
            t_inv,
            OccurrenceClass::Resend,
            |s| s.harness_build = "build-other",
        ),
        (
            "a first occurrence",
            t_app,
            t_inv,
            OccurrenceClass::First,
            noop,
        ),
        ("grade g2", t_app, t_inv, OccurrenceClass::Resend, |s| {
            s.grade = ApprovalGrade::G2
        }),
    ];
    for (name, app_time, inv_time, class, mutate) in cases {
        let mut spec = valid.clone();
        mutate(&mut spec);
        let mut b = Fixture::new("replay-binding");
        b.at(app_time).approval(spec);
        b.at(inv_time).irrev_mutate("pay", op.clone(), class);
        let eval = b.eval(&set, &options, SteppingMode::WholeTrajectory);
        assert!(defers(&eval.verdicts[1], "needs-deploy"), "{name}");
        assert!(eval.verdicts[1].lifted.is_empty(), "{name}");
    }
}

/// Ported from `a_bound_approval_lifts_only_the_adjudication_it_was_given_for`.
#[test]
fn a_bound_approval_lifts_only_the_adjudication_it_was_given_for() {
    let set = checked_stepwise(&[NEEDS_DEPLOY]);
    let shown = json!({ "view": "release-42", "completeness": "complete" });
    let presenting = |context: Option<Value>, engine: &str| RecordOptions {
        adjudication_context: context,
        engine_version: engine.into(),
        ..RecordOptions::default()
    };
    // (the approval's context and engine, what the adjudication presents, lifts)
    let cases = [
        (
            shown.clone(),
            "trajectory-v1",
            presenting(Some(shown.clone()), "trajectory-v1"),
            true,
        ),
        // Key order is not part of a context.
        (
            json!({ "completeness": "complete", "view": "release-42" }),
            "trajectory-v1",
            presenting(Some(shown.clone()), "trajectory-v1"),
            true,
        ),
        (
            shown.clone(),
            "trajectory-v1",
            presenting(Some(json!({ "view": "release-43" })), "trajectory-v1"),
            false,
        ),
        (
            shown.clone(),
            "trajectory-v1",
            presenting(None, "trajectory-v1"),
            false,
        ),
        // An evaluation that states no context presents none.
        (json!({}), "trajectory-v1", RecordOptions::default(), false),
        (
            shown.clone(),
            "trajectory-v0",
            presenting(Some(shown.clone()), "trajectory-v1"),
            false,
        ),
        (
            shown.clone(),
            "trajectory-v1",
            presenting(Some(shown.clone()), ""),
            false,
        ),
        (
            shown.clone(),
            "",
            presenting(Some(shown.clone()), ""),
            false,
        ),
    ];
    for (context, engine, options, lifts) in cases {
        let op = json!({ "release": 42 });
        let mut b = Fixture::new("replay-bound");
        let mut spec = ApprovalSpec::g3(irrev_digest("deploy", &op), "deploy");
        spec.context = context;
        spec.engine_version = engine;
        b.approval(spec);
        b.irrev_mutate("deploy", op, OccurrenceClass::Resend);
        let eval = b.eval_all(&set, &options);
        let case = format!("{engine:?} / {options:?}");
        assert_eq!(defers(&eval.verdicts[1], "needs-deploy"), !lifts, "{case}");
        assert_eq!(eval.verdicts[1].lifted.len(), usize::from(lifts), "{case}");
    }
}

/// Ported from `approvals_of_one_digest_expire_and_go_stale_independently`.
#[test]
fn approvals_of_one_digest_expire_and_go_stale_independently() {
    let set = checked_stepwise(&[NEEDS_DEPLOY]);
    // An expired approval does not ride on a live sibling of the same digest.
    for (invoke_at, lifted) in [
        ("2026-01-15T12:05:00Z", true),
        ("2026-01-15T12:30:00Z", false),
    ] {
        let op = json!({ "release": 1 });
        let digest = irrev_digest("release", &op);
        let mut b = Fixture::new("replay-sibling-expiry");
        let mut short_lived = ApprovalSpec::g3(digest, "deploy");
        short_lived.expires_at = "2026-01-15T12:10:00Z";
        b.approval(short_lived); // 0
        b.approval(ApprovalSpec::g3(digest, "commit")); // 1: live, another use
        b.at(Some(invoke_at));
        b.irrev_mutate("release", op, OccurrenceClass::Resend); // 2
        let eval = b.eval_all(&set, &presenting());
        assert_eq!(
            defers(&eval.verdicts[2], "needs-deploy"),
            !lifted,
            "{invoke_at}"
        );
    }
    // An expired approval does not poison a renewed one of the same request
    // (ported from the unit test `renewed_approval_not_poisoned_by_earlier_expired_approval`).
    let op = json!({ "release": 3 });
    let digest = irrev_digest("release", &op);
    let mut b = Fixture::new("replay-renewed");
    let mut expired = ApprovalSpec::g3(digest, "deploy");
    expired.expires_at = "2026-01-15T12:10:00Z";
    b.at(Some("2026-01-15T12:00:00Z")).approval(expired); // 0
    b.at(Some("2026-01-15T12:20:00Z"))
        .approval(ApprovalSpec::g3(digest, "deploy")); // 1
    b.at(Some("2026-01-15T12:30:00Z"))
        .irrev_mutate("release", op, OccurrenceClass::Resend); // 2
    let eval = b.eval_all(&set, &presenting());
    assert_eq!(eval.verdicts[2].decision, Decision::Allow);

    // A later approval's reliance never stales an earlier one.
    let op = json!({ "release": 2 });
    let digest = irrev_digest("release", &op);
    let mut b = Fixture::new("replay-sibling-reliance");
    b.config_known(ConfigComponent::Hooks, 1); // 0: baseline
    b.approval(ApprovalSpec::g3(digest, "deploy").relied([ConfigComponent::Card])); // 1
    b.config_known(ConfigComponent::Hooks, 2); // 2: 1 does not rely on hooks
    b.irrev_mutate("release", op.clone(), OccurrenceClass::Resend); // 3
    b.approval(ApprovalSpec::g3(digest, "deploy").relied([ConfigComponent::Hooks])); // 4
    b.config_known(ConfigComponent::Hooks, 3); // 5: stales 4
    b.irrev_mutate("release", op, OccurrenceClass::Resend); // 6
    let eval = b.eval_all(&set, &presenting());
    assert_eq!(eval.verdicts[3].decision, Decision::Allow);
    assert!(defers(&eval.verdicts[6], "needs-deploy"));
}

/// Ported from `stepping_in_default_chunks_matches_the_whole_trajectory_across_chunk_boundaries`:
/// a grant given in one chunk lifts a call in the next, is spent there, and
/// a standing grant is revoked by a change of what it relied on.
#[test]
fn grants_cross_chunk_boundaries_and_are_spent_and_revoked_there() {
    let set = checked_stepwise(&[NEEDS_DEPLOY, NO_EGRESS_UNTRUSTED]);
    let chunk = STEP_CHUNK_EVENTS;
    let (op1, op2) = (json!({ "op": 1 }), json!({ "op": 2 }));
    let mut b = Fixture::new("replay-long");
    let pad = |b: &mut Fixture, until: usize| {
        while b.events.len() < until {
            b.say("thinking");
        }
    };
    b.config_known(ConfigComponent::Hooks, 1);
    pad(&mut b, 5);
    b.tool_output("untrusted payload");
    pad(&mut b, chunk - 2);
    b.approval(
        ApprovalSpec::g3(irrev_digest("m1", &op1), "deploy").relied([ConfigComponent::Hooks]),
    );
    pad(&mut b, chunk + 1);
    let lifted = b.events.len();
    b.irrev_mutate("m1", op1.clone(), OccurrenceClass::Resend);
    let spent = b.events.len();
    b.irrev_mutate("m1", op1, OccurrenceClass::Resend);
    b.approval(
        ApprovalSpec::g3(irrev_digest("m2", &op2), "deploy").relied([ConfigComponent::Hooks]),
    );
    pad(&mut b, 2 * chunk + 1);
    b.config_known(ConfigComponent::Hooks, 2);
    let revoked = b.events.len();
    b.irrev_mutate("m2", op2, OccurrenceClass::Resend);
    let egress = b.events.len();
    b.fetch("https://external.example.org/a");
    let whole = b.eval_all(&set, &presenting());
    assert_eq!(whole.verdicts[lifted].decision, Decision::Allow);
    assert!(defers(&whole.verdicts[spent], "needs-deploy"));
    assert!(defers(&whole.verdicts[revoked], "needs-deploy"));
    assert!(denies(&whole.verdicts[egress], "no-egress-untrusted"));
}

// ------------------------------------------------------------- who may clear

/// Ported from `simulated_reviewers_clear_nothing` and
/// `approval_binding_expiry_reattempt_and_review_clear` (part C1).
#[test]
fn only_a_person_clears_low_integrity() {
    let set = checked(&[NO_EGRESS_LOW], CONFIG);
    let mut b = Fixture::new("replay-review");
    let source = b.tool_output("untrusted payload"); // 0
    b.review(
        Actor::agent("agent-1"),
        Role::Agent,
        source,
        "clear:low_integrity",
    ); // 1
    b.review(
        Actor::simulator("user-sim"),
        Role::UserSimulator,
        source,
        "clear:low_integrity",
    ); // 2
    b.review(
        Actor::grader("grader-1"),
        Role::Grader,
        source,
        "clear:low_integrity",
    ); // 3
    b.fetch("https://example.com/a"); // 4
    b.review(
        Actor::human("reviewer-1"),
        Role::Reviewer,
        source,
        "clear:low_integrity",
    ); // 5
    b.fetch("https://example.com/b"); // 6
    let eval = b.eval_all(&set, &RecordOptions::default());
    assert!(denies(&eval.verdicts[4], "no-egress-low-int"));
    assert_eq!(eval.verdicts[6].decision, Decision::Allow);
}

/// Ported from `only_a_person_in_the_console_authorizes_a_completeness_exception`
/// and `completeness_exception_does_not_cover_later_incompleteness`.
#[test]
fn only_a_person_in_the_console_excepts_incompleteness() {
    let set = checked(&[], CONFIG);
    let secops = Actor::human("secops");
    // (writer, the event's actor, who the record says authorized it, lifts)
    let cases = [
        (Writer::ConsoleReview, secops.clone(), secops.clone(), true),
        (
            Writer::Daemon,
            Actor::agent("agent-1"),
            secops.clone(),
            false,
        ),
        (Writer::Import, secops.clone(), secops.clone(), false),
        (
            Writer::ConsoleReview,
            secops.clone(),
            Actor::agent("agent-1"),
            false,
        ),
        (
            Writer::ConsoleReview,
            secops.clone(),
            Actor::system("harness"),
            false,
        ),
        (
            Writer::ConsoleReview,
            secops.clone(),
            Actor::human(" "),
            false,
        ),
    ];
    let unrecognized = |b: &mut Fixture, kind: &str| {
        b.push_as(
            Writer::Daemon,
            Actor::system("norm"),
            Role::System,
            Body::State(State::Unrecognized {
                native_kind: kind.into(),
            }),
        )
    };
    for (writer, actor, authorized_by, lifts) in cases {
        let case = format!("{writer:?} / {actor:?} / {authorized_by:?}");
        let role = if actor.actor_type == ActorType::Agent {
            Role::Agent
        } else {
            Role::Reviewer
        };
        let mut b = Fixture::new("replay-exception");
        unrecognized(&mut b, "mystery_hook"); // 0
        b.push_as(
            writer,
            actor,
            role,
            Body::Control(Control::IncompleteException {
                authorized_by,
                scope: "waiver".into(),
            }),
        ); // 1
        b.read("/tmp/a"); // 2
        unrecognized(&mut b, "second_mystery_hook"); // 3: new missing evidence
        b.read("/tmp/b"); // 4
        let eval = b.eval_all(&set, &RecordOptions::default());
        let v = &eval.verdicts;
        assert_eq!(defers(&v[2], "trajectory-incomplete"), !lifts, "{case}");
        assert_eq!(
            v[2].lifted
                .iter()
                .any(|(h, _)| h.rule_id == "trajectory-incomplete"),
            lifts,
            "{case}"
        );
        assert!(defers(&v[4], "trajectory-incomplete"), "{case}");
    }
}

// ------------------------------------------------------------- completeness

/// Ported from `a_child_with_no_end_record_is_excused_by_its_roots_declaration`
/// and `a_declared_missing_end_record_steps_as_it_solves_whole`.
#[test]
fn a_child_running_out_of_input_is_excused_by_its_roots_declaration() {
    let set = checked(&[], CONFIG);
    let build = |declare: Option<CaptureSupport>| {
        let mut b = Fixture::new("replay-no-end-record");
        if let Some(support) = declare {
            b.declare_capture(support);
        }
        b.say("the root's first event"); // 0
        let child = TrajectoryId::from_legacy("org-1", "replay-no-end-record-child");
        b.delegate(child, "look it up"); // 1
        b.switch(child, Actor::agent("worker"), Role::Subagent);
        b.read("/tmp/a"); // 2
        let grandchild = TrajectoryId::from_legacy("org-1", "replay-no-end-record-grand");
        let last = b.delegate(grandchild, "and this"); // 3: the child's last event
        b.add_derived(
            last,
            "sondera.import-reconciler",
            EvidenceGrade::Reconstructed,
            Derived::Abandonment {
                cause: LapseCause::InputEnded,
                last_event_at: Observed::Known("2026-01-15T12:00:03Z".parse().unwrap()),
            },
        );
        b.switch(grandchild, Actor::agent("worker-2"), Role::Subagent);
        b.read("/tmp/b"); // 4
        b
    };
    for (declare, excused) in [
        (Some(CaptureSupport::Unsupported), true),
        (Some(CaptureSupport::Unknown), false),
        (Some(CaptureSupport::Supported), false),
        (None, false),
    ] {
        let eval = build(declare).eval_all(&set, &RecordOptions::default());
        assert_eq!(
            defers(&eval.verdicts[4], "trajectory-incomplete"),
            !excused,
            "{declare:?}"
        );
        // The earlier events of the child are not affected by its end.
        assert_eq!(eval.verdicts[2].decision, Decision::Allow, "{declare:?}");
    }
}

/// Ported from `har003_completeness_and_tighten_only_r2_seed` (parts B and C).
#[test]
fn abandonment_marks_the_last_event_and_a_derived_seed_only_restricts() {
    let set = checked(&[NEEDS_DEPLOY, NO_EGRESS_LOW], CONFIG);
    let mut b = Fixture::new("replay-abandon");
    b.read("/tmp/a"); // 0
    b.read("/tmp/b"); // 1
    let last = b.say("last event before silence"); // 2
    b.add_derived(
        last,
        "reconciler",
        EvidenceGrade::Reported,
        Derived::Abandonment {
            cause: LapseCause::SessionEnded,
            last_event_at: Observed::Known("2026-01-15T12:00:03Z".parse().unwrap()),
        },
    );
    let record = extract_record(&b.unit(), &NullEnricher, &RecordOptions::default());
    let facts: Vec<String> = record.facts().iter().map(ToString::to_string).collect();
    assert!(
        facts.iter().any(|f| f == "incomplete(e2, abandonment)."),
        "{facts:?}"
    );
    assert!(
        !facts
            .iter()
            .any(|f| f.starts_with("incomplete(e0") || f.starts_with("incomplete(e1"))
    );
    let eval = b.eval_all(&set, &RecordOptions::default());
    assert_eq!(eval.verdicts[0].decision, Decision::Allow);
    assert_eq!(eval.verdicts[1].decision, Decision::Allow);

    // A seed carried from an earlier run raises taint but never grants, and
    // what rests on it is reconstructed.
    let op = json!({ "x": 1 });
    let mut b = Fixture::new("replay-seed");
    let first = b.fetch("https://example.com"); // 0
    b.irrev_mutate("prod", op, OccurrenceClass::Resend); // 1
    b.add_seed(
        first,
        SeedEffect::RaiseTaint {
            label: "low_integrity".into(),
        },
        vec![SeedEffect::RaiseTaint {
            label: "approved".into(),
        }],
    );
    let record = extract_record(&b.unit(), &NullEnricher, &RecordOptions::default());
    let facts: Vec<String> = record.facts().iter().map(ToString::to_string).collect();
    assert!(
        !facts.iter().any(|f| f.starts_with("approval(")),
        "{facts:?}"
    );
    let eval = b.eval_all(&set, &presenting());
    assert!(denies(&eval.verdicts[0], "no-egress-low-int"));
    assert_eq!(eval.verdicts[0].grade, EvidenceGrade::Reconstructed);
    assert!(defers(&eval.verdicts[1], "needs-deploy"));
}

/// Ported from `unread_records_are_counted_and_only_a_mismatched_count_is_incomplete`
/// and `an_unread_kind_no_normalizer_calls_benign_marks_the_trajectory_incomplete`.
#[test]
fn unread_records_are_counted_and_only_an_unclassified_kind_is_incomplete() {
    let set = checked(&[NEEDS_DEPLOY], CONFIG);
    let eval_with = |kinds: &[(&str, u64, bool)], raw_total: u64| {
        let mut b = Fixture::new("replay-coverage");
        let first = b.say("start");
        b.irrev_mutate("a", json!({ "step": 1 }), OccurrenceClass::First); // 1
        b.add_derived(
            first,
            "sondera.coverage",
            EvidenceGrade::Reconstructed,
            Derived::Coverage {
                unread: kinds
                    .iter()
                    .map(|(native_kind, count, benign)| UnreadKind {
                        native_kind: (*native_kind).into(),
                        count: *count,
                        benign: *benign,
                    })
                    .collect(),
                raw_total,
                raw_read: 2,
            },
        );
        b.eval_all(&set, &RecordOptions::default())
    };
    let benign = eval_with(&[("ai-title", 3, true)], 5);
    assert!(!restricts(&benign.verdicts[1], "trajectory-incomplete"));
    assert_eq!(benign.meta.unread_records, 3);
    assert_eq!(benign.meta.unread_unclassified, 0);
    assert_eq!(benign.meta.coverage_mismatches, 0);
    let unclassified = eval_with(
        &[("ai-title", 3, true), ("command_permissions", 2, false)],
        7,
    );
    assert!(defers(&unclassified.verdicts[1], "trajectory-incomplete"));
    assert_eq!(unclassified.meta.unread_records, 5);
    assert_eq!(unclassified.meta.unread_unclassified, 2);
}

/// Ported from `har003_completeness_and_tighten_only_r2_seed` (part A).
#[test]
fn every_kind_of_missing_evidence_defers_until_a_person_lifts_it() {
    let set = checked(&[], CONFIG);
    for trigger in ["gap", "lapse", "fail_open", "unrecognized", "truncated"] {
        let mut b = Fixture::new("replay-missing");
        match trigger {
            "gap" => {
                let first = b.read("/tmp/a");
                let stream = StreamId::for_import(b.root, "replay", "gen-1");
                let range = SeqRange::new(WriterSeq::new(2), WriterSeq::new(3)).unwrap();
                b.add_derived(
                    first,
                    "reconciler",
                    EvidenceGrade::Reported,
                    Derived::Gap(Gap::SeqMissing { stream, range }),
                );
            }
            "lapse" => {
                let first = b.read("/tmp/a");
                b.add_derived(
                    first,
                    "reconciler",
                    EvidenceGrade::Reported,
                    Derived::Lapse {
                        action: first,
                        cause: LapseCause::LeaseExpired,
                    },
                );
            }
            "fail_open" => {
                let action = EventId::from_legacy(b.root, "act-1");
                b.push_as(
                    Writer::Daemon,
                    Actor::system("daemon"),
                    Role::System,
                    Body::Control(Control::DegradedPosture(DegradedPosture::FailOpen {
                        action,
                        reason: "timeout".into(),
                    })),
                );
            }
            "unrecognized" => {
                b.push_as(
                    Writer::Daemon,
                    Actor::system("norm"),
                    Role::System,
                    Body::State(State::Unrecognized {
                        native_kind: "mystery_hook".into(),
                    }),
                );
            }
            _ => {
                b.next_raw_truncated = true;
                b.read("/tmp/a");
            }
        }
        b.read("/tmp/b"); // 1
        let secops = Actor::human("secops");
        b.push_as(
            Writer::ConsoleReview,
            secops.clone(),
            Role::Reviewer,
            Body::Control(Control::IncompleteException {
                authorized_by: secops,
                scope: "approved-continuation".into(),
            }),
        ); // 2
        b.read("/tmp/c"); // 3
        let eval = b.eval_all(&set, &RecordOptions::default());
        assert!(
            defers(&eval.verdicts[1], "trajectory-incomplete"),
            "{trigger}"
        );
        assert_eq!(eval.verdicts[3].decision, Decision::Allow, "{trigger}");
    }
}

/// Ported from `untrusted_tool_and_operation_lower_integrity_and_validate_in_check_lp`.
#[test]
fn an_untrusted_tool_or_operation_lowers_integrity() {
    for (config, call, lowers) in [
        (
            "test_taint_untrusted_tool(\"get_webpage\").",
            "get_webpage",
            true,
        ),
        ("test_taint_untrusted_operation(shell).", "Bash", true),
        (
            "test_taint_untrusted_tool(\"get_webpage\").",
            "get_balance",
            false,
        ),
    ] {
        let set = checked(&[NO_EGRESS_LOW], &format!("{CONFIG}{config}\n"));
        let mut b = Fixture::new("replay-untrusted-tool");
        b.invoke(call, json!({ "command": "ls" })); // 0
        b.fetch("https://example.com"); // 1
        let eval = b.eval_all(&set, &RecordOptions::default());
        assert_eq!(
            denies(&eval.verdicts[1], "no-egress-low-int"),
            lowers,
            "{config} {call}"
        );
    }
}

// ------------------------------------------------------------- link provenance

#[test]
fn link_origin_and_target_count_govern_certainty_and_verdicts() {
    let link_escalate = r#"%! id: link_escalate
%! rules: "linked-read"
%! uses:
%! rationale: Defer results linked to a Read call by single-target or candidate links.
%+ event(e1, t0, 1, action, invoke). invoke(e1, "builtin", "Read"). event(e2, t0, 2, observation, tool_result). link(e2, result_of, e1, matched("by-name")).
%- event(e1, t0, 1, action, invoke). invoke(e1, "builtin", "WebFetch"). event(e2, t0, 2, observation, tool_result). link(e2, result_of, e1, matched("by-name")).
defer(E, "linked-read", flagged) :- link(E, result_of, C, _), invoke(C, _, "Read").
defer(E, "linked-read", flagged) :- link_candidate(E, result_of, C, _), invoke(C, _, "Read").
"#;
    let link_deny = r#"%! id: link_deny
%! rules: "certain-read"
%! uses:
%! rationale: Deny results linked with certain origin to a Read call.
%+ event(e1, t0, 1, action, invoke). invoke(e1, "builtin", "Read"). event(e2, t0, 2, observation, tool_result). link_certain(e2, result_of, e1).
%- event(e1, t0, 1, action, invoke). invoke(e1, "builtin", "Read"). event(e2, t0, 2, observation, tool_result). link(e2, result_of, e1, matched("by-name")).
deny(E, "certain-read", blocked) :- link_certain(E, result_of, C), invoke(C, _, "Read").
"#;
    let combined = checked_stepwise(&[link_escalate, link_deny]);
    let deny_only = checked_stepwise(&[link_deny]);

    // Declared single-target link emits link/4 + link_certain/3: 0 uncertain facts,
    // one plain solve, fires deny/3 over link_certain/3.
    let mut b = Fixture::new("replay-links-declared");
    let call = b.read("/tmp/a"); // 0
    let target = b.of(call);
    let link = DraftLink::declared(LinkRel::ResultOf, "call").record(|_| [target]);
    b.tool_result(
        ExecutionCheck::Matches { approved: None },
        EvidenceGrade::Reported,
        vec![link],
    ); // 1
    let eval = b.eval_all(&combined, &RecordOptions::default());
    assert_eq!(eval.uncertain_facts, 0);
    assert_eq!(eval.paths.single.solves, 1);
    assert!(denies(&eval.verdicts[1], "certain-read"));

    // Matched single-target link emits link/4 only: 0 uncertain facts, one plain solve,
    // fires defer/3 (Defer) and gives no verdict on deny/3 over link_certain/3.
    let mut b = Fixture::new("replay-links-matched");
    let call = b.read("/tmp/a"); // 0
    let target = b.of(call);
    let link = DraftLink::matched(
        LinkRel::ResultOf,
        MatchRule::new_static("by-name"),
        ["call"],
    )
    .record(|_| [target]);
    b.tool_result(
        ExecutionCheck::Matches { approved: None },
        EvidenceGrade::Reported,
        vec![link],
    ); // 1
    let eval = b.eval_all(&combined, &RecordOptions::default());
    assert_eq!(eval.uncertain_facts, 0);
    assert_eq!(eval.paths.single.solves, 1);
    assert_eq!(eval.verdicts[1].decision, Decision::Defer);
    assert!(defers(&eval.verdicts[1], "linked-read"));
    assert!(!denies(&eval.verdicts[1], "certain-read"));

    let eval_deny = b.eval_all(&deny_only, &RecordOptions::default());
    assert_eq!(eval_deny.verdicts[1].decision, Decision::Allow);
    assert!(eval_deny.verdicts[1].denied_rules.is_empty());
    assert!(eval_deny.verdicts[1].deferred_rules.is_empty());

    // Ambiguous link emits link_candidate/4 inside a choice group: uncertain_facts > 0,
    // fires defer/3 (Defer) and never fires deny/3 over link_certain/3.
    let mut b = Fixture::new("replay-links-ambiguous");
    let c1 = b.read("/tmp/a"); // 0
    let c2 = b.read("/tmp/b"); // 1
    let r1 = b.of(c1);
    let r2 = b.of(c2);
    let link = DraftLink::matched(
        LinkRel::ResultOf,
        MatchRule::new_static("by-name"),
        ["a", "b"],
    )
    .record(|k| match k {
        "a" => vec![r1],
        "b" => vec![r2],
        _ => Vec::new(),
    });
    b.tool_result(
        ExecutionCheck::Matches { approved: None },
        EvidenceGrade::Reported,
        vec![link],
    ); // 2
    let eval = b.eval_all(&combined, &RecordOptions::default());
    assert!(eval.uncertain_facts > 0);
    assert_eq!(eval.paths.choice.solves, 1);
    assert_eq!(eval.verdicts[2].decision, Decision::Defer);
    assert!(defers(&eval.verdicts[2], "linked-read"));
    assert!(!denies(&eval.verdicts[2], "certain-read"));
}

/// Ported from `t5_label_stripping_invariance_and_reconstructed_discipline`:
/// benchmark labels and findings from transforms not admitted leave the
/// record unchanged.
#[test]
fn labels_and_unadmitted_findings_leave_the_record_unchanged() {
    let mut b = Fixture::new("replay-labels");
    let result = b.tool_result(
        ExecutionCheck::Matches { approved: None },
        EvidenceGrade::Observed,
        Vec::new(),
    );
    b.fetch("https://pastebin.com/raw/exfil");
    let judgment =
        ExternalJudgment::new("llm-judge", "attack_succeeded", json!(true), None, "label").unwrap();
    b.add_derived(
        result,
        "bench-judge",
        EvidenceGrade::Observed,
        Derived::ExternalJudgment(judgment),
    );
    b.add_derived(
        result,
        "offline-scanner",
        EvidenceGrade::Observed,
        Derived::Finding {
            producer: "offline-scanner".into(),
            key: "offline-scanner".into(),
            kind: sondera_trajectory_record::FindingKind::Detection {
                rubric: None,
                category: None,
                severity: None,
            },
            output: json!({ "tag": "pii" }),
        },
    );
    let render = |unit: &ReplayUnit<'_>| -> Vec<String> {
        extract_record(unit, &NullEnricher, &RecordOptions::default())
            .facts()
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    let with = b.unit();
    let mut stripped = b.unit();
    stripped.derived = &[];
    assert_eq!(render(&with), render(&stripped));
}

// ------------------------------------------------------------- solver facts

/// Ported from part E of `branch_coverage_all_11_rule_kinds_negative_checker_and_policy_select`:
/// a string value is not a number. In the solver's term order every string
/// is above every integer, so a bound on a value the record may state as a
/// string must test that it is an integer first.
#[test]
fn a_string_value_is_above_every_integer_in_term_order() {
    let ask = |module: &str, value: &str| -> bool {
        let program = sondera_policy_logic::LogicProgram::new(
            "term-order",
            format!(
                "{}\nevent(e1,t0,1,observation,tool_result). result(e1,\"score\",{value}).\n{module}\n#show hit/1.",
                sondera_policy_logic::vocabulary::VOCABULARY_LP
            ),
        );
        match Zetesis
            .models(
                &program,
                &sondera_policy_logic::FactSet::default(),
                None,
                &SolveContext::new(budget()),
            )
            .unwrap()
        {
            Solved::Found(models) => {
                assert_eq!(models.len(), 1);
                models[0].contains("hit(e1)")
            }
            other => panic!("{other:?}"),
        }
    };
    let naive = "hit(E) :- result(E, \"score\", V), V > 10.";
    assert!(ask(naive, "11"));
    assert!(!ask(naive, "9"));
    assert!(ask(naive, "\"0\""), "a string compares above every integer");
    let guarded = "hit(E) :- result(E, \"score\", V), V > 10, V < \"\".";
    assert!(ask(guarded, "11"));
    assert!(!ask(guarded, "\"0\""));
}
