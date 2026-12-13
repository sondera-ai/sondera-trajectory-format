use crate::canonical::StoredDecodeError;
use crate::*;
use sondera_trajectory_transcript::Timestamp;
use sondera_trajectory_transcript::*;
use std::collections::{BTreeMap, BTreeSet};

const ORG: &str = "org-1";

fn test_traj() -> TrajectoryId {
    TrajectoryId::from_legacy(ORG, "subject")
}

fn test_transform(id: &str, version: &str) -> TransformRef {
    TransformRef::new(id, version).expect("valid transform")
}

fn draft_about(body: Derived, inputs: NonEmpty<InputRef>) -> DerivedDraft {
    DerivedDraft {
        trajectory: test_traj(),
        inputs,
        transform: test_transform("test", "1"),
        grade: EvidenceGrade::Reconstructed,
        lossy: false,
        supersedes: None,
        recorded_at: Timestamp::UNIX_EPOCH,
        body,
    }
}

fn raw_input(n: u128) -> InputRef {
    InputRef::Raw {
        trajectory: test_traj(),
        id: RawEventId::from_uuid(uuid::Uuid::from_u128(n)),
    }
}

fn norm_input(n: u128) -> InputRef {
    InputRef::Normalized {
        trajectory: test_traj(),
        id: EventId::from_uuid(uuid::Uuid::from_u128(n)),
        generation: Generation::ZERO,
    }
}

#[test]
fn decision_ordering_and_join_follow_restrictiveness() {
    assert!(Decision::Allow < Decision::Defer);
    assert!(Decision::Defer < Decision::Deny);
    assert!(Decision::Allow < Decision::Deny);
    assert_eq!(Decision::Allow.restrictiveness(), 0);
    assert_eq!(Decision::Defer.restrictiveness(), 1);
    assert_eq!(Decision::Deny.restrictiveness(), 2);

    assert_eq!(Decision::Allow.join(Decision::Allow), Decision::Allow);
    assert_eq!(Decision::Allow.join(Decision::Defer), Decision::Defer);
    assert_eq!(Decision::Defer.join(Decision::Allow), Decision::Defer);
    assert_eq!(Decision::Defer.join(Decision::Deny), Decision::Deny);
    assert_eq!(Decision::Deny.join(Decision::Allow), Decision::Deny);
    assert_eq!(Decision::Deny.join(Decision::Defer), Decision::Deny);

    assert_eq!(
        serde_json::to_value(Decision::Defer).unwrap(),
        serde_json::json!("defer")
    );
    assert_eq!(
        serde_json::from_value::<Decision>(serde_json::json!("defer")).unwrap(),
        Decision::Defer
    );
}

#[test]
fn mode_ordering_is_monitor_steer_govern() {
    assert_eq!(Mode::Monitor.restrictiveness(), 0);
    assert_eq!(Mode::Steer.restrictiveness(), 1);
    assert_eq!(Mode::Govern.restrictiveness(), 2);
    assert!(Mode::Monitor < Mode::Steer);
    assert!(Mode::Steer < Mode::Govern);
    assert!(Mode::Monitor < Mode::Govern);

    let mut modes = [Mode::Govern, Mode::Monitor, Mode::Steer];
    modes.sort();
    assert_eq!(modes, [Mode::Monitor, Mode::Steer, Mode::Govern]);
}

#[test]
fn engine_outcome_join_with_cedar_respects_forbid_only_semantics() {
    // Cedar alone permits.
    assert_eq!(
        EngineOutcome::join_with_cedar(Decision::Allow, &[]),
        Decision::Allow
    );
    // Abstentions are ignored.
    assert_eq!(
        EngineOutcome::join_with_cedar(
            Decision::Allow,
            &[
                EngineOutcome::Abstained {
                    reason: AbstainReason::NoRules,
                },
                EngineOutcome::Abstained {
                    reason: AbstainReason::NotApplicable,
                },
            ],
        ),
        Decision::Allow
    );
    // Secondary failures join as Defer (fail closed without denying).
    assert_eq!(
        EngineOutcome::join_with_cedar(
            Decision::Allow,
            &[EngineOutcome::Failed(EngineFailureKind::DeadlineExpired)],
        ),
        Decision::Defer
    );
    // Secondary Defer joins to Defer; secondary Deny overrides to Deny.
    assert_eq!(
        EngineOutcome::join_with_cedar(
            Decision::Allow,
            &[EngineOutcome::Decided(SecondaryDecision::Defer)],
        ),
        Decision::Defer
    );
    assert_eq!(
        EngineOutcome::join_with_cedar(
            Decision::Allow,
            &[
                EngineOutcome::Failed(EngineFailureKind::Backend),
                EngineOutcome::Decided(SecondaryDecision::Deny),
            ],
        ),
        Decision::Deny
    );
    // Cedar Deny cannot be loosened by secondary abstention.
    assert_eq!(
        EngineOutcome::join_with_cedar(
            Decision::Deny,
            &[EngineOutcome::Abstained {
                reason: AbstainReason::UnsupportedEvent,
            }],
        ),
        Decision::Deny
    );

    // Serde roundtrip of all EngineOutcome variants.
    for outcome in [
        EngineOutcome::Decided(SecondaryDecision::Defer),
        EngineOutcome::Decided(SecondaryDecision::Deny),
        EngineOutcome::Abstained {
            reason: AbstainReason::NoRules,
        },
        EngineOutcome::Failed(EngineFailureKind::InvalidProgram),
    ] {
        let wire = serde_json::to_value(outcome).unwrap();
        assert_eq!(
            serde_json::from_value::<EngineOutcome>(wire).unwrap(),
            outcome
        );
    }
}

#[test]
fn generation_try_from_i64_distinguishes_negative_and_overflow() {
    assert_eq!(Generation::try_from(0i64), Ok(Generation::ZERO));
    assert_eq!(
        Generation::try_from(i64::from(u32::MAX)),
        Ok(Generation::new(u32::MAX))
    );
    assert_eq!(
        Generation::try_from(-1i64),
        Err(GenerationRangeError::Negative(-1))
    );
    let over = i64::from(u32::MAX) + 1;
    assert_eq!(
        Generation::try_from(over),
        Err(GenerationRangeError::Overflow(over))
    );
}

#[test]
fn non_empty_serializes_as_json_array_and_rejects_empty() {
    let mut items = NonEmpty::one(10u32);
    items.push(20);
    items.push(30);
    let wire = serde_json::to_value(&items).unwrap();
    assert_eq!(wire, serde_json::json!([10, 20, 30]));
    let decoded: NonEmpty<u32> = serde_json::from_value(wire).unwrap();
    assert_eq!(decoded, items);
    assert!(serde_json::from_value::<NonEmpty<u32>>(serde_json::json!([])).is_err());
    assert!(
        serde_json::from_value::<NonEmpty<u32>>(serde_json::json!({"head": 1, "tail": []}))
            .is_err(),
        "legacy object representation must not be accepted as a JSON array"
    );
}

#[test]
fn structured_ref_for_canonical_captures_jcs_digest_length_and_preview() {
    let raw = RawEventId::from_uuid(uuid::Uuid::from_u128(1));
    let ptr = JsonPointer::root().push("arguments");
    let canonical = CanonicalBytes::jcs(&serde_json::json!({"b": 2, "a": 1})).unwrap();
    let reference = StructuredRef::for_canonical(raw, ptr.clone(), &canonical);
    assert_eq!(reference.raw(), raw);
    assert_eq!(reference.fragment(), &ptr);
    assert_eq!(reference.digest(), canonical.digest());
    assert_eq!(reference.bytes(), canonical.as_bytes().len() as u64);
    assert_eq!(reference.preview(), Some(r#"{"a":1,"b":2}"#));

    // StructuredRef and ContentRef share the same JSON wire shape, while
    // Structured::Ref accepts only StructuredRef at compile time.
    let wire = serde_json::to_value(&reference).unwrap();
    assert_eq!(
        serde_json::from_value::<StructuredRef>(wire.clone()).unwrap(),
        reference
    );
    let stored = StructuredRef::from_stored(
        reference.raw(),
        reference.fragment().clone(),
        reference.digest(),
        reference.bytes(),
        reference.preview().map(str::to_owned),
    );
    assert_eq!(stored, reference);

    let tool = ToolRef::builtin("claude-code", "custom");
    let inline_digest = EffectDigest::for_request(
        &tool,
        &Structured::inline(serde_json::json!({"b": 2, "a": 1})),
        &RequestScope::default(),
    )
    .unwrap();
    let ref_digest =
        EffectDigest::for_request(&tool, &Structured::Ref(reference), &RequestScope::default())
            .unwrap();
    assert_eq!(inline_digest, ref_digest);

    let text_ref = ContentRef::for_text(raw, ptr.clone(), "hello world");
    assert_eq!(text_ref.raw(), raw);
    assert_eq!(text_ref.fragment(), &ptr);
    assert_eq!(text_ref.digest(), Digest::sha256(b"hello world"));
    assert_eq!(text_ref.bytes(), 11);
    assert_eq!(text_ref.preview(), Some("hello world"));
    let text_stored = ContentRef::from_stored(
        text_ref.raw(),
        text_ref.fragment().clone(),
        text_ref.digest(),
        text_ref.bytes(),
        text_ref.preview().map(str::to_owned),
    );
    assert_eq!(text_stored, text_ref);
}

#[test]
fn ambiguous_links_and_seq_ranges_reject_bad_decodes() {
    let one = EventRef {
        trajectory: TrajectoryId::from_legacy(ORG, "t"),
        event: EventId::from_legacy(TrajectoryId::from_legacy(ORG, "t"), "e"),
    };
    assert_eq!(Candidates::try_from(vec![one]), Err(TooFewCandidates));
    assert!(serde_json::from_value::<Candidates<EventRef>>(serde_json::json!([one])).is_err());
    assert!(
        serde_json::from_value::<Targets<EventRef>>(serde_json::json!({
            "type": "ambiguous",
            "data": [one]
        }))
        .is_err()
    );
    let two: Candidates<EventRef> = serde_json::from_value(serde_json::json!([one, one])).unwrap();
    assert!(!two.is_empty());
    assert_eq!(two.len(), 2);
    assert!(
        serde_json::from_value::<SeqRange>(serde_json::json!({"first": 2, "last": 1})).is_err()
    );
    assert!(serde_json::from_value::<SeqRange>(serde_json::json!({"first": 1, "last": 1})).is_ok());
    assert!(SeqRange::new(WriterSeq::new(2), WriterSeq::new(1)).is_none());
}

#[test]
fn link_origin_target_count_certainty_and_validation() {
    const ECHO: MatchRule = MatchRule::new_static("tool-call-echo");
    const POSITION: MatchRule = MatchRule::new_static("position");

    let t = TrajectoryId::from_legacy(ORG, "t");
    let e1 = EventRef {
        trajectory: t,
        event: EventId::from_uuid(uuid::Uuid::from_u128(1)),
    };
    let e2 = EventRef {
        trajectory: t,
        event: EventId::from_uuid(uuid::Uuid::from_u128(2)),
    };

    // Origin::can_permit decides certainty of origin in one place.
    assert!(Origin::Instrumented.can_permit());
    assert!(Origin::Declared.can_permit());
    assert!(Origin::Reader(test_transform("v1-reader", "1")).can_permit());
    assert!(!Origin::Matched { rule: ECHO }.can_permit());

    // Unique declared key -> Declared / One (certain).
    let declared_one = DraftLink::declared(LinkRel::ResultOf, "k1").record(|k| match k {
        "k1" => vec![e1],
        _ => Vec::new(),
    });
    assert_eq!(declared_one.origin(), &Origin::Declared);
    assert_eq!(declared_one.target(), Some(&e1));
    assert!(declared_one.is_certain());

    // Duplicated declared key -> Declared / Ambiguous (not certain).
    let declared_dup = DraftLink::declared(LinkRel::ResultOf, "k1").record(|k| match k {
        "k1" => vec![e1, e2],
        _ => Vec::new(),
    });
    assert_eq!(declared_dup.origin(), &Origin::Declared);
    assert_eq!(declared_dup.target(), None);
    assert!(!declared_dup.is_certain());
    assert_eq!(
        declared_dup.targets().iter().copied().collect::<Vec<_>>(),
        [e1, e2]
    );

    // Source-declared missing -> Declared / Missing (not certain).
    let declared_missing =
        DraftLink::declared_missing(LinkRel::ResultOf).record(|_| Vec::<EventRef>::new());
    assert_eq!(declared_missing.origin(), &Origin::Declared);
    assert_eq!(declared_missing.targets(), &Targets::Missing);
    assert_eq!(declared_missing.target(), None);
    assert!(!declared_missing.is_certain());

    // Unique heuristic match -> Matched / One (not certain).
    let matched_one = DraftLink::matched(LinkRel::ResultOf, ECHO, ["k1"]).record(|k| match k {
        "k1" => vec![e1],
        _ => Vec::new(),
    });
    assert_eq!(matched_one.origin(), &Origin::Matched { rule: ECHO });
    assert_eq!(matched_one.target(), Some(&e1));
    assert!(!matched_one.is_certain());

    // Search miss -> Matched{rule} / Missing (not certain).
    let matched_missing =
        DraftLink::matched(LinkRel::ResultOf, POSITION, std::iter::empty::<&str>())
            .record(|_| Vec::<EventRef>::new());
    assert_eq!(
        matched_missing.origin(),
        &Origin::Matched { rule: POSITION }
    );
    assert_eq!(matched_missing.targets(), &Targets::Missing);
    assert!(!matched_missing.is_certain());

    // Reader single-target link -> Reader / One (certain); reader missing -> Reader / Missing.
    let reader = test_transform("v1-reader", "1");
    let reader_link = Link::read(LinkRel::CausedBy, e1, reader.clone());
    assert!(reader_link.is_certain());
    assert_eq!(reader_link.target(), Some(&e1));

    let reader_missing = Link::read_missing(LinkRel::CausedBy, reader.clone());
    assert_eq!(reader_missing.origin(), &Origin::Reader(reader));
    assert_eq!(reader_missing.targets(), &Targets::Missing);
    assert_eq!(reader_missing.target(), None);
    assert!(!reader_missing.is_certain());

    // Instrumented single-target link decoded from wire -> certain.
    let instrumented: Link = serde_json::from_value(serde_json::json!({
        "rel": { "type": "result_of" },
        "origin": { "type": "instrumented" },
        "targets": { "type": "one", "data": e1 }
    }))
    .unwrap();
    assert!(instrumented.is_certain());
    assert_eq!(instrumented.target(), Some(&e1));

    // Targets From<Vec<T>> and IntoIterator for &Targets<T>.
    assert_eq!(Targets::<EventRef>::from(vec![]), Targets::Missing);
    assert_eq!(Targets::from(vec![e1]), Targets::One(e1));
    let targets = Targets::from(vec![e1, e2]);
    let mut seen = Vec::new();
    for target in &targets {
        seen.push(*target);
    }
    assert_eq!(seen, [e1, e2]);

    // retain_targets preserves origin and recounts.
    let retained = declared_dup.retain_targets(|r| *r == e1);
    assert_eq!(retained.origin(), &Origin::Declared);
    assert_eq!(retained.target(), Some(&e1));
    assert!(retained.is_certain());

    // MatchRule rejects malformed names in constructor and on decode.
    for bad in ["", "-", "-a", "a-", "a--b", "Upper", "a_b", "a b", "rule/1"] {
        assert_eq!(MatchRule::new(bad), Err(MatchRuleError), "bad rule {bad:?}");
        assert!(
            serde_json::from_value::<MatchRule>(serde_json::json!(bad)).is_err(),
            "decode must refuse {bad:?}"
        );
    }
    for good in [
        "duplicate-result",
        "repeated-call-id-latest",
        "tool-call-echo",
        "position",
        "same-message",
        "same-step",
        "same-action",
        "subagent-sidecar",
    ] {
        let rule = MatchRule::new(good).unwrap();
        assert_eq!(rule.as_str(), good);
        let wire = serde_json::to_value(&rule).unwrap();
        assert_eq!(serde_json::from_value::<MatchRule>(wire).unwrap(), rule);
    }
}

#[test]
fn seed_validates_structured_engine_neutral_tokens_and_authority() {
    let from = TrajectoryId::from_legacy(ORG, "imported");
    let admin = SeedAuthority::Admin {
        principal: "alice@example.com".into(),
    };
    let policy = SeedAuthority::ConfiguredPolicy {
        policy_id: "pol-taint-carry".into(),
    };
    let effects = NonEmpty::one(SeedEffect::RaiseTaint {
        label: "secret".into(),
    });

    assert_eq!(
        Seed::for_same_organization(ORG, "org-2", from, admin.clone(), effects.clone()),
        Err(SeedError::CrossOrganization)
    );
    assert_eq!(
        Seed::new("", from, admin.clone(), effects.clone()),
        Err(SeedError::InvalidOrganization)
    );
    assert_eq!(
        Seed::new(" org-1 ", from, admin.clone(), effects.clone()),
        Err(SeedError::InvalidOrganization)
    );
    assert_eq!(
        Seed::new("org\n1", from, admin.clone(), effects.clone()),
        Err(SeedError::InvalidOrganization)
    );
    assert_eq!(
        Seed::new(
            ORG,
            from,
            SeedAuthority::Admin {
                principal: "  ".into(),
            },
            effects.clone()
        ),
        Err(SeedError::InvalidAuthority)
    );
    assert_eq!(
        Seed::new(
            ORG,
            from,
            SeedAuthority::ConfiguredPolicy {
                policy_id: "bad\x00id".into(),
            },
            effects.clone()
        ),
        Err(SeedError::InvalidAuthority)
    );
    assert_eq!(
        Seed::new(
            ORG,
            from,
            policy.clone(),
            NonEmpty::one(SeedEffect::RaiseTaint {
                label: " trailing".into(),
            })
        ),
        Err(SeedError::InvalidLabel)
    );
    assert_eq!(
        Seed::new(
            ORG,
            from,
            policy.clone(),
            NonEmpty::one(SeedEffect::CountTowardCap {
                target: CapTarget::Tool {
                    name: "bad\ttool".into(),
                },
                scope: CapScope::Trajectory,
                amount: 1,
            })
        ),
        Err(SeedError::InvalidCapTarget)
    );
    assert_eq!(
        Seed::new(
            ORG,
            from,
            policy.clone(),
            NonEmpty::one(SeedEffect::CountTowardCap {
                target: CapTarget::LowIntegrity,
                scope: CapScope::Principal(" ".into()),
                amount: 1,
            })
        ),
        Err(SeedError::InvalidCapScope)
    );

    let seed = Seed::new(
        ORG,
        from,
        policy,
        NonEmpty::try_from(vec![
            SeedEffect::RaiseTaint {
                label: "pii_exposed".into(),
            },
            SeedEffect::CountTowardCap {
                target: CapTarget::Argument {
                    argument: "path".into(),
                    class: "secret".into(),
                },
                scope: CapScope::Resource("/etc/passwd".into()),
                amount: 2,
            },
        ])
        .unwrap(),
    )
    .unwrap();
    let wire = serde_json::to_value(&seed).unwrap();
    assert_eq!(serde_json::from_value::<Seed>(wire).unwrap(), seed);
    assert!(
        serde_json::from_value::<Seed>(serde_json::json!({
            "organization": "",
            "from": from,
            "authority": admin,
            "effects": effects,
        }))
        .is_err()
    );
}

#[test]
fn config_version_bumps_on_repeated_unknown_gaps_and_validates_zero_generation() {
    let known = |n: u8| ComponentState::Known {
        fingerprint: ConfigFingerprint::from_digest(Digest::from_bytes([n; 32])),
        visibility: Visibility::Watched,
    };
    assert_eq!(
        ConfigVersion::default().generation(),
        ConfigGeneration::ZERO
    );
    let v0 = ConfigVersion::initial([(ConfigComponent::Hooks, known(1))].into());
    assert_eq!(v0.generation(), ConfigGeneration::FIRST);
    assert_eq!(v0.observe(ConfigComponent::Hooks, known(1)), Ok(None));
    let v1 = v0
        .observe(ConfigComponent::Hooks, known(2))
        .unwrap()
        .unwrap();
    let v2 = v1
        .observe(ConfigComponent::Hooks, known(1))
        .unwrap()
        .unwrap();
    assert_eq!(v2.components(), v0.components());
    assert!(v2.generation() > v1.generation() && v1.generation() > v0.generation());
    assert_eq!(
        v0.unknown().collect::<Vec<_>>(),
        ConfigComponent::ALL
            .into_iter()
            .filter(|component| *component != ConfigComponent::Hooks)
            .collect::<Vec<_>>()
    );

    // Repeated WriterGap / Truncated / PartlyShown / Redacted MUST bump generation.
    let mut cur = v2;
    for reason in [
        ConfigUnknownReason::WriterGap,
        ConfigUnknownReason::Truncated,
        ConfigUnknownReason::PartlyShown,
        ConfigUnknownReason::Redacted,
    ] {
        let state = ComponentState::Unknown { reason };
        let next1 = cur.observe(ConfigComponent::Hooks, state).unwrap().unwrap();
        let next2 = next1
            .observe(ConfigComponent::Hooks, state)
            .unwrap()
            .expect("repeated gap/truncation/partial/redacted must advance generation");
        assert!(next2.generation() > next1.generation());
        cur = next2;
    }

    // Repeated NotObservable is still a no-op.
    let not_obs = ComponentState::Unknown {
        reason: ConfigUnknownReason::NotObservable,
    };
    let n1 = cur
        .observe(ConfigComponent::Hooks, not_obs)
        .unwrap()
        .unwrap();
    assert_eq!(n1.observe(ConfigComponent::Hooks, not_obs), Ok(None));

    // Generation 0 with non-empty components fails both constructor and serde decode.
    assert_eq!(
        ConfigVersion::from_parts(
            ConfigGeneration::ZERO,
            [(ConfigComponent::Hooks, known(1))].into()
        ),
        Err(ConfigVersionError::ComponentsAtZeroGeneration)
    );
    assert!(
        serde_json::from_value::<ConfigVersion>(serde_json::json!({
            "generation": 0,
            "components": {
                "hooks": {
                    "state": "unknown",
                    "reason": "redacted"
                }
            }
        }))
        .is_err()
    );
}

#[test]
fn config_reliance_still_current_with_states_fails_closed_on_unknown() {
    let pin = |agent: u64, trajectory: u64| ConfigPin {
        agent: ConfigGeneration::new(agent),
        trajectory: ConfigGeneration::new(trajectory),
    };
    let known = |n: u8| ComponentState::Known {
        fingerprint: ConfigFingerprint::from_digest(Digest::from_bytes([n; 32])),
        visibility: Visibility::Watched,
    };
    let changes: ComponentChanges = [
        (ConfigComponent::Hooks, pin(0, 1)),
        (ConfigComponent::McpServers, pin(0, 2)),
    ]
    .into();
    let relied = ConfigReliance::on([ConfigComponent::Hooks], &changes);

    let known_states: BTreeMap<ConfigComponent, ComponentState> =
        [(ConfigComponent::Hooks, known(1))].into();
    assert!(relied.still_current_with_states(pin(0, 2), pin(0, 2), &changes, &known_states));

    let redacted_states: BTreeMap<ConfigComponent, ComponentState> = [(
        ConfigComponent::Hooks,
        ComponentState::Unknown {
            reason: ConfigUnknownReason::Redacted,
        },
    )]
    .into();
    assert!(!relied.still_current_with_states(pin(0, 2), pin(0, 2), &changes, &redacted_states));
    assert!(!relied.still_current_with_states(pin(0, 2), pin(0, 2), &changes, &BTreeMap::new()));

    // Relying on everything, a component no writer can observe is not held
    // against the approval; one that is unknown for any other reason is,
    // and so is an unobservable component the approval names.
    let unobservable = ComponentState::Unknown {
        reason: ConfigUnknownReason::NotObservable,
    };
    let mut all_states: BTreeMap<ConfigComponent, ComponentState> = ConfigComponent::ALL
        .into_iter()
        .map(|component| (component, known(1)))
        .collect();
    all_states.insert(ConfigComponent::Memory, unobservable);
    let everything = ConfigReliance::All;
    assert!(everything.still_current_with_states(pin(0, 2), pin(0, 2), &changes, &all_states));
    let on_memory = ConfigReliance::on([ConfigComponent::Memory], &changes);
    assert!(!on_memory.still_current_with_states(pin(0, 2), pin(0, 2), &changes, &all_states));
    all_states.insert(
        ConfigComponent::Memory,
        ComponentState::Unknown {
            reason: ConfigUnknownReason::WriterGap,
        },
    );
    assert!(!everything.still_current_with_states(pin(0, 2), pin(0, 2), &changes, &all_states));

    // Verify fixed EmptyReliedComponents error message.
    assert_eq!(
        EmptyReliedComponents.to_string(),
        "relied-on components must not be empty"
    );
}

#[test]
fn the_weakest_grade_wins() {
    use EvidenceGrade::{Observed, Reconstructed, Reported};
    assert_eq!(EvidenceGrade::weakest([Observed, Reported]), Some(Reported));
    assert_eq!(
        EvidenceGrade::weakest([Observed, Reconstructed, Reported]),
        Some(Reconstructed)
    );
    assert_eq!(EvidenceGrade::weakest([]), None);
}

#[test]
fn a_result_about_one_record_names_its_primitive_and_id() {
    let evt_id = |n: u128| EventId::from_uuid(uuid::Uuid::from_u128(n));
    let raw_id = |n: u128| RawEventId::from_uuid(uuid::Uuid::from_u128(n));
    let label = Derived::ExternalJudgment(
        ExternalJudgment::new(
            "dataset",
            "unsafe",
            serde_json::json!(true),
            Some("default".into()),
            "unsafe",
        )
        .unwrap(),
    );
    let mut inputs = NonEmpty::one(norm_input(1));
    inputs.push(raw_input(2));
    assert_eq!(
        draft_about(label.clone(), inputs).subject_record(),
        Some(RecordRef::Normalized(evt_id(1))),
        "an imported label is about its first input"
    );
    assert_eq!(
        draft_about(
            label,
            NonEmpty::one(InputRef::Evidence {
                digest: Digest::from_bytes([0; 32]),
            })
        )
        .subject_record(),
        None,
        "evidence held by digest is no record"
    );
    let truncated = draft_about(
        Derived::Gap(Gap::Truncated { raw: raw_id(3) }),
        NonEmpty::one(raw_input(3)),
    );
    assert_eq!(truncated.subject_record(), Some(RecordRef::Raw(raw_id(3))));
    let committed = truncated.commit(DerivedSeq::ZERO).unwrap();
    assert_eq!(committed.subject_record(), Some(RecordRef::Raw(raw_id(3))));
    let abandonment = Derived::Abandonment {
        cause: LapseCause::SessionEnded,
        last_event_at: Observed::Unavailable(UnavailableReason::NotSent),
    };
    assert_eq!(
        draft_about(abandonment, NonEmpty::one(raw_input(4))).subject_record(),
        None,
        "an abandonment is about the trajectory"
    );
}

#[test]
fn an_approval_stales_only_on_a_change_to_what_it_relied_on() {
    let pin = |agent: u64, trajectory: u64| ConfigPin {
        agent: ConfigGeneration::new(agent),
        trajectory: ConfigGeneration::new(trajectory),
    };
    let approved_changes: ComponentChanges = [
        (ConfigComponent::Hooks, pin(0, 1)),
        (ConfigComponent::McpServers, pin(0, 2)),
    ]
    .into();
    let relied = ConfigReliance::on([ConfigComponent::Hooks], &approved_changes);
    assert_eq!(
        relied,
        ConfigReliance::Components(
            ReliedComponents::new([(ConfigComponent::Hooks, pin(0, 1))].into()).unwrap()
        )
    );

    let mut now = approved_changes.clone();
    now.insert(ConfigComponent::McpServers, pin(0, 3));
    assert!(relied.still_current(pin(0, 2), pin(0, 3), &now));
    assert!(!ConfigReliance::All.still_current(pin(0, 2), pin(0, 3), &now));

    now.insert(ConfigComponent::Hooks, pin(0, 4));
    assert!(!relied.still_current(pin(0, 2), pin(0, 4), &now));
    now.insert(ConfigComponent::Hooks, pin(0, 5));
    assert!(!relied.still_current(pin(0, 2), pin(0, 5), &now));

    assert_eq!(
        ConfigReliance::on([], &approved_changes),
        ConfigReliance::All,
        "an approval naming no components relies on all"
    );
}

#[test]
fn a_binding_without_relied_components_relies_on_all() {
    let reliance: ConfigReliance =
        serde_json::from_value(serde_json::json!({"relies_on": "all"})).unwrap();
    assert_eq!(reliance, ConfigReliance::All);
    assert!(
        serde_json::from_value::<ConfigReliance>(
            serde_json::json!({"relies_on": "components", "components": {}})
        )
        .is_err(),
        "an empty component set is not a reliance"
    );
}

#[test]
fn derived_commit_digest_is_key_order_invariant() {
    let input = NonEmpty::one(raw_input(1));
    let output_a: serde_json::Value =
        serde_json::from_str(r#"{"a": 1, "b": {"x": 2, "y": 3}}"#).unwrap();
    let output_b: serde_json::Value =
        serde_json::from_str(r#"{"b": {"y": 3, "x": 2}, "a": 1}"#).unwrap();

    let da = draft_about(Derived::module_output_success("m", output_a), input.clone())
        .commit(DerivedSeq::ZERO)
        .unwrap();
    let db = draft_about(Derived::module_output_success("m", output_b), input)
        .commit(DerivedSeq::ZERO)
        .unwrap();
    assert_eq!(da.event_id(), db.event_id());
    assert_eq!(da.content_digest(), db.content_digest());
    da.verify().unwrap();
}

#[test]
fn module_output_round_trips_typed_outcomes_and_bounds_finding_level() {
    assert!(FindingLevel::try_new(0).is_ok());
    assert!(FindingLevel::try_new(4).is_ok());
    assert_eq!(FindingLevel::try_new(5), Err(FindingLevelError(5)));
    assert!(serde_json::from_value::<FindingLevel>(serde_json::json!(5)).is_err());
    assert_eq!(
        serde_json::from_value::<FindingLevel>(serde_json::json!(4)).unwrap(),
        FindingLevel::CRITICAL
    );

    assert!(
        serde_json::from_value::<Derived>(serde_json::json!({
            "kind": "module_output",
            "data": { "module": "Shell" }
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<Derived>(serde_json::json!({
            "kind": "module_output",
            "data": {
                "module": "Shell",
                "source": "execute",
                "outcome": { "status": "success" }
            }
        }))
        .is_err(),
        "Success without output must fail to decode"
    );
    assert!(
        serde_json::from_value::<Derived>(serde_json::json!({
            "kind": "module_output",
            "data": {
                "module": "Shell",
                "source": "execute",
                "outcome": { "status": "error" }
            }
        }))
        .is_err(),
        "Error without code must fail to decode"
    );

    let ok_val = Derived::ModuleOutput {
        module: "Shell".into(),
        evaluation: None,
        source: ModuleOutputSource::Execute,
        outcome: ModuleOutcome::Success {
            output: serde_json::json!({"ok": true}),
            finding_level: Some(FindingLevel::MEDIUM),
        },
        async_snapshot: true,
        output_version: Some(3),
    };
    let ok_wire = serde_json::to_value(&ok_val).unwrap();
    assert_eq!(ok_wire["data"]["source"], "execute");
    assert_eq!(ok_wire["data"]["outcome"]["status"], "success");
    assert_eq!(ok_wire["data"]["outcome"]["finding_level"], 2);
    assert_eq!(ok_wire["data"]["async_snapshot"], true);
    assert_eq!(ok_wire["data"]["output_version"], 3);
    assert_eq!(serde_json::from_value::<Derived>(ok_wire).unwrap(), ok_val);

    let full = Derived::ModuleOutput {
        module: "SemanticAnalysis".into(),
        evaluation: None,
        source: ModuleOutputSource::Recorded,
        outcome: ModuleOutcome::Error {
            code: ModuleErrorCode::DeadlineExhausted,
        },
        async_snapshot: false,
        output_version: None,
    };
    let wire = serde_json::to_value(&full).unwrap();
    assert_eq!(wire["data"]["source"], "recorded");
    assert_eq!(wire["data"]["outcome"]["status"], "error");
    assert_eq!(wire["data"]["outcome"]["code"], "deadline_exhausted");
    let round_tripped: Derived = serde_json::from_value(wire).unwrap();
    assert_eq!(round_tripped, full);

    let Derived::ModuleOutput { outcome, .. } = &full else {
        panic!("expected ModuleOutput");
    };
    let flat = outcome.project_flat();
    assert_eq!(flat.status, ModuleOutputStatus::Error);
    assert_eq!(flat.error_code, Some(ModuleErrorCode::DeadlineExhausted));
    assert!(flat.output.is_none());
    assert!(flat.finding_level.is_none());
    assert!(flat.upstream.is_empty());
}

#[test]
fn module_output_dag_id_is_order_invariant_over_upstream_dependencies() {
    let invoke_id = EventId::from_uuid(uuid::Uuid::from_u128(42));
    let invoke_input = InputRef::Normalized {
        trajectory: test_traj(),
        id: invoke_id,
        generation: Generation::ZERO,
    };

    let shell_res = draft_about(
        Derived::module_output_success("Shell", serde_json::json!({"invocations": []})),
        NonEmpty::one(invoke_input),
    )
    .commit(DerivedSeq::ZERO)
    .unwrap();

    let semantic_timeout = draft_about(
        Derived::ModuleOutput {
            module: "SemanticAnalysis".into(),
            evaluation: None,
            source: ModuleOutputSource::Execute,
            outcome: ModuleOutcome::Timeout,
            async_snapshot: false,
            output_version: None,
        },
        NonEmpty::one(invoke_input),
    )
    .commit(DerivedSeq::new(1))
    .unwrap();

    let upstream_a = InputRef::Derived {
        trajectory: test_traj(),
        id: shell_res.event_id(),
    };
    let upstream_b = InputRef::Derived {
        trajectory: test_traj(),
        id: semantic_timeout.event_id(),
    };

    let mut dag_inputs_ab = NonEmpty::one(invoke_input);
    dag_inputs_ab.push(upstream_a);
    dag_inputs_ab.push(upstream_b);

    let mut dag_inputs_ba_dup = NonEmpty::one(invoke_input);
    dag_inputs_ba_dup.push(upstream_b);
    dag_inputs_ba_dup.push(upstream_a);
    dag_inputs_ba_dup.push(upstream_a);

    let dep_failed_body = Derived::module_output_dependency_failed(
        "Destination",
        ModuleOutputSource::Execute,
        NonEmpty::one(semantic_timeout.event_id()),
    );
    let wire = serde_json::to_value(&dep_failed_body).unwrap();
    assert_eq!(wire["data"]["outcome"]["status"], "dependency_failed");
    assert_eq!(
        serde_json::from_value::<Derived>(wire).unwrap(),
        dep_failed_body
    );

    let d1 = draft_about(dep_failed_body.clone(), dag_inputs_ab)
        .commit(DerivedSeq::new(2))
        .unwrap();
    let d2 = draft_about(dep_failed_body, dag_inputs_ba_dup)
        .commit(DerivedSeq::new(2))
        .unwrap();
    assert_eq!(
        d1.event_id(),
        d2.event_id(),
        "DAG input ordering and duplicates must not change DerivedId"
    );
    assert_eq!(
        d1.subject_record(),
        Some(RecordRef::Normalized(invoke_id)),
        "a downstream DAG module output remains about the normalized event"
    );

    // Superseding an upstream module result produces a distinct downstream identity.
    let mut semantic_retried_draft = draft_about(
        Derived::module_output_success("SemanticAnalysis", serde_json::json!({"categories": []})),
        NonEmpty::one(invoke_input),
    );
    semantic_retried_draft.supersedes = Some(semantic_timeout.event_id());
    let semantic_retried = semantic_retried_draft.commit(DerivedSeq::new(3)).unwrap();
    assert_ne!(semantic_timeout.event_id(), semantic_retried.event_id());

    let mut retried_inputs = NonEmpty::one(invoke_input);
    retried_inputs.push(upstream_a);
    retried_inputs.push(InputRef::Derived {
        trajectory: test_traj(),
        id: semantic_retried.event_id(),
    });
    let downstream_retried = draft_about(
        Derived::module_output_success("Destination", serde_json::json!({"hosts": []})),
        retried_inputs,
    )
    .commit(DerivedSeq::new(4))
    .unwrap();
    assert_ne!(d1.event_id(), downstream_retried.event_id());
}

#[test]
fn module_output_recordings_differing_only_in_recorded_at_get_distinct_ids() {
    let recording = |recorded_at: Timestamp| {
        let mut draft = draft_about(
            Derived::module_output_success("Shell", serde_json::json!({"invocations": []})),
            NonEmpty::one(norm_input(42)),
        );
        draft.recorded_at = recorded_at;
        draft
    };
    let first_at = "2023-11-14T22:13:20.123456789Z"
        .parse::<Timestamp>()
        .unwrap();
    // One nanosecond apart: identity keeps full precision.
    let second_at = "2023-11-14T22:13:20.123456790Z"
        .parse::<Timestamp>()
        .unwrap();

    let first = recording(first_at).commit(DerivedSeq::ZERO).unwrap();
    let second = recording(second_at).commit(DerivedSeq::new(1)).unwrap();
    assert_ne!(
        first.event_id(),
        second.event_id(),
        "two recordings of one module for one event are two results"
    );
    assert_eq!(
        first.content_digest(),
        second.content_digest(),
        "the recordings differ only in recorded_at"
    );

    // Re-deriving the same recording gives the same id, and it verifies.
    assert_eq!(recording(first_at).event_id(), first.event_id());
    let stored = DerivedResult::from_stored(first.clone().into_parts()).unwrap();
    assert_eq!(stored.event_id(), first.event_id());

    // A stored recording whose recorded_at was altered no longer verifies.
    let mut altered = first.into_parts();
    altered.recorded_at = second_at;
    assert!(matches!(
        DerivedResult::from_stored(altered),
        Err(DerivedIntegrityError::EventIdMismatch { .. })
    ));

    // recorded_at stays out of every other kind's identity.
    let gap_at = |recorded_at| {
        let mut draft = draft_about(
            Derived::Gap(Gap::DecisionMissing {
                action: EventId::from_uuid(uuid::Uuid::from_u128(42)),
            }),
            NonEmpty::one(norm_input(42)),
        );
        draft.recorded_at = recorded_at;
        draft.event_id()
    };
    assert_eq!(gap_at(first_at), gap_at(second_at));
}

#[test]
fn derived_subkinds_disambiguate_findings_adjudications_seeds_and_gaps() {
    let inputs = NonEmpty::one(raw_input(1));
    let id_of = |body: Derived| draft_about(body, inputs.clone()).event_id();

    // Finding disambiguates by (producer, key).
    let f1 = id_of(Derived::Finding {
        producer: "scanner".into(),
        key: "k1".into(),
        kind: FindingKind::Detection {
            rubric: Some("r1".into()),
            category: Some("secret".into()),
            severity: Some(FindingLevel::HIGH),
        },
        output: serde_json::json!({}),
    });
    let f2 = id_of(Derived::Finding {
        producer: "scanner".into(),
        key: "k2".into(),
        kind: FindingKind::NotScanned {
            reason: "too_large".into(),
        },
        output: serde_json::json!({}),
    });
    assert_ne!(f1, f2);

    // Adjudication disambiguates by resolves and by run_profile/mode/policy when non-live.
    let action = EventId::from_uuid(uuid::Uuid::from_u128(10));
    let base_manifest = AdjudicationManifest {
        policy_sources: vec!["org/p1".into()],
        bound_policies: vec!["p1@v1".into()],
        ..AdjudicationManifest::default()
    };
    let make_adj = |profile: RunProfile,
                    mode: Mode,
                    resolves: Option<DerivedId>,
                    manifest: AdjudicationManifest| {
        Derived::Adjudication(Adjudication {
            action,
            evaluation: test_evaluation(),
            engines: Vec::new(),
            decision: Decision::Defer,
            mode,
            run_profile: profile,
            manifest,
            state_in: Vec::new(),
            state_out: Vec::new(),
            config: Observed::Unavailable(UnavailableReason::NotExposed),
            unknown_config: Vec::new(),
            consumed_approval: None,
            module_selection: ModuleSelection::NotRecorded,
            resolves,
            signature: None,
            async_fact_snapshot: false,
        })
    };
    let live_initial = id_of(make_adj(
        RunProfile::Live,
        Mode::Govern,
        None,
        base_manifest.clone(),
    ));
    let live_resolved = id_of(make_adj(
        RunProfile::Live,
        Mode::Govern,
        Some(live_initial),
        base_manifest.clone(),
    ));
    let replay_govern = id_of(make_adj(
        RunProfile::Replay,
        Mode::Govern,
        None,
        base_manifest.clone(),
    ));
    let replay_monitor = id_of(make_adj(
        RunProfile::Replay,
        Mode::Monitor,
        None,
        base_manifest.clone(),
    ));
    let mut alt_manifest = base_manifest.clone();
    alt_manifest.bound_policies = vec!["p1@v2".into()];
    let replay_v2 = id_of(make_adj(
        RunProfile::Replay,
        Mode::Govern,
        None,
        alt_manifest,
    ));
    let scenario = id_of(make_adj(
        RunProfile::Scenario,
        Mode::Govern,
        None,
        base_manifest,
    ));

    assert_ne!(live_initial, live_resolved);
    assert_ne!(live_initial, replay_govern);
    assert_ne!(replay_govern, replay_monitor);
    assert_ne!(replay_govern, replay_v2);
    assert_ne!(replay_govern, scenario);

    // Seed disambiguates by from + canonical digest of effects.
    let from_a = TrajectoryId::from_legacy(ORG, "seed-src-a");
    let from_b = TrajectoryId::from_legacy(ORG, "seed-src-b");
    let auth = SeedAuthority::Admin {
        principal: "secops".into(),
    };
    let seed_a1 = id_of(Derived::Seed(
        Seed::new(
            ORG,
            from_a,
            auth.clone(),
            NonEmpty::one(SeedEffect::RaiseTaint { label: "a".into() }),
        )
        .unwrap(),
    ));
    let seed_a2 = id_of(Derived::Seed(
        Seed::new(
            ORG,
            from_a,
            auth.clone(),
            NonEmpty::one(SeedEffect::RaiseTaint { label: "b".into() }),
        )
        .unwrap(),
    ));
    let seed_b1 = id_of(Derived::Seed(
        Seed::new(
            ORG,
            from_b,
            auth,
            NonEmpty::one(SeedEffect::RaiseTaint { label: "a".into() }),
        )
        .unwrap(),
    ));
    assert_ne!(seed_a1, seed_a2);
    assert_ne!(seed_a1, seed_b1);

    // Gap variants roundtrip and disambiguate.
    let stream = StreamId::from_uuid(uuid::Uuid::from_u128(2));
    assert_ne!(
        id_of(Derived::Gap(Gap::CoverageLimit {
            stage: HookStage::PreTool
        })),
        id_of(Derived::Gap(Gap::CoverageLimit {
            stage: HookStage::PostTool
        }))
    );

    assert_ne!(
        id_of(Derived::Gap(Gap::SeqMissing {
            stream,
            range: SeqRange::new(WriterSeq::new(1), WriterSeq::new(2)).unwrap(),
        })),
        id_of(Derived::Gap(Gap::SeqMissing {
            stream,
            range: SeqRange::new(WriterSeq::new(3), WriterSeq::new(4)).unwrap(),
        }))
    );

    let t1 = Timestamp::UNIX_EPOCH;
    let t2 = Timestamp::from_second(10).unwrap();
    assert!(Gap::silence(t2, t1).is_none());
    assert!(Gap::silence(t1, t2).is_some());
    assert!(
        serde_json::from_value::<Gap>(serde_json::json!({
            "gap": "silence",
            "from": t2,
            "to": t1,
        }))
        .is_err()
    );
    assert_eq!(
        serde_json::from_value::<Gap>(serde_json::json!({
            "gap": "silence",
            "from": t1,
            "to": t2,
        }))
        .unwrap(),
        Gap::Silence { from: t1, to: t2 }
    );

    let traj = TrajectoryId::from_legacy(ORG, "t");
    let e1 = EventRef {
        trajectory: traj,
        event: EventId::from_uuid(uuid::Uuid::from_u128(10)),
    };
    let e2 = EventRef {
        trajectory: traj,
        event: EventId::from_uuid(uuid::Uuid::from_u128(20)),
    };
    let conf = Confidence::new(0.8).unwrap();
    let link_a = id_of(Derived::InferredLink {
        rel: LinkRel::ResultOf,
        from: e1,
        to: e2,
        method: "heuristic".into(),
        confidence: conf,
    });
    let link_diff_rel = id_of(Derived::InferredLink {
        rel: LinkRel::CausedBy,
        from: e1,
        to: e2,
        method: "heuristic".into(),
        confidence: conf,
    });
    let link_diff_method = id_of(Derived::InferredLink {
        rel: LinkRel::ResultOf,
        from: e1,
        to: e2,
        method: "model".into(),
        confidence: conf,
    });
    let link_diff_endpoints = id_of(Derived::InferredLink {
        rel: LinkRel::ResultOf,
        from: e2,
        to: e1,
        method: "heuristic".into(),
        confidence: conf,
    });
    let link_consumes_a = id_of(Derived::InferredLink {
        rel: LinkRel::Consumes {
            argument: JsonPointer::parse("/path").unwrap(),
        },
        from: e1,
        to: e2,
        method: "heuristic".into(),
        confidence: conf,
    });
    let link_consumes_b = id_of(Derived::InferredLink {
        rel: LinkRel::Consumes {
            argument: JsonPointer::parse("/url").unwrap(),
        },
        from: e1,
        to: e2,
        method: "heuristic".into(),
        confidence: conf,
    });
    assert_ne!(link_a, link_diff_rel);
    assert_ne!(link_a, link_diff_method);
    assert_ne!(link_a, link_diff_endpoints);
    assert_ne!(link_consumes_a, link_consumes_b);

    let ej_a = id_of(Derived::ExternalJudgment(
        ExternalJudgment::new(
            "a#b",
            "name",
            serde_json::json!(true),
            Some("c".into()),
            "f",
        )
        .unwrap(),
    ));
    let ej_b = id_of(Derived::ExternalJudgment(
        ExternalJudgment::new(
            "a",
            "name",
            serde_json::json!(true),
            Some("b#c".into()),
            "f",
        )
        .unwrap(),
    ));
    assert_ne!(ej_a, ej_b);
    assert_eq!(
        ExternalJudgment::new("", "name", serde_json::json!(1), None, "f"),
        Err(ExternalJudgmentError::EmptyJudge)
    );
    assert_eq!(
        ExternalJudgment::new("judge", "  ", serde_json::json!(1), None, "f"),
        Err(ExternalJudgmentError::EmptyName)
    );
    let normalized_empty_set =
        ExternalJudgment::new("judge", "name", serde_json::json!(1), Some("".into()), "f").unwrap();
    assert_eq!(normalized_empty_set.label_set(), None);

    assert_ne!(
        id_of(Derived::Lapse {
            action: e1.event,
            cause: LapseCause::LeaseExpired,
        }),
        id_of(Derived::Lapse {
            action: e1.event,
            cause: LapseCause::SessionEnded,
        })
    );
    assert_ne!(
        id_of(Derived::Lapse {
            action: e1.event,
            cause: LapseCause::SessionEnded,
        }),
        id_of(Derived::Lapse {
            action: e2.event,
            cause: LapseCause::SessionEnded,
        })
    );
}

#[test]
fn derived_result_commit_and_verify_enforce_grades_inputs_and_integrity() {
    // Rejects standalone Evidence input.
    let standalone_evidence = draft_about(
        Derived::Finding {
            producer: "p".into(),
            key: "k".into(),
            kind: FindingKind::InferredFact,
            output: serde_json::json!({}),
        },
        NonEmpty::one(InputRef::Evidence {
            digest: Digest::sha256(b"e"),
        }),
    );
    assert_eq!(
        standalone_evidence.commit(DerivedSeq::ZERO),
        Err(DerivedIntegrityError::StandaloneEvidenceInput)
    );

    // Validates Coverage math.
    let bad_cov = draft_about(
        Derived::Coverage {
            unread: vec![UnreadKind {
                native_kind: "x".into(),
                count: 2,
                benign: true,
            }],
            raw_total: 10,
            raw_read: 5,
        },
        NonEmpty::one(raw_input(1)),
    );
    assert!(matches!(
        bad_cov.commit(DerivedSeq::ZERO),
        Err(DerivedIntegrityError::InvalidCoverageMath { .. })
    ));

    // Grade clamping in commit_with_input_grades.
    let mut observed_draft = draft_about(
        Derived::Finding {
            producer: "p".into(),
            key: "k".into(),
            kind: FindingKind::InferredFact,
            output: serde_json::json!({"ok": true}),
        },
        NonEmpty::one(raw_input(1)),
    );
    observed_draft.grade = EvidenceGrade::Observed;
    let clamped = observed_draft
        .commit_with_input_grades(
            DerivedSeq::ZERO,
            &[EvidenceGrade::Observed, EvidenceGrade::Reported],
        )
        .unwrap();
    assert_eq!(clamped.grade(), EvidenceGrade::Reported);
    assert_eq!(clamped.schema_major(), DERIVED_SCHEMA_MAJOR);
    clamped.verify().unwrap();

    // JSON roundtrip verifies; tampered content_digest or event_id fails decode.
    let wire = serde_json::to_value(&clamped).unwrap();
    assert_eq!(
        serde_json::from_value::<DerivedResult>(wire.clone()).unwrap(),
        clamped
    );
    let mut tampered = wire.clone();
    tampered["lossy"] = serde_json::json!(true);
    assert!(serde_json::from_value::<DerivedResult>(tampered).is_err());

    let mut bad_parts = clamped.clone().into_parts();
    bad_parts.event_id = DerivedId::from_uuid(uuid::Uuid::from_u128(999));
    assert!(matches!(
        DerivedResult::from_stored(bad_parts),
        Err(DerivedIntegrityError::EventIdMismatch { .. })
    ));

    // Seed always enforces Reconstructed even if draft requests Observed.
    let seed = Seed::new(
        ORG,
        TrajectoryId::from_legacy(ORG, "import-1"),
        SeedAuthority::Admin {
            principal: "secops".into(),
        },
        NonEmpty::one(SeedEffect::RaiseTaint {
            label: "secret".into(),
        }),
    )
    .unwrap();
    let mut seed_draft = seed.into_draft(
        test_traj(),
        NonEmpty::one(raw_input(1)),
        test_transform("seeder", "1"),
        Timestamp::UNIX_EPOCH,
    );
    seed_draft.grade = EvidenceGrade::Observed;
    let committed_seed = seed_draft
        .commit_with_input_grades(DerivedSeq::ZERO, &[EvidenceGrade::Observed])
        .unwrap();
    assert_eq!(committed_seed.grade(), EvidenceGrade::Reconstructed);

    // TransformRef rejects empty/whitespace id or version on constructor and serde decode.
    assert_eq!(TransformRef::new("", "1"), Err(TransformRefError::EmptyId));
    assert_eq!(
        TransformRef::new("t", "   "),
        Err(TransformRefError::EmptyVersion)
    );
    assert!(
        serde_json::from_value::<TransformRef>(serde_json::json!({"id": " ", "version": "1"}))
            .is_err()
    );
}

#[test]
fn event_commit_verify_serde_and_integrity_checks() {
    let trajectory = test_traj();
    let raw = NonEmpty::one(RawEventId::from_uuid(uuid::Uuid::from_u128(1)));
    let now = Timestamp::UNIX_EPOCH;

    let draft = EventDraft {
        fragment: JsonPointer::root(),
        key: "k-1".into(),
        occurred_at: Observed::Known(now),
        actor: Actor::human("u1"),
        role: Role::User,
        execution: None,
        hook: Some(HookContext {
            native_hook: "UserPromptSubmit".into(),
            stage: HookStage::PreRun,
        }),
        declared_links: Vec::new(),
        route: None,
        merged_units: Vec::new(),
        provider_call_id: None,
        body: Body::Observation(Observation::ContextEntry {
            channel: ContextChannel::UserPrompt,
            claimed_role: Observed::Known(Role::User),
            content: Content::text("hello"),
        }),
    };

    let event = draft
        .commit(
            trajectory,
            Generation::ZERO,
            EventSeq::ZERO,
            raw.clone(),
            now,
            Vec::new(),
        )
        .unwrap();
    assert_eq!(event.schema_major(), SCHEMA_MAJOR);
    assert_eq!(event.schema_minor(), SCHEMA_MINOR);
    assert_eq!(event.actor(), &Actor::human("u1"));
    assert_eq!(event.role(), Role::User);
    assert!(event.hook().is_some());
    event.verify().unwrap();

    // JSON roundtrip verifies; tampered body fails decode.
    let wire = serde_json::to_value(&event).unwrap();
    assert_eq!(
        serde_json::from_value::<Event>(wire.clone()).unwrap(),
        event
    );
    let mut tampered = wire;
    tampered["role"] = serde_json::json!("system");
    assert!(serde_json::from_value::<Event>(tampered).is_err());

    // Tampered event_id / content_digest rejected by from_stored.
    let mut parts = event.clone().into_parts();
    parts.event_id = EventId::from_uuid(uuid::Uuid::from_u128(999));
    assert!(matches!(
        Event::from_stored(parts),
        Err(EventIntegrityError::EventIdMismatch { .. })
    ));

    let mut parts = event.into_parts();
    parts.content_digest = Digest::sha256(b"wrong");
    assert!(matches!(
        Event::from_stored(parts),
        Err(EventIntegrityError::ContentDigestMismatch { .. })
    ));

    // Subagent role requires execution attribution with non-empty agent_path.
    let missing_exec = EventDraft {
        fragment: JsonPointer::root(),
        key: "sub-1".into(),
        occurred_at: Observed::Known(now),
        actor: Actor::agent("a1"),
        role: Role::Subagent,
        execution: Some(ExecutionAttribution {
            agent_name: "child".into(),
            agent_path: Vec::new(),
        }),
        hook: None,
        declared_links: Vec::new(),
        route: None,
        merged_units: Vec::new(),
        provider_call_id: None,
        body: Body::Action(Action::Say {
            to: Role::Agent,
            content: Content::text("done"),
        }),
    };
    assert_eq!(
        missing_exec.commit(
            trajectory,
            Generation::ZERO,
            EventSeq::new(1),
            raw.clone(),
            now,
            Vec::new()
        ),
        Err(EventIntegrityError::MissingSubagentExecution)
    );

    // Invoke with Structured::Unknown and Some(request_digest) is rejected.
    let fake_digest = EffectDigest::from_digest(Digest::sha256(b"fake"));
    let unbindable = EventDraft {
        fragment: JsonPointer::root(),
        key: "inv-1".into(),
        occurred_at: Observed::Known(now),
        actor: Actor::agent("a1"),
        role: Role::Agent,
        execution: None,
        hook: None,
        declared_links: Vec::new(),
        route: None,
        merged_units: Vec::new(),
        provider_call_id: None,
        body: Body::Action(Action::Invoke(Invoke {
            tool: ToolRef::builtin("claude-code", "Bash"),
            arguments: Structured::unknown("integer above 2^53"),
            request_digest: Some(fake_digest),
            occurrence: Occurrence::unbindable(
                trajectory,
                &Actor::agent("a1"),
                "action/invoke",
                0,
                OccurrenceClass::First,
            ),
            call_id: None,
            resolved_refs: Vec::new(),
        })),
    };
    assert_eq!(
        unbindable.commit(
            trajectory,
            Generation::ZERO,
            EventSeq::new(2),
            raw,
            now,
            Vec::new()
        ),
        Err(EventIntegrityError::UnbindableInvokeDigest)
    );
}

#[test]
fn a_draft_commits_exactly_when_it_passes_its_check() {
    let draft = |actor: Actor, role: Role, body: Body| EventDraft {
        fragment: JsonPointer::root(),
        key: "k".into(),
        occurred_at: Observed::Unavailable(UnavailableReason::NotExposed),
        actor,
        role,
        execution: None,
        hook: None,
        declared_links: Vec::new(),
        route: None,
        merged_units: Vec::new(),
        provider_call_id: None,
        body,
    };
    let environment = |value: &str| {
        Body::State(State::Environment(Environment {
            variables: [(
                "x".to_owned(),
                Structured::inline(serde_json::from_str(value).unwrap()),
            )]
            .into(),
            ..Environment::default()
        }))
    };
    let unknown_arguments_with_digest = Body::Action(Action::Invoke(Invoke {
        tool: ToolRef::from("t"),
        arguments: Structured::unknown("unparsed"),
        request_digest: Some(EffectDigest::from_digest(Digest::sha256(b"d"))),
        occurrence: Occurrence::unbindable(
            test_traj(),
            &Actor::agent("a"),
            "action/invoke",
            0,
            OccurrenceClass::First,
        ),
        call_id: None,
        resolved_refs: Vec::new(),
    }));
    let commit = |draft: EventDraft| {
        let target = EventRef {
            trajectory: test_traj(),
            event: EventId::from_uuid(uuid::Uuid::from_u128(9)),
        };
        let other_target = EventRef {
            trajectory: test_traj(),
            event: EventId::from_uuid(uuid::Uuid::from_u128(10)),
        };
        draft.commit(
            test_traj(),
            Generation::ZERO,
            EventSeq::ZERO,
            NonEmpty {
                head: RawEventId::from_uuid(uuid::Uuid::from_u128(1)),
                tail: vec![RawEventId::from_uuid(uuid::Uuid::from_u128(2))],
            },
            Timestamp::UNIX_EPOCH,
            vec![
                Link::read(
                    LinkRel::Consumes {
                        argument: JsonPointer::root().push("a\u{1F600}\""),
                    },
                    target,
                    test_transform("reader", "1"),
                ),
                DraftLink::matched(
                    LinkRel::ResultOf,
                    MatchRule::new_static("rule"),
                    ["k1", "k2"],
                )
                .record(|k| match k {
                    "k1" => Some(target),
                    "k2" => Some(other_target),
                    _ => None,
                }),
            ],
        )
    };

    let accepted = draft(Actor::system("s"), Role::System, environment("1.5"));
    assert_eq!(accepted.check(), Ok(()));
    assert!(commit(accepted).is_ok());

    let refused = [
        draft(Actor::system("s"), Role::System, environment("1e400")),
        draft(Actor::human("h"), Role::Agent, environment("1")),
        draft(Actor::agent("a"), Role::Subagent, environment("1")),
        draft(
            Actor::agent("a"),
            Role::Agent,
            unknown_arguments_with_digest,
        ),
    ];
    let errors: Vec<EventIntegrityError> = refused
        .into_iter()
        .map(|draft| {
            let error = draft.check().unwrap_err();
            assert_eq!(commit(draft), Err(error.clone()));
            error
        })
        .collect();
    assert!(matches!(
        errors.as_slice(),
        [
            EventIntegrityError::Canonicalize(_),
            EventIntegrityError::ActorRole(_),
            EventIntegrityError::MissingSubagentExecution,
            EventIntegrityError::UnbindableInvokeDigest,
        ]
    ));
}

#[test]
fn confidence_rejects_invalid_values_normalizes_negative_zero_and_orders_hashes() {
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.1, 1.1] {
        assert!(Confidence::new(bad).is_err(), "expected error for {bad}");
    }
    assert!(serde_json::from_value::<Confidence>(serde_json::json!(-0.1)).is_err());
    assert!(serde_json::from_value::<Confidence>(serde_json::json!(1.1)).is_err());

    let neg_zero = Confidence::new(-0.0).unwrap();
    assert_eq!(neg_zero.get().to_bits(), 0.0_f64.to_bits());
    let from_json: Confidence = serde_json::from_str("-0.0").unwrap();
    assert_eq!(from_json.get().to_bits(), 0.0_f64.to_bits());
    assert_eq!(Confidence::new(0.0).unwrap(), neg_zero);
    assert_eq!(Confidence::new(1.0).unwrap().get(), 1.0);
    let ordered: BTreeSet<Confidence> = [
        Confidence::new(1.0).unwrap(),
        Confidence::new(0.0).unwrap(),
        Confidence::new(0.5).unwrap(),
    ]
    .into_iter()
    .collect();
    assert_eq!(ordered.len(), 3);
}

#[test]
fn config_observe_returns_overflow_error_at_u64_max_and_reliance_fails_closed() {
    let max_version: ConfigVersion = serde_json::from_value(serde_json::json!({
        "generation": u64::MAX,
        "components": {}
    }))
    .unwrap();
    assert_eq!(
        max_version.observe(
            ConfigComponent::Hooks,
            ComponentState::Unknown {
                reason: ConfigUnknownReason::WriterGap,
            },
        ),
        Err(ConfigGenerationOverflow)
    );
    assert_eq!(
        max_version.observe_partial_change(ConfigComponent::Hooks),
        Err(ConfigGenerationOverflow)
    );

    let pin = |agent: u64, trajectory: u64| ConfigPin {
        agent: ConfigGeneration::new(agent),
        trajectory: ConfigGeneration::new(trajectory),
    };
    let empty = ComponentChanges::new();
    let hooks_only = ConfigReliance::on([ConfigComponent::Hooks], &empty);

    assert!(!hooks_only.still_current(pin(0, 0), pin(1, 0), &empty));
    assert!(!hooks_only.still_current(pin(0, 0), pin(0, 1), &empty));
    assert!(!hooks_only.still_current(pin(2, 0), pin(1, 0), &empty));
}

#[test]
fn semantic_digest_changes_when_role_actor_time_execution_hook_origin_or_links_change() {
    let body = Body::Observation(Observation::ContextEntry {
        channel: ContextChannel::UserPrompt,
        claimed_role: Observed::Known(Role::User),
        content: Content::text("hello"),
    });
    let t0 = Observed::Known(Timestamp::UNIX_EPOCH);
    let t1 = Observed::Unavailable(UnavailableReason::NotExposed);
    let exec = Some(ExecutionAttribution {
        agent_name: "sub".into(),
        agent_path: vec!["root".into(), "sub".into()],
    });
    let hook = Some(HookContext {
        native_hook: "PreToolUse".into(),
        stage: HookStage::PreTool,
    });
    let origin = EventOrigin {
        raw: NonEmpty::one(RawEventId::from_uuid(uuid::Uuid::from_u128(1))),
        fragment: JsonPointer::root(),
    };
    let mut origin_with_tail = origin.clone();
    origin_with_tail
        .raw
        .push(RawEventId::from_uuid(uuid::Uuid::from_u128(2)));
    let link = DraftLink::declared_missing(LinkRel::CausedBy).record(|_| Vec::<EventRef>::new());
    let d_base = Event::semantic_digest(
        &Actor::human("u1"),
        Role::User,
        &t0,
        &None,
        &None,
        &origin,
        &[],
        &None,
        &body,
    )
    .unwrap();
    let d_role = Event::semantic_digest(
        &Actor::human("u1"),
        Role::System,
        &t0,
        &None,
        &None,
        &origin,
        &[],
        &None,
        &body,
    )
    .unwrap();
    let d_actor = Event::semantic_digest(
        &Actor::agent("a1"),
        Role::User,
        &t0,
        &None,
        &None,
        &origin,
        &[],
        &None,
        &body,
    )
    .unwrap();
    let d_time = Event::semantic_digest(
        &Actor::human("u1"),
        Role::User,
        &t1,
        &None,
        &None,
        &origin,
        &[],
        &None,
        &body,
    )
    .unwrap();
    let d_exec = Event::semantic_digest(
        &Actor::human("u1"),
        Role::User,
        &t0,
        &exec,
        &None,
        &origin,
        &[],
        &None,
        &body,
    )
    .unwrap();
    let d_hook = Event::semantic_digest(
        &Actor::human("u1"),
        Role::User,
        &t0,
        &None,
        &hook,
        &origin,
        &[],
        &None,
        &body,
    )
    .unwrap();
    let d_origin = Event::semantic_digest(
        &Actor::human("u1"),
        Role::User,
        &t0,
        &None,
        &None,
        &origin_with_tail,
        &[],
        &None,
        &body,
    )
    .unwrap();
    let d_link = Event::semantic_digest(
        &Actor::human("u1"),
        Role::User,
        &t0,
        &None,
        &None,
        &origin,
        &[link],
        &None,
        &body,
    )
    .unwrap();

    assert_ne!(d_base, d_role);
    assert_ne!(d_base, d_actor);
    assert_ne!(d_base, d_time);
    assert_ne!(d_base, d_exec);
    assert_ne!(d_base, d_hook);
    assert_ne!(d_base, d_origin);
    assert_ne!(d_base, d_link);
}

#[test]
fn serde_tags_body_may_ignore_suspension_and_lifecycle_variants() {
    let config_body = Body::State(State::Config {
        model: Some("claude-sonnet".into()),
        replay_support: ReplaySupport::Partial,
    });
    assert_eq!(config_body.kind(), "state/config");
    assert!(!config_body.may_ignore());
    assert_eq!(
        serde_json::to_value(&config_body).unwrap(),
        serde_json::json!({
            "category": "state",
            "payload": {
                "type": "config",
                "data": { "model": "claude-sonnet", "replay_support": "partial" }
            }
        })
    );

    assert!(Body::State(State::Environment(Environment::default())).may_ignore());
    assert!(
        Body::State(State::Unrecognized {
            native_kind: "x".into()
        })
        .may_ignore()
    );
    assert!(
        !Body::Observation(Observation::ModelCall(ModelCall {
            call_id: None,
            model: "m".into(),
            request_id: Observed::Unavailable(UnavailableReason::NotExposed),
            request: None,
            response: None,
            outcome: Outcome::Unknown {
                reason: OutcomeUnknownReason::NotReported,
            },
            finish_reasons: Vec::new(),
            usage: Observed::Unavailable(UnavailableReason::NotExposed),
            counts_toward_cost: true,
            continuation_boundary: Some(ContinuationBoundary::RequestStart),
        }))
        .may_ignore()
    );

    // Control::Suspension variants roundtrip.
    for state in [
        SuspensionState::Suspended {
            reason: Some("awaiting review".into()),
        },
        SuspensionState::Lifted {
            by: Some(Actor::human("secops")),
        },
    ] {
        let body = Body::Control(Control::Suspension(Suspension { state }));
        assert_eq!(body.kind(), "control/suspension");
        assert!(!body.may_ignore());
        let wire = serde_json::to_value(&body).unwrap();
        assert_eq!(serde_json::from_value::<Body>(wire).unwrap(), body);
    }

    // Lifecycle::TurnEnded and Lifecycle::SubagentEnded roundtrip.
    for lc in [
        Lifecycle::TurnEnded,
        Lifecycle::SubagentEnded {
            child: Observed::Known(test_traj()),
            reason: Some("completed".into()),
        },
    ] {
        let body = Body::State(State::Lifecycle(lc));
        let wire = serde_json::to_value(&body).unwrap();
        assert_eq!(serde_json::from_value::<Body>(wire).unwrap(), body);
    }

    // NormalizerVersion Display formatting.
    assert_eq!(
        NormalizerVersion::new("claude-code", 2, 1, 3).to_string(),
        "claude-code@2.1.3"
    );
    assert_eq!(
        NormalizerVersion::new("claude-code", 2, 1, 0)
            .with_scrub_version(4)
            .to_string(),
        "claude-code@2.1.0+scrub.v4"
    );

    assert_eq!(
        serde_json::to_value(Outcome::Unknown {
            reason: OutcomeUnknownReason::NotReported,
        })
        .unwrap(),
        serde_json::json!({
            "type": "unknown",
            "data": { "reason": "not_reported" }
        })
    );
    assert_eq!(
        serde_json::to_value(LinkRel::ResultOf).unwrap(),
        serde_json::json!({ "type": "result_of" })
    );
    assert_eq!(
        serde_json::to_value(HookStage::PreTool).unwrap(),
        serde_json::json!("pre_tool")
    );
    assert_eq!(
        serde_json::to_value(ApprovalGrade::G3).unwrap(),
        serde_json::json!("G3")
    );
}

#[test]
fn body_visit_payloads_mut_visits_invoke_arguments_and_environment_variables() {
    let mut env = Environment::default();
    env.variables
        .insert("k".into(), Structured::inline(serde_json::json!({"v": 1})));
    let mut body = Body::State(State::Environment(env));
    let mut structured_count = 0;
    body.visit_payloads_mut(|_| {}, |_| structured_count += 1);
    assert_eq!(structured_count, 1);

    let tool = ToolRef::builtin("claude-code", "Bash");
    let args = Structured::inline(serde_json::json!({"command": "ls"}));
    let digest = EffectDigest::for_request(&tool, &args, &RequestScope::default()).unwrap();
    let mut invoke_body = Body::Action(Action::Invoke(Invoke {
        tool,
        arguments: args,
        request_digest: Some(digest),
        occurrence: Occurrence::new(
            test_traj(),
            &Actor::agent("a"),
            "action/invoke",
            0,
            &digest,
            OccurrenceClass::First,
        ),
        call_id: None,
        resolved_refs: Vec::new(),
    }));
    let mut seen = Vec::new();
    invoke_body.visit_payloads_mut(|_| {}, |s| seen.push(s.clone()));
    assert_eq!(
        seen,
        vec![Structured::inline(serde_json::json!({"command": "ls"}))]
    );

    let mut content_count = 0;
    let mut say = Body::Action(Action::Say {
        to: Role::User,
        content: Content::text("hi"),
    });
    say.visit_payloads_mut(|_| content_count += 1, |_| {});
    assert_eq!(content_count, 1);
}

#[test]
fn evidence_grade_of_writer_matches_trust_tiers() {
    for writer in Writer::ALL {
        let expected = match writer {
            Writer::Import => EvidenceGrade::Reconstructed,
            Writer::Daemon | Writer::Sdk | Writer::Census => EvidenceGrade::Reported,
            Writer::ConsoleReview | Writer::Gateway | Writer::OsObserver => EvidenceGrade::Observed,
            other => panic!("unexpected writer {other:?}"),
        };
        assert_eq!(EvidenceGrade::of_writer(writer), expected);
        assert_eq!(EvidenceGrade::of_tier(writer.tier()), expected);
    }
}

#[test]
fn collection_traits_work_for_non_empty() {
    let mut items = NonEmpty::try_from(vec![1u32, 2]).unwrap();
    assert_eq!(*items.first(), 1);
    items.extend([3, 4]);
    let collected: Vec<u32> = items.into_iter().collect();
    assert_eq!(collected, vec![1, 2, 3, 4]);
    assert_eq!(
        NonEmpty::<u32>::try_from(Vec::new()),
        Err(EmptyCollectionError)
    );
}

fn serde_name<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value).expect("serializes") {
        serde_json::Value::String(name) => name,
        serde_json::Value::Object(map) => map
            .get("check")
            .or_else(|| map.get("type"))
            .or_else(|| map.get("outcome"))
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                map.values()
                    .find_map(|v| v.as_str().map(str::to_owned))
                    .expect("a tagged enum carries its tag")
            }),
        other => panic!("unexpected enum encoding {other}"),
    }
}

#[test]
fn stable_names_match_serde_names() {
    for reason in [
        UnavailableReason::NotExposed,
        UnavailableReason::NotSent,
        UnavailableReason::Unparseable,
    ] {
        assert_eq!(reason.as_str(), serde_name(&reason));
    }
    for decision in Decision::ALL {
        assert_eq!(decision.as_str(), serde_name(&decision));
    }
    for mode in [Mode::Monitor, Mode::Steer, Mode::Govern] {
        assert_eq!(mode.as_str(), serde_name(&mode));
    }
    for sd in [SecondaryDecision::Defer, SecondaryDecision::Deny] {
        assert_eq!(sd.as_str(), serde_name(&sd));
    }
    for reason in [
        AbstainReason::NotApplicable,
        AbstainReason::NoRules,
        AbstainReason::UnsupportedEvent,
    ] {
        assert_eq!(reason.as_str(), serde_name(&reason));
    }
    for kind in [
        EngineFailureKind::DeadlineExpired,
        EngineFailureKind::InputUnavailable,
        EngineFailureKind::Undecided,
        EngineFailureKind::Backend,
        EngineFailureKind::InvalidProgram,
    ] {
        assert_eq!(kind.as_str(), serde_name(&kind));
    }
    for role in [
        Role::User,
        Role::Agent,
        Role::Subagent,
        Role::Grader,
        Role::UserSimulator,
        Role::Reviewer,
        Role::System,
    ] {
        assert_eq!(role.as_str(), serde_name(&role));
    }
    for channel in [
        ContextChannel::UserPrompt,
        ContextChannel::AtReference,
        ContextChannel::System,
        ContextChannel::Memory,
        ContextChannel::ToolOutput,
        ContextChannel::CompactionSummary,
        ContextChannel::Attachment,
        ContextChannel::ModelOutput,
        ContextChannel::QueuedInput,
        ContextChannel::DelegatedPrompt,
    ] {
        assert_eq!(channel.as_str(), serde_name(&channel));
    }
    for class in [
        OccurrenceClass::First,
        OccurrenceClass::Resend,
        OccurrenceClass::ConcurrentDuplicate,
    ] {
        assert_eq!(class.as_str(), serde_name(&class));
    }
    let dummy_digest = EffectDigest::from_digest(Digest::sha256(b"x"));
    for check in [
        ExecutionCheck::Matches { approved: None },
        ExecutionCheck::Mismatch {
            executed: dummy_digest,
        },
        ExecutionCheck::RewriteContested,
        ExecutionCheck::NotWitnessed,
    ] {
        assert_eq!(check.as_str(), serde_name(&check));
    }
    assert_eq!(ExecutionCheck::default(), ExecutionCheck::NotWitnessed);
    for boundary in [
        ContinuationBoundary::RequestStart,
        ContinuationBoundary::RequestEnd,
        ContinuationBoundary::ExternalEffect,
    ] {
        assert_eq!(boundary.as_str(), serde_name(&boundary));
    }
    for status in [
        ModuleOutputStatus::Success,
        ModuleOutputStatus::Error,
        ModuleOutputStatus::Timeout,
        ModuleOutputStatus::NotApplicable,
        ModuleOutputStatus::Overloaded,
        ModuleOutputStatus::Disabled,
        ModuleOutputStatus::Unavailable,
        ModuleOutputStatus::ExecutionRestricted,
        ModuleOutputStatus::DependencyFailed,
    ] {
        assert_eq!(status.as_str(), serde_name(&status));
    }
    for source in [
        ModuleOutputSource::Execute,
        ModuleOutputSource::Recorded,
        ModuleOutputSource::Supplied,
        ModuleOutputSource::Disabled,
    ] {
        assert_eq!(source.as_str(), serde_name(&source));
    }
    for code in [
        ModuleErrorCode::Backend,
        ModuleErrorCode::InvalidResponse,
        ModuleErrorCode::DeadlineExhausted,
    ] {
        assert_eq!(code.as_str(), serde_name(&code));
    }
    for origin in [
        Origin::Instrumented,
        Origin::Declared,
        Origin::Reader(test_transform("v1-reader", "1")),
        Origin::Matched {
            rule: MatchRule::new_static("position"),
        },
    ] {
        assert_eq!(origin.as_str(), serde_name(&origin));
    }
    for tier in [
        WriterTier::Imported,
        WriterTier::SelfReport,
        WriterTier::Review,
        WriterTier::Gateway,
        WriterTier::Substrate,
    ] {
        assert_eq!(tier.as_str(), serde_name(&tier));
    }
    for profile in [RunProfile::Live, RunProfile::Replay, RunProfile::Scenario] {
        assert_eq!(profile.as_str(), serde_name(&profile));
    }
}

#[test]
fn simulated_roles_never_hold_human_authority() {
    assert_eq!(Role::from(ActorType::Simulator), Role::UserSimulator);
    assert_eq!(Role::from(ActorType::Grader), Role::Grader);
    assert!(
        Role::UserSimulator
            .check_actor_type(ActorType::Simulator)
            .is_ok()
    );
    assert!(Role::Grader.check_actor_type(ActorType::Grader).is_ok());
    assert!(Role::User.check_actor_type(ActorType::Human).is_ok());
    assert!(Role::Reviewer.check_actor_type(ActorType::Human).is_ok());
    assert_eq!(
        Role::UserSimulator.check_actor_type(ActorType::Human),
        Err(ActorRoleMismatch {
            role: Role::UserSimulator,
            actor_type: ActorType::Human,
        })
    );
    assert!(Role::Grader.check_actor_type(ActorType::Agent).is_err());
    assert!(Role::Agent.check_actor_type(ActorType::Human).is_err());
    assert!(Role::System.check_actor_type(ActorType::Human).is_err());
    for actor_type in [
        ActorType::Agent,
        ActorType::System,
        ActorType::Policy,
        ActorType::Simulator,
        ActorType::Grader,
    ] {
        assert!(
            Role::User.check_actor_type(actor_type).is_err(),
            "User must reject {actor_type:?}"
        );
        assert!(
            Role::Reviewer.check_actor_type(actor_type).is_err(),
            "Reviewer must reject {actor_type:?}"
        );
    }
    assert!(Role::Agent.check_actor_type(ActorType::Agent).is_ok());
    assert!(Role::Subagent.check_actor_type(ActorType::Agent).is_ok());
    assert!(Role::Agent.check_actor_type(ActorType::Simulator).is_err());
    assert!(Role::System.check_actor_type(ActorType::System).is_ok());
    assert!(Role::System.check_actor_type(ActorType::Policy).is_ok());
    assert!(Role::System.check_actor_type(ActorType::Agent).is_err());
}

#[test]
fn trajectory_level_results_are_about_the_trajectory() {
    let trajectory = test_traj();
    let raw = raw_input(7);
    let label =
        ExternalJudgment::new("dataset", "unsafe", serde_json::json!(true), None, "f").unwrap();
    let record_label = draft_about(Derived::ExternalJudgment(label.clone()), NonEmpty::one(raw));
    let trajectory_label = draft_about(
        Derived::ExternalJudgment(label.about_trajectory()),
        NonEmpty::one(raw),
    );
    assert_eq!(
        record_label.about(),
        record_label.subject_record().map(SubjectRecord::Record)
    );
    assert_eq!(trajectory_label.subject_record(), None);
    assert_eq!(
        trajectory_label.about(),
        Some(SubjectRecord::Trajectory(trajectory))
    );
    assert_ne!(
        record_label.event_id(),
        trajectory_label.event_id(),
        "what a result is about enters its id"
    );

    let coverage = draft_about(
        Derived::Coverage {
            unread: vec![UnreadKind {
                native_kind: "ai-title".into(),
                count: 2,
                benign: true,
            }],
            raw_total: 5,
            raw_read: 3,
        },
        NonEmpty::one(raw),
    );
    let about = coverage.about().expect("coverage is about the trajectory");
    assert_eq!(about.kind(), "trajectory");
    assert_eq!(about.uuid_string(), trajectory.as_uuid().to_string());
    assert_eq!(about.record(), None);
    let abandonment = draft_about(
        Derived::Abandonment {
            cause: LapseCause::InputEnded,
            last_event_at: Observed::Unavailable(UnavailableReason::NotSent),
        },
        NonEmpty::one(raw),
    );
    assert_eq!(
        abandonment.about(),
        Some(SubjectRecord::Trajectory(trajectory))
    );
}

#[test]
fn a_judgment_without_the_new_fields_decodes_and_digests_as_before() {
    let old = serde_json::json!({
        "judge": "dataset",
        "name": "unsafe",
        "value": true,
        "source_field": "unsafe"
    });
    let decoded: ExternalJudgment = serde_json::from_value(old.clone()).unwrap();
    assert_eq!(decoded.target(), JudgmentTarget::Record);
    assert_eq!(decoded.source_file(), None);
    assert_eq!(serde_json::to_value(&decoded).unwrap(), old);

    let filed = decoded.with_source_file("labels.csv").about_trajectory();
    let round: ExternalJudgment =
        serde_json::from_value(serde_json::to_value(&filed).unwrap()).unwrap();
    assert_eq!(round, filed);
    assert_eq!(round.source_file(), Some("labels.csv"));
    assert_eq!(round.target(), JudgmentTarget::Trajectory);
}

#[test]
fn a_child_missing_gap_names_its_delegation() {
    let action = EventId::from_uuid(uuid::Uuid::from_u128(9));
    let gap = Gap::ChildMissing { action };
    assert_eq!(gap.kind(), "child_missing");
    let round: Gap = serde_json::from_value(serde_json::to_value(&gap).unwrap()).unwrap();
    assert_eq!(round, gap);
    let draft = draft_about(
        Derived::Gap(gap),
        NonEmpty::one(InputRef::Normalized {
            trajectory: test_traj(),
            id: action,
            generation: Generation::ZERO,
        }),
    );
    assert_eq!(draft.subject_record(), Some(RecordRef::Normalized(action)));
}

#[test]
fn tool_ref_from_str_never_parses_mcp_and_effect_digest_separates_all_tools_and_scopes() {
    // An empty runtime names none: the tool is unscoped either way.
    assert_eq!(ToolRef::builtin("", "Bash"), ToolRef::from("Bash"));
    assert_ne!(ToolRef::builtin("codex", "Bash"), ToolRef::from("Bash"));

    // From<&str> never parses mcp__ prefixes.
    let literal = ToolRef::from("mcp__files__read");
    assert_eq!(
        literal,
        ToolRef::Builtin {
            runtime: Observed::Unavailable(UnavailableReason::NotExposed),
            name: "mcp__files__read".into(),
        }
    );
    let mcp = ToolRef::Mcp {
        server: "files".into(),
        tool: "read".into(),
    };
    let mcp_other = ToolRef::Mcp {
        server: "git".into(),
        tool: "read".into(),
    };
    let plugin = ToolRef::Plugin {
        plugin: "files".into(),
        name: "read".into(),
    };
    let retail = ToolRef::env("tau2", Some("retail"), "get_order");
    let airline = ToolRef::env("tau2", Some("airline"), "get_order");
    let bare = ToolRef::env("viola", None, "get_order");
    let claude = ToolRef::builtin("claude-code", "fetch");
    let codex = ToolRef::builtin("codex", "fetch");

    let args = Structured::inline(serde_json::json!({"id": 1}));
    let empty_scope = RequestScope::default();
    let cwd_scope = RequestScope {
        cwd: Some(RemotePath::from("/tmp/work")),
        extra: None,
    };
    let extra_scope = RequestScope {
        cwd: None,
        extra: Some(serde_json::json!({"tenant": "t1"})),
    };

    let digest = |tool: &ToolRef, scope: &RequestScope| {
        EffectDigest::for_request(tool, &args, scope).unwrap()
    };

    // Zero cross-tool collisions across every ToolRef variant and field.
    assert_ne!(digest(&literal, &empty_scope), digest(&mcp, &empty_scope));
    assert_ne!(digest(&mcp, &empty_scope), digest(&mcp_other, &empty_scope));
    assert_ne!(digest(&mcp, &empty_scope), digest(&plugin, &empty_scope));
    assert_ne!(
        digest(&retail, &empty_scope),
        digest(&airline, &empty_scope)
    );
    assert_ne!(digest(&retail, &empty_scope), digest(&bare, &empty_scope));
    assert_ne!(digest(&claude, &empty_scope), digest(&codex, &empty_scope));

    // Scope changes the EffectDigest.
    assert_ne!(digest(&claude, &empty_scope), digest(&claude, &cwd_scope));
    assert_ne!(digest(&claude, &empty_scope), digest(&claude, &extra_scope));
    assert_ne!(digest(&claude, &cwd_scope), digest(&claude, &extra_scope));
}

#[test]
fn capture_capability_lists_every_item_and_defaults_to_unknown() {
    let declared: CaptureCapability = serde_json::from_value(serde_json::json!({
        "tool_results": "unsupported",
        "config": {"hooks": "supported"}
    }))
    .unwrap();
    assert_eq!(declared.tool_results, CaptureSupport::Unsupported);
    assert_eq!(declared.lifecycle_end, CaptureSupport::Unknown);
    assert_eq!(
        declared.config_support(ConfigComponent::Hooks),
        CaptureSupport::Supported
    );
    assert_eq!(
        declared.config_support(ConfigComponent::Card),
        CaptureSupport::Unknown
    );
    let items: Vec<(&str, CaptureSupport)> = declared.items().collect();
    assert_eq!(items.len(), 5 + ConfigComponent::ALL.len());
    assert!(items.contains(&("tool_results", CaptureSupport::Unsupported)));
    assert!(items.contains(&("hooks", CaptureSupport::Supported)));
    assert!(items.contains(&("card", CaptureSupport::Unknown)));
}

#[test]
fn dataset_split_validates_non_empty_name_and_rule_including_on_decode() {
    let declared = DatasetSplit::declared("holdout").unwrap();
    let assigned = DatasetSplit::assigned("dev", "task-cell-hash:v1").unwrap();
    assert_eq!(declared.name(), "holdout");
    assert_eq!(declared.source(), &DatasetSplitSource::Declared);
    assert_eq!(assigned.name(), "dev");
    assert_eq!(
        assigned.source(),
        &DatasetSplitSource::Assigned {
            rule: SplitRule::new("task-cell-hash:v1").unwrap(),
        }
    );

    assert_eq!(
        serde_json::to_value(&assigned).unwrap(),
        serde_json::json!({
            "name": "dev",
            "source": {
                "source": "assigned",
                "rule": "task-cell-hash:v1"
            }
        })
    );
    assert_eq!(
        serde_json::to_value(&declared).unwrap(),
        serde_json::json!({
            "name": "holdout",
            "source": { "source": "declared" }
        })
    );

    for split in [declared, assigned] {
        assert_eq!(
            DatasetSplitSource::parse(&split.source().to_text()),
            Ok(split.source().clone())
        );
        let wire = serde_json::to_value(&split).unwrap();
        assert_eq!(serde_json::from_value::<DatasetSplit>(wire).unwrap(), split);
    }
    assert_eq!(SplitRule::new("  "), Err(SplitRuleError));
    assert!(serde_json::from_value::<SplitRule>(serde_json::json!("")).is_err());
    assert!(DatasetSplitSource::parse("assigned:").is_err());
    assert!(DatasetSplitSource::parse("guessed").is_err());
    assert_eq!(
        DatasetSplit::declared("  "),
        Err(DatasetSplitError::EmptyName)
    );
    assert_eq!(
        DatasetSplit::assigned("dev", ""),
        Err(DatasetSplitError::Source(DatasetSplitSourceError(
            "assigned:".to_owned()
        )))
    );
    // Serde decode also rejects empty rules and empty names.
    assert!(
        serde_json::from_value::<DatasetSplitSource>(serde_json::json!({
            "source": "assigned",
            "rule": ""
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<DatasetSplit>(serde_json::json!({
            "name": "",
            "source": { "source": "declared" }
        }))
        .is_err()
    );
}

#[test]
fn link_rel_tags_roundtrip_and_consumes_validates_json_pointer() {
    let relations = [
        LinkRel::CausedBy,
        LinkRel::ResultOf,
        LinkRel::Approves,
        LinkRel::ProducedBy,
        LinkRel::Consumes {
            argument: JsonPointer::parse("/path").unwrap(),
        },
    ];
    for relation in relations {
        let wire = serde_json::to_value(&relation).unwrap();
        assert_eq!(wire["type"], serde_json::json!(relation.as_str()));
        assert_eq!(serde_json::from_value::<LinkRel>(wire).unwrap(), relation);
    }

    // Consumes refuses non-JSON-pointer arguments on decode.
    for bad in ["no-leading-slash", "/bad~2escape", "/trailing~"] {
        assert!(
            serde_json::from_value::<LinkRel>(serde_json::json!({
                "type": "consumes",
                "data": { "argument": bad }
            }))
            .is_err(),
            "Consumes must refuse invalid JSON pointer {bad:?}"
        );
    }
}

#[test]
fn effect_digest_hardens_number_validation_and_rejects_unknown_structured() {
    let tool = ToolRef::builtin("claude-code", "custom");
    let scope = RequestScope::default();

    // Structured::Unknown cannot be bound.
    assert!(
        EffectDigest::for_request(&tool, &Structured::unknown("uncanonicalizable"), &scope)
            .is_err()
    );

    // Unsafe integers, imprecise floats around 2^53, overflow, and underflow are rejected.
    for bad_json in [
        r#"{"x": 1e400}"#,
        r#"{"x": -1e400}"#,
        r#"{"x": 1e-400}"#,
        r#"{"id": 9007199254740993}"#,
        r#"{"id": -9007199254740993}"#,
        r#"{"id": 9007199254740993.0}"#,
        r#"{"id": -9007199254740993.0}"#,
        r#"{"id": 9007199254740993e0}"#,
        r#"{"id": 9007199254740992.5}"#,
        r#"{"id": 9.007199254740993e15}"#,
        r#"{"id": 1e20}"#,
        r#"{"id": 99999999999999999999999999}"#,
    ] {
        let val: serde_json::Value = serde_json::from_str(bad_json).unwrap();
        assert!(
            check_effect_value(&val).is_err(),
            "check_effect_value must reject {bad_json}"
        );
        assert!(
            EffectDigest::for_request(&tool, &Structured::inline(val), &scope).is_err(),
            "EffectDigest::for_request must reject {bad_json}"
        );
    }

    // Exact 2^53 (integer or float) and ordinary floats/zeros are accepted.
    for good_json in [
        r#"{"id": 9007199254740992}"#,
        r#"{"id": -9007199254740992}"#,
        r#"{"id": 9007199254740992.0}"#,
        r#"{"id": -9007199254740992.0}"#,
        r#"{"id": 9007199254740992e0}"#,
        r#"{"id": 9.007199254740992e15}"#,
        r#"{"x": 0.0e10}"#,
        r#"{"x": -0.0}"#,
        r#"{"x": 3.14159}"#,
    ] {
        let val: serde_json::Value = serde_json::from_str(good_json).unwrap();
        assert!(
            check_effect_value(&val).is_ok(),
            "check_effect_value must accept {good_json}"
        );
        assert!(
            EffectDigest::for_request(&tool, &Structured::inline(val), &scope).is_ok(),
            "EffectDigest::for_request must accept {good_json}"
        );
    }

    // Non-finite / overflow in DerivedDraft::commit fails via JCS.
    let overflow: serde_json::Value = serde_json::from_str(r#"{"x": 1e400}"#).unwrap();
    assert!(try_jcs_digest(&overflow).is_err());
    let draft_overflow = draft_about(
        Derived::Finding {
            producer: "scanner".into(),
            key: "overflow".into(),
            kind: FindingKind::InferredFact,
            output: overflow,
        },
        NonEmpty::one(raw_input(1)),
    );
    assert!(draft_overflow.commit(DerivedSeq::ZERO).is_err());
}

#[test]
fn derived_content_digest_covers_grade_and_lossy() {
    let make = |grade: EvidenceGrade, lossy: bool| DerivedDraft {
        trajectory: TrajectoryId::from_legacy(ORG, "derived-digest"),
        inputs: NonEmpty::one(InputRef::Raw {
            trajectory: TrajectoryId::from_legacy(ORG, "derived-digest"),
            id: RawEventId::from_uuid(uuid::Uuid::from_u128(7)),
        }),
        transform: test_transform("scanner", "1"),
        grade,
        lossy,
        supersedes: None,
        recorded_at: Timestamp::UNIX_EPOCH,
        body: Derived::Finding {
            producer: "scanner".into(),
            key: "hit".into(),
            kind: FindingKind::Detection {
                rubric: None,
                category: None,
                severity: Some(FindingLevel::LOW),
            },
            output: serde_json::json!({"hit": true}),
        },
    };
    let weak = make(EvidenceGrade::Reconstructed, true);
    let strong = make(EvidenceGrade::Observed, false);
    assert_eq!(weak.event_id(), strong.event_id());
    let a = weak.commit(DerivedSeq::ZERO).unwrap();
    let b = strong.commit(DerivedSeq::ZERO).unwrap();
    assert_ne!(a.content_digest(), b.content_digest());
    assert_eq!(a.compute_content_digest().unwrap(), a.content_digest());
}

#[test]
fn confidence_f64_matches_serde_json_and_jcs_reparsing() {
    let c = Confidence::new(0.1).unwrap();
    assert_eq!(serde_json::to_string(&c).unwrap(), "0.1");
    assert_eq!(serde_json_canonicalizer::to_string(&c).unwrap(), "0.1");

    let t = TrajectoryId::from_legacy(ORG, "confidence-jcs");
    let at = |s| EventRef {
        trajectory: t,
        event: EventId::from_legacy(t, s),
    };
    let body = Derived::InferredLink {
        rel: LinkRel::CausedBy,
        from: at("a"),
        to: at("b"),
        method: "heuristic".into(),
        confidence: c,
    };
    let stored = serde_json::to_string(&body).unwrap();
    let reparsed: serde_json::Value = serde_json::from_str(&stored).unwrap();
    assert_eq!(
        try_jcs_digest(&body).unwrap(),
        try_jcs_digest(&reparsed).unwrap()
    );
}

#[test]
fn event_verify_protects_merged_raw_tail_and_rejects_unsupported_schema_major() {
    let trajectory = test_traj();
    let raw_head = RawEventId::from_uuid(uuid::Uuid::from_u128(10));
    let raw_tail = RawEventId::from_uuid(uuid::Uuid::from_u128(11));
    let mut raw = NonEmpty::one(raw_head);
    raw.push(raw_tail);
    let now = Timestamp::UNIX_EPOCH;

    let draft = EventDraft {
        fragment: JsonPointer::root(),
        key: "k-merged".into(),
        occurred_at: Observed::Known(now),
        actor: Actor::human("u1"),
        role: Role::User,
        execution: None,
        hook: None,
        declared_links: Vec::new(),
        route: None,
        merged_units: vec![1],
        provider_call_id: None,
        body: Body::Observation(Observation::ContextEntry {
            channel: ContextChannel::UserPrompt,
            claimed_role: Observed::Known(Role::User),
            content: Content::text("merged"),
        }),
    };
    let event = draft
        .commit(
            trajectory,
            Generation::ZERO,
            EventSeq::ZERO,
            raw,
            now,
            Vec::new(),
        )
        .unwrap();
    event.verify().unwrap();

    // Stripping or altering origin.raw.tail keeps event_id identical but breaks content_digest.
    let mut stripped_parts = event.clone().into_parts();
    stripped_parts.origin.raw.tail.clear();
    let stripped_json = serde_json::to_value(&stripped_parts).unwrap();
    assert!(matches!(
        Event::from_stored(stripped_parts),
        Err(EventIntegrityError::ContentDigestMismatch { .. })
    ));
    assert!(serde_json::from_value::<Event>(stripped_json).is_err());

    let mut forged_tail_parts = event.clone().into_parts();
    forged_tail_parts.origin.raw.tail = vec![RawEventId::from_uuid(uuid::Uuid::from_u128(99))];
    let forged_tail_json = serde_json::to_value(&forged_tail_parts).unwrap();
    assert!(matches!(
        Event::from_stored(forged_tail_parts),
        Err(EventIntegrityError::ContentDigestMismatch { .. })
    ));
    assert!(serde_json::from_value::<Event>(forged_tail_json).is_err());

    // Unsupported schema_major fails both from_stored and serde deserialize.
    let mut bad_major_parts = event.into_parts();
    bad_major_parts.schema_major = SCHEMA_MAJOR + 1;
    let bad_major_json = serde_json::to_value(&bad_major_parts).unwrap();
    assert_eq!(
        Event::from_stored(bad_major_parts),
        Err(EventIntegrityError::UnsupportedSchemaMajor {
            found: SCHEMA_MAJOR + 1,
            expected: SCHEMA_MAJOR,
        })
    );
    assert!(serde_json::from_value::<Event>(bad_major_json).is_err());
}

#[test]
fn finding_derived_id_distinguishes_kind_rubric_category_and_reason_for_same_producer_key() {
    let inputs = NonEmpty::one(raw_input(1));
    let id_of = |kind: FindingKind| {
        draft_about(
            Derived::Finding {
                producer: "scanner".into(),
                key: "same-key".into(),
                kind,
                output: serde_json::json!({}),
            },
            inputs.clone(),
        )
        .event_id()
    };

    let det_a = id_of(FindingKind::Detection {
        rubric: Some("rubric-a".into()),
        category: Some("secret".into()),
        severity: Some(FindingLevel::LOW),
    });
    let det_a_high = id_of(FindingKind::Detection {
        rubric: Some("rubric-a".into()),
        category: Some("secret".into()),
        severity: Some(FindingLevel::CRITICAL),
    });
    let det_diff_rubric = id_of(FindingKind::Detection {
        rubric: Some("rubric-b".into()),
        category: Some("secret".into()),
        severity: Some(FindingLevel::LOW),
    });
    let det_diff_category = id_of(FindingKind::Detection {
        rubric: Some("rubric-a".into()),
        category: Some("pii".into()),
        severity: Some(FindingLevel::LOW),
    });
    let det_none_rubric = id_of(FindingKind::Detection {
        rubric: None,
        category: Some("secret".into()),
        severity: None,
    });
    let not_scanned_a = id_of(FindingKind::NotScanned {
        reason: "too_large".into(),
    });
    let not_scanned_b = id_of(FindingKind::NotScanned {
        reason: "timeout".into(),
    });
    let inferred = id_of(FindingKind::InferredFact);

    // Severity changes alone preserve finding identity for the same rubric+category.
    assert_eq!(det_a, det_a_high);

    let distinct = [
        det_a,
        det_diff_rubric,
        det_diff_category,
        det_none_rubric,
        not_scanned_a,
        not_scanned_b,
        inferred,
    ];
    let unique: BTreeSet<DerivedId> = distinct.into_iter().collect();
    assert_eq!(unique.len(), distinct.len());
}

#[test]
fn seed_validates_jcs_safe_cap_amount_and_distinguishes_large_amounts() {
    let from = TrajectoryId::from_legacy(ORG, "seed-cap");
    let auth = SeedAuthority::Admin {
        principal: "secops".into(),
    };
    let make_cap = |amount: u64| {
        Seed::new(
            ORG,
            from,
            auth.clone(),
            NonEmpty::one(SeedEffect::CountTowardCap {
                target: CapTarget::LowIntegrity,
                scope: CapScope::Trajectory,
                amount,
            }),
        )
    };

    assert_eq!(
        make_cap(MAX_SAFE_JCS_INT + 1),
        Err(SeedError::InvalidCapAmount {
            amount: MAX_SAFE_JCS_INT + 1,
            max: MAX_SAFE_JCS_INT,
        })
    );
    assert!(
        serde_json::from_value::<Seed>(serde_json::json!({
            "organization": ORG,
            "from": from,
            "authority": auth,
            "effects": [{
                "effect": "count_toward_cap",
                "target": { "target": "low_integrity" },
                "scope": { "scope": "trajectory" },
                "amount": MAX_SAFE_JCS_INT + 1
            }]
        }))
        .is_err()
    );

    let seed_max = make_cap(MAX_SAFE_JCS_INT).unwrap();
    let seed_below = make_cap(MAX_SAFE_JCS_INT - 1).unwrap();
    let id_max = draft_about(Derived::Seed(seed_max), NonEmpty::one(raw_input(1)))
        .commit(DerivedSeq::ZERO)
        .unwrap();
    let id_below = draft_about(Derived::Seed(seed_below), NonEmpty::one(raw_input(1)))
        .commit(DerivedSeq::ZERO)
        .unwrap();
    assert_ne!(id_max.event_id(), id_below.event_id());
    assert_ne!(id_max.content_digest(), id_below.content_digest());
    id_max.verify().unwrap();
    id_below.verify().unwrap();
}

#[test]
fn derived_references_extracts_every_lineage_id_across_all_variants() {
    let traj_a = TrajectoryId::from_legacy(ORG, "refs-a");
    let traj_b = TrajectoryId::from_legacy(ORG, "refs-b");
    let traj_c = TrajectoryId::from_legacy(ORG, "refs-c");
    let raw_1 = RawEventId::from_uuid(uuid::Uuid::from_u128(101));
    let raw_2 = RawEventId::from_uuid(uuid::Uuid::from_u128(102));
    let evt_1 = EventId::from_uuid(uuid::Uuid::from_u128(201));
    let evt_2 = EventId::from_uuid(uuid::Uuid::from_u128(202));
    let evt_3 = EventId::from_uuid(uuid::Uuid::from_u128(203));
    let drv_1 = DerivedId::from_uuid(uuid::Uuid::from_u128(301));
    let drv_2 = DerivedId::from_uuid(uuid::Uuid::from_u128(302));
    let drv_3 = DerivedId::from_uuid(uuid::Uuid::from_u128(303));
    let drv_sup = DerivedId::from_uuid(uuid::Uuid::from_u128(304));
    let ev_digest = Digest::sha256(b"external-enrichment-evidence");

    // Adjudication: action, consumed_approval, module selection, resolves + inputs + supersedes + Evidence.
    let mut adj_inputs = NonEmpty::one(InputRef::Raw {
        trajectory: traj_a,
        id: raw_1,
    });
    adj_inputs.push(InputRef::Normalized {
        trajectory: traj_a,
        id: evt_1,
        generation: Generation::ZERO,
    });
    adj_inputs.push(InputRef::Derived {
        trajectory: traj_b,
        id: drv_1,
    });
    adj_inputs.push(InputRef::Evidence { digest: ev_digest });
    let adj_result = DerivedDraft {
        trajectory: traj_a,
        inputs: adj_inputs,
        transform: test_transform("engine", "1"),
        grade: EvidenceGrade::Observed,
        lossy: false,
        supersedes: Some(drv_sup),
        recorded_at: Timestamp::UNIX_EPOCH,
        body: Derived::Adjudication(Adjudication {
            action: evt_2,
            evaluation: test_evaluation(),
            engines: Vec::new(),
            decision: Decision::Allow,
            mode: Mode::Govern,
            run_profile: RunProfile::Live,
            manifest: AdjudicationManifest::default(),
            state_in: Vec::new(),
            state_out: Vec::new(),
            config: Observed::Unavailable(UnavailableReason::NotExposed),
            unknown_config: Vec::new(),
            consumed_approval: Some(evt_3),
            module_selection: ModuleSelection::Recorded(
                [SelectedModule {
                    module: "Shell".into(),
                    result: drv_2,
                }]
                .into_iter()
                .collect(),
            ),
            resolves: Some(drv_3),
            signature: None,
            async_fact_snapshot: false,
        }),
    }
    .commit(DerivedSeq::ZERO)
    .unwrap();
    let refs = adj_result.references();
    assert_eq!(refs.trajectories, [traj_a, traj_b].into_iter().collect());
    assert_eq!(refs.raw_events, [raw_1].into_iter().collect());
    assert_eq!(refs.events, [evt_1, evt_2, evt_3].into_iter().collect());
    assert_eq!(
        refs.derived,
        [drv_1, drv_2, drv_3, drv_sup].into_iter().collect()
    );
    assert_eq!(refs.evidence_digests, [ev_digest].into_iter().collect());

    // InferredLink: captures both endpoint trajectories and events.
    let link_body = Derived::InferredLink {
        rel: LinkRel::CausedBy,
        from: EventRef {
            trajectory: traj_a,
            event: evt_1,
        },
        to: EventRef {
            trajectory: traj_b,
            event: evt_2,
        },
        method: "heuristic".into(),
        confidence: Confidence::new(0.9).unwrap(),
    };
    let link_refs = link_body.body_references();
    assert_eq!(
        link_refs.trajectories,
        [traj_a, traj_b].into_iter().collect()
    );
    assert_eq!(link_refs.events, [evt_1, evt_2].into_iter().collect());

    // Lapse: captures action event.
    let lapse_refs = Derived::Lapse {
        action: evt_1,
        cause: LapseCause::LeaseExpired,
    }
    .body_references();
    assert_eq!(lapse_refs.events, [evt_1].into_iter().collect());

    // Seed: captures source trajectory.
    let seed_body = Derived::Seed(
        Seed::new(
            ORG,
            traj_c,
            SeedAuthority::Admin {
                principal: "secops".into(),
            },
            NonEmpty::one(SeedEffect::RaiseTaint {
                label: "secret".into(),
            }),
        )
        .unwrap(),
    );
    assert_eq!(
        seed_body.body_references().trajectories,
        [traj_c].into_iter().collect()
    );

    // ModuleOutput::DependencyFailed: captures upstream derived ids; Success has empty body_references.
    let mut upstream = NonEmpty::one(drv_1);
    upstream.push(drv_2);
    let dep_failed = Derived::module_output_dependency_failed(
        "Destination",
        ModuleOutputSource::Execute,
        upstream,
    );
    assert_eq!(
        dep_failed.body_references().derived,
        [drv_1, drv_2].into_iter().collect()
    );
    assert!(
        Derived::module_output_success("Shell", serde_json::json!({}))
            .body_references()
            .is_empty()
    );

    // Gap variants: raw gaps, event gaps, and stream/clock/stage gaps.
    for raw_gap in [Gap::Unparsed { raw: raw_2 }, Gap::Truncated { raw: raw_2 }] {
        let r = Derived::Gap(raw_gap).body_references();
        assert_eq!(r.raw_events, [raw_2].into_iter().collect());
        assert!(r.events.is_empty());
    }
    for evt_gap in [
        Gap::DecisionMissing { action: evt_2 },
        Gap::ChildMissing { action: evt_2 },
        Gap::ReviewTargetMissing { review: evt_2 },
    ] {
        let r = Derived::Gap(evt_gap).body_references();
        assert_eq!(r.events, [evt_2].into_iter().collect());
        assert!(r.raw_events.is_empty());
    }
    let stream = StreamId::from_uuid(uuid::Uuid::from_u128(55));
    for no_id_gap in [
        Gap::SeqMissing {
            stream,
            range: SeqRange::new(WriterSeq::new(1), WriterSeq::new(2)).unwrap(),
        },
        Gap::Silence {
            from: Timestamp::UNIX_EPOCH,
            to: Timestamp::UNIX_EPOCH,
        },
        Gap::WriterRestart { stream },
        Gap::CoverageLimit {
            stage: HookStage::PreTool,
        },
    ] {
        assert!(Derived::Gap(no_id_gap).body_references().is_empty());
    }
}

fn test_evaluation() -> EvaluationKey {
    EvaluationKey::derive(
        test_traj(),
        EventId::from_uuid(uuid::Uuid::from_u128(0xe7a1)),
        "evaluation-1",
    )
}

const PROMPT_OCCURRED_AT: &str = "2023-11-14T22:13:20.123456789Z";

fn prompt_draft(provider_call_id: Option<ProviderCallId>) -> EventDraft {
    EventDraft {
        fragment: JsonPointer::root(),
        key: "k-1".into(),
        occurred_at: Observed::Known(PROMPT_OCCURRED_AT.parse().unwrap()),
        actor: Actor::human("u1"),
        role: Role::User,
        execution: None,
        hook: None,
        declared_links: Vec::new(),
        route: None,
        merged_units: Vec::new(),
        provider_call_id,
        body: Body::Observation(Observation::ContextEntry {
            channel: ContextChannel::UserPrompt,
            claimed_role: Observed::Known(Role::User),
            content: Content::text("hello"),
        }),
    }
}

fn commit_prompt(provider_call_id: Option<ProviderCallId>) -> Event {
    commit_prompt_draft(prompt_draft(provider_call_id))
}

fn commit_prompt_draft(draft: EventDraft) -> Event {
    draft
        .commit(
            test_traj(),
            Generation::ZERO,
            EventSeq::ZERO,
            NonEmpty::one(RawEventId::from_uuid(uuid::Uuid::from_u128(1))),
            Timestamp::UNIX_EPOCH,
            Vec::new(),
        )
        .unwrap()
}

/// Rewrite `stored` as a newer same-major writer would: add fields this
/// reader has no type for and recompute the digest over every semantic field.
fn as_newer_writer(mut stored: serde_json::Value) -> serde_json::Value {
    let object = stored.as_object_mut().unwrap();
    object["body"]["payload"]["data"]
        .as_object_mut()
        .unwrap()
        .insert("added_in_next_minor".into(), serde_json::json!("meaning"));
    object.insert("envelope_added_in_next_minor".into(), serde_json::json!(7));
    object.insert("schema_minor".into(), serde_json::json!(SCHEMA_MINOR + 1));
    restamp(&mut stored);
    stored
}

/// Recompute a stored event's content digest over every semantic field.
fn restamp(stored: &mut serde_json::Value) {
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
}

const NEXT_MINOR_KIND: &str = "state/added_in_next_minor";

/// The prompt event as a writer one minor ahead stored it, with a body kind
/// this reader has no variant for.
fn with_unknown_body_kind(may_ignore: bool) -> serde_json::Value {
    let event = commit_prompt(None);
    let event_id = Event::derive_id(
        event.trajectory(),
        *event.origin().raw.first(),
        &event.origin().fragment,
        NEXT_MINOR_KIND,
    );
    let mut stored = serde_json::to_value(event).unwrap();
    stored["schema_minor"] = serde_json::json!(SCHEMA_MINOR + 1);
    stored["event_id"] = serde_json::to_value(event_id).unwrap();
    stored["kind"] = serde_json::json!(NEXT_MINOR_KIND);
    stored["may_ignore"] = serde_json::json!(may_ignore);
    stored["body"] = serde_json::json!({
        "category": "state",
        "payload": { "type": "added_in_next_minor", "data": { "detail": 1 } }
    });
    restamp(&mut stored);
    stored
}

#[test]
fn an_older_reader_keeps_a_newer_minor_event_it_cannot_type_as_stored() {
    let stored = with_unknown_body_kind(true);
    assert!(serde_json::from_value::<Event>(stored.clone()).is_err());
    let StoredEvent::Opaque(opaque) = serde_json::from_value(stored.clone()).unwrap() else {
        panic!("an unknown body kind has no typed form");
    };
    assert_eq!(opaque.kind(), NEXT_MINOR_KIND);
    assert!(opaque.may_ignore());
    assert_eq!(opaque.schema_minor(), SCHEMA_MINOR + 1);
    assert_eq!(opaque.event_id(), {
        let prompt = commit_prompt(None);
        Event::derive_id(
            prompt.trajectory(),
            *prompt.origin().raw.first(),
            &prompt.origin().fragment,
            NEXT_MINOR_KIND,
        )
    });
    assert_eq!(opaque.stored(), &stored);

    let required: StoredEvent = serde_json::from_value(with_unknown_body_kind(false)).unwrap();
    assert!(!required.may_ignore());

    // A variant added anywhere in the event, not only a body kind.
    let mut linked = serde_json::to_value(commit_prompt(None)).unwrap();
    linked["schema_minor"] = serde_json::json!(SCHEMA_MINOR + 1);
    linked["links"] = serde_json::json!([
        {
            "rel": { "type": "caused_by" },
            "origin": { "type": "added_in_next_minor" },
            "targets": { "type": "missing" }
        }
    ]);
    restamp(&mut linked);
    let linked: StoredEvent = serde_json::from_value(linked).unwrap();
    assert!(matches!(linked, StoredEvent::Opaque(_)));
    assert_eq!(linked.kind(), commit_prompt(None).body().kind());

    let typed: StoredEvent =
        serde_json::from_value(serde_json::to_value(commit_prompt(None)).unwrap()).unwrap();
    assert_eq!(typed, StoredEvent::Typed(commit_prompt(None)));
}

#[test]
fn an_untypable_event_is_refused_unless_a_newer_minor_wrote_it_intact() {
    let newer = with_unknown_body_kind(true);

    // This reader's own minor has no such kind: the record is malformed.
    let mut same_minor = newer.clone();
    same_minor["schema_minor"] = serde_json::json!(SCHEMA_MINOR);
    assert!(serde_json::from_value::<StoredEvent>(same_minor).is_err());

    // The skip flag and the body are covered by the digest.
    let mut flipped = newer.clone();
    flipped["may_ignore"] = serde_json::json!(false);
    assert!(serde_json::from_value::<StoredEvent>(flipped).is_err());
    let mut edited = newer.clone();
    edited["body"]["payload"]["data"]["detail"] = serde_json::json!(2);
    assert!(serde_json::from_value::<StoredEvent>(edited).is_err());

    // An opaque record is still of this major, and says so.
    let mut no_major = newer.clone();
    no_major.as_object_mut().unwrap().remove("schema_major");
    assert!(serde_json::from_value::<StoredEvent>(no_major).is_err());
    let mut next_major = newer.clone();
    next_major["schema_major"] = serde_json::json!(SCHEMA_MAJOR + 1);
    assert!(serde_json::from_value::<StoredEvent>(next_major).is_err());

    // The stored kind is the one the id was derived from.
    let mut renamed = newer;
    renamed["kind"] = serde_json::json!("state/another_kind");
    restamp(&mut renamed);
    assert!(serde_json::from_value::<StoredEvent>(renamed).is_err());
}

#[test]
fn a_typed_event_whose_stored_kind_disagrees_with_its_body_is_refused() {
    for (field, value) in [
        ("kind", serde_json::json!("state/environment")),
        ("may_ignore", serde_json::json!(true)),
    ] {
        let mut stored = serde_json::to_value(commit_prompt(None)).unwrap();
        stored[field] = value;
        restamp(&mut stored);
        assert!(matches!(
            Event::decode_stored(stored),
            Err(StoredDecodeError::Integrity(
                EventIntegrityError::KindMismatch { .. }
            ))
        ));
    }
}

#[test]
fn an_older_reader_verifies_a_newer_same_major_event_from_its_stored_bytes() {
    let stored = as_newer_writer(serde_json::to_value(commit_prompt(None)).unwrap());
    let event: Event = serde_json::from_value(stored.clone()).unwrap();
    assert_eq!(event.schema_minor(), SCHEMA_MINOR + 1);

    let mut tampered = stored;
    tampered["body"]["payload"]["data"]["added_in_next_minor"] = serde_json::json!("other");
    assert!(serde_json::from_value::<Event>(tampered).is_err());
}

#[test]
fn an_older_reader_verifies_a_newer_derived_result_from_its_stored_bytes() {
    let result = draft_about(
        Derived::module_output_success("Shell", serde_json::json!({"ok": true})),
        NonEmpty::one(norm_input(1)),
    )
    .commit(DerivedSeq::ZERO)
    .unwrap();
    let mut stored = serde_json::to_value(&result).unwrap();
    stored["body"]["data"]
        .as_object_mut()
        .unwrap()
        .insert("added_in_next_minor".into(), serde_json::json!(true));
    let semantic = serde_json::json!({
        "grade": stored["grade"],
        "lossy": stored["lossy"],
        "body": stored["body"],
    });
    stored["content_digest"] = serde_json::to_value(try_jcs_digest(&semantic).unwrap()).unwrap();
    assert_eq!(
        serde_json::from_value::<DerivedResult>(stored.clone())
            .unwrap()
            .event_id(),
        result.event_id()
    );

    stored["body"]["data"]["added_in_next_minor"] = serde_json::json!(false);
    assert!(serde_json::from_value::<DerivedResult>(stored).is_err());
}

#[test]
fn an_older_major_record_reports_its_major_before_its_digest() {
    for old_major in [3u32, 4u32] {
        let mut stored = serde_json::to_value(commit_prompt(None)).unwrap();
        stored["schema_major"] = serde_json::json!(old_major);
        stored["body"] = serde_json::json!({"old_shape": true});
        assert!(matches!(
            Event::decode_stored(stored),
            Err(StoredDecodeError::Integrity(
                EventIntegrityError::UnsupportedSchemaMajor {
                    found,
                    expected: SCHEMA_MAJOR,
                }
            )) if found == old_major
        ));

        let result = draft_about(
            Derived::module_output_success("Shell", serde_json::json!({"ok": true})),
            NonEmpty::one(norm_input(1)),
        )
        .commit(DerivedSeq::ZERO)
        .unwrap();
        let mut stored = serde_json::to_value(&result).unwrap();
        stored["schema_major"] = serde_json::json!(old_major);
        stored["body"] = serde_json::json!({"old_shape": true});
        assert!(matches!(
            DerivedResult::decode_stored(stored),
            Err(StoredDecodeError::Integrity(
                DerivedIntegrityError::UnsupportedSchemaMajor(found)
            )) if found == old_major
        ));
    }
}

#[test]
fn a_record_with_explicit_empty_optional_fields_verifies() {
    let event = commit_prompt(None);
    let mut stored = serde_json::to_value(&event).unwrap();
    let object = stored.as_object_mut().unwrap();
    for (field, empty) in [
        ("hook", serde_json::Value::Null),
        ("execution", serde_json::Value::Null),
        ("provider_call_id", serde_json::Value::Null),
        ("links", serde_json::json!([])),
    ] {
        assert!(
            !object.contains_key(field),
            "the typed writer omits {field}"
        );
        object.insert(field.into(), empty);
    }
    assert_eq!(Event::decode_stored(stored.clone()).unwrap(), event);
    assert_eq!(
        serde_json::from_value::<Event>(stored.clone()).unwrap(),
        event
    );

    // An unknown same-major field beside them still enters the digest.
    let mut unknown = as_newer_writer(serde_json::to_value(&event).unwrap());
    unknown["hook"] = serde_json::Value::Null;
    assert!(Event::decode_stored(unknown.clone()).is_ok());
    unknown["envelope_added_in_next_minor"] = serde_json::json!(8);
    assert!(matches!(
        Event::decode_stored(unknown),
        Err(StoredDecodeError::Integrity(
            EventIntegrityError::ContentDigestMismatch { .. }
        ))
    ));

    let mut tampered = stored;
    tampered["role"] = serde_json::json!("system");
    assert!(matches!(
        Event::decode_stored(tampered),
        Err(StoredDecodeError::Integrity(
            EventIntegrityError::ContentDigestMismatch { .. }
        ))
    ));

    let result = draft_about(
        Derived::module_output_success("Shell", serde_json::json!({"ok": true})),
        NonEmpty::one(norm_input(1)),
    )
    .commit(DerivedSeq::ZERO)
    .unwrap();
    let mut stored = serde_json::to_value(&result).unwrap();
    let body = stored["body"].as_object_mut().unwrap();
    for field in ["evaluation", "output_version"] {
        assert!(!body.contains_key(field), "the typed writer omits {field}");
        body.insert(field.into(), serde_json::Value::Null);
    }
    assert_eq!(
        DerivedResult::decode_stored(stored.clone()).unwrap(),
        result
    );
    stored["lossy"] = serde_json::json!(!result.lossy());
    assert!(matches!(
        DerivedResult::decode_stored(stored),
        Err(StoredDecodeError::Integrity(
            DerivedIntegrityError::ContentDigestMismatch { .. }
        ))
    ));
}

#[test]
fn source_time_keeps_sub_microsecond_digits_through_commit_and_decode() {
    let event = commit_prompt(None);
    let decoded: Event = serde_json::from_value(serde_json::to_value(&event).unwrap()).unwrap();
    let expected = Observed::Known(PROMPT_OCCURRED_AT.parse().unwrap());
    assert_eq!(decoded.occurred_at(), expected);
    assert_eq!(decoded.content_digest(), event.content_digest());
}

#[test]
fn stored_event_omits_trailing_fractional_zeros_and_verifies() {
    let mut draft = prompt_draft(None);
    draft.occurred_at = Observed::Known("2023-11-14T22:13:20.123456780Z".parse().unwrap());
    let event = commit_prompt_draft(draft);

    let stored = serde_json::to_value(&event).unwrap();
    assert_eq!(
        stored["occurred_at"]["value"],
        "2023-11-14T22:13:20.12345678Z"
    );
    let decoded: Event = serde_json::from_value(stored).unwrap();
    assert_eq!(decoded, event);
    decoded.verify().unwrap();
}

#[test]
fn the_trusted_provider_call_id_is_digest_covered_evidence() {
    let without = commit_prompt(None);
    let with = commit_prompt(Some(ProviderCallId::new("call-provider-1")));
    assert_eq!(
        with.provider_call_id().map(ProviderCallId::as_str),
        Some("call-provider-1")
    );
    assert_ne!(with.content_digest(), without.content_digest());
    let decoded: Event = serde_json::from_value(serde_json::to_value(&with).unwrap()).unwrap();
    assert_eq!(decoded, with);
}

#[test]
fn an_absent_state_read_is_distinct_from_any_revision() {
    let absent = StateReadRef {
        namespace: "ifc".into(),
        read: StateRead::Absent,
        digest: None,
    };
    let at_one = StateReadRef {
        read: StateRead::At(std::num::NonZeroU64::new(1).unwrap()),
        ..absent.clone()
    };
    for read in [&absent, &at_one] {
        let wire = serde_json::to_value(read).unwrap();
        assert_eq!(&serde_json::from_value::<StateReadRef>(wire).unwrap(), read);
    }
    assert!(
        serde_json::from_value::<StateRead>(serde_json::json!({"read": "at", "revision": 0}))
            .is_err()
    );
}

fn receipt(seeds: Option<Vec<StateSeed>>, writes: Option<Vec<StateWrite>>) -> DerivedDraft {
    let source = EventId::from_uuid(uuid::Uuid::from_u128(9));
    draft_about(
        Derived::StateReceipt(StateReceipt {
            source,
            seeds,
            writes,
        }),
        NonEmpty::one(norm_input(9)),
    )
}

#[test]
fn a_state_receipt_keeps_unrecorded_apart_from_recorded_none() {
    let seed = StateSeed {
        namespace: "ifc".into(),
        schema_version: 1,
        payload: serde_json::json!({"label": "Internal"}),
    };
    let unrecorded = receipt(None, None).commit(DerivedSeq::ZERO).unwrap();
    let no_seed = receipt(Some(Vec::new()), Some(Vec::new()))
        .commit(DerivedSeq::ZERO)
        .unwrap();
    let seeded = receipt(Some(vec![seed.clone()]), Some(Vec::new()))
        .commit(DerivedSeq::ZERO)
        .unwrap();
    let digests: BTreeSet<_> = [&unrecorded, &no_seed, &seeded]
        .iter()
        .map(|r| r.content_digest())
        .collect();
    assert_eq!(digests.len(), 3);
    assert_eq!(
        seeded.subject_record(),
        Some(RecordRef::Normalized(EventId::from_uuid(
            uuid::Uuid::from_u128(9)
        )))
    );
    let decoded: DerivedResult =
        serde_json::from_value(serde_json::to_value(&seeded).unwrap()).unwrap();
    assert_eq!(decoded, seeded);

    assert_eq!(
        receipt(Some(vec![seed.clone(), seed]), None).commit(DerivedSeq::ZERO),
        Err(DerivedIntegrityError::InvalidStateReceipt)
    );
}

fn selected_output(module: &str, evaluation: Option<EvaluationKey>, action: u128) -> DerivedResult {
    draft_about(
        Derived::ModuleOutput {
            module: module.into(),
            evaluation,
            source: ModuleOutputSource::Execute,
            outcome: ModuleOutcome::NotApplicable,
            async_snapshot: false,
            output_version: Some(1),
        },
        NonEmpty::one(norm_input(action)),
    )
    .commit(DerivedSeq::ZERO)
    .unwrap()
}

fn verdict_selecting(selected: &[&DerivedResult]) -> Adjudication {
    Adjudication {
        action: EventId::from_uuid(uuid::Uuid::from_u128(1)),
        evaluation: test_evaluation(),
        decision: Decision::Allow,
        engines: vec![engine(
            "cedar",
            EngineRole::Permitting {
                decision: Decision::Allow,
            },
        )],
        mode: Mode::Govern,
        run_profile: RunProfile::Live,
        manifest: AdjudicationManifest::default(),
        state_in: Vec::new(),
        state_out: Vec::new(),
        config: Observed::Unavailable(UnavailableReason::NotExposed),
        unknown_config: Vec::new(),
        consumed_approval: None,
        module_selection: ModuleSelection::Recorded(
            selected
                .iter()
                .map(|result| SelectedModule {
                    module: match result.body() {
                        Derived::ModuleOutput { module, .. } => module.clone(),
                        _ => unreachable!(),
                    },
                    result: result.event_id(),
                })
                .collect(),
        ),
        resolves: None,
        signature: None,
        async_fact_snapshot: false,
    }
}

#[test]
fn a_verdicts_selection_must_agree_with_its_evaluations_results() {
    let shell = selected_output("Shell", Some(test_evaluation()), 1);
    let ifc = selected_output("Ifc", Some(test_evaluation()), 1);
    let other_evaluation = selected_output(
        "Shell",
        Some(EvaluationKey::derive(
            test_traj(),
            EventId::from_uuid(uuid::Uuid::from_u128(1)),
            "e2",
        )),
        1,
    );
    let other_action = selected_output("Shell", Some(test_evaluation()), 2);

    let both = verdict_selecting(&[&shell, &ifc]);
    assert_eq!(both.check_selection([&shell, &ifc], true), Ok(()));
    assert!(matches!(
        both.check_selection([&shell], false),
        Err(SelectionError::Unresolved { .. })
    ));
    assert!(matches!(
        verdict_selecting(&[&shell]).check_selection([&shell, &ifc], true),
        Err(SelectionError::Unselected { .. })
    ));
    assert_eq!(
        verdict_selecting(&[&shell]).check_selection([&shell, &ifc], false),
        Ok(())
    );
    for wrong in [&other_evaluation, &other_action] {
        assert!(matches!(
            verdict_selecting(&[wrong]).check_selection([wrong], false),
            Err(SelectionError::Mismatched { .. })
        ));
    }
    let none = Adjudication {
        module_selection: ModuleSelection::Recorded(BTreeSet::new()),
        ..both.clone()
    };
    let unrecorded = Adjudication {
        module_selection: ModuleSelection::NotRecorded,
        ..both
    };
    assert!(none.check_selection([&shell], true).is_err());
    assert_eq!(unrecorded.check_selection([&shell], true), Ok(()));
    let commit = |adjudication: Adjudication| {
        draft_about(
            Derived::Adjudication(adjudication),
            NonEmpty::one(norm_input(1)),
        )
        .commit(DerivedSeq::ZERO)
        .unwrap()
        .content_digest()
    };
    assert_ne!(commit(none), commit(unrecorded));
}

#[test]
fn a_module_output_cites_a_not_applicable_producer_outcome() {
    let producer = selected_output("Shell", Some(test_evaluation()), 1);
    let cites = |inputs: NonEmpty<InputRef>| {
        draft_about(
            Derived::module_output_success("Destination", serde_json::json!({"url": "x"})),
            inputs,
        )
        .commit(DerivedSeq::ZERO)
        .unwrap()
    };
    let alone = cites(NonEmpty::one(norm_input(1)));
    let with_producer = cites(NonEmpty {
        head: norm_input(1),
        tail: vec![InputRef::Derived {
            trajectory: test_traj(),
            id: producer.event_id(),
        }],
    });
    assert_ne!(alone.event_id(), with_producer.event_id());
    assert_eq!(alone.subject_record(), with_producer.subject_record());
    assert!(
        with_producer
            .references()
            .derived
            .contains(&producer.event_id())
    );
}

#[test]
fn an_unknown_principal_holds_only_the_system_role() {
    assert!(Role::System.check_actor_type(ActorType::Unknown).is_ok());
    for role in [
        Role::User,
        Role::Reviewer,
        Role::Agent,
        Role::Subagent,
        Role::UserSimulator,
        Role::Grader,
    ] {
        assert_eq!(
            role.check_actor_type(ActorType::Unknown),
            Err(ActorRoleMismatch {
                role,
                actor_type: ActorType::Unknown,
            })
        );
    }
}

fn engine(name: &str, role: EngineRole) -> EngineDecision {
    EngineDecision {
        engine: EngineRef {
            name: name.into(),
            version: "1".into(),
            schema_version: "s1".into(),
        },
        role,
        request: Some("ToolCall::Bash".into()),
        determining: vec!["forbid-bash".into()],
        matched: Vec::new(),
        diagnostics: Vec::new(),
    }
}

/// A Cedar deny beside an escalate, and a Rego deny beside an escalate, each
/// recording both rules in `matched` and only the deny in `determining`.
fn engines_matching_deny_beside_escalate() -> Vec<EngineDecision> {
    let matched = vec![
        MatchedRule::new("forbid-rm", Decision::Deny),
        MatchedRule::new("escalate-tunnel", Decision::Defer),
    ];
    let mut cedar = engine(
        "cedar",
        EngineRole::Permitting {
            decision: Decision::Deny,
        },
    );
    cedar.determining = vec!["forbid-rm".into()];
    cedar.matched.clone_from(&matched);
    let mut rego = engine(
        "rego",
        EngineRole::ForbidOnly {
            outcome: EngineOutcome::Decided(SecondaryDecision::Deny),
        },
    );
    rego.determining = vec!["forbid-rm".into()];
    rego.matched = matched;
    vec![cedar, rego]
}

fn adjudication_with(decision: Decision, engines: Vec<EngineDecision>) -> DerivedDraft {
    draft_about(
        Derived::Adjudication(Adjudication {
            decision,
            engines,
            module_selection: ModuleSelection::NotRecorded,
            ..verdict_selecting(&[])
        }),
        NonEmpty::one(norm_input(1)),
    )
}

#[test]
fn determining_is_the_matched_rules_whose_effect_is_the_decision() {
    let consistent = engines_matching_deny_beside_escalate();
    adjudication_with(Decision::Deny, consistent.clone())
        .commit(DerivedSeq::ZERO)
        .expect("a deny beside an escalate commits");

    // Naming the escalate rule as determining under a Deny is refused.
    let mut widened = consistent.clone();
    widened[0].determining.push("escalate-tunnel".into());
    assert_eq!(
        adjudication_with(Decision::Deny, widened).commit(DerivedSeq::ZERO),
        Err(DerivedIntegrityError::EngineDecisions(
            EngineDecisionsError::DeterminingMismatch { engine: 0 }
        ))
    );

    // Omitting the deny rule is refused too.
    let mut narrowed = consistent.clone();
    narrowed[1].determining.clear();
    assert_eq!(
        adjudication_with(Decision::Deny, narrowed).commit(DerivedSeq::ZERO),
        Err(DerivedIntegrityError::EngineDecisions(
            EngineDecisionsError::DeterminingMismatch { engine: 1 }
        ))
    );

    // An engine that abstained has no decision, so nothing it matched is
    // determining.
    let mut abstained = engine(
        "arc",
        EngineRole::ForbidOnly {
            outcome: EngineOutcome::Abstained {
                reason: AbstainReason::NoRules,
            },
        },
    );
    abstained.matched = vec![MatchedRule::new("pair:0.0", Decision::Allow)];
    abstained.determining = vec!["pair:0.0".into()];
    let mut with_abstained = consistent.clone();
    with_abstained.push(abstained.clone());
    assert_eq!(
        adjudication_with(Decision::Deny, with_abstained.clone()).commit(DerivedSeq::ZERO),
        Err(DerivedIntegrityError::EngineDecisions(
            EngineDecisionsError::DeterminingMismatch { engine: 2 }
        ))
    );
    with_abstained[2].determining.clear();
    adjudication_with(Decision::Deny, with_abstained)
        .commit(DerivedSeq::ZERO)
        .expect("an abstention determines nothing");

    // A rule asking for more than the engine decided contradicts it: a Rego
    // Defer cannot have matched a deny rule, nor an abstention an escalate.
    let mut deferred = engine(
        "rego",
        EngineRole::ForbidOnly {
            outcome: EngineOutcome::Decided(SecondaryDecision::Defer),
        },
    );
    deferred.determining = vec!["escalate-tunnel".into()];
    deferred.matched = vec![
        MatchedRule::new("escalate-tunnel", Decision::Defer),
        MatchedRule::new("forbid-rm", Decision::Deny),
    ];
    let mut cedar_allowed = engine(
        "cedar",
        EngineRole::Permitting {
            decision: Decision::Allow,
        },
    );
    cedar_allowed.determining.clear();
    assert_eq!(
        adjudication_with(Decision::Defer, vec![cedar_allowed.clone(), deferred])
            .commit(DerivedSeq::ZERO),
        Err(DerivedIntegrityError::EngineDecisions(
            EngineDecisionsError::MatchedExceedsDecision { engine: 1 }
        ))
    );
    let mut abstained_escalate = abstained;
    abstained_escalate.determining.clear();
    abstained_escalate.matched = vec![MatchedRule::new("pair:0.0", Decision::Defer)];
    assert_eq!(
        adjudication_with(Decision::Allow, vec![cedar_allowed, abstained_escalate])
            .commit(DerivedSeq::ZERO),
        Err(DerivedIntegrityError::EngineDecisions(
            EngineDecisionsError::MatchedExceedsDecision { engine: 1 }
        ))
    );

    // A writer that recorded no `matched` is not checked against it.
    let mut unrecorded = consistent;
    unrecorded[0].matched.clear();
    unrecorded[0].determining.push("escalate-tunnel".into());
    adjudication_with(Decision::Deny, unrecorded)
        .commit(DerivedSeq::ZERO)
        .expect("no matched, no check");
}

#[test]
fn a_stored_verdict_whose_determining_disagrees_with_matched_is_refused_on_decode() {
    let committed = adjudication_with(Decision::Deny, engines_matching_deny_beside_escalate())
        .commit(DerivedSeq::ZERO)
        .unwrap();
    let stored = serde_json::to_value(&committed).unwrap();
    assert_eq!(
        serde_json::from_value::<DerivedResult>(stored.clone()).unwrap(),
        committed
    );
    let restamped = |mut stored: serde_json::Value| {
        let semantic = serde_json::json!({
            "grade": stored["grade"],
            "lossy": stored["lossy"],
            "body": stored["body"],
        });
        stored["content_digest"] =
            serde_json::to_value(try_jcs_digest(&semantic).unwrap()).unwrap();
        stored
    };
    let mut tampered = stored;
    let path = if tampered["body"].get("data").is_some() {
        "/body/data/engines/0/determining"
    } else {
        "/body/engines/0/determining"
    };
    *tampered
        .pointer_mut(path)
        .expect("cedar's determining is stored") =
        serde_json::json!(["escalate-tunnel", "forbid-rm"]);
    let error = serde_json::from_value::<DerivedResult>(restamped(tampered))
        .expect_err("the disagreement is refused on decode")
        .to_string();
    assert!(error.contains("determining"), "{error}");
}

#[test]
fn a_verdicts_engine_decisions_join_to_its_combined_decision() {
    let cedar = |decision| engine("cedar", EngineRole::Permitting { decision });
    let rego = |outcome| engine("rego", EngineRole::ForbidOnly { outcome });
    let verdict = |decision, engines: Vec<EngineDecision>| {
        draft_about(
            Derived::Adjudication(Adjudication {
                decision,
                engines,
                module_selection: ModuleSelection::NotRecorded,
                ..verdict_selecting(&[])
            }),
            NonEmpty::one(norm_input(1)),
        )
        .commit(DerivedSeq::ZERO)
    };
    let denied_by_rego = rego(EngineOutcome::Decided(SecondaryDecision::Deny));

    let committed = verdict(
        Decision::Deny,
        vec![cedar(Decision::Allow), denied_by_rego.clone()],
    )
    .unwrap();
    let Derived::Adjudication(adjudication) = committed.body() else {
        unreachable!()
    };
    assert!(adjudication.engines.iter().any(|e| e.role
        == EngineRole::Permitting {
            decision: Decision::Allow
        }));
    assert!(verdict(Decision::Deny, Vec::new()).is_ok());
    assert!(
        verdict(
            Decision::Defer,
            vec![
                cedar(Decision::Allow),
                rego(EngineOutcome::Failed(EngineFailureKind::Backend))
            ]
        )
        .is_ok()
    );
    assert_eq!(
        verdict(
            Decision::Allow,
            vec![cedar(Decision::Allow), denied_by_rego.clone()]
        ),
        Err(DerivedIntegrityError::EngineDecisions(
            EngineDecisionsError::DecisionMismatch {
                recorded: Decision::Allow,
                joined: Decision::Deny,
            }
        ))
    );
    assert_eq!(
        verdict(Decision::Deny, vec![denied_by_rego]),
        Err(DerivedIntegrityError::EngineDecisions(
            EngineDecisionsError::PermittingCount { count: 0 }
        ))
    );
    assert!(
        serde_json::from_value::<EngineRole>(
            serde_json::json!({"role": "forbid_only", "outcome": {"outcome": "decided", "data": "allow"}})
        )
        .is_err()
    );
}
