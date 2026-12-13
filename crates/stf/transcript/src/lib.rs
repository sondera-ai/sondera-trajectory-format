//! Transcript layer (L1): immutable source events as captured by hooks, SDKs,
//! gateways, importers, Console reviews, the runtime census, or an OS observer.
//!
//! This crate owns the raw ledger primitive ([`RawEvent`], [`RawEventDraft`],
//! [`RawEventParts`], [`RawEventIntegrityError`]), its capture provenance
//! ([`Writer`], [`WriterTier`], [`Capture`], [`PreTruncation`], [`PeerEvidence`], [`ChainAnchor`],
//! [`RedactionDescriptor`], [`RedactionSpan`]), and the shared identity,
//! digest, sequence, execution attribution, and payload-addressing types
//! ([`Digest`], [`TrajectoryId`], [`StreamId`], [`RawEventId`], [`EventId`],
//! [`DerivedId`], [`ExecutionAttribution`], [`WriterSeq`], [`RawSeq`],
//! [`JsonPointer`]).
//!
//! Normalized trajectory events (L2) and derived results (L3) live one layer up
//! in `sondera-trajectory-record`, so trajectory schema minor versions can
//! advance without changing transcript types, raw IDs, or stored raw bytes.

mod ids;
mod raw;

pub use ids::*;
pub use jiff::Timestamp;
pub use raw::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_event_id_is_deterministic_and_roundtrips_text() {
        let trajectory = TrajectoryId::from_legacy("org-1", "traj-1");
        let stream = StreamId::for_import(trajectory, "claude-code", "session-1");
        let id = RawEventId::for_raw(stream, WriterSeq::new(7));
        assert_eq!(id, RawEventId::for_raw(stream, WriterSeq::new(7)));
        assert_ne!(id, RawEventId::for_raw(stream, WriterSeq::new(8)));
        assert_eq!(id.to_string().parse::<RawEventId>(), Ok(id));
        assert!(id.to_string().parse::<EventId>().is_err());
        assert!(id.to_string().parse::<DerivedId>().is_err());
        assert_eq!(id.as_uuid().get_version_num(), 8);

        let evt = EventId::from_legacy(trajectory, "legacy-1");
        assert_eq!(evt.to_string().parse::<EventId>(), Ok(evt));
        assert!(evt.to_string().parse::<RawEventId>().is_err());

        let drv = DerivedId::from_tagged("sondera.test.drv.v1", &[b"x"]);
        assert_eq!(drv.to_string().parse::<DerivedId>(), Ok(drv));
        assert!(drv.to_string().parse::<EventId>().is_err());
    }

    #[test]
    fn trajectory_for_import_is_deterministic_and_scoped() {
        let a = TrajectoryId::for_import("org-1", "swe-bench", "case-42");
        let b = TrajectoryId::for_import("org-1", "swe-bench", "case-42");
        let other_org = TrajectoryId::for_import("org-2", "swe-bench", "case-42");
        let other_source = TrajectoryId::for_import("org-1", "other-bench", "case-42");
        let other_id = TrajectoryId::for_import("org-1", "swe-bench", "case-43");
        let legacy = TrajectoryId::from_legacy("org-1", "case-42");

        assert_eq!(a, b);
        assert_eq!(a.as_uuid().get_version_num(), 8);
        assert_ne!(a, other_org);
        assert_ne!(a, other_source);
        assert_ne!(a, other_id);
        assert_ne!(a, legacy);
    }

    #[test]
    fn event_id_from_legacy_always_binds_trajectory() {
        let traj_a = TrajectoryId::from_legacy("org-1", "traj-a");
        let traj_b = TrajectoryId::from_legacy("org-2", "traj-b");
        let prefixed_legacy = format!("evt-{}", uuid::Uuid::from_u128(0xdead_beef));

        let a1 = EventId::from_legacy(traj_a, &prefixed_legacy);
        let a2 = EventId::from_legacy(traj_a, &prefixed_legacy);
        let b = EventId::from_legacy(traj_b, &prefixed_legacy);

        assert_eq!(a1, a2);
        assert_ne!(a1, b);
        assert_ne!(a1.to_string(), prefixed_legacy);
        assert_eq!(a1.as_uuid().get_version_num(), 8);
    }

    #[test]
    fn typed_ids_require_prefix_on_json_wire_and_support_bare_uuid_codecs() {
        let uuid = uuid::Uuid::from_u128(0x1234);

        let raw = RawEventId::from_uuid(uuid);
        let evt = EventId::from_uuid(uuid);
        let drv = DerivedId::from_uuid(uuid);

        assert_eq!(
            serde_json::to_value(raw).unwrap(),
            serde_json::json!(format!("raw-{uuid}"))
        );
        assert_eq!(
            serde_json::to_value(evt).unwrap(),
            serde_json::json!(format!("evt-{uuid}"))
        );
        assert_eq!(
            serde_json::to_value(drv).unwrap(),
            serde_json::json!(format!("drv-{uuid}"))
        );

        assert_eq!(
            serde_json::from_value::<RawEventId>(serde_json::json!(format!("raw-{uuid}"))).unwrap(),
            raw
        );
        assert_eq!(
            serde_json::from_value::<EventId>(serde_json::json!(format!("evt-{uuid}"))).unwrap(),
            evt
        );
        assert_eq!(
            serde_json::from_value::<DerivedId>(serde_json::json!(format!("drv-{uuid}"))).unwrap(),
            drv
        );

        // Bare UUIDs are rejected on JSON wire.
        let bare = serde_json::json!(uuid.to_string());
        assert!(serde_json::from_value::<RawEventId>(bare.clone()).is_err());
        assert!(serde_json::from_value::<EventId>(bare.clone()).is_err());
        assert!(serde_json::from_value::<DerivedId>(bare).is_err());

        // Another primitive's prefix is rejected.
        assert!(
            serde_json::from_value::<EventId>(serde_json::json!(format!("raw-{uuid}"))).is_err()
        );
        assert!(
            serde_json::from_value::<DerivedId>(serde_json::json!(format!("evt-{uuid}"))).is_err()
        );
        assert!(serde_json::from_value::<EventId>(serde_json::json!("evt-nope")).is_err());

        // Bare-UUID SQL/BigQuery codecs roundtrip without prefix and reject prefixed strings.
        assert_eq!(raw.to_bare_uuid_string(), uuid.to_string());
        assert_eq!(evt.to_bare_uuid_string(), uuid.to_string());
        assert_eq!(drv.to_bare_uuid_string(), uuid.to_string());
        assert_eq!(RawEventId::parse_bare_uuid(&uuid.to_string()), Ok(raw));
        assert_eq!(EventId::parse_bare_uuid(&uuid.to_string()), Ok(evt));
        assert_eq!(DerivedId::parse_bare_uuid(&uuid.to_string()), Ok(drv));
        assert!(EventId::parse_bare_uuid(&format!("evt-{uuid}")).is_err());
    }

    #[test]
    fn digest_hex_roundtrips_and_rejects_bad_input() {
        let digest = Digest::sha256(b"raw transcript bytes");
        assert_eq!(Digest::from_hex(&digest.to_hex()), Ok(digest));
        assert_eq!(digest.to_string().parse::<Digest>(), Ok(digest));
        assert_eq!(Digest::try_from(digest.as_ref()), Ok(digest));
        assert_eq!(Digest::try_from(&b"short"[..]), Err(DigestBytesError(5)));
        assert_eq!(Digest::from_hex("abcd"), Err(DigestParseError::Length(4)));
        assert_eq!(
            Digest::from_hex(&"z".repeat(64)),
            Err(DigestParseError::NotHex)
        );
    }

    #[test]
    fn trajectory_and_stream_ids_roundtrip_from_str_and_positions_display() {
        let trajectory = TrajectoryId::from_legacy("org-1", "traj-1");
        let stream = StreamId::for_import(trajectory, "claude-code", "session-1");
        assert_eq!(
            trajectory.to_string().parse::<TrajectoryId>(),
            Ok(trajectory)
        );
        assert_eq!(stream.to_string().parse::<StreamId>(), Ok(stream));
        assert_eq!(WriterSeq::from(42).to_string(), "42");
        assert_eq!(RawSeq::from(9).to_string(), "9");
    }

    #[test]
    fn redaction_descriptor_merges_versions_rules_counts_and_spans() {
        let span_a = RedactionSpan {
            start: 0,
            end: 8,
            rule: "a@v1".into(),
        };
        let span_b = RedactionSpan {
            start: 10,
            end: 20,
            rule: "b@v1".into(),
        };
        let edge = RedactionDescriptor {
            redactor_version: Some(1),
            rules: vec!["a@v1".into()],
            replacements: 2,
            spans: vec![span_a.clone()],
        };
        let pass = RedactionDescriptor {
            redactor_version: Some(2),
            rules: vec!["a@v1".into(), "b@v1".into()],
            replacements: 3,
            spans: vec![span_b.clone()],
        };
        assert_eq!(
            edge.merge(pass),
            RedactionDescriptor {
                redactor_version: Some(2),
                rules: vec!["a@v1".into(), "b@v1".into()],
                replacements: 5,
                spans: vec![span_a, span_b],
            }
        );
        assert!(RedactionDescriptor::default().is_empty());
        assert!(
            RedactionDescriptor {
                redactor_version: Some(1),
                ..RedactionDescriptor::default()
            }
            .is_empty()
        );
    }

    #[test]
    fn capture_written_before_additive_fields_still_decodes() {
        let legacy = serde_json::json!({
            "writer_version": "1",
            "envelope_major": 2,
            "hook_config_digest": null,
            "redaction": { "rules": [], "replacements": 0 },
            "truncated": false
        });
        let parsed: Capture = serde_json::from_value(legacy).unwrap();
        assert_eq!(parsed.envelope_major, ENVELOPE_MAJOR);
        assert_eq!(parsed.envelope_minor, 0);
        assert!(parsed.redaction.is_empty());
        assert_eq!(parsed.pre_truncation, None);
        assert_eq!(serde_json::to_value(&parsed).unwrap()["truncated"], false);
    }

    #[test]
    fn capture_round_trips_its_pre_truncation_length_and_digest() {
        let capture = Capture {
            truncated: true,
            pre_truncation: Some(PreTruncation {
                bytes: 9,
                digest: Digest::sha256(b"uncut"),
            }),
            ..Capture::default()
        };
        let wire = serde_json::to_value(&capture).unwrap();
        assert_eq!(wire["pre_truncation"]["bytes"], 9);
        assert_eq!(serde_json::from_value::<Capture>(wire).unwrap(), capture);
    }

    #[test]
    fn writer_console_review_serializes_as_snake_case() {
        assert_eq!(Writer::ConsoleReview.as_str(), "console_review");
        assert_eq!(
            serde_json::to_value(Writer::ConsoleReview).unwrap(),
            serde_json::json!("console_review")
        );
        assert_eq!(
            serde_json::from_value::<Writer>(serde_json::json!("console_review")).unwrap(),
            Writer::ConsoleReview
        );
    }

    #[test]
    fn writer_tiers_match_serde_names_and_cover_all_writers() {
        for tier in [
            WriterTier::Imported,
            WriterTier::SelfReport,
            WriterTier::Review,
            WriterTier::Gateway,
            WriterTier::Substrate,
        ] {
            assert_eq!(
                serde_json::to_value(tier).unwrap(),
                serde_json::json!(tier.as_str())
            );
            assert_eq!(
                serde_json::from_value::<WriterTier>(serde_json::json!(tier.as_str())).unwrap(),
                tier
            );
        }
        for writer in Writer::ALL {
            let expected = match writer {
                Writer::Import => WriterTier::Imported,
                Writer::Daemon | Writer::Sdk | Writer::Census => WriterTier::SelfReport,
                Writer::ConsoleReview => WriterTier::Review,
                Writer::Gateway => WriterTier::Gateway,
                Writer::OsObserver => WriterTier::Substrate,
            };
            assert_eq!(writer.tier(), expected);
        }
    }

    #[test]
    fn raw_event_commit_verify_serde_and_tamper_rejection() {
        let trajectory = TrajectoryId::for_import("org-1", "test", "t-1");
        let stream = StreamId::for_import(trajectory, "daemon", "s-1");
        let now = Timestamp::now();
        let draft = RawEventDraft {
            trajectory,
            seq: RawSeq::new(1),
            stream,
            writer_seq: WriterSeq::new(0),
            writer: Writer::Daemon,
            received_at: Some(now),
            ingested_at: now,
            runtime: "claude-code".into(),
            runtime_version: Some("1.0.0".into()),
            native_kind: "PreToolUse".into(),
            capture: Capture {
                writer_version: "0.1.0".into(),
                envelope_major: ENVELOPE_MAJOR,
                envelope_minor: ENVELOPE_MINOR,
                hook_config_digest: None,
                redaction: RedactionDescriptor::default(),
                truncated: false,
                pre_truncation: None,
            },
            peer: Some(PeerEvidence {
                subject_id: Some("user-1".into()),
                device_id: Some("dev-1".into()),
                peer_addr: None,
                attested: true,
                details: None,
            }),
            payload: br#"{"tool":"bash"}"#.to_vec(),
            sdk_hint: None,
            chain: Some(ChainAnchor {
                prev_hash: None,
                envelope_hash: Some(Digest::sha256(b"env")),
                witness_id: Some("w-1".into()),
                signature: None,
            }),
        };

        let event = RawEvent::commit(draft).unwrap();
        assert_eq!(
            event.event_id(),
            RawEventId::for_raw(stream, WriterSeq::new(0))
        );
        assert_eq!(
            event.content_digest(),
            Digest::sha256(br#"{"tool":"bash"}"#)
        );
        assert_eq!(event.writer(), Writer::Daemon);
        assert_eq!(event.runtime(), "claude-code");
        assert_eq!(event.runtime_version(), Some("1.0.0"));
        assert_eq!(event.native_kind(), "PreToolUse");
        assert_eq!(event.payload(), br#"{"tool":"bash"}"#);
        assert!(event.peer().is_some_and(|p| p.attested));
        assert!(event.chain().is_some());
        event.verify().unwrap();

        // JSON roundtrip verifies on deserialize.
        let json = serde_json::to_value(&event).unwrap();
        let decoded: RawEvent = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(decoded, event);

        // Tampered payload fails deserialize verification.
        let mut bad_payload = json.clone();
        bad_payload["payload"] = serde_json::json!([1, 2, 3]);
        assert!(serde_json::from_value::<RawEvent>(bad_payload).is_err());

        // Tampered event_id fails from_stored verification.
        let mut parts = event.clone().into_parts();
        parts.event_id = RawEventId::for_raw(stream, WriterSeq::new(99));
        assert!(matches!(
            RawEvent::from_stored(parts),
            Err(RawEventIntegrityError::EventIdMismatch { .. })
        ));

        // Tampered content_digest fails from_stored verification.
        let mut parts = event.into_parts();
        parts.content_digest = Digest::sha256(b"different");
        assert!(matches!(
            RawEvent::from_stored(parts),
            Err(RawEventIntegrityError::ContentDigestMismatch { .. })
        ));

        // Oversized payload fails commit.
        let oversized = RawEventDraft {
            trajectory,
            seq: RawSeq::new(2),
            stream,
            writer_seq: WriterSeq::new(1),
            writer: Writer::Import,
            received_at: None,
            ingested_at: now,
            runtime: "test".into(),
            runtime_version: None,
            native_kind: "big".into(),
            capture: Capture::default(),
            peer: None,
            payload: vec![0u8; RAW_PAYLOAD_CAP + 1],
            sdk_hint: None,
            chain: None,
        };
        assert!(matches!(
            RawEvent::commit(oversized),
            Err(RawEventIntegrityError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn raw_event_rejects_inverted_and_out_of_bounds_redaction_spans() {
        let trajectory = TrajectoryId::for_import("org-1", "test", "t-spans");
        let stream = StreamId::for_import(trajectory, "daemon", "s-spans");
        let now = Timestamp::now();
        let make_draft = |spans: Vec<RedactionSpan>| RawEventDraft {
            trajectory,
            seq: RawSeq::new(1),
            stream,
            writer_seq: WriterSeq::new(0),
            writer: Writer::Daemon,
            received_at: Some(now),
            ingested_at: now,
            runtime: "claude-code".into(),
            runtime_version: None,
            native_kind: "PreToolUse".into(),
            capture: Capture {
                writer_version: "0.1.0".into(),
                envelope_major: ENVELOPE_MAJOR,
                envelope_minor: ENVELOPE_MINOR,
                hook_config_digest: None,
                redaction: RedactionDescriptor {
                    redactor_version: Some(4),
                    rules: vec!["github-token@v4".into()],
                    replacements: 1,
                    spans,
                },
                truncated: false,
                pre_truncation: None,
            },
            peer: None,
            payload: br#"{"k":"[REDACTED]"}"#.to_vec(),
            sdk_hint: None,
            chain: None,
        };
        let payload_len = br#"{"k":"[REDACTED]"}"#.len();

        // Valid span passes commit and verify.
        let valid = RawEvent::commit(make_draft(vec![RedactionSpan {
            start: 6,
            end: 16,
            rule: "github-token@v4".into(),
        }]))
        .unwrap();
        valid.verify().unwrap();

        // Inverted span (start > end) fails commit, from_stored, and serde decode.
        assert_eq!(
            RawEvent::commit(make_draft(vec![RedactionSpan {
                start: 10,
                end: 5,
                rule: "github-token@v4".into(),
            }])),
            Err(RawEventIntegrityError::InvalidRedactionSpan {
                start: 10,
                end: 5,
                payload_len,
            })
        );

        let mut bad_parts = valid.clone().into_parts();
        bad_parts.capture.redaction.spans = vec![RedactionSpan {
            start: 10,
            end: 5,
            rule: "github-token@v4".into(),
        }];
        let bad_json = serde_json::to_value(&bad_parts).unwrap();
        assert_eq!(
            RawEvent::from_stored(bad_parts),
            Err(RawEventIntegrityError::InvalidRedactionSpan {
                start: 10,
                end: 5,
                payload_len,
            })
        );
        assert!(serde_json::from_value::<RawEvent>(bad_json).is_err());

        // Span past payload end fails commit, from_stored, and serde decode.
        assert_eq!(
            RawEvent::commit(make_draft(vec![RedactionSpan {
                start: 0,
                end: payload_len + 1,
                rule: "github-token@v4".into(),
            }])),
            Err(RawEventIntegrityError::InvalidRedactionSpan {
                start: 0,
                end: payload_len + 1,
                payload_len,
            })
        );

        let mut oob_parts = valid.into_parts();
        oob_parts.capture.redaction.spans = vec![RedactionSpan {
            start: 0,
            end: payload_len + 1,
            rule: "github-token@v4".into(),
        }];
        let oob_json = serde_json::to_value(&oob_parts).unwrap();
        assert_eq!(
            RawEvent::from_stored(oob_parts),
            Err(RawEventIntegrityError::InvalidRedactionSpan {
                start: 0,
                end: payload_len + 1,
                payload_len,
            })
        );
        assert!(serde_json::from_value::<RawEvent>(oob_json).is_err());
    }

    #[test]
    fn json_pointer_escapes_and_validates_rfc6901_tokens() {
        let ptr = JsonPointer::root().push("a/b").push("c~d");
        assert_eq!(ptr.as_str(), "/a~1b/c~0d");
        assert_eq!(ptr.tokens().collect::<Vec<_>>(), ["a/b", "c~d"]);
        assert_eq!(
            JsonPointer::root()
                .push("~1")
                .push("")
                .tokens()
                .collect::<Vec<_>>(),
            ["~1", ""]
        );
        assert_eq!(JsonPointer::root().tokens().count(), 0);
        assert_eq!(JsonPointer::parse("/a~1b/c~0d"), Ok(ptr));
        assert_eq!(
            JsonPointer::parse("no-leading-slash"),
            Err(JsonPointerError::MissingLeadingSlash)
        );
        assert_eq!(
            JsonPointer::parse("/bad~2escape"),
            Err(JsonPointerError::InvalidEscape)
        );
        assert_eq!(
            JsonPointer::parse("/trailing~"),
            Err(JsonPointerError::InvalidEscape)
        );
        assert_eq!(JsonPointer::parse(""), Ok(JsonPointer::root()));
    }

    #[test]
    fn raw_event_rejects_unsupported_envelope_major_and_overlapping_spans() {
        let trajectory = TrajectoryId::from_legacy("org-1", "traj-env");
        let stream = StreamId::for_import(trajectory, "test", "s1");
        let base_draft = |envelope_major: u32, spans: Vec<RedactionSpan>| RawEventDraft {
            trajectory,
            seq: RawSeq::new(0),
            stream,
            writer_seq: WriterSeq::new(0),
            writer: Writer::Import,
            received_at: None,
            ingested_at: Timestamp::now(),
            runtime: "test".into(),
            runtime_version: None,
            native_kind: "line".into(),
            capture: Capture {
                envelope_major,
                redaction: RedactionDescriptor {
                    spans,
                    ..RedactionDescriptor::default()
                },
                ..Capture::default()
            },
            peer: None,
            payload: b"0123456789".to_vec(),
            sdk_hint: None,
            chain: None,
        };

        assert_eq!(
            RawEvent::commit(base_draft(0, vec![])),
            Err(RawEventIntegrityError::UnsupportedEnvelopeMajor {
                found: 0,
                max_supported: ENVELOPE_MAJOR,
            })
        );
        assert_eq!(
            RawEvent::commit(base_draft(ENVELOPE_MAJOR + 1, vec![])),
            Err(RawEventIntegrityError::UnsupportedEnvelopeMajor {
                found: ENVELOPE_MAJOR + 1,
                max_supported: ENVELOPE_MAJOR,
            })
        );
        assert!(RawEvent::commit(base_draft(1, vec![])).is_ok());
        assert!(RawEvent::commit(base_draft(ENVELOPE_MAJOR, vec![])).is_ok());

        let overlapping = vec![
            RedactionSpan {
                start: 0,
                end: 5,
                rule: "r1".into(),
            },
            RedactionSpan {
                start: 4,
                end: 8,
                rule: "r2".into(),
            },
        ];
        assert!(matches!(
            RawEvent::commit(base_draft(ENVELOPE_MAJOR, overlapping)),
            Err(RawEventIntegrityError::InvalidRedactionSpan { .. })
        ));
    }

    #[test]
    fn truncate_redacted_to_cap_syncs_replacements_and_rules_with_kept_prefix() {
        let mut redaction = RedactionDescriptor {
            redactor_version: Some(6),
            rules: vec!["r1@v6".into(), "r2@v6".into()],
            replacements: 2,
            spans: vec![
                RedactionSpan {
                    start: 0,
                    end: 4,
                    rule: "r1@v6".into(),
                },
                RedactionSpan {
                    start: 10,
                    end: 14,
                    rule: "r2@v6".into(),
                },
            ],
        };
        let (out, pre) = truncate_redacted_to_cap(b"0123456789012345".to_vec(), 8, &mut redaction);
        assert!(pre.is_some());
        assert_eq!(out.len(), 8);
        assert_eq!(redaction.spans.len(), 1);
        assert_eq!(redaction.replacements, 1);
        assert_eq!(redaction.rules, vec!["r1@v6"]);
        assert_eq!(redaction.redactor_version, Some(6));
    }
}
