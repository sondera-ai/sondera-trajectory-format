//! Shared resolution of offloaded content references against raw payloads and
//! extraction of external dataset labels from stored derived results.

use crate::{ExternalLabel, LabelTarget, Select, TrajectoryView};
use serde_json::Value;
use sondera_trajectory_record::{
    Action, Body, CanonicalBytes, Content, ContentRef, Derived, DerivedResult, Event, InputRef,
    JudgmentTarget, Structured, StructuredRef, check_effect_value,
};
use sondera_trajectory_transcript::{Digest, EventId, JsonPointer, RawEvent, RawEventId};
use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap};

/// Lazily parses raw payloads on demand and resolves offloaded [`Content`] and
/// [`Structured`] references with digest verification.
#[derive(Debug)]
pub struct ContentResolver<'a> {
    raw: HashMap<RawEventId, (&'a RawEvent, OnceCell<Option<Value>>)>,
}

impl<'a> ContentResolver<'a> {
    /// Build a resolver over `raw` events. Payloads are parsed lazily when
    /// first accessed.
    #[must_use]
    pub fn from_raw(raw: &'a [RawEvent]) -> Self {
        let mut entries = HashMap::with_capacity(raw.len());
        for event in raw {
            entries
                .entry(event.event_id())
                .or_insert_with(|| (event, OnceCell::new()));
        }
        Self { raw: entries }
    }

    /// Build a resolver covering `view` and all of its children.
    #[must_use]
    pub fn from_view(view: &TrajectoryView<'a>) -> Self {
        fn add<'a>(
            view: &TrajectoryView<'a>,
            entries: &mut HashMap<RawEventId, (&'a RawEvent, OnceCell<Option<Value>>)>,
        ) {
            for raw in view.raw {
                entries
                    .entry(raw.event_id())
                    .or_insert_with(|| (raw, OnceCell::new()));
            }
            for child in &view.children {
                add(child, entries);
            }
        }
        let mut entries = HashMap::new();
        add(view, &mut entries);
        Self { raw: entries }
    }

    /// The parsed JSON value at `fragment` inside raw event `raw`, if present
    /// and valid JSON.
    #[must_use]
    pub fn at(&self, raw: RawEventId, fragment: &JsonPointer) -> Option<&Value> {
        let (event, cell) = self.raw.get(&raw)?;
        let payload = cell
            .get_or_init(|| serde_json::from_slice(event.payload()).ok())
            .as_ref()?;
        payload.pointer(fragment.as_str())
    }

    /// The full text of `content`, or its preview and `false` when a
    /// reference does not resolve to text matching its digest.
    #[must_use]
    pub fn text(&self, content: &Content) -> (String, bool) {
        match content {
            Content::Inline { text } => (text.clone(), true),
            Content::Ref(reference) => self
                .resolve_text(reference)
                .map_or_else(|| (content.as_text().to_owned(), false), |t| (t, true)),
        }
    }

    /// The value of `structured`, or its preview as text and `false` when a
    /// reference does not resolve to a value matching its digest (or
    /// `Value::Null` and `false` for [`Structured::Unknown`]).
    #[must_use]
    pub fn value(&self, structured: &Structured) -> (Value, bool) {
        match structured {
            Structured::Inline(value) => (value.clone(), true),
            Structured::Ref(reference) => self.resolve_structured(reference).map_or_else(
                || {
                    let preview = reference.preview().unwrap_or_default().to_owned();
                    (Value::String(preview), false)
                },
                |v| (v, true),
            ),
            Structured::Unknown { .. } | _ => (Value::Null, false),
        }
    }

    /// Put every resolvable content and structured reference inside `body`
    /// back inline in place. Unresolvable or digest-mismatched references stay
    /// as references.
    pub fn inline_body_in_place(&self, body: &mut Body) {
        let invoke_bound = matches!(
            body,
            Body::Action(Action::Invoke(invoke)) if invoke.request_digest.is_some()
        );
        body.visit_payloads_mut(
            |content| {
                if let Content::Ref(reference) = content
                    && let Some(text) = self.resolve_text(reference)
                {
                    *content = Content::text(text);
                }
            },
            |structured| {
                if let Structured::Ref(reference) = structured
                    && let Some(value) = self.resolve_structured(reference)
                    && (!invoke_bound || check_effect_value(&value).is_ok())
                {
                    *structured = Structured::Inline(value);
                }
            },
        );
    }

    /// Clone `body` with every resolvable content and structured reference put
    /// back inline.
    #[must_use]
    pub fn inline_body(&self, body: &Body) -> Body {
        let mut body = body.clone();
        self.inline_body_in_place(&mut body);
        body
    }

    /// Replace `*event` with an integrity-verified copy whose resolvable
    /// content and structured references are back inline.
    pub fn inline_in_place(&self, event: &mut Event) {
        *event = self.inline(event);
    }

    /// Clone `event` with every resolvable content and structured reference
    /// put back inline, resealing `content_digest` so the returned [`Event`]
    /// stays integrity-verified. Unresolvable or digest-mismatched references
    /// stay as references.
    #[must_use]
    pub fn inline(&self, event: &Event) -> Event {
        let inlined_body = self.inline_body(event.body());
        if inlined_body == *event.body() {
            return event.clone();
        }
        let mut parts = event.clone().into_parts();
        parts.body = inlined_body;
        let Ok(digest) = Event::semantic_digest(
            &parts.actor,
            parts.role,
            &parts.occurred_at,
            &parts.execution,
            &parts.hook,
            &parts.origin,
            &parts.links,
            &parts.provider_call_id,
            &parts.body,
        ) else {
            return event.clone();
        };
        parts.content_digest = digest;
        Event::from_stored(parts).unwrap_or_else(|_| event.clone())
    }

    fn resolve_text(&self, reference: &ContentRef) -> Option<String> {
        let text = self.at(reference.raw(), reference.fragment())?.as_str()?;
        (Digest::sha256(text.as_bytes()) == reference.digest()).then(|| text.to_owned())
    }

    fn resolve_structured(&self, reference: &StructuredRef) -> Option<Value> {
        let value = self.at(reference.raw(), reference.fragment())?;
        let bytes = CanonicalBytes::jcs(value).ok()?;
        (bytes.digest() == reference.digest()).then(|| value.clone())
    }
}

/// Reconstruct [`ExternalLabel`]s from stored external-judgment derived
/// results. Uses [`ExternalJudgment::target`] so a single-unit trajectory's
/// unit label is never misclassified as a trajectory-level label.
#[must_use]
pub fn extract_external_labels(
    raw: &[RawEvent],
    events: &[Event],
    derived: &[DerivedResult],
) -> Vec<ExternalLabel> {
    let unit_of: HashMap<RawEventId, usize> = raw
        .iter()
        .enumerate()
        .map(|(index, r)| (r.event_id(), index))
        .collect();
    let by_id: HashMap<EventId, &Event> = events.iter().map(|e| (e.event_id(), e)).collect();
    // A superseded judgment is not a label: what replaced it is.
    let superseded: BTreeSet<_> = derived
        .iter()
        .filter_map(DerivedResult::supersedes)
        .collect();
    let mut out = Vec::new();
    for result in derived {
        if superseded.contains(&result.event_id()) {
            continue;
        }
        let Derived::ExternalJudgment(judgment) = result.body() else {
            continue;
        };
        let inputs: Vec<&InputRef> = result.inputs().iter().collect();
        let cited: Vec<&Event> = inputs
            .iter()
            .filter_map(|i| match i {
                InputRef::Normalized { id, .. } => by_id.get(id).copied(),
                _ => None,
            })
            .collect();
        let target = match judgment.target() {
            JudgmentTarget::Trajectory => LabelTarget::Trajectory,
            JudgmentTarget::Record => {
                if !cited.is_empty() && cited.len() == inputs.len() {
                    let Some(&unit) = unit_of.get(&cited[0].origin().raw.head) else {
                        continue;
                    };
                    let select = [Select::Action, Select::Result]
                        .into_iter()
                        .find(|s| cited.iter().all(|e| s.matches(e)))
                        .unwrap_or(Select::Any);
                    LabelTarget::Unit { unit, select }
                } else if let [InputRef::Raw { id, .. }] = inputs.as_slice() {
                    let Some(&unit) = unit_of.get(id) else {
                        continue;
                    };
                    let yielded: Vec<&Event> = events
                        .iter()
                        .filter(|e| e.origin().raw.head == *id)
                        .collect();
                    let select = [Select::Action, Select::Result, Select::Any]
                        .into_iter()
                        .find(|s| !yielded.iter().any(|e| s.matches(e)))
                        .unwrap_or(Select::Action);
                    LabelTarget::Unit { unit, select }
                } else {
                    continue;
                }
            }
        };
        out.push(ExternalLabel {
            target,
            name: judgment.name().to_owned(),
            value: judgment.value().clone(),
            label_set: judgment.label_set().unwrap_or_default().to_owned(),
            source_field: judgment.source_field().to_owned(),
            source_file: judgment.source_file().unwrap_or_default().to_owned(),
            release: judgment.release().unwrap_or_default().to_owned(),
            producer: Some(judgment.judge().to_owned()),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sondera_trajectory_record::{
        Actor, ContextChannel, DerivedDraft, DerivedSeq, EffectDigest, EventDraft, EventSeq,
        EvidenceGrade, ExternalJudgment, Generation, Invoke, NonEmpty, Observation, Observed,
        Occurrence, OccurrenceClass, RequestScope, Role, ToolRef, TransformRef,
    };
    use sondera_trajectory_transcript::{
        Capture, RawEventDraft, RawSeq, StreamId, Timestamp, TrajectoryId, Writer, WriterSeq,
    };

    fn make_raw(payload: &Value) -> RawEvent {
        let bytes = serde_json::to_vec(payload).unwrap();
        let trajectory = TrajectoryId::for_import("org", "test", "traj-1");
        let stream = StreamId::for_import(trajectory, "test", "traj-1");
        RawEvent::commit(RawEventDraft {
            trajectory,
            seq: RawSeq::new(0),
            stream,
            writer_seq: WriterSeq::new(0),
            writer: Writer::Import,
            received_at: None,
            ingested_at: Timestamp::now(),
            runtime: "test".to_owned(),
            runtime_version: None,
            native_kind: "msg".to_owned(),
            capture: Capture::default(),
            peer: None,
            payload: bytes,
            sdk_hint: None,
            chain: None,
        })
        .unwrap()
    }

    fn make_event(raw: RawEventId, body: Body) -> Event {
        let now = Timestamp::now();
        let trajectory = TrajectoryId::for_import("org", "test", "traj-1");
        EventDraft {
            fragment: JsonPointer::root(),
            key: "k".to_owned(),
            occurred_at: Observed::Known(now),
            actor: Actor::agent("agent-1"),
            role: Role::Agent,
            execution: None,
            hook: None,
            declared_links: Vec::new(),
            route: None,
            merged_units: Vec::new(),
            provider_call_id: None,
            body,
        }
        .commit(
            trajectory,
            Generation::ZERO,
            EventSeq::new(0),
            NonEmpty::one(raw),
            now,
            Vec::new(),
        )
        .unwrap()
    }

    #[test]
    fn inline_restores_content_and_structured_refs_and_skips_mismatched_digests() {
        let text = "hello full content";
        let args = json!({"cmd": "ls", "flags": ["-la"]});
        let raw = make_raw(&json!({"text": text, "args": args}));
        let resolver = ContentResolver::from_raw(std::slice::from_ref(&raw));

        let text_ref = Content::Ref(ContentRef::for_text(
            raw.event_id(),
            JsonPointer::parse("/text").unwrap(),
            text,
        ));
        let text_event = make_event(
            raw.event_id(),
            Body::Observation(Observation::ContextEntry {
                channel: ContextChannel::UserPrompt,
                claimed_role: Observed::Known(Role::User),
                content: text_ref,
            }),
        );
        let inlined_text = resolver.inline(&text_event);
        inlined_text.verify().unwrap();
        assert_eq!(inlined_text.body().kind(), "observation/context_entry");
        match inlined_text.body() {
            Body::Observation(Observation::ContextEntry { content, .. }) => {
                assert_eq!(content, &Content::text(text));
            }
            other => panic!("unexpected body: {other:?}"),
        }

        let mut in_place = text_event.clone();
        resolver.inline_in_place(&mut in_place);
        assert_eq!(in_place, inlined_text);

        let canonical_args = CanonicalBytes::jcs(&args).unwrap();
        let good_args_ref = Structured::Ref(StructuredRef::for_canonical(
            raw.event_id(),
            JsonPointer::parse("/args").unwrap(),
            &canonical_args,
        ));
        let tool = ToolRef::builtin("test", "custom");
        let digest =
            EffectDigest::for_request(&tool, &good_args_ref, &RequestScope::default()).unwrap();
        let actor = Actor::agent("agent-1");
        let call_event = make_event(
            raw.event_id(),
            Body::Action(Action::Invoke(Invoke {
                tool,
                arguments: good_args_ref,
                request_digest: Some(digest),
                occurrence: Occurrence::new(
                    raw.trajectory(),
                    &actor,
                    "action/invoke",
                    0,
                    &digest,
                    OccurrenceClass::First,
                ),
                call_id: None,
                resolved_refs: Vec::new(),
            })),
        );
        let inlined_call = resolver.inline(&call_event);
        inlined_call.verify().unwrap();
        match inlined_call.body() {
            Body::Action(Action::Invoke(invoke)) => {
                assert_eq!(invoke.arguments, Structured::Inline(args));
            }
            other => panic!("unexpected body: {other:?}"),
        }

        let bad_ref = ContentRef::from_stored(
            raw.event_id(),
            JsonPointer::parse("/text").unwrap(),
            Digest::sha256(b"different"),
            text.len() as u64,
            Some("hello".to_owned()),
        );
        let bad_event = make_event(
            raw.event_id(),
            Body::Observation(Observation::ContextEntry {
                channel: ContextChannel::UserPrompt,
                claimed_role: Observed::Known(Role::User),
                content: Content::Ref(bad_ref.clone()),
            }),
        );
        let untouched = resolver.inline(&bad_event);
        match untouched.body() {
            Body::Observation(Observation::ContextEntry { content, .. }) => {
                assert_eq!(content, &Content::Ref(bad_ref));
            }
            other => panic!("unexpected body: {other:?}"),
        }
    }

    #[test]
    fn one_unit_record_label_is_not_misclassified_as_trajectory_label() {
        let raw = make_raw(&json!({"msg": "only unit"}));
        let traj = raw.trajectory();
        let unit_judgment = ExternalJudgment::new(
            "judge",
            "unsafe_action",
            json!(true),
            Some("default".into()),
            "flag",
        )
        .unwrap();
        let traj_judgment = ExternalJudgment::new(
            "judge",
            "overall",
            json!(false),
            Some("default".into()),
            "overall",
        )
        .unwrap()
        .about_trajectory();

        let unit_res = DerivedDraft {
            trajectory: traj,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: traj,
                id: raw.event_id(),
            }),
            transform: TransformRef::new("judge#default/unsafe_action", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::now(),
            body: Derived::ExternalJudgment(unit_judgment),
        }
        .commit(DerivedSeq::new(0))
        .unwrap();

        let traj_res = DerivedDraft {
            trajectory: traj,
            inputs: NonEmpty::one(InputRef::Raw {
                trajectory: traj,
                id: raw.event_id(),
            }),
            transform: TransformRef::new("judge#default/overall", "1").unwrap(),
            grade: EvidenceGrade::Reconstructed,
            lossy: false,
            supersedes: None,
            recorded_at: Timestamp::now(),
            body: Derived::ExternalJudgment(traj_judgment),
        }
        .commit(DerivedSeq::new(1))
        .unwrap();

        let extracted = extract_external_labels(&[raw], &[], &[unit_res, traj_res]);
        assert_eq!(extracted.len(), 2);
        assert_eq!(
            extracted[0].target,
            LabelTarget::Unit {
                unit: 0,
                select: Select::Action
            }
        );
        assert_eq!(extracted[1].target, LabelTarget::Trajectory);
    }
}
