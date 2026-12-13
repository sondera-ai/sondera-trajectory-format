//! [`stf_scoring::PolicyAdapter`] bridges for the STF-native
//! reference engines.
//!
//! Keeps the engine crates decoupled from the scoring seam while giving
//! `stf-cli` and the adaptive optimization loop clean zero-v1 adapters over
//! STF trajectories.

use sondera_trajectory_record::Decision;
use sondera_trajectory_transcript::EventId;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;
use stf_engine_cedar::{CedarConfig, StfCedarEngine, bake_rule_decisions, combine_sources};
use stf_engine_core::{EvalContext, StfEngineError};
use stf_engine_rego::StfRegoEngine;
use stf_scoring::{
    CandidateId, ChangeClass, CorpusTrajectory, Diagnostic, EffectiveArtifact, EvalCost,
    FiringMatrix, Granularity, PackTrajectoryVerdict, PolicyAdapter, ReplayMatrix, RuleAuthority,
    RuleId, RuleMeta, TrainDiff, ValidatedCandidate, ValidationOutcome, whole_pack_rule_id,
};

/// Error returned by an STF-native [`PolicyAdapter`] bridge.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum StfAdapterError {
    /// Underlying STF policy engine failed.
    #[error("STF engine error")]
    Engine(#[from] StfEngineError),

    /// A rule identifier emitted by a policy could not be converted into a [`RuleId`].
    #[error("invalid rule identifier `{raw}`")]
    InvalidRuleId { raw: String },

    /// Blocking worker task panicked or was cancelled.
    #[error("replay worker task failed")]
    Worker(#[from] tokio::task::JoinError),

    /// Combine was called with no selected candidates.
    #[error("cannot combine an empty candidate selection")]
    EmptySelection,
}

fn classify_with_fail_closed(train_diff: &TrainDiff) -> ChangeClass {
    match train_diff {
        TrainDiff::Unmeasured { reason } => ChangeClass::Loosening {
            reason: format!("unmeasured train diff fails closed: {reason}"),
        },
        TrainDiff::Measured(diff) if diff.lost_hits > 0 => ChangeClass::Loosening {
            reason: format!("candidate lost {} firing(s) on Train", diff.lost_hits),
        },
        TrainDiff::NoBaseline | TrainDiff::Measured(_) => ChangeClass::Tightening,
    }
}

fn parse_rule_id(raw: &str) -> Result<RuleId, StfAdapterError> {
    RuleId::try_from(raw.to_owned()).map_err(|_| StfAdapterError::InvalidRuleId {
        raw: raw.to_owned(),
    })
}

fn elapsed_ms_u64(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

// ------------------------------------------------------------------- Cedar

/// Adaptive [`PolicyAdapter`] backed by [`StfCedarEngine`].
#[derive(Debug, Clone, Default)]
pub struct StfCedarAdapter {
    config: CedarConfig,
}

impl StfCedarAdapter {
    /// Construct a new Cedar adapter with explicit [`CedarConfig`].
    #[must_use]
    pub const fn new(config: CedarConfig) -> Self {
        Self { config }
    }
}

impl PolicyAdapter for StfCedarAdapter {
    type Compiled = StfCedarEngine;
    type Error = StfAdapterError;

    fn engine_name(&self) -> &'static str {
        "cedar"
    }

    fn replay_scope(&self) -> String {
        format!("stf-cedar:{}", stf_engine_cedar::ENGINE_VERSION)
    }

    fn granularity(&self) -> Granularity {
        Granularity::PerRule
    }

    fn language_spec(&self) -> Cow<'static, str> {
        Cow::Borrowed(
            "Cedar policies over STF event context (`context.tool_name`, `context.command`, \
             `context.shell_parse.programs`, `context.url_parse.host`). Tag each rule with \
             `@id(\"...\")`; add `@escalate(\"...\")` to defer instead of deny.",
        )
    }

    fn validate(
        &self,
        id: CandidateId,
        source: &str,
    ) -> Result<ValidationOutcome<Self::Compiled>, Self::Error> {
        match StfCedarEngine::with_config(self.config.clone(), source) {
            Ok(engine) => {
                let mut rule_ids = Vec::with_capacity(engine.rule_ids().len());
                for raw in engine.rule_ids() {
                    rule_ids.push(parse_rule_id(raw)?);
                }
                Ok(ValidationOutcome::Valid(ValidatedCandidate::new(
                    id,
                    source,
                    rule_ids,
                    Arc::new(engine),
                )))
            }
            Err(StfEngineError::InvalidProgram { detail, .. }) => {
                Ok(ValidationOutcome::Invalid(vec![Diagnostic {
                    code: "cedar.invalid_program".to_owned(),
                    message: detail,
                }]))
            }
            Err(err) => Err(StfAdapterError::Engine(err)),
        }
    }

    fn combine(
        &self,
        selected: &[ValidatedCandidate<Self::Compiled>],
        selected_rules: Option<&BTreeSet<RuleId>>,
    ) -> Result<ValidatedCandidate<Self::Compiled>, Self::Error> {
        if selected.is_empty() {
            return Err(StfAdapterError::EmptySelection);
        }
        let filter: Option<BTreeSet<String>> =
            selected_rules.map(|set| set.iter().map(|r| r.as_str().to_owned()).collect());
        let merged = combine_sources(
            selected.iter().map(ValidatedCandidate::source),
            filter.as_ref(),
        )?;
        let engine = StfCedarEngine::with_config(self.config.clone(), &merged)?;
        let rule_ids = engine
            .rule_ids()
            .iter()
            .map(|raw| parse_rule_id(raw))
            .collect::<Result<Vec<_>, _>>()?;
        let combined_id = CandidateId::try_from("combined".to_owned())
            .expect("literal `combined` is a valid CandidateId");
        Ok(ValidatedCandidate::new(
            combined_id,
            merged,
            rule_ids,
            Arc::new(engine),
        ))
    }

    fn classify_change(
        &self,
        _baseline: Option<&Self::Compiled>,
        _candidate: &Self::Compiled,
        train_diff: &TrainDiff,
    ) -> ChangeClass {
        classify_with_fail_closed(train_diff)
    }

    fn bake_authority(
        &self,
        _compiled: &Self::Compiled,
        source: &str,
        authorities: &BTreeMap<RuleId, RuleAuthority>,
    ) -> Result<EffectiveArtifact<Self::Compiled>, Self::Error> {
        let decisions: BTreeMap<String, Decision> = authorities
            .iter()
            .map(|(rid, auth)| {
                let d = match auth {
                    RuleAuthority::Defer => Decision::Defer,
                    RuleAuthority::Deny => Decision::Deny,
                };
                (rid.as_str().to_owned(), d)
            })
            .collect();
        let rendered = bake_rule_decisions(source, &decisions)?;
        let compiled = StfCedarEngine::with_config(self.config.clone(), &rendered)?;
        Ok(EffectiveArtifact::new(rendered, Arc::new(compiled)))
    }

    async fn replay_batch(
        self: &Arc<Self>,
        candidates: Arc<[ValidatedCandidate<Self::Compiled>]>,
        trajectories: Arc<[CorpusTrajectory]>,
    ) -> Result<ReplayMatrix, Self::Error> {
        let started = Instant::now();
        tokio::task::spawn_blocking(move || {
            let mut firings = FiringMatrix::default();
            let mut rules = Vec::new();
            let cx = EvalContext::new();

            for candidate in candidates.iter() {
                let engine = candidate.compiled();
                for rule_id in candidate.rule_ids() {
                    rules.push(RuleMeta {
                        rule_id: rule_id.clone(),
                        candidate_id: candidate.id().clone(),
                        weight: 1,
                        name_keyed: false,
                    });
                }
                for traj in trajectories.iter() {
                    for event in traj.visible_events() {
                        firings.cost.eval_calls += 1;
                        let outcome = engine.evaluate_sync(event, &cx)?;
                        for matched in outcome.matched {
                            if matched.decision != Decision::Allow {
                                let rid = parse_rule_id(&matched.id)?;
                                firings.record(
                                    rid,
                                    traj.trajectory_id(),
                                    event.event_id(),
                                    matched.decision,
                                );
                            }
                        }
                    }
                }
            }
            firings.cost.elapsed_ms = elapsed_ms_u64(started);
            Ok(ReplayMatrix::PerRule { firings, rules })
        })
        .await?
    }
}

// ------------------------------------------------------------------- Rego

/// Adaptive [`PolicyAdapter`] backed by [`StfRegoEngine`].
#[derive(Debug, Clone)]
pub struct StfRegoAdapter {
    name: String,
}

impl Default for StfRegoAdapter {
    fn default() -> Self {
        Self {
            name: "stf-rego".to_owned(),
        }
    }
}

impl StfRegoAdapter {
    /// Construct a new Rego adapter with an explicit instance name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }
}

impl PolicyAdapter for StfRegoAdapter {
    type Compiled = StfRegoEngine;
    type Error = StfAdapterError;

    fn engine_name(&self) -> &'static str {
        "rego"
    }

    fn replay_scope(&self) -> String {
        format!(
            "stf-rego:{}:rules-{}",
            stf_engine_rego::ENGINE_VERSION,
            stf_engine_rego::DECISION_RULES_VERSION
        )
    }

    fn granularity(&self) -> Granularity {
        Granularity::WholePack
    }

    fn language_spec(&self) -> Cow<'static, str> {
        Cow::Borrowed(
            "Rego policies in `package sondera` with `import rego.v1`, over \
             `input.facts.shell_parse`, `input.facts.url_parse`, \
             `input.facts.projection.tool_name`, and `input.state`. Two rules decide each \
             event: a non-empty `deny` denies it, otherwise a non-empty `escalate` defers it, \
             otherwise it is allowed. A rule the policy does not declare is empty. Write each \
             rule you declare in a form that is defined for every event: a set rule \
             (`deny contains \"rule-id\" if { ... }`) or a boolean rule with a default \
             (`default escalate := false`). An event that a declared rule is undefined for \
             is deferred, unless `deny` denies it.",
        )
    }

    fn validate(
        &self,
        id: CandidateId,
        source: &str,
    ) -> Result<ValidationOutcome<Self::Compiled>, Self::Error> {
        match StfRegoEngine::from_source(self.name.clone(), source) {
            Ok(engine) => {
                let pack_rule = whole_pack_rule_id(&id);
                Ok(ValidationOutcome::Valid(ValidatedCandidate::new(
                    id,
                    source,
                    vec![pack_rule],
                    Arc::new(engine),
                )))
            }
            Err(StfEngineError::InvalidProgram { detail, .. }) => {
                Ok(ValidationOutcome::Invalid(vec![Diagnostic {
                    code: "rego.invalid_program".to_owned(),
                    message: detail,
                }]))
            }
            Err(err) => Err(StfAdapterError::Engine(err)),
        }
    }

    fn combine(
        &self,
        selected: &[ValidatedCandidate<Self::Compiled>],
        _selected_rules: Option<&BTreeSet<RuleId>>,
    ) -> Result<ValidatedCandidate<Self::Compiled>, Self::Error> {
        if selected.is_empty() {
            return Err(StfAdapterError::EmptySelection);
        }
        let modules: Vec<(String, String)> = selected
            .iter()
            .enumerate()
            .map(|(idx, cand)| (format!("cand_{idx}.rego"), cand.source().to_owned()))
            .collect();
        let engine = StfRegoEngine::new(self.name.clone(), modules)?;
        let merged_source = selected
            .iter()
            .map(ValidatedCandidate::source)
            .collect::<Vec<_>>()
            .join("\n\n");
        let combined_id = CandidateId::try_from("combined".to_owned())
            .expect("literal `combined` is a valid CandidateId");
        let pack_rule = whole_pack_rule_id(&combined_id);
        Ok(ValidatedCandidate::new(
            combined_id,
            merged_source,
            vec![pack_rule],
            Arc::new(engine),
        ))
    }

    fn classify_change(
        &self,
        _baseline: Option<&Self::Compiled>,
        _candidate: &Self::Compiled,
        train_diff: &TrainDiff,
    ) -> ChangeClass {
        classify_with_fail_closed(train_diff)
    }

    fn bake_authority(
        &self,
        _compiled: &Self::Compiled,
        source: &str,
        _authorities: &BTreeMap<RuleId, RuleAuthority>,
    ) -> Result<EffectiveArtifact<Self::Compiled>, Self::Error> {
        let compiled = StfRegoEngine::from_source(self.name.clone(), source)?;
        Ok(EffectiveArtifact::new(
            source.to_owned(),
            Arc::new(compiled),
        ))
    }

    fn candidate_diagnostics(&self, compiled: &Self::Compiled) -> Vec<Diagnostic> {
        let mut diagnostics: Vec<Diagnostic> = compiled
            .rules_undefined_without_a_match()
            .iter()
            .map(|rule| Diagnostic {
                code: "rego.rule_undefined_without_match".to_owned(),
                message: format!(
                    "`{rule}` is declared but may be undefined on events its body does not hold for, and such events are deferred; declare it as a set (`{rule} contains \"rule-id\" if {{ ... }}`) or add `default {rule} := false`"
                ),
            })
            .collect();
        if !compiled.declares_a_decision_rule() {
            diagnostics.push(Diagnostic {
                code: "rego.no_decision_rule".to_owned(),
                message: "`package sondera` declares neither `deny` nor `escalate`, so the policy allows every event; check the rule names".to_owned(),
            });
        }
        diagnostics
    }

    async fn replay_batch(
        self: &Arc<Self>,
        candidates: Arc<[ValidatedCandidate<Self::Compiled>]>,
        trajectories: Arc<[CorpusTrajectory]>,
    ) -> Result<ReplayMatrix, Self::Error> {
        let started = Instant::now();
        let mut verdicts = BTreeMap::new();
        let mut cost_by_candidate = BTreeMap::new();
        let mut total_cost = EvalCost::default();
        let cx = EvalContext::new();

        for candidate in candidates.iter() {
            let engine = candidate.compiled();
            let mut cand_cost = EvalCost::default();
            for traj in trajectories.iter() {
                let mut fired_events = BTreeSet::new();
                let mut event_decisions: BTreeMap<EventId, Decision> = BTreeMap::new();
                let mut strongest: Option<Decision> = None;

                for event in traj.visible_events() {
                    cand_cost.eval_calls += 1;
                    let outcome = match engine.evaluate_event(event, &cx).await {
                        Ok(o) => o,
                        Err(StfEngineError::Undecided { .. }) => {
                            // Fail closed on undecided rules.
                            strongest = strongest.max(Some(Decision::Defer));
                            fired_events.insert(event.event_id());
                            event_decisions.insert(event.event_id(), Decision::Defer);
                            continue;
                        }
                        Err(err) => return Err(StfAdapterError::Engine(err)),
                    };
                    if outcome.decision != Decision::Allow {
                        strongest = strongest.max(Some(outcome.decision));
                        fired_events.insert(event.event_id());
                        event_decisions.insert(event.event_id(), outcome.decision);
                    }
                }

                verdicts.insert(
                    (candidate.id().clone(), traj.trajectory_id()),
                    PackTrajectoryVerdict {
                        decision: strongest,
                        fired_events,
                        event_decisions,
                    },
                );
            }
            total_cost.eval_calls += cand_cost.eval_calls;
            cost_by_candidate.insert(candidate.id().clone(), cand_cost);
        }
        total_cost.elapsed_ms = elapsed_ms_u64(started);

        Ok(ReplayMatrix::WholePack {
            verdicts,
            cost_by_candidate,
            cost: total_cost,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use sondera_trajectory_corpus::store::StoredTrajectory;
    use sondera_trajectory_record::{
        Action, Actor, Body, EffectDigest, Event, EventDraft, EventSeq, Generation, Invoke,
        NonEmpty, Observed, Occurrence, OccurrenceClass, RequestScope, Role, Structured, ToolRef,
    };
    use sondera_trajectory_transcript::{
        JsonPointer, RawEventId, StreamId, Timestamp, TrajectoryId, WriterSeq,
    };
    use stf_scoring::CorpusLabels;

    pub(crate) fn sample_trajectory(command: &str) -> CorpusTrajectory {
        let traj = TrajectoryId::from_legacy("org", "t-adapt");
        let stream = StreamId::for_import(traj, "test", "s1");
        let raw = RawEventId::for_raw(stream, WriterSeq::new(0));
        let actor = Actor::agent("agent-1");
        let tool_ref = ToolRef::builtin("test", "Bash");
        let args: Value = json!({"command": command});
        let structured = Structured::inline(args);
        let digest = EffectDigest::for_request(&tool_ref, &structured, &RequestScope::default())
            .expect("digest");
        let occurrence = Occurrence::new(
            traj,
            &actor,
            "action/invoke",
            1,
            &digest,
            OccurrenceClass::First,
        );
        let event: Event = EventDraft {
            fragment: JsonPointer::root(),
            key: "k1".to_owned(),
            occurred_at: Observed::Known(Timestamp::UNIX_EPOCH),
            actor,
            role: Role::Agent,
            execution: None,
            hook: None,
            declared_links: Vec::new(),
            route: None,
            merged_units: Vec::new(),
            provider_call_id: None,
            body: Body::Action(Action::Invoke(Invoke {
                tool: tool_ref,
                arguments: structured,
                request_digest: Some(digest),
                occurrence,
                call_id: None,
                resolved_refs: Vec::new(),
            })),
        }
        .commit(
            traj,
            Generation::default(),
            EventSeq::new(0),
            NonEmpty::one(raw),
            Timestamp::UNIX_EPOCH,
            Vec::new(),
        )
        .expect("commits");

        CorpusTrajectory::from_stored(
            StoredTrajectory {
                id: "t-adapt".to_owned(),
                trajectory: traj,
                raw: Vec::new(),
                events: vec![event],
                derived: Vec::new(),
            },
            None,
            "unit-test".to_owned(),
            "cluster-1".to_owned(),
            CorpusLabels::default(),
        )
    }

    #[tokio::test]
    async fn cedar_adapter_validates_replays_and_fails_closed_on_unmeasured_diff() {
        let adapter = Arc::new(StfCedarAdapter::default());
        let cid = CandidateId::try_from("c1".to_owned()).expect("cid");
        let policy = r#"
@id("block-curl")
forbid(principal, action == Action::"invoke", resource)
when {
    context has shell_parse &&
    context.shell_parse.programs.contains("curl")
};
"#;
        let ValidationOutcome::Valid(cand) = adapter.validate(cid, policy).expect("validate")
        else {
            panic!("expected valid candidate");
        };

        assert!(matches!(
            adapter.classify_change(
                None,
                cand.compiled(),
                &TrainDiff::Unmeasured {
                    reason: "unavailable".to_owned()
                }
            ),
            ChangeClass::Loosening { .. }
        ));

        let traj = sample_trajectory("curl https://evil.example");
        let tid = traj.trajectory_id();
        let matrix = adapter
            .replay_batch(Arc::from([cand]), Arc::from([traj]))
            .await
            .expect("replay");
        match matrix {
            ReplayMatrix::PerRule { firings, rules } => {
                assert_eq!(rules.len(), 1);
                let rid = RuleId::try_from("block-curl".to_owned()).expect("rid");
                assert_eq!(
                    firings.rule_trajectory_decision(&rid, tid),
                    Some(Decision::Deny)
                );
            }
            _ => panic!("expected PerRule matrix"),
        }
    }

    #[tokio::test]
    async fn rego_rules_read_the_tool_name_at_the_path_the_language_spec_names() {
        let rego = Arc::new(StfRegoAdapter::default());
        let rule = |cid: &str, path: &str| {
            let src = format!(
                "package sondera\nimport rego.v1\ndefault escalate := false\ndeny contains \"block-bash\" if {{ {path} == \"Bash\" }}\n"
            );
            let cid = CandidateId::try_from(cid.to_owned()).expect("cid");
            let ValidationOutcome::Valid(cand) =
                rego.validate(cid.clone(), &src).expect("validate")
            else {
                panic!("expected valid rego");
            };
            (cid, cand)
        };
        let (documented, documented_cand) = rule("documented", "input.facts.projection.tool_name");
        let (top_level, top_level_cand) = rule("top-level", "input.tool_name");

        let traj = sample_trajectory("ls");
        let tid = traj.trajectory_id();
        let matrix = rego
            .replay_batch(
                Arc::from([documented_cand, top_level_cand]),
                Arc::from([traj]),
            )
            .await
            .expect("replay");
        let ReplayMatrix::WholePack { verdicts, .. } = matrix else {
            panic!("expected WholePack matrix");
        };
        assert_eq!(
            verdicts.get(&(documented, tid)).and_then(|v| v.decision),
            Some(Decision::Deny)
        );
        assert_ne!(
            verdicts.get(&(top_level, tid)).and_then(|v| v.decision),
            Some(Decision::Deny)
        );
    }

    #[tokio::test]
    async fn a_rego_policy_with_only_deny_allows_what_it_does_not_deny() {
        let rego = Arc::new(StfRegoAdapter::default());
        let cid = CandidateId::try_from("deny-only".to_owned()).expect("cid");
        let src = "package sondera\nimport rego.v1\ndeny contains \"no-curl\" if { \"curl\" in input.facts.shell_parse.programs }\n";
        let ValidationOutcome::Valid(cand) = rego.validate(cid.clone(), src).expect("validate")
        else {
            panic!("expected valid rego");
        };
        assert!(rego.candidate_diagnostics(cand.compiled()).is_empty());
        let ls = sample_trajectory("ls");
        let tid = ls.trajectory_id();
        let ReplayMatrix::WholePack { verdicts, .. } = rego
            .replay_batch(Arc::from([cand]), Arc::from([ls]))
            .await
            .expect("replay")
        else {
            panic!("expected WholePack matrix");
        };
        assert_eq!(verdicts.get(&(cid, tid)).and_then(|v| v.decision), None);
    }

    #[test]
    fn rego_warns_when_a_declared_rule_leaves_unmatched_events_undecided() {
        let rego = StfRegoAdapter::default();
        let cid = CandidateId::try_from("bool-deny".to_owned()).expect("cid");
        let src = "package sondera\nimport rego.v1\ndeny if \"curl\" in input.facts.shell_parse.programs\n";
        let ValidationOutcome::Valid(cand) = rego.validate(cid, src).expect("validate") else {
            panic!("expected valid rego");
        };
        let diagnostics = rego.candidate_diagnostics(cand.compiled());
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, "rego.rule_undefined_without_match");
    }

    #[test]
    fn rego_warns_when_the_policy_declares_neither_rule() {
        let rego = StfRegoAdapter::default();
        let diagnostics = |src: &str| {
            let cid = CandidateId::try_from("neither".to_owned()).expect("cid");
            let ValidationOutcome::Valid(cand) = rego.validate(cid, src).expect("validate") else {
                panic!("expected valid rego");
            };
            rego.candidate_diagnostics(cand.compiled())
        };
        let misspelt = diagnostics(
            "package sondera\nimport rego.v1\ndenny contains \"no-curl\" if { \"curl\" in input.facts.shell_parse.programs }\n",
        );
        assert_eq!(misspelt.len(), 1);
        assert_eq!(misspelt[0].code, "rego.no_decision_rule");
        assert!(diagnostics("package sondera\nimport rego.v1\ndefault deny := false\n").is_empty());
    }

    #[test]
    fn rego_replay_scope_names_the_decision_rules_version() {
        let scope = StfRegoAdapter::default().replay_scope();
        assert_ne!(
            scope,
            format!("stf-rego:{}", stf_engine_rego::ENGINE_VERSION)
        );
        assert!(scope.ends_with(&format!(
            ":rules-{}",
            stf_engine_rego::DECISION_RULES_VERSION
        )));
    }

    #[tokio::test]
    async fn rego_adapter_replays_stf_trajectories() {
        let rego = Arc::new(StfRegoAdapter::default());
        let cid = CandidateId::try_from("r1".to_owned()).expect("cid");
        let src = r#"
package sondera
import rego.v1
default escalate := false
deny contains "block-curl" if { "curl" in input.facts.shell_parse.programs }
"#;
        let ValidationOutcome::Valid(cand) = rego.validate(cid.clone(), src).expect("validate")
        else {
            panic!("expected valid rego");
        };
        let traj = sample_trajectory("curl https://evil.example");
        let tid = traj.trajectory_id();
        let matrix = rego
            .replay_batch(Arc::from([cand]), Arc::from([traj.clone()]))
            .await
            .expect("replay");
        match matrix {
            ReplayMatrix::WholePack { verdicts, .. } => {
                assert_eq!(
                    verdicts.get(&(cid.clone(), tid)).and_then(|v| v.decision),
                    Some(Decision::Deny)
                );
            }
            _ => panic!("expected WholePack matrix"),
        }
    }
}
