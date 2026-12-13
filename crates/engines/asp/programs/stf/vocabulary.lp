% GENERATED from src/vocabulary.rs; do not edit.
% The record vocabulary of the Sondera Trajectory Format (STF).
% [maybe]: may also be stated as maybe(Atom).
% [one of]: may also be stated as maybe_one(Group, Atom) with maybe_group(Group).

% ---- L2 trajectory
#defined event/5. % event(E, Traj, Pos, Category, Kind): E is the event at 0-based position Pos of trajectory Traj
#defined traj_fork/3. % traj_fork(ParentTraj, ParentPos, ChildTraj): ChildTraj was forked from ParentTraj after position ParentPos
#defined current/1. % current(E): E is the event being decided or the checkpoint target
#defined capability/3. % capability(Traj, Item, State): the source declared whether it can record Item
#defined unobservable_config/2. % unobservable_config(Traj, Component): the source cannot observe configuration Component
#defined invoke/3. % invoke(E, Namespace, Name): E invokes tool Name in Namespace
#defined tool_within/2. % tool_within(E, Prefix): the namespace of E's tool is Prefix or lies under it
#defined arg/3. % arg(E, Path, Value): E's argument at Path is the scalar Value
#defined arg_unread/2. % arg_unread(E, Path): E's argument at Path exists but was not read (too long, too deep, not scalar, out of range, held by reference)
#defined occurrence/3. % occurrence(E, OccId, Class): E is an occurrence of request OccId of class Class
#defined digest/2. % digest(E, Digest): E's request has effect digest Digest
#defined invoke_meta/6. % invoke_meta(E, Requester, Operation, PolicyRev, StateRev, HarnessBuild): the adjudication context E is decided in
#defined invoke_binding/4. % invoke_binding(E, ContextDigest, PermittedUse, EngineVersion): the binding E's adjudication presents to an approval
#defined link/4. % link(E, Rel, Target, Origin): E is linked to Target by Rel with Origin (restrict-only: may reach defer/3 positively only; Target is unknown_target outside the unit)
#defined link_certain/3. % link_certain(E, Rel, Target): E is linked to Target by Rel with a permitting origin (Target is unknown_target outside the unit)
#defined link_candidate/4. % link_candidate(E, Rel, Target, Origin): Target is the one candidate E is linked to by Rel with Origin; one per group g(E, Rel, I) (restrict-only: may reach defer/3 positively only) [one of]
#defined link_missing/3. % link_missing(E, Rel, Origin): E expected a Rel link from Origin and has none (restrict-only: may reach defer/3 positively only)
#defined link_missing_certain/2. % link_missing_certain(E, Rel): E expected a Rel link from a permitting origin and has none
#defined context_entry/2. % context_entry(E, Channel): E brought content into context through Channel
#defined claimed_role/2. % claimed_role(E, Role): the content of E claims role Role
#defined role/2. % role(E, Role): E was written in role Role
#defined outcome/2. % outcome(E, Outcome): the outcome a result or settlement E reports
#defined result_execution/2. % result_execution(E, Check): whether the executed input of result E matches the adjudicated one
#defined result_evidence/2. % result_evidence(E, Grade): how result or settlement E was captured
#defined result/3. % result(E, Path, Value): result E's field at Path is the scalar Value
#defined result_unread/2. % result_unread(E, Path): result E's field at Path exists but was not read
#defined config_baseline/3. % config_baseline(E, Component, State): E is the first observation of Component
#defined config_change/3. % config_change(E, Component, State): E observes Component again, after its baseline
#defined config_visibility/3. % config_visibility(E, Component, Visibility): how Component is observed at E
#defined agent_config_change/2. % agent_config_change(E, Component): the agent changed Component at E
#defined compaction_role_typed/1. % compaction_role_typed(E): compaction E kept roles typed
#defined degraded_posture/2. % degraded_posture(E, Posture): the harness ran degraded at E
#defined unrecognized/1. % unrecognized(E): E is a record of a kind the extractor cannot read
#defined approval/4. % approval(E, Digest, Grade, Use): E approves the request with digest Digest for Use
#defined approval_meta/7. % approval_meta(E, Digest, Requester, Operation, PolicyRev, StateRev, HarnessBuild): the context approval E was given in
#defined approval_binding/5. % approval_binding(E, Digest, ContextDigest, PermittedUse, EngineVersion): the binding approval E was given for
#defined approval_expired/2. % approval_expired(E, Approval): approval Approval had expired by E
#defined relied/2. % relied(Approval, Component): approval Approval relied on Component staying unchanged
#defined review_clear/3. % review_clear(E, Subject, Fluent): a person cleared Fluent raised by Subject
#defined incomplete_exception/2. % incomplete_exception(E, Scope): a person in the Console granted a completeness exception for Scope

% ---- L3 derivation
#defined tag/2. % tag(E, Tag): E is classified as Tag, computed at extraction, not a recorded result (see the tag terms) [maybe]
#defined module_outcome/3. % module_outcome(E, Module, Status): enrichment Module ran on E with Status
#defined module_replaced/2. % module_replaced(E, Module): a person replaced Module's output on E
#defined module_unavailable/1. % module_unavailable(Module): the run does not project Module's outputs, so the absence of its predicates says nothing
#defined incomplete/2. % incomplete(E, Reason): evidence is missing at E
#defined seed/2. % seed(Traj, Fluent): Traj starts with Fluent held (from a checkpoint or a derived seed) [maybe]

% ---- uncertainty wrappers
#defined maybe/1. % maybe(Atom): Atom may or may not hold
#defined maybe_one/2. % maybe_one(Group, Atom): Atom is one alternative of Group
#defined maybe_group/1. % maybe_group(Group): exactly one alternative of Group holds
