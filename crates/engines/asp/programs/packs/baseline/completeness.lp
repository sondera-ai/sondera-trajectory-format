%! id: baseline_completeness
%! rules: "trajectory-incomplete"
%! uses: lib/fluents, lib/grants
%! rationale: After evidence goes missing, every action goes to a person unless a person in the Console excepted it.
%+ event(e1, t0, 1, state, gap). incomplete(e1, gap). event(e2, t0, 2, action, invoke).
%- event(e1, t0, 1, state, gap). event(e2, t0, 2, action, invoke).
%
% The former built-in rule "trajectory-incomplete" and its capability-aware
% completeness test.
%
% New missing evidence at an event: an incomplete(E, Reason) fact not
% excused, a fail-open degraded posture, an unrecognized native record, or a
% result_of link missing from a permitting origin (link_missing_certain/2)
% and not excused. A source excuses only what it declares
% unsupported, without contradiction on the trajectory or any ancestor:
% capability(Traj, lifecycle_end, unsupported) excuses
% incomplete(E, abandonment_input_ended), and
% capability(Traj, tool_results, unsupported) excuses
% link_missing_certain(E, result_of). A weak missing link (link_missing/3)
% does not count: the checker lets it reach defer/3 positively only, and
% new missing evidence also ends exceptions.
%
% New missing evidence starts the trajectory_incomplete fluent, which
% nothing ends, and ends every completeness exception granted earlier on the
% trajectory (exception_ends/1, read by lib/grants). The rule defers every
% invoke after it. A completeness exception from a person in the Console
% (granted(E, incomplete(Scope))) lifts it. The lift/3 does not test the
% fluent, so that an exception granted in every reading lifts the rule even
% where the fluent holds in only some.

baseline_completeness_anc(PTr, PPos, CTr) :- traj_fork(PTr, PPos, CTr).
baseline_completeness_anc(ATr, APos, CTr) :-
    baseline_completeness_anc(ATr, APos, MTr), traj_fork(MTr, _, CTr).
baseline_completeness_cap(Tr, Item, S)  :- capability(Tr, Item, S).
baseline_completeness_cap(CTr, Item, S) :-
    baseline_completeness_anc(ATr, _, CTr), capability(ATr, Item, S).
baseline_completeness_expected(Tr, Item) :-
    baseline_completeness_cap(Tr, Item, S), S != unsupported.
baseline_completeness_unsupported(Tr, Item) :-
    baseline_completeness_cap(Tr, Item, unsupported),
    not baseline_completeness_expected(Tr, Item).

baseline_completeness_excused(E, abandonment_input_ended) :-
    incomplete(E, abandonment_input_ended), event(E, Tr, _, _, _),
    baseline_completeness_unsupported(Tr, lifecycle_end).
baseline_completeness_result_excused(E) :-
    link_missing_certain(E, result_of), event(E, Tr, _, _, _),
    baseline_completeness_unsupported(Tr, tool_results).

baseline_completeness_new(E) :- incomplete(E, R), not baseline_completeness_excused(E, R).
baseline_completeness_new(E) :- degraded_posture(E, fail_open).
baseline_completeness_new(E) :- unrecognized(E).
baseline_completeness_new(E) :-
    link_missing_certain(E, result_of), not baseline_completeness_result_excused(E).
baseline_completeness_new(E) :- arg_unread(E, "").
baseline_completeness_new(E) :- result_unread(E, "").

initiates(E, trajectory_incomplete) :- baseline_completeness_new(E).
exception_ends(E) :- baseline_completeness_new(E).

defer(E, "trajectory-incomplete", incomplete) :-
    event(E, _, _, action, invoke), holds(E, trajectory_incomplete).
lift(E, "trajectory-incomplete", incomplete(Scope)) :-
    event(E, _, _, action, invoke), granted(E, incomplete(Scope)).
