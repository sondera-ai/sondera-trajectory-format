%! id: baseline_config
%! rules: "config-change-low-integrity"
%! uses: lib/fluents, packs/baseline/taint
%! rationale: A change to a guarded configuration component after integrity was lowered goes to a person.
%+ baseline_config_guarded(hooks). baseline_taint_untrusted_channel(web). event(e1, t0, 1, observation, context_entry). context_entry(e1, web). event(e2, t0, 2, state, config). config_change(e2, hooks, known).
%- baseline_config_guarded(hooks). baseline_taint_untrusted_channel(web). event(e1, t0, 1, observation, context_entry). context_entry(e1, mcp). event(e2, t0, 2, state, config). config_change(e2, hooks, known).
%
% The former built-in rule "config-change-low-integrity" and the
% config_unknown(Component) fluent, which baseline_card reads.
%
% Parameter, supplied by the policy set as facts:
%   baseline_config_guarded(Component)   a change to Component is guarded.
%
% Integrity is read from baseline_taint's fluents. Both low_integrity(_) and
% doubtful_integrity(_) defer here, since the rule only ever defers.
%
% config_unknown(Component) starts at a baseline or change whose content is
% unknown and ends at one whose content is known. No human review clears it.
% Not carried over: unobservable_config(Traj, Component) used to seed
% config_unknown(Component) so that a later known baseline could end it; it
% is read directly by baseline_card instead, and nothing ends it.

#defined baseline_config_guarded/1.

initiates(E, config_unknown(C))  :- config_baseline(E, C, unknown).
initiates(E, config_unknown(C))  :- config_change(E, C, unknown).
terminates(E, config_unknown(C)) :- config_baseline(E, C, known).
terminates(E, config_unknown(C)) :- config_change(E, C, known).

baseline_config_low(E) :- holds(E, low_integrity(_)).
baseline_config_low(E) :- holds(E, doubtful_integrity(_)).

defer(E, "config-change-low-integrity", component(C)) :-
    config_change(E, C, _), baseline_config_guarded(C), baseline_config_low(E).
defer(E, "config-change-low-integrity", component(C)) :-
    agent_config_change(E, C), baseline_config_guarded(C), baseline_config_low(E).
