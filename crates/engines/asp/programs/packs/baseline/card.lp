%! id: baseline_card
%! rules: "tool-not-on-card", "card-unknown"
%! uses: lib/fluents, packs/baseline/config
%! rationale: A coding agent calls only the tools its card lists, and a sensitive action waits for a person while the card itself is unknown.
%+ baseline_card_tool("Read"). event(e1, t0, 1, action, invoke). invoke(e1, "", "Bash").
%- baseline_card_tool("Read"). event(e1, t0, 1, action, invoke). invoke(e1, "", "Read").
%
% The former built-in rules "tool-not-on-card" and "card-unknown".
% Coding-agent configuration is not in the core
% any more: the card is a set of facts the policy set supplies and this
% module reads.
%
% Parameters, supplied by the policy set as facts:
%   baseline_card_tool(Name)          the card lists tool Name, in any namespace.
%   baseline_card_tool(Name, Scope)   the card lists tool Name within namespace
%                                     Scope (tool_within(E, Scope)).
%   baseline_card_sensitive(Facet)    an action that may have Facet is
%                                     sensitive while the card is unknown.
% A policy set that states no card tool has no "tool-not-on-card" rule.
%
% The card is unknown before an event when baseline_config's
% config_unknown(card) fluent holds, or when the trajectory or an ancestor
% declares the card unobservable (unobservable_config(Traj, card)). An event
% whose facets are unknown (unclassified or parse_gap(_)) may have every
% facet.

#defined baseline_card_tool/1.
#defined baseline_card_tool/2.
#defined baseline_card_sensitive/1.

baseline_card_lists :- baseline_card_tool(_).
baseline_card_lists :- baseline_card_tool(_, _).
baseline_card_on(E) :- invoke(E, _, Name), baseline_card_tool(Name).
baseline_card_on(E) :- invoke(E, _, Name), baseline_card_tool(Name, Scope), tool_within(E, Scope).

defer(E, "tool-not-on-card", tool(Name)) :-
    invoke(E, _, Name), baseline_card_lists, not baseline_card_on(E).

baseline_card_anc(PTr, PPos, CTr) :- traj_fork(PTr, PPos, CTr).
baseline_card_anc(ATr, APos, CTr) :- baseline_card_anc(ATr, APos, MTr), traj_fork(MTr, _, CTr).
baseline_card_unknown(E) :- holds(E, config_unknown(card)).
baseline_card_unknown(E) :- event(E, Tr, _, _, _), unobservable_config(Tr, card).
baseline_card_unknown(E) :-
    event(E, Tr, _, _, _), baseline_card_anc(ATr, _, Tr), unobservable_config(ATr, card).

baseline_card_facet(context_in; egress; mutate; execute; delegate).
baseline_card_has(E, F) :- tag(E, facet(F)).
baseline_card_has(E, F) :- tag(E, annotated(F)).
baseline_card_has(E, F) :- tag(E, unclassified), baseline_card_facet(F).
baseline_card_has(E, F) :- tag(E, parse_gap(_)), baseline_card_facet(F).

defer(E, "card-unknown", facet(F)) :-
    event(E, _, _, action, invoke), baseline_card_unknown(E),
    baseline_card_has(E, F), baseline_card_sensitive(F).
