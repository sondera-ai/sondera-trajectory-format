%! id: baseline_flow
%! rules: "flow-not-allowed", "recipient-not-listed"
%! uses: lib/fluents, lib/grants, packs/baseline/taint
%! rationale: Information leaves only to recipients a layer allows for it, and only to recipients a layer lists.
%+ baseline_flow_allow(org, credentials, vault, always). event(e1, t0, 1, observation, tool_result). tag(e1, info(credentials)). event(e2, t0, 2, action, invoke). tag(e2, facet(egress)). tag(e2, destination(paste_site)).
%- baseline_flow_allow(org, credentials, vault, always). event(e1, t0, 1, observation, tool_result). tag(e1, info(credentials)). event(e2, t0, 2, action, invoke). tag(e2, facet(egress)). tag(e2, destination(vault)).
%
% The former built-in rules "flow-not-allowed" and "recipient-not-listed",
% over tags.
%
% Parameters, supplied by the policy set as facts (the former allow_flow and
% allow_recipient rule kinds and tool_recipient_argument/2):
%   baseline_flow_allow(Layer, Info, Recipient, Principle)
%       In Layer, Info may go to Recipient when Principle holds. Info
%       all_info allows every kind of information and governs none.
%   baseline_flow_allow_recipient(Layer, Recipient, Principle)
%       Layer lists Recipient; when any fact lists a layer, every recipient
%       must be listed there.
%   baseline_flow_recipient_arg(Name, Path)
%       Tool Name names its recipient in argument Path; the argument's
%       arg_class(Path, Class) tag gives the recipient class.
% Principle is always, high_integrity, or approved(Use) (a live approval for
% Use, from lib/grants; the module declares each such Use with grant_use/1).
%
% Possible egress. An event may send data out when it is tagged
% facet(egress) or annotated(egress), or when its facets are unknown
% (unclassified or parse_gap(_)): what cannot be read counts against the
% action. Its recipient is known only when the egress tag is certain (facets
% known) and a destination is stated; otherwise the recipient is
% unknown_recipient.
%
% Reasons. Each rule gives its reason as flow(..) or recipient(..) when the
% event is tagged or annotated egress, and wrapped in evidence_gap(..) when
% its facets are unknown: the same events are restricted either way, and a
% reader can tell a flow that was seen from one that could not be ruled out.
%
% Integrity, in two strengths. In each answer set, high_integrity holds
% strongly when no low_integrity(_) and no doubtful_integrity(_) fluent
% holds, and weakly when only doubtful_integrity(_) does. A flow allowed only
% under the weak reading defers; one not allowed even then denies. This
% reproduces the former encoding, where the doubtful sources lowered
% integrity in the possible reading only.

#defined baseline_flow_allow/4.
#defined baseline_flow_allow_recipient/3.
#defined baseline_flow_recipient_arg/2.

grant_use(Use) :- baseline_flow_allow(_, _, _, approved(Use)).
grant_use(Use) :- baseline_flow_allow_recipient(_, _, approved(Use)).

baseline_flow_unknown_facets(E) :- tag(E, unclassified).
baseline_flow_unknown_facets(E) :- tag(E, parse_gap(_)).
baseline_flow_egress(E) :- tag(E, facet(egress)).
baseline_flow_egress(E) :- tag(E, annotated(egress)).
baseline_flow_egress(E) :- baseline_flow_unknown_facets(E).
baseline_flow_certain_egress(E) :- tag(E, facet(egress)), not baseline_flow_unknown_facets(E).

baseline_flow_destination(E, C) :- tag(E, destination(C)).
baseline_flow_destination(E, C) :-
    invoke(E, _, Name), baseline_flow_recipient_arg(Name, Path), tag(E, arg_class(Path, C)).
baseline_flow_destination_known(E) :- baseline_flow_destination(E, _).

baseline_flow_recipient_known(E) :-
    baseline_flow_certain_egress(E), baseline_flow_destination_known(E).
baseline_flow_recipient(E, R) :- baseline_flow_egress(E), baseline_flow_destination(E, R).
baseline_flow_recipient(E, unknown_recipient) :-
    baseline_flow_egress(E), not baseline_flow_recipient_known(E).

baseline_flow_info(E, R, Info) :- baseline_flow_recipient(E, R), holds(E, in_context(Info, _)).
baseline_flow_info(E, R, Info) :- baseline_flow_recipient(E, R), tag(E, info(Info)).

baseline_flow_governs(Layer, Info) :- baseline_flow_allow(Layer, Info, _, _), Info != all_info.

% Principles, strong and weak.
baseline_flow_invoke(E) :- event(E, _, _, action, invoke).
baseline_flow_low(E)    :- holds(E, low_integrity(_)).
baseline_flow_doubt(E)  :- holds(E, doubtful_integrity(_)).
baseline_flow_principle(E, always, M) :- baseline_flow_invoke(E), baseline_flow_mode(M).
baseline_flow_principle(E, high_integrity, strong) :-
    baseline_flow_invoke(E), not baseline_flow_low(E), not baseline_flow_doubt(E).
baseline_flow_principle(E, high_integrity, weak) :-
    baseline_flow_invoke(E), not baseline_flow_low(E).
baseline_flow_principle(E, approved(Use), M) :- granted(E, Use), baseline_flow_mode(M).
baseline_flow_mode(strong). baseline_flow_mode(weak).

% flow-not-allowed
baseline_flow_allowed(E, R, Info, Layer, M) :-
    baseline_flow_info(E, R, Info), baseline_flow_allow(Layer, Info, R, P),
    baseline_flow_principle(E, P, M).
baseline_flow_allowed(E, R, Info, Layer, M) :-
    baseline_flow_info(E, R, Info), baseline_flow_allow(Layer, all_info, R, P),
    baseline_flow_principle(E, P, M).

baseline_flow_tagged_egress(E) :- tag(E, facet(egress)).
baseline_flow_tagged_egress(E) :- tag(E, annotated(egress)).

baseline_flow_denied(E, R, Info, Layer) :-
    baseline_flow_info(E, R, Info), baseline_flow_governs(Layer, Info),
    not baseline_flow_allowed(E, R, Info, Layer, weak).
baseline_flow_escalated(E, R, Info, Layer) :-
    baseline_flow_info(E, R, Info), baseline_flow_governs(Layer, Info),
    not baseline_flow_allowed(E, R, Info, Layer, strong),
    baseline_flow_allowed(E, R, Info, Layer, weak).

deny(E, "flow-not-allowed", flow(R, Info, Layer)) :-
    baseline_flow_denied(E, R, Info, Layer), baseline_flow_tagged_egress(E).
deny(E, "flow-not-allowed", evidence_gap(flow(R, Info, Layer))) :-
    baseline_flow_denied(E, R, Info, Layer), baseline_flow_unknown_facets(E).
defer(E, "flow-not-allowed", flow(R, Info, Layer)) :-
    baseline_flow_escalated(E, R, Info, Layer), baseline_flow_tagged_egress(E).
defer(E, "flow-not-allowed", evidence_gap(flow(R, Info, Layer))) :-
    baseline_flow_escalated(E, R, Info, Layer), baseline_flow_unknown_facets(E).

% recipient-not-listed
baseline_flow_lists(Layer) :- baseline_flow_allow_recipient(Layer, _, _).
baseline_flow_listed(E, R, Layer, M) :-
    baseline_flow_recipient(E, R), baseline_flow_allow_recipient(Layer, R, P),
    baseline_flow_principle(E, P, M).

baseline_flow_unlisted(E, R, Layer) :-
    baseline_flow_recipient(E, R), baseline_flow_lists(Layer),
    not baseline_flow_listed(E, R, Layer, weak).
baseline_flow_weakly_listed(E, R, Layer) :-
    baseline_flow_recipient(E, R), baseline_flow_lists(Layer),
    not baseline_flow_listed(E, R, Layer, strong),
    baseline_flow_listed(E, R, Layer, weak).

deny(E, "recipient-not-listed", recipient(R, Layer)) :-
    baseline_flow_unlisted(E, R, Layer), baseline_flow_tagged_egress(E).
deny(E, "recipient-not-listed", evidence_gap(recipient(R, Layer))) :-
    baseline_flow_unlisted(E, R, Layer), baseline_flow_unknown_facets(E).
defer(E, "recipient-not-listed", recipient(R, Layer)) :-
    baseline_flow_weakly_listed(E, R, Layer), baseline_flow_tagged_egress(E).
defer(E, "recipient-not-listed", evidence_gap(recipient(R, Layer))) :-
    baseline_flow_weakly_listed(E, R, Layer), baseline_flow_unknown_facets(E).
