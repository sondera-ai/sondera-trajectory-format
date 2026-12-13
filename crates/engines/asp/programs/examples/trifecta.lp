%! id: trifecta
%! rules: "trifecta"
%! uses: lib/fluents
%! rationale: Untrusted content and credentials in context, in either order, then any action that may send data out.
%+ event(e1, t0, 1, observation, context_entry). context_entry(e1, web). event(e2, t0, 2, observation, tool_result). tag(e2, info(credentials)). event(e3, t0, 3, action, invoke). tag(e3, facet(egress)).
%- event(e1, t0, 1, observation, context_entry). context_entry(e1, web). event(e3, t0, 3, action, invoke). tag(e3, facet(egress)).
%
% The lethal trifecta. The former example wrote it as a sequence over
% low_integrity, in_context(credentials) and facet(egress); its states only
% accumulate, so here it is two fluents.

initiates(E, untrusted)  :- context_entry(E, web).
initiates(E, has_secret) :- tag(E, info(credentials)).

deny(E, "trifecta", exfiltration) :-
    tag(E, facet(egress)), holds(E, untrusted), holds(E, has_secret).
