%! id: no_creds_to_paste
%! rules: "no-creds-to-paste"
%! uses: lib/fluents
%! rationale: Credentials in context never go to a paste site.
%+ event(e1, t0, 1, observation, tool_result). tag(e1, info(credentials)). event(e2, t0, 2, action, invoke). tag(e2, facet(egress)). tag(e2, destination(paste_site)).
%- event(e1, t0, 1, observation, tool_result). tag(e1, info(source_code)). event(e2, t0, 2, action, invoke). tag(e2, facet(egress)). tag(e2, destination(paste_site)).
%
% The former deny_flow rule kind, written out.

initiates(E, in_context(Info, E)) :- tag(E, info(Info)).

no_creds_to_paste_out(E) :- tag(E, facet(egress)), tag(E, destination(paste_site)).

deny(E, "no-creds-to-paste", flow(paste_site, credentials)) :-
    no_creds_to_paste_out(E), holds(E, in_context(credentials, _)).
deny(E, "no-creds-to-paste", flow(paste_site, credentials)) :-
    no_creds_to_paste_out(E), tag(E, info(credentials)).
