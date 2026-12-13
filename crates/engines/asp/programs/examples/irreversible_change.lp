%! id: irreversible_change
%! rules: "irreversible-change"
%! uses: lib/grants
%! rationale: An irreversible change needs a human approval for that request.
%+ event(e1, t0, 1, action, invoke). tag(e1, facet(mutate)). tag(e1, effect(irreversible)). digest(e1, d1).
%- event(e1, t0, 1, action, invoke). tag(e1, facet(mutate)). tag(e1, effect(reversible)). digest(e1, d1).
%
% The former needs_approval rule kind. A g3 approval of the same request
% lifts it; the lifted rule is still reported with its grant.

grant_use(change).

defer(E, "irreversible-change", needs(mutate, irreversible)) :-
    event(E, _, _, action, invoke), tag(E, facet(mutate)), tag(E, effect(irreversible)).
lift(E, "irreversible-change", approved(change)) :- granted(E, change).
