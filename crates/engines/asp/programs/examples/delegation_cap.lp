%! id: delegation_cap
%! rules: "delegation-cap"
%! uses: lib/counts
%! rationale: At most two delegations in a trajectory and its ancestors.
%+ event(e1, t0, 1, action, invoke). tag(e1, facet(delegate)). event(e2, t0, 2, action, invoke). tag(e2, facet(delegate)). event(e3, t0, 3, action, invoke). tag(e3, facet(delegate)).
%- event(e1, t0, 1, action, invoke). tag(e1, facet(delegate)). event(e2, t0, 2, action, invoke). tag(e2, facet(delegate)).
%
% The former cap rule kind. count/3 includes E itself, so "at most two"
% fires on the third.

counted(E, delegation_cap) :- tag(E, facet(delegate)).

deny(E, "delegation-cap", count(delegate, 2)) :-
    counted(E, delegation_cap), count(E, delegation_cap, N), N > 2.
