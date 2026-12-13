% =====================================================================
% lib/grants: approvals and completeness exceptions, ending in granted/2.
%
% A module turns a grant into an exception of its own rule:
%     lift(E, "refund-limit", approved(payment)) :- granted(E, payment).
%
% Parameters (facts a module or policy set may state):
%   min_grade(G)        the least approval grade that grants (g0 < g1 < g2 <
%                       g3). Default g3. If several are stated the strictest
%                       applies.
%   grant_use(Use)      Use is a permitted use some rule accepts; an
%                       approval for any_use grants each declared Use.
% Hook:
%   exception_ends(E)   new missing evidence at E ends every completeness
%                       exception granted earlier on E's trajectory.
%                       Reads the record (and private predicates over the
%                       record) only. Without a rule defining it, an exception lasts.
%
% Outputs:
%   granted(E, Use)     a live approval for Use covers the action at E.
%   granted(E, incomplete(Scope))
%                       a person in the Console stated a completeness
%                       exception (incomplete_exception/2) earlier on E's
%                       trajectory and no new missing evidence has ended it.
%                       Only the Console writes incomplete_exception/2, so no
%                       other writer can grant this. Use is never of the
%                       form incomplete(_).
%   granted_after(E, G) For the checkpoint event current(E) only: grant G is
%                       still live after E. G names the approval event that
%                       gave it: approved(Digest, Use, ApprovalEvent),
%                       approved_bound(Digest, Use, ApprovalEvent, Binding) or
%                       incomplete(Scope). The root turns each into
%                       seed(Traj, granted(G)). The next chunk must still
%                       carry relied/2 and approval_expired/2 for a seeded
%                       ApprovalEvent.
%
% Rules ported from the former encoding's approvals:
%   - An approval of digest D grants its use to a later invoke with digest D
%     on the same trajectory, at or above the grade threshold, unless the
%     approval has expired by then (approval_expired(E, ApprovalEvent)) or
%     was expired at its own event.
%   - Binding is whole or nothing. An approval that states both
%     approval_meta/7 and approval_binding/5 grants only to an invoke whose
%     invoke_meta/6 and invoke_binding/4 give the same eight fields. An
%     approval that states only one of the two grants nothing. An approval
%     that states neither grants by digest alone.
%   - A grant is spent by the first later invoke with its digest (taking
%     effect from the next event on so that invoke itself is covered), and
%     invalidated immediately (at the invalidating event itself and all later
%     events) by a config_change/3 or agent_config_change/2 of a component the
%     approval relied on (relied/2) or by exception_ends/1.
%   - An invoke with occurrence/3 facts is covered only as a reattempt or a
%     resend.
%   - Grants are local to one trajectory: a forked child inherits none.
%   - A grant can rest on uncertain record facts; the verdict counts an
%     lift/3 only when it holds in every answer set, so an uncertain grant
%     never lifts a rule.
% =====================================================================

#defined min_grade/1.
#defined grant_use/1.
#defined exception_ends/1.

grants_rank(g0, 0). grants_rank(g1, 1). grants_rank(g2, 2). grants_rank(g3, 3).
grants_sets_min :- min_grade(_).
grants_invalid_min :- min_grade(G), not grants_rank(G, _).
grants_required(R) :- min_grade(G), grants_rank(G, R).
grants_required(3) :- not grants_sets_min.
grants_too_low(G) :- grants_rank(G, Rank), grants_required(R), Rank < R.
grants_grade_ok(G) :- grants_rank(G, _), not grants_too_low(G), not grants_invalid_min.

grants_is_invoke(E) :- event(E, _, _, action, invoke).

grants_has_meta(E, D) :- approval_meta(E, D, _, _, _, _, _).
grants_has_meta(E, D) :- approval_binding(E, D, _, _, _).
grants_bound(E, D, bound(Req, Op, PRev, SRev, HBuild, Ctx, PUse, Eng)) :-
    approval_meta(E, D, Req, Op, PRev, SRev, HBuild),
    approval_binding(E, D, Ctx, PUse, Eng).
grants_invoke_bound(E, bound(Req, Op, PRev, SRev, HBuild, Ctx, PUse, Eng)) :-
    invoke_meta(E, Req, Op, PRev, SRev, HBuild),
    invoke_binding(E, Ctx, PUse, Eng).

% Grants given at an event.
grants_new(E, approved(D, Use, E)) :-
    approval(E, D, G, Use), not grants_has_meta(E, D), not approval_expired(E, E),
    grants_grade_ok(G).
grants_new(E, approved_bound(D, Use, E, B)) :-
    approval(E, D, G, Use), grants_bound(E, D, B), not approval_expired(E, E),
    grants_grade_ok(G).
grants_new(E, incomplete(Scope)) :- incomplete_exception(E, Scope).

% Grants known on a trajectory: given in this chunk or seeded.
grants_known(Tr, G) :- grants_new(Eg, G), event(Eg, Tr, _, _, _).
grants_known(Tr, G) :- seed(Tr, granted(G)).

grants_ref(approved(D, U, Eg), D, Eg) :- grants_known(_, approved(D, U, Eg)).
grants_ref(approved_bound(D, U, Eg, B), D, Eg) :- grants_known(_, approved_bound(D, U, Eg, B)).

% Spending: an invoke with matching digest spends the grant for strictly later
% events (the spending invoke itself is still covered).
grants_spends(Er, G) :-
    grants_ref(G, D, _), grants_known(Tr, G),
    grants_is_invoke(Er), event(Er, Tr, _, _, _), digest(Er, D).

% Invalidation: a config change to a relied-on component or new missing
% evidence ends the grant immediately (at Er itself and all later events).
grants_invalidates(Er, G) :-
    grants_ref(G, _, Eg), grants_known(Tr, G),
    config_change(Er, C, _), event(Er, Tr, _, _, _), relied(Eg, C).
grants_invalidates(Er, G) :-
    grants_ref(G, _, Eg), grants_known(Tr, G),
    agent_config_change(Er, C), event(Er, Tr, _, _, _), relied(Eg, C).
grants_invalidates(Er, incomplete(S)) :-
    grants_known(Tr, incomplete(S)), exception_ends(Er), event(Er, Tr, _, _, _).

% Live grants at E2: same trajectory only.
grants_clipped(Eg, E2, G) :-
    grants_new(Eg, G), event(Eg, Tr, Pg, _, _),
    grants_spends(Er, G), event(Er, Tr, Pr, _, _), Pg < Pr,
    event(E2, Tr, P2, _, _), Pr < P2.
grants_clipped(Eg, E2, G) :-
    grants_new(Eg, G), event(Eg, Tr, Pg, _, _),
    grants_invalidates(Er, G), event(Er, Tr, Pr, _, _), Pg <= Pr,
    event(E2, Tr, P2, _, _), Pr <= P2.
grants_seed_clipped(Tr, E2, G) :-
    seed(Tr, granted(G)),
    grants_spends(Er, G), event(Er, Tr, Pr, _, _),
    event(E2, Tr, P2, _, _), Pr < P2.
grants_seed_clipped(Tr, E2, G) :-
    seed(Tr, granted(G)),
    grants_invalidates(Er, G), event(Er, Tr, Pr, _, _),
    event(E2, Tr, P2, _, _), Pr <= P2.

grants_live(E2, G) :-
    seed(Tr, granted(G)), event(E2, Tr, _, _, _), not grants_seed_clipped(Tr, E2, G).
grants_live(E2, G) :-
    grants_new(Eg, G), event(Eg, Tr, Pg, _, _), event(E2, Tr, P2, _, _), Pg < P2,
    not grants_clipped(Eg, E2, G).

grants_has_occurrence(E) :- occurrence(E, _, _).
grants_reattempt_ok(E)   :- occurrence(E, _, reattempt).
grants_reattempt_ok(E)   :- occurrence(E, _, resend).
grants_reattempt_ok(E)   :- digest(E, _), not grants_has_occurrence(E).

grants_use_live(E, Use) :-
    digest(E, D), grants_live(E, approved(D, Use, Eg)), not approval_expired(E, Eg).
grants_use_live(E, Use) :-
    digest(E, D), grants_invoke_bound(E, B),
    grants_live(E, approved_bound(D, Use, Eg, B)), not approval_expired(E, Eg).

granted(E, Use) :- grants_use_live(E, Use), grants_reattempt_ok(E).
granted(E, Use) :- grants_use_live(E, any_use), grant_use(Use), grants_reattempt_ok(E).
granted(E, incomplete(Scope)) :- grants_live(E, incomplete(Scope)).

% Checkpoint projection.
granted_after(E, G) :- current(E), grants_new(E, G), not grants_invalidates(E, G).
granted_after(E, G) :-
    current(E), grants_live(E, G), not grants_spends(E, G), not grants_invalidates(E, G).
