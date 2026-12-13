% =====================================================================
% lib/fluents: fluents over the record, as an event calculus.
%
% A module states when a fluent starts and ends; this file says where it
% holds. A fluent is any term.
%
% Hooks (defined by modules and packs):
%   initiates(E, F)    F holds after E. May read holds/2.
%   terminates(E, F)   F no longer holds after E. Reads the record (and
%                      private predicates over the record) only: never
%                      holds/2, count/3, state/3 or granted/2. This is what
%                      keeps the composed program stratified, because
%                      holds/2 negates the termination rules below.
%
% Outputs:
%   holds(E, F)        F holds just before E: it was initiated at an
%                      earlier event in E's history and has not been
%                      terminated since, or it was seeded and has not been
%                      terminated before E.
%   holds_after(E, F)  For the checkpoint event current(E) only: F holds
%                      just after E. The root turns each into the next
%                      chunk's seed(Traj, fluent(F)), or
%                      maybe(seed(Traj, fluent(F))) when it holds in only some
%                      answer sets.
%
% History. E's history is every event at an earlier position on E's own
% trajectory, and every event at or before the fork position on each
% ancestor reached through traj_fork/3, directly or over several hops.
% Restricting fluents therefore inherit into child trajectories, and a
% termination after the fork point in the parent does not reach the child.
% Within E's history the events are totally ordered, so "the last
% termination before E" is unique.
%
% Same event. An event that both initiates and terminates F leaves F
% holding (initiation wins), as in the former encoding.
%
% Seeds. seed(Traj, fluent(F)) is state carried into this chunk: F holds at
% the start of Traj (and of its descendants) until a termination. The seed
% wrappers fluent(_), count(_, _), state(_, _) and granted(_) keep the four
% library namespaces disjoint; a module must not name a fluent with one of
% those functors.
%
% Ported from the former trajectory encoding's fluents (clipping on the
% same trajectory, across a direct fork and across several hops) and its
% checkpoint rules. Differences: no per-source review clear
% here (a pack expresses it with a source-carrying fluent and an ordinary
% terminates rule); no r2_seed/2 (not in the
% record); no eval_point/1 restriction (holds/2 is defined at every event).
% =====================================================================

#defined initiates/2.
#defined terminates/2.

% Trajectory ancestry: fluents_anc(A, APos, C) means C descends from A,
% leaving A at position APos.
fluents_anc(PTr, PPos, CTr) :- traj_fork(PTr, PPos, CTr).
fluents_anc(ATr, APos, CTr) :- fluents_anc(ATr, APos, MTr), traj_fork(MTr, _, CTr).

% Termination points ordered before every event they precede. Reads only
% terminates/2 and the record.
fluents_tpoint(Em) :- terminates(Em, _).
fluents_tprior(Em, E) :-
    fluents_tpoint(Em), event(Em, Tr, Pm, _, _), event(E, Tr, P, _, _), Pm < P.
fluents_tprior(Em, E) :-
    fluents_tpoint(Em), event(Em, ATr, Pm, _, _),
    fluents_anc(ATr, APos, Tr), Pm <= APos, event(E, Tr, _, _, _).

fluents_term_before(E, F) :- terminates(Em, F), fluents_tprior(Em, E).
fluents_later_term(Em, E, F) :-
    terminates(Em, F), terminates(Em2, F),
    fluents_tprior(Em, Em2), fluents_tprior(Em2, E).
fluents_last_term(E, F, Em) :-
    terminates(Em, F), fluents_tprior(Em, E), not fluents_later_term(Em, E, F).

% Initiation points ordered before every event they precede (positive in
% initiates/2, so initiates/2 may read holds/2).
fluents_ipoint(E1) :- initiates(E1, _).
fluents_iprior(E1, E) :-
    fluents_ipoint(E1), event(E1, Tr, P1, _, _), event(E, Tr, P, _, _), P1 < P.
fluents_iprior(E1, E) :-
    fluents_ipoint(E1), event(E1, ATr, P1, _, _),
    fluents_anc(ATr, APos, Tr), P1 <= APos, event(E, Tr, _, _, _).

% F initiated at E1 still holds at E when no termination of F lies strictly
% between them: either none precedes E, or the last one that does is E1
% itself or precedes E1.
holds(E, F) :- initiates(E1, F), fluents_iprior(E1, E), not fluents_term_before(E, F).
holds(E, F) :- initiates(E1, F), fluents_iprior(E1, E), fluents_last_term(E, F, E1).
holds(E, F) :-
    initiates(E1, F), fluents_iprior(E1, E),
    fluents_last_term(E, F, Em), fluents_tprior(Em, E1).

% Seeded fluents hold from the start of their trajectory and its
% descendants until the first termination in E's history.
fluents_seed(Tr, F)         :- seed(Tr, fluent(F)).
fluents_seeded(E, F)        :- fluents_seed(Tr, F), event(E, Tr, _, _, _).
fluents_seeded(E, F)        :- fluents_seed(ATr, F), fluents_anc(ATr, _, Tr), event(E, Tr, _, _, _).
holds(E, F) :- fluents_seeded(E, F), not fluents_term_before(E, F).

% Checkpoint projection: the state just after current(E).
holds_after(E, F) :- current(E), initiates(E, F).
holds_after(E, F) :- current(E), holds(E, F), not terminates(E, F).
