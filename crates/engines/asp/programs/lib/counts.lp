% =====================================================================
% lib/counts: running counts of marked events.
%
% Hook (defined by modules and packs):
%   counted(E, Key)       E counts once towards Key. Reads the record (and
%                         private predicates over the record) only: never
%                         holds/2, count/3, state/3 or granted/2, because
%                         count/3 is an aggregate over counted/2 and the
%                         solver refuses any recursion through an aggregate.
%
% Outputs:
%   count(E, Key, N)      N events counted towards Key at or before E,
%                         inclusive of E itself, in E's history (E's own
%                         trajectory and its ancestors up to each fork
%                         point), plus the seeded count. Defined causally at
%                         E once some event in E's history has been counted
%                         towards Key or a seed for Key applies to E's
%                         trajectory.
%   count_after(E, Key, N)  For the checkpoint event current(E) only: the
%                         count just after E, which is count(E, Key, N).
%                         The root turns it into seed(Traj, count(Key, N)).
%
% "At or before." The former encoding's cap rule counted the
% matching events strictly before E and fired when that number reached the
% limit, so the (limit + 1)-th event was the first to fire. Here E counts
% itself: "at most L" is written
%     deny(E, Rule, count(Key, L)) :- counted(E, Key), count(E, Key, N), N > L.
% which fires on the same events. The inclusive form makes count_after/3
% equal to count/3 at the checkpoint and needs no second aggregate.
%
% Seeds. seed(Traj, count(Key, S)) states that S events were counted before
% this chunk in Traj's history. Seeds on Traj and on its ancestors are
% combined by maximum, as the former head_seed_cap/3 did: a child's seed
% already includes what its ancestors counted. Counts saturate at
% 2147483645, the top of the solver's checked 32-bit range.
% =====================================================================

#defined counted/2.

counts_anc(PTr, PPos, CTr) :- traj_fork(PTr, PPos, CTr).
counts_anc(ATr, APos, CTr) :- counts_anc(ATr, APos, MTr), traj_fork(MTr, _, CTr).

% counts_upto(E1, E, K): E1 counts towards K and lies at or before E in E's history.
counts_upto(E1, E, K) :-
    counted(E1, K), event(E1, Tr, P1, _, _), event(E, Tr, P, _, _), P1 <= P.
counts_upto(E1, E, K) :-
    counted(E1, K), event(E1, ATr, P1, _, _),
    counts_anc(ATr, APos, Tr), P1 <= APos, event(E, Tr, _, _, _).

counts_seed_raw(Tr, K, S) :-
    seed(Tr, count(K, S)), S >= 0, S <= 2147483645.
counts_seed_raw(Tr, K, S) :-
    seed(ATr, count(K, S)), counts_anc(ATr, _, Tr), S >= 0, S <= 2147483645.
counts_has_seed(Tr, K) :- counts_seed_raw(Tr, K, _).
% The largest seed, by negation rather than #max: the solver refuses the
% arithmetic below on the empty extremum (#inf) that an assignment from
% #max may take while grounding.
counts_seed_smaller(Tr, K, S) :-
    counts_seed_raw(Tr, K, S), counts_seed_raw(Tr, K, S2), S < S2.
counts_seed(Tr, K, S) :- counts_seed_raw(Tr, K, S), not counts_seed_smaller(Tr, K, S).

% Causal key activation: K is defined at E only once an event at or before E
% in E's history counts towards K, or a seed for K applies to E's trajectory.
% Future events never activate count(E, K, 0).
counts_key(E, K) :- counts_upto(_, E, K).
counts_key(E, K) :- event(E, Tr, _, _, _), counts_has_seed(Tr, K).

counts_local(E, K, N) :-
    counts_key(E, K),
    N = #count { E1 : counts_upto(E1, E, K) }.

count(E, K, N) :-
    counts_local(E, K, N), event(E, Tr, _, _, _), not counts_has_seed(Tr, K).
count(E, K, N + S) :-
    counts_local(E, K, N), event(E, Tr, _, _, _), counts_seed(Tr, K, S),
    N <= 2147483645 - S.
count(E, K, 2147483645) :-
    counts_local(E, K, N), event(E, Tr, _, _, _), counts_seed(Tr, K, S),
    N > 2147483645 - S.

% Checkpoint projection.
count_after(E, K, N) :- current(E), count(E, K, N).
