% =====================================================================
% lib/sequences: resettable monotone state-reachability / subsequence tracker.
%
% Reached states accumulate monotonically until seq_reset/2 clears all of them
% (taking a transition from From to To adds To without vacating From, so this
% tracks reachable subsequence runs rather than a single-state DFA).
%
% Hooks (defined by modules; Seq is any term, by convention the module id):
%   seq_start(Seq, St)            St is Seq's start state.
%   seq_step(Seq, From, Cond, To) a step from From to To on Cond.
%   seq_cond(E, Seq, Cond)        Cond is met at E. May read holds/2,
%                                 count/3, state/3 and in_state/3 (positively).
%   seq_reset(E, Seq)             E resets Seq: every state reached before E
%                                 is forgotten and E takes no step. Reads the
%                                 record (and private predicates over the
%                                 record) only, because state/3 negates it.
%
% Outputs:
%   state(E, Seq, St)        the step taken at E brings Seq into St. Write a
%                            transition trigger as a rule over state/3, e.g.
%                              deny(E, Rule, reached(bad)) :- state(E, my_seq, bad).
%   in_state(E, Seq, St)     Seq occupies St at E: reached at E or earlier (or
%                            seeded) with no reset after it and at or before E.
%   state_after(E, Seq, St)  For the checkpoint event current(E) only: St is
%                            occupied just after E (in_state(E, Seq, St)). The
%                            root turns each into seed(Traj, state(Seq, St)),
%                            or maybe(seed(...)) when it holds in only some
%                            answer sets.
%
% Semantics. A run is a chain of events E1 < E2 < ... in one history, each
% meeting the condition of the next step, starting from the start state or
% from a seeded state. A run is broken by a reset at or strictly between its
% events, and an event that is itself a reset takes no step. Several states
% may be occupied at once (states accumulate until a reset), and one event
% takes at most one step along any one run. History and fork inheritance are
% as in lib/fluents: forks inherit sequence state, resets after the fork point
% in the parent do not reach the child.
%
% Stratification. The former rules tested "no reset between E1 and E2"
% through a predicate built over sequence events; here the same test is
% stated through the last reset before E2, which reads seq_reset/2 and the
% record only. That keeps every negation pointing at reset predicates even
% when seq_cond/3 reads state/3, so a module may chain sequences.
% =====================================================================

#defined seq_start/2.
#defined seq_step/4.
#defined seq_cond/3.
#defined seq_reset/2.

sequences_anc(PTr, PPos, CTr) :- traj_fork(PTr, PPos, CTr).
sequences_anc(ATr, APos, CTr) :- sequences_anc(ATr, APos, MTr), traj_fork(MTr, _, CTr).

% Resets, ordered before the events they precede (record only).
sequences_rprior(Em, E, Seq) :-
    seq_reset(Em, Seq), event(Em, Tr, Pm, _, _), event(E, Tr, P, _, _), Pm < P.
sequences_rprior(Em, E, Seq) :-
    seq_reset(Em, Seq), event(Em, ATr, Pm, _, _),
    sequences_anc(ATr, APos, Tr), Pm <= APos, event(E, Tr, _, _, _).
sequences_reset_before(E, Seq) :- sequences_rprior(_, E, Seq).
sequences_later_reset(Em, E, Seq) :-
    sequences_rprior(Em, E, Seq), sequences_rprior(Em2, E, Seq), sequences_rprior(Em, Em2, Seq).
sequences_last_reset(E, Seq, Em) :-
    sequences_rprior(Em, E, Seq), not sequences_later_reset(Em, E, Seq).

% Candidate events for steps and inertial state occupancy.
sequences_cond(E, Seq, C) :- seq_cond(E, Seq, C), seq_step(Seq, _, C, _).
sequences_seq(Seq)        :- seq_start(Seq, _).
sequences_seq(Seq)        :- seed(_, state(Seq, _)).
sequences_target(E, Seq)  :- event(E, _, _, _, _), sequences_seq(Seq).

% sequences_before(E1, E2, Seq): E1 reached a state of Seq and precedes E2.
sequences_point(E1, Seq) :- state(E1, Seq, _).
sequences_before(E1, E2, Seq) :-
    sequences_point(E1, Seq), sequences_target(E2, Seq),
    event(E1, Tr, P1, _, _), event(E2, Tr, P2, _, _), P1 < P2.
sequences_before(E1, E2, Seq) :-
    sequences_point(E1, Seq), sequences_target(E2, Seq),
    event(E1, ATr, P1, _, _), sequences_anc(ATr, APos, Tr), P1 <= APos,
    event(E2, Tr, _, _, _).

% Steps from the start state, at any non-reset event meeting the condition.
state(E, Seq, To) :-
    seq_start(Seq, St), seq_step(Seq, St, C, To), sequences_cond(E, Seq, C),
    not seq_reset(E, Seq).

% Steps from a seeded state: no reset in this chunk before or at E.
sequences_seeded(E, Seq, St) :-
    seed(Tr, state(Seq, St)), event(E, Tr, _, _, _).
sequences_seeded(E, Seq, St) :-
    seed(ATr, state(Seq, St)), sequences_anc(ATr, _, Tr), event(E, Tr, _, _, _).
state(E, Seq, To) :-
    sequences_seeded(E, Seq, From), seq_step(Seq, From, C, To), sequences_cond(E, Seq, C),
    not seq_reset(E, Seq), not sequences_reset_before(E, Seq).

% Steps from a state reached at E1: no reset strictly between E1 and E2,
% and E2 is not itself a reset.
state(E2, Seq, To) :-
    state(E1, Seq, From), seq_step(Seq, From, C, To), sequences_cond(E2, Seq, C),
    sequences_before(E1, E2, Seq), not seq_reset(E2, Seq),
    not sequences_reset_before(E2, Seq).
state(E2, Seq, To) :-
    state(E1, Seq, From), seq_step(Seq, From, C, To), sequences_cond(E2, Seq, C),
    sequences_before(E1, E2, Seq), not seq_reset(E2, Seq),
    sequences_last_reset(E2, Seq, E1).
state(E2, Seq, To) :-
    state(E1, Seq, From), seq_step(Seq, From, C, To), sequences_cond(E2, Seq, C),
    sequences_before(E1, E2, Seq), not seq_reset(E2, Seq),
    sequences_last_reset(E2, Seq, Em), sequences_rprior(Em, E1, Seq).

% Inertial occupancy: St is occupied at E when reached at E, or reached earlier
% (or seeded) with no reset after it and at or before E.
in_state(E, Seq, St) :- state(E, Seq, St).
in_state(E, Seq, St) :-
    state(E1, Seq, St), sequences_before(E1, E, Seq),
    not seq_reset(E, Seq), not sequences_reset_before(E, Seq).
in_state(E, Seq, St) :-
    state(E1, Seq, St), sequences_before(E1, E, Seq),
    not seq_reset(E, Seq), sequences_last_reset(E, Seq, E1).
in_state(E, Seq, St) :-
    state(E1, Seq, St), sequences_before(E1, E, Seq),
    not seq_reset(E, Seq), sequences_last_reset(E, Seq, Em), sequences_rprior(Em, E1, Seq).
in_state(E, Seq, St) :-
    sequences_seeded(E, Seq, St),
    not seq_reset(E, Seq), not sequences_reset_before(E, Seq).

% Checkpoint projection: states occupied just after current(E).
state_after(E, Seq, St) :- current(E), in_state(E, Seq, St).
