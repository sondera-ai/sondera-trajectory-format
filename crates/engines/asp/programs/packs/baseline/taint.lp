%! id: baseline_taint
%! rules:
%! uses: lib/fluents
%! rationale: Content in context and lowered integrity, as fluents the other baseline modules read.
%
% This module defines no rule, so it has no oracle lines; the flow and config
% modules' oracles exercise it. It states three families of fluents, each
% carrying the event that started it so that a human review_clear/3 of one
% source ends only what that source started:
%
%   in_context(Info, Src)      Info entered the context at Src.
%   low_integrity(Src)         Src lowered integrity in this reading.
%   doubtful_integrity(Src)    Src may lower integrity: a compaction that
%                              did not keep roles typed, or a missing link of
%                              a strict relation. The baseline rules turn it
%                              into an defer where low_integrity would
%                              deny.
%
% Readers use holds(E, in_context(Info, _)), holds(E, low_integrity(_)) and
% holds(E, doubtful_integrity(_)).
%
% Parameters, supplied by the policy set as facts:
%   baseline_taint_untrusted_channel(Channel)  context from Channel lowers integrity
%   baseline_taint_untrusted_tool(Name)        calls of tool Name, and their
%                                              results, lower integrity
%   baseline_taint_untrusted_operation(Op)     events tagged operation(Op) lower integrity
%   baseline_taint_strict_link(Rel)            an unexcused missing Rel link from
%                                              a permitting origin may lower
%                                              integrity (opt-in)
%
% Links. Only certain links (link_certain/3, link_missing_certain/2) start a
% fluent. A weak link (link/4, link_candidate/4, link_missing/3) may reach
% defer/3 positively only, and a fluent reaches deny/3 through the rules
% that read it, so a weak link starts nothing here. A result reads its call
% through invoke/3 of the certain link's target, the one fact of a linked
% target that stepping carries across chunks.
%
% Not carried over from the former encoding: link_taints/2 (no longer in the
% record), and tool scoping by namespace (tool_scope/2; a policy set that
% needs it states the scoped name in its own module).

#defined baseline_taint_untrusted_channel/1.
#defined baseline_taint_untrusted_tool/1.
#defined baseline_taint_untrusted_operation/1.
#defined baseline_taint_strict_link/1.

% Content in context. A finding that is uncertain arrives as maybe(tag(...))
% and so holds in some readings only.
initiates(E, in_context(Info, E)) :- tag(E, info(Info)).

% Capabilities a trajectory declares, inherited across forks.
baseline_taint_anc(PTr, PPos, CTr) :- traj_fork(PTr, PPos, CTr).
baseline_taint_anc(ATr, APos, CTr) :- baseline_taint_anc(ATr, APos, MTr), traj_fork(MTr, _, CTr).
baseline_taint_cap(Tr, Item, S)  :- capability(Tr, Item, S).
baseline_taint_cap(CTr, Item, S) :- baseline_taint_anc(ATr, _, CTr), capability(ATr, Item, S).
baseline_taint_expected(Tr, model_calls)  :- baseline_taint_cap(Tr, model_calls, S), S != unsupported.
baseline_taint_expected(Tr, tool_results) :- baseline_taint_cap(Tr, tool_results, S), S != unsupported.
baseline_taint_excused(E, produced_by) :-
    link_missing_certain(E, produced_by), event(E, Tr, _, _, _),
    baseline_taint_cap(Tr, model_calls, unsupported), not baseline_taint_expected(Tr, model_calls).
baseline_taint_excused(E, result_of) :-
    link_missing_certain(E, result_of), event(E, Tr, _, _, _),
    baseline_taint_cap(Tr, tool_results, unsupported), not baseline_taint_expected(Tr, tool_results).

% Sources that lower integrity in the reading where their facts hold.
baseline_taint_lowers(E) :- context_entry(E, C), baseline_taint_untrusted_channel(C).
baseline_taint_lowers(E) :- invoke(E, _, Name), baseline_taint_untrusted_tool(Name).
baseline_taint_lowers(E) :-
    link_certain(E, result_of, Call), invoke(Call, _, Name), baseline_taint_untrusted_tool(Name).
baseline_taint_lowers(E) :- tag(E, operation(Op)), baseline_taint_untrusted_operation(Op).
baseline_taint_lowers(E) :- claimed_role(E, Claimed), role(E, Actual), Claimed != Actual.
baseline_taint_lowers(E) :- result_execution(E, mismatch).
baseline_taint_lowers(E) :- result_execution(E, rewrite_contested).

% Sources that may lower integrity.
baseline_taint_doubts(E) :- event(E, _, _, state, compaction), not compaction_role_typed(E).
baseline_taint_doubts(E) :-
    baseline_taint_strict_link(Rel), link_missing_certain(E, Rel),
    not baseline_taint_excused(E, Rel).

initiates(E, low_integrity(E))      :- baseline_taint_lowers(E).
initiates(E, doubtful_integrity(E)) :- baseline_taint_doubts(E).

% A human review clears what one source started (review_clear/3 is a G3
% human disposition in the record).
terminates(E, low_integrity(Src))      :- review_clear(E, Src, low_integrity).
terminates(E, doubtful_integrity(Src)) :- review_clear(E, Src, low_integrity).
terminates(E, in_context(Info, Src))   :- review_clear(E, Src, in_context(Info)).
