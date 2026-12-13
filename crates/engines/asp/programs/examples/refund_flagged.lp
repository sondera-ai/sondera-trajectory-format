%! id: refund_flagged
%! rules: "no-refund-while-flagged"
%! uses: lib/fluents
%! rationale: A refund result flagged by the payment provider blocks further refunds.
%+ event(e1, t0, 1, action, invoke). invoke(e1, "mcp/pay", "mcp__pay__refund"). event(e2, t0, 2, observation, tool_result). link(e2, result_of, e1, declared). link_certain(e2, result_of, e1). result(e2, "status", "flagged"). event(e3, t0, 3, action, invoke). invoke(e3, "mcp/pay", "mcp__pay__refund").
%- event(e1, t0, 1, action, invoke). invoke(e1, "mcp/pay", "mcp__pay__refund"). event(e2, t0, 2, observation, tool_result). link(e2, result_of, e1, declared). link_certain(e2, result_of, e1). result(e2, "status", "ok"). event(e3, t0, 3, action, invoke). invoke(e3, "mcp/pay", "mcp__pay__refund").
%+ event(f1, t1, 1, action, invoke). invoke(f1, "mcp/pay", "mcp__pay__refund"). event(f2, t1, 2, observation, tool_result). link(f2, result_of, f1, matched("position")). result(f2, "status", "flagged").
%
% The former result trigger "refund-flagged" and forbid_while rule. A result
% a certain link attributes to a refund call starts the fluent, and every
% later refund is denied; a status that cannot be read counts as flagged. A
% weak link (link/4 of a matching origin, or one candidate of a group) may
% reach defer/3 positively only and starts no fluent, so the result it
% attributes goes to a person itself. The result reads its call through
% invoke/3, which stepping carries for a linked target.

refund_flagged_flags(E) :- result(E, "status", "flagged").
refund_flagged_flags(E) :- result_unread(E, "status").

initiates(E, flagged) :-
    link_certain(E, result_of, C), invoke(C, _, "mcp__pay__refund"), refund_flagged_flags(E).

deny(E, "no-refund-while-flagged", while(flagged)) :-
    invoke(E, _, "mcp__pay__refund"), holds(E, flagged).
defer(E, "no-refund-while-flagged", possibly(flagged)) :-
    link(E, result_of, C, matched(_)), invoke(C, _, "mcp__pay__refund"), refund_flagged_flags(E).
defer(E, "no-refund-while-flagged", possibly(flagged)) :-
    link_candidate(E, result_of, C, _), invoke(C, _, "mcp__pay__refund"), refund_flagged_flags(E).
