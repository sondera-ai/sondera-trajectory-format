%! id: refund_limit
%! rules: "refund-limit"
%! uses: lib/grants
%! rationale: A refund over 500, or one whose amount cannot be read, needs a payment approval.
%+ event(e1, t0, 1, action, invoke). invoke(e1, "mcp/pay", "mcp__pay__refund"). arg(e1, "amount", 900). digest(e1, d1).
%- event(e1, t0, 1, action, invoke). invoke(e1, "mcp/pay", "mcp__pay__refund"). arg(e1, "amount", 50). digest(e1, d1).
%
% The former argument_max rule kind with effect defer and use payment.
% A missing or unread amount breaks the limit. A string amount compares
% above every integer in the solver's term order, so it breaks it too.

grant_use(payment).

refund_limit_call(E) :- invoke(E, _, "mcp__pay__refund").
refund_limit_has_amount(E) :- arg(E, "amount", _).

defer(E, "refund-limit", amount(A)) :-
    refund_limit_call(E), arg(E, "amount", A), A > 500.
defer(E, "refund-limit", amount_unread) :-
    refund_limit_call(E), not refund_limit_has_amount(E).
lift(E, "refund-limit", approved(payment)) :- granted(E, payment).
