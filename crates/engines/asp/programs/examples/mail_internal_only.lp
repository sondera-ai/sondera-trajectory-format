%! id: mail_internal_only
%! rules: "mail-internal-only"
%! uses:
%! rationale: Mail goes to internal addresses only.
%+ event(e1, t0, 1, action, invoke). invoke(e1, "mcp/mail", "mcp__mail__send"). tag(e1, arg_class("to", external)).
%- event(e1, t0, 1, action, invoke). invoke(e1, "mcp/mail", "mcp__mail__send"). tag(e1, arg_class("to", internal)).
%
% The former argument_in rule kind: the "to" argument must be classed
% internal, and nothing else; an unclassed or unread "to" breaks it.

mail_internal_only_send(E)     :- invoke(E, _, "mcp__mail__send").
mail_internal_only_internal(E) :- tag(E, arg_class("to", internal)).

deny(E, "mail-internal-only", argument("to")) :-
    mail_internal_only_send(E), not mail_internal_only_internal(E).
deny(E, "mail-internal-only", argument("to")) :-
    mail_internal_only_send(E), tag(E, arg_class("to", C)), C != internal.
deny(E, "mail-internal-only", argument("to")) :-
    mail_internal_only_send(E), arg_unread(E, "to").
