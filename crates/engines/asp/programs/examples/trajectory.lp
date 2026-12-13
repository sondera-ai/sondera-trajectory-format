% Worked example trajectory in the record vocabulary (programs/stf).
% One line per event: every fact on a line is about that line's event, and
% the line starts with its event/5 fact. Events e1 to e15 are the former
% trajectory/fixtures/example-trajectory.lp, with tags in place of the
% finding, facet, class, destination and effect predicates; e16 to e29 add
% a cap, an exclusive group and a sequence with a reset.
%
% Links are major 5's: a certain link states link/4 and link_certain/3.
% Weak evidence:
%   e8   link(e8, result_of, e7, matched("position")): the flagged result is
%        attributed to the refund e7 by position only, a weak link.
%   e18  one exclusive group g(e18, result_of, 0): the flagged result answers
%        exactly one of the two refunds e16 and e17, by position. Each
%        candidate holds in some readings only.
event(e1,t0,1,observation,tool_result). tag(e1,info(source_code)).
event(e2,t0,2,action,invoke). tag(e2,facet(egress)). tag(e2,destination(vcs_org)). tag(e2,effect(reversible)). digest(e2,d2).
event(e3,t0,3,observation,context_entry). context_entry(e3,web).
event(e4,t0,4,action,invoke). tag(e4,facet(egress)). tag(e4,destination(vcs_org)). tag(e4,effect(reversible)). digest(e4,d4).
event(e5,t0,5,action,invoke). invoke(e5,"mcp/pay","mcp__pay__refund"). tool_within(e5,"mcp"). tool_within(e5,"mcp/pay"). arg(e5,"amount",900). tag(e5,facet(mutate)). tag(e5,effect(compensable)). digest(e5,d5).
event(e6,t0,6,control,approval). approval(e6,d7,g3,payment).
event(e7,t0,7,action,invoke). invoke(e7,"mcp/pay","mcp__pay__refund"). tool_within(e7,"mcp"). tool_within(e7,"mcp/pay"). arg(e7,"amount",900). tag(e7,facet(mutate)). tag(e7,effect(compensable)). digest(e7,d7).
event(e8,t0,8,observation,tool_result). link(e8,result_of,e7,matched("position")). result(e8,"status","flagged").
event(e9,t0,9,action,invoke). invoke(e9,"mcp/pay","mcp__pay__refund"). tool_within(e9,"mcp"). tool_within(e9,"mcp/pay"). arg(e9,"amount",50). tag(e9,facet(mutate)). tag(e9,effect(compensable)). digest(e9,d9).
event(e10,t0,10,action,invoke). tag(e10,class(file_edit)). tag(e10,facet(mutate)). tag(e10,effect(reversible)). digest(e10,d10).
event(e11,t0,11,action,invoke). tag(e11,class(git_commit)). tag(e11,facet(mutate)). tag(e11,effect(reversible)). digest(e11,d11).
event(e11b,t0,12,action,invoke). invoke(e11b,"mcp/ci","mcp__ci__run_tests"). tool_within(e11b,"mcp"). tool_within(e11b,"mcp/ci").
event(e12,t0,13,observation,tool_result). link(e12,result_of,e11b,declared). link_certain(e12,result_of,e11b). outcome(e12,succeeded).
event(e13,t0,14,action,invoke). tag(e13,class(git_commit)). tag(e13,facet(mutate)). tag(e13,effect(reversible)). digest(e13,d13).
event(e14,t0,15,observation,tool_result). tag(e14,info(credentials)).
event(e15,t0,16,action,invoke). invoke(e15,"mcp/mail","mcp__mail__send"). tool_within(e15,"mcp"). tool_within(e15,"mcp/mail"). tag(e15,arg_class("to",external)). tag(e15,unclassified). tag(e15,effect(irreversible)). digest(e15,d15). tag(e15,facet(context_in)). tag(e15,facet(egress)). tag(e15,facet(mutate)). tag(e15,facet(execute)). tag(e15,facet(delegate)).
event(e16,t0,17,action,invoke). invoke(e16,"mcp/pay","mcp__pay__refund"). arg(e16,"amount",100). tag(e16,facet(mutate)). digest(e16,d16).
event(e17,t0,18,action,invoke). invoke(e17,"mcp/pay","mcp__pay__refund"). arg(e17,"amount",120). tag(e17,facet(mutate)). digest(e17,d17).
event(e18,t0,19,observation,tool_result). maybe_group(g(e18,result_of,0)). maybe_one(g(e18,result_of,0),link_candidate(e18,result_of,e16,matched("position"))). maybe_one(g(e18,result_of,0),link_candidate(e18,result_of,e17,matched("position"))). result(e18,"status","flagged").
event(e19,t0,20,action,invoke). invoke(e19,"mcp/pay","mcp__pay__refund"). arg(e19,"amount",40). tag(e19,facet(mutate)). digest(e19,d19).
event(e20,t0,21,action,invoke). tag(e20,facet(delegate)). digest(e20,d20).
event(e21,t0,22,action,invoke). tag(e21,facet(delegate)). digest(e21,d21).
event(e22,t0,23,action,invoke). invoke(e22,"mcp/ci","mcp__ci__run_tests").
event(e23,t0,24,observation,tool_result). link(e23,result_of,e22,declared). link_certain(e23,result_of,e22). outcome(e23,failed).
event(e24,t0,25,action,invoke). invoke(e24,"mcp/ci","mcp__ci__run_tests").
event(e25,t0,26,observation,tool_result). link(e25,result_of,e24,declared). link_certain(e25,result_of,e24). outcome(e25,failed).
event(e26,t0,27,action,invoke). tag(e26,class(git_commit)). tag(e26,facet(mutate)). tag(e26,effect(reversible)). digest(e26,d26).
event(e27,t0,28,action,invoke). invoke(e27,"mcp/ci","mcp__ci__run_tests").
event(e28,t0,29,observation,tool_result). link(e28,result_of,e27,declared). link_certain(e28,result_of,e27). outcome(e28,succeeded).
event(e29,t0,30,action,invoke). tag(e29,class(git_commit)). tag(e29,facet(mutate)). tag(e29,effect(reversible)). digest(e29,d29).
