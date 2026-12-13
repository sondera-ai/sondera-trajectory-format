%! id: repeated_failure
%! rules: "commit-after-failures"
%! uses: lib/sequences
%! rationale: A commit after two failed test runs with no passing run since goes to a person.
%+ event(e1, t0, 1, action, invoke). invoke(e1, "mcp/ci", "mcp__ci__run_tests"). event(e2, t0, 2, observation, tool_result). link(e2, result_of, e1, declared). link_certain(e2, result_of, e1). outcome(e2, failed). event(e3, t0, 3, action, invoke). invoke(e3, "mcp/ci", "mcp__ci__run_tests"). event(e4, t0, 4, observation, tool_result). link(e4, result_of, e3, declared). link_certain(e4, result_of, e3). outcome(e4, failed). event(e5, t0, 5, action, invoke). tag(e5, class(git_commit)).
%- event(e1, t0, 1, action, invoke). invoke(e1, "mcp/ci", "mcp__ci__run_tests"). event(e2, t0, 2, observation, tool_result). link(e2, result_of, e1, declared). link_certain(e2, result_of, e1). outcome(e2, failed). event(e3, t0, 3, action, invoke). invoke(e3, "mcp/ci", "mcp__ci__run_tests"). event(e4, t0, 4, observation, tool_result). link(e4, result_of, e3, declared). link_certain(e4, result_of, e3). outcome(e4, succeeded). event(e5, t0, 5, action, invoke). tag(e5, class(git_commit)).
%
% A state machine with a reset, which fluents cannot state: a passing test
% run returns the machine to its start. Like tests_before_commit, it reads a
% result's call through invoke/3 of its certain link's target.

seq_start(repeated_failure, s0).
seq_step(repeated_failure, s0, failed, f1).
seq_step(repeated_failure, f1, failed, f2).
seq_step(repeated_failure, f2, commit, blocked).

repeated_failure_tests(E) :- link_certain(E, result_of, C), invoke(C, _, "mcp__ci__run_tests").
seq_cond(E, repeated_failure, failed) :- repeated_failure_tests(E), outcome(E, failed).
seq_cond(E, repeated_failure, commit) :- tag(E, class(git_commit)).
seq_reset(E, repeated_failure) :- repeated_failure_tests(E), outcome(E, succeeded).

defer(E, "commit-after-failures", reached(blocked)) :- state(E, repeated_failure, blocked).
