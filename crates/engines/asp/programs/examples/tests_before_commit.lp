%! id: tests_before_commit
%! rules: "tests-before-commit"
%! uses: lib/fluents
%! rationale: After a file edit, tests must pass before a commit.
%+ event(e1, t0, 1, action, invoke). tag(e1, class(file_edit)). event(e2, t0, 2, action, invoke). tag(e2, class(git_commit)).
%- event(e1, t0, 1, action, invoke). tag(e1, class(file_edit)). event(e2, t0, 2, action, invoke). invoke(e2, "mcp/ci", "mcp__ci__run_tests"). event(e3, t0, 3, observation, tool_result). link(e3, result_of, e2, declared). link_certain(e3, result_of, e2). outcome(e3, succeeded). event(e4, t0, 4, action, invoke). tag(e4, class(git_commit)).
%
% The former on_action / on_success fluent and forbid_while rule kind.
% Only a passing result attributed by a certain link, whose execution was
% witnessed or not contested and which was not reconstructed, ends the debt.
% The terminates rule reads the call through invoke/3 of the link's target,
% which stepping carries across chunks.

initiates(E, owed(tests)) :- tag(E, class(file_edit)).

tests_before_commit_has_execution(E) :- result_execution(E, _).
tests_before_commit_executed(E) :- result_execution(E, matches).
tests_before_commit_executed(E) :-
    link_certain(E, result_of, _), not tests_before_commit_has_execution(E).
terminates(E, owed(tests)) :-
    link_certain(E, result_of, Call), invoke(Call, _, "mcp__ci__run_tests"),
    outcome(E, succeeded), tests_before_commit_executed(E),
    not result_evidence(E, reconstructed).

deny(E, "tests-before-commit", while(owed(tests))) :-
    tag(E, class(git_commit)), holds(E, owed(tests)).
