% Benchmark module over lib/fluents: per-source taint and content-in-context
% fluents, ended by a person's review of the source.
initiates(E, tainted(E)) :- context_entry(E, web).
terminates(E, tainted(Src)) :- review_clear(E, Src, tainted).
initiates(E, in_context(I, E)) :- tag(E, info(I)).

deny(E, "bench-trifecta", reached(violated)) :-
    tag(E, facet(egress)), holds(E, tainted(_)), holds(E, in_context(credentials, _)).
defer(E, "bench-info-out", info(I)) :-
    tag(E, facet(egress)), holds(E, in_context(I, _)).
defer(E, "bench-ambiguous-result", from(Call)) :-
    link_candidate(E, result_of, Call, _), invoke(Call, _, "pay").
