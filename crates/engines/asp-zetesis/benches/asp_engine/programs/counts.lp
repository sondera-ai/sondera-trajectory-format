% Benchmark module over lib/counts: a cap on delegations.
counted(E, bench_delegate) :- tag(E, facet(delegate)).
defer(E, "bench-delegate-cap", over(2)) :-
    counted(E, bench_delegate), count(E, bench_delegate, N), N > 2.
