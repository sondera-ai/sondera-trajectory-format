% Benchmark module over lib/sequences: a fetch followed by a change, reset
% by a person's review.
seq_start(bench_seq, idle).
seq_step(bench_seq, idle, fetch, fetched).
seq_step(bench_seq, fetched, change, changed).
seq_cond(E, bench_seq, fetch)  :- tag(E, operation(fetch)).
seq_cond(E, bench_seq, change) :- tag(E, facet(mutate)).
seq_reset(E, bench_seq) :- review_clear(E, _, tainted).
deny(E, "bench-change-after-fetch", reached(changed)) :- state(E, bench_seq, changed).
