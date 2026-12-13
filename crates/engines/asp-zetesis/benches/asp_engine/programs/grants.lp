% Benchmark module over lib/grants: a payment needs a live approval.
grant_use(bench_pay).
defer(E, "bench-pay", needs(approval)) :- invoke(E, _, "pay").
lift(E, "bench-pay", approved(bench_pay)) :- granted(E, bench_pay).
