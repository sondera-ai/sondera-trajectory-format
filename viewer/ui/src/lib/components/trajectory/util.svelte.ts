/**
 * Runes companion to `./util` — holds the bits that need `$state`/`$effect`
 * (which only compile in `.svelte`/`.svelte.ts`). `./util` re-exports `liveClock`,
 * so views import it from `./util` alongside the rest.
 *
 * `liveClock` is a shared ticking "now" for relative timestamps: a relative
 * reading ("2 hours ago") would otherwise freeze at first render — `Date.now()`
 * isn't reactive — so a view calls `liveClock()` once and feeds `clock.now` into
 * `fmtRelative`. The interval runs only in the browser (effects don't run during
 * SSR) and is torn down with the component, so a list of rows costs one timer.
 */
export function liveClock(intervalMs = 30_000) {
	let now = $state(Date.now());
	$effect(() => {
		const id = setInterval(() => (now = Date.now()), intervalMs);
		return () => clearInterval(id);
	});
	return {
		get now() {
			return now;
		}
	};
}
