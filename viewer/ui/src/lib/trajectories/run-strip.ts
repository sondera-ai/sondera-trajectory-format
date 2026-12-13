import { sparklineWeights, type DetailEvent } from '$lib/mock/trajectory-detail';
import type { SparklineCell } from '$lib/types';

/** How the run strip sizes its cells: by wall-clock, like the feed's sparkline,
    or one step per event in record order. */
export type StripWidth = 'time' | 'order';

/** One width per event. By time, an event's cell spans the wall-clock until the
    next later event, capped as the feed's sparkline caps it. Events stamped at the
    same instant (a decision marker shares its event's time) leave that span to
    the first of them. The last instant, with nothing after it, takes the median,
    and no cell drops below a quarter of the median so an instant event stays
    visible. By order, every cell is equal. */
export function stripWeights(at: readonly string[], width: StripWidth): number[] {
	if (width === 'order' || at.length < 2) return at.map(() => 1);
	const t = at.map((iso) => Date.parse(iso));
	const gaps: (number | null)[] = t.map((ms, i) => {
		if (i > 0 && t[i - 1] === ms) return 0;
		let j = i + 1;
		while (j < t.length && t[j] <= ms) j++;
		return j < t.length ? t[j] - ms : null;
	});
	const positive = gaps.filter((g): g is number => g !== null && g > 0).sort((a, b) => a - b);
	if (!positive.length) return at.map(() => 1);
	const median = positive[Math.floor(positive.length / 2)];
	return sparklineWeights(gaps.map((g) => g ?? median)).map((w) => Math.max(w, median / 4));
}

/** A loaded event as a strip cell: a decision carries its own verdict and mode. */
export function stripCell(e: DetailEvent): SparklineCell {
	const decided = e.role === 'adjudication';
	return {
		category: e.category,
		variant: e.variant,
		durationMs: e.durationMs,
		policyId: e.policyId,
		decision: decided ? e.decision : undefined,
		mode: decided ? e.mode : undefined
	};
}
