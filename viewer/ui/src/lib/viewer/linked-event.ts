/**
 * Opening a run page at the event a link names: `?event=<id>` (the
 * server-visible half of the canonical address) or `#event-<id>`. Links
 * printed outside the viewer, such as `stf-cli score --show-firings`, use
 * both, as `canonicalEventHref` writes them.
 */
import {
	canonicalEventQuery,
	isEventAddressFragment,
	parseEventAddress
} from '../trajectories/event-address.ts';

/**
 * The recorded event id a page URL names, or null. The query wins over the
 * fragment; a positional `#evt-<n>` names a row of this page's projection,
 * not a recorded event, so it is not a link target.
 */
export function linkedEventId(search: string, hash: string): string | null {
	const query = canonicalEventQuery(new URLSearchParams(search).get('event'));
	if (query) return query;
	if (!isEventAddressFragment(hash)) return null;
	const address = parseEventAddress(hash);
	return address?.kind === 'harness' ? address.eventId : null;
}

/** How a search for a linked event ended: found it, read every window
    without it, or stopped on a read that failed (the event may still be in
    a window not read). */
export type LinkSearch = 'found' | 'exhausted' | 'failed';

/**
 * Read further windows of events until `loaded()` holds. `more()` says
 * whether a window is left; `next()` reads one and returns false when the
 * read failed.
 */
export async function readUntil(
	loaded: () => boolean,
	more: () => boolean,
	next: () => Promise<boolean>
): Promise<LinkSearch> {
	while (!loaded()) {
		if (!more()) return 'exhausted';
		if (!(await next())) return 'failed';
	}
	return 'found';
}
