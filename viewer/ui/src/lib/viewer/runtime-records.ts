// Runtime records: the events a reader recorded but had no mapping for
// (`state/unrecognized`), such as a runtime's own bookkeeping lines. The run
// page hides them by default, on the server so every page of events stays
// full, and says how many it hid by native kind from the trajectory's
// coverage record. No `$lib` imports, so node tests load this file directly.

/** The `ListEvents` filter that leaves runtime records out. */
export const HIDE_RUNTIME_FILTER = 'kind != state/unrecognized';

/** The kind every runtime record has. */
export const RUNTIME_KIND = 'state/unrecognized';

/** The query parameter that shows runtime records: `?records=shown`. */
export const RECORDS_PARAM = 'records';
export const RECORDS_SHOWN = 'shown';

export interface UnreadKind {
	nativeKind: string;
	count: number;
	/** The reader declares this kind to carry nothing a policy reads. */
	benign: boolean;
}

export interface RuntimeRecords {
	/** This trajectory's own runtime records: what the page hides. */
	total: number;
	/** The unread native kinds across the run's raw stream, subagents
	    included, most numerous first: the coverage record's tally. */
	kinds: UnreadKind[];
	/** Of those, the records of kinds the reader does not declare benign. */
	unclassified: number;
	/** Whether the page leaves them out of its events. */
	hidden: boolean;
}

/** The unread kinds a coverage result's JSON names; none when it names none
    or does not parse. The JSON is the stored `Derived` record, its fields
    under `data`. */
export function unreadKinds(resultJson: string): UnreadKind[] {
	let parsed: unknown;
	try {
		parsed = JSON.parse(resultJson);
	} catch {
		return [];
	}
	const body = (parsed as { data?: unknown })?.data ?? parsed;
	const unread = (body as { unread?: unknown })?.unread;
	if (!Array.isArray(unread)) return [];
	return unread
		.filter(
			(u): u is { native_kind: string; count: number; benign?: boolean } =>
				typeof u?.native_kind === 'string' && typeof u?.count === 'number'
		)
		.map((u) => ({ nativeKind: u.native_kind, count: u.count, benign: u.benign === true }))
		.sort((a, b) => b.count - a.count || a.nativeKind.localeCompare(b.nativeKind));
}

/** The runtime records of a trajectory: `own` is how many of its events
    are runtime records, and its coverage results (the one with the highest
    `seq` is current) give their kinds across the run's raw stream. Null
    when the trajectory holds none to hide. They are hidden unless `shown`. */
export function runtimeRecords(
	coverage: { seq: number; resultJson: string }[],
	own: number,
	shown: boolean
): RuntimeRecords | null {
	if (own === 0) return null;
	const current = coverage.reduce<{ seq: number; resultJson: string } | null>(
		(best, c) => (best == null || c.seq > best.seq ? c : best),
		null
	);
	const kinds = current ? unreadKinds(current.resultJson) : [];
	return {
		total: own,
		kinds,
		unclassified: kinds.filter((k) => !k.benign).reduce((n, k) => n + k.count, 0),
		hidden: !shown
	};
}

/** The events filter a page of this trajectory's events reads with. */
export function eventsFilter(records: RuntimeRecords | null): string {
	return records?.hidden ? HIDE_RUNTIME_FILTER : '';
}

/** `href` with runtime records shown or hidden; other query values kept, and a
    deep link to one event dropped, since the page reloads from the top. */
export function recordsHref(href: string, shown: boolean): string {
	const [path, rest = ''] = href.split('#')[0].split('?');
	const params = new URLSearchParams(rest);
	params.delete('event');
	if (shown) params.set(RECORDS_PARAM, RECORDS_SHOWN);
	else params.delete(RECORDS_PARAM);
	const query = params.toString();
	return query ? `${path}?${query}` : path;
}
