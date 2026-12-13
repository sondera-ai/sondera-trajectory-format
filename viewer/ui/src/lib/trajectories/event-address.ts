/**
 * Addressing one event inside a run.
 *
 * Two forms, both resolvable, because they have different jobs:
 *
 * - `#event-<harnessEventId>` — CANONICAL, and the only form a *cross-page* link
 *   can use. It is what the run's record calls the event, so it survives the view
 *   re-paging, re-projecting, or shifting the positional index out from under a
 *   saved URL.
 * - `evt-<n>` — the positional anchor the view renders. Kept for in-view jumps,
 *   where the projection it indexes is the thing on screen.
 *
 *   Recorded event ids can themselves look like `evt-<uuid>`, so the two schemes
 *   collide on one prefix, and `#evt-224` reads as a malformed event id to
 *   anyone outside this page — which is why nothing that leaves the view should
 *   publish a positional address while a harness id is available.
 *
 * Resolution is shared rather than reimplemented per call site: every link and
 * jump funnels through the precedence below, so a fix lands once instead of in
 * two places and missed in a third.
 */
import type { DetailEvent, TrajectoryDetail } from '$lib/mock/trajectory-detail';

export type EventAddress =
	/** Positional anchor — an index into the run's assembled event array. */
	| { kind: 'positional'; index: number }
	/** The harness event id carried on the ledger row. */
	| { kind: 'harness'; eventId: string };

/** Links percent-encode the id into the fragment; a hand-typed or tool-supplied one
    is already raw. Decode when it is decodable and fall back to the literal, so a
    stray `%` in an address never throws on the way to a lookup that would just miss. */
function decodeId(value: string): string {
	try {
		return decodeURIComponent(value);
	} catch {
		return value;
	}
}

/**
 * Parse any of the forms a link, a URL fragment, or a tool argument might carry.
 * Deliberately tolerant on the wrapper (`#` prefix, bare value) and strict on the
 * shape, so an unrecognised string fails as `null` rather than resolving to
 * something plausible-but-wrong.
 */
export function parseEventAddress(raw: string | null | undefined): EventAddress | null {
	const value = raw?.trim().replace(/^#/, '');
	if (!value) return null;
	const positional = /^evt-(\d+)$/.exec(value);
	if (positional) return { kind: 'positional', index: Number(positional[1]) };
	const harness = /^event-(.+)$/.exec(value);
	if (harness) return { kind: 'harness', eventId: decodeId(harness[1]) };
	// The legacy `?evt=<n>` query form carried a bare number.
	if (/^\d+$/.test(value)) return { kind: 'positional', index: Number(value) };
	// Anything else is treated as a bare harness id. Harness ids are opaque
	// (ULID-like) and never `evt-<n>`-shaped, so this cannot swallow a positional
	// anchor.
	// Decoded on this branch too: a bare id can reach here from a hand-built or
	// encoded fragment, and decoding only the prefixed form would resolve the same
	// id in one shape and miss it in the other.
	return { kind: 'harness', eventId: decodeId(value) };
}

/**
 * Whether a URL fragment is EXPLICITLY an event address (`#evt-<n>` / `#event-<id>`).
 *
 * Stricter than `parseEventAddress`, deliberately. That function tolerates a bare
 * opaque value as a harness id because a tool argument or a hand-typed id arrives
 * that way — but a URL fragment is shared space. Treating any stray `#section-heading`
 * as an event address would report "that event is not on this page" for a hash that
 * was never a reference to begin with.
 */
export function isEventAddressFragment(hash: string | null | undefined): boolean {
	return !!hash && /^#?(evt-\d+|event-.+)$/.test(hash.trim());
}

/**
 * The address to publish for an event, in descending order of durability.
 *
 * A synthesized adjudication marker has no `eventId` of its own, but it does
 * carry the `causationId` of the event it ruled on — a real harness id. Publish
 * that rather than the positional anchor: `matchEventIndex` already redirects a
 * marker address to its causation event, so the reader lands on the same row,
 * and the link names a real harness id rather than a position in this page's
 * projection.
 *
 * This matters because the marker rows are precisely the ones an operator
 * copies. Investigating a denial means clicking the denial, and a positional
 * address for it is unresolvable off this page: `evt-N` indexes the client
 * projection, which re-expands each adjudication into a row of its own, so N
 * runs ahead of the recorded ordinal by the number of adjudications before it.
 * The drift is invisible early in a run and large by the middle of one.
 *
 * The positional form survives only for a row with neither id, where there is
 * nothing better to say.
 */
export function formatEventAddress(event: DetailEvent): string {
	const harnessId = event.eventId ?? event.causationId;
	return harnessId ? `#event-${harnessId}` : `#evt-${event.index}`;
}

/**
 * The server-visible form of a canonical cross-page event link.
 *
 * Fragments are deliberately retained for browser-native focus/copy ergonomics,
 * but do not reach SvelteKit's server load. The query carries the same opaque
 * harness id. This viewer's run page reads either on load (`linkedEventId`),
 * reads windows of events until the named event is loaded, then selects it.
 * Positional `evt-N` values are intentionally excluded: they are
 * client-synthesised and name a different event, or none, once the projection
 * changes.
 */
export function canonicalEventHref(trajectoryId: string, eventId: string): string {
	const trajectory = encodeURIComponent(trajectoryId);
	const encoded = encodeURIComponent(eventId);
	return `/trajectories/${trajectory}?event=${encoded}#event-${encoded}`;
}

/**
 * The canonical href for a cited event whose stable id is known, else undefined. A
 * stable reference (`event-<id>`) is its own address, so it goes straight to the
 * `?event=` lookup instead of the hash-only form, whose upgrade runs only when the
 * run page mounts (not on a click from one run page to another). Unused by this
 * viewer, whose run page performs neither the lookup nor the upgrade.
 */
export function citedEventHref(
	trajectoryId: string,
	eventId: string,
	address?: string
): string | undefined {
	const stable = address ?? (eventId.startsWith('event-') ? eventId : undefined);
	return stable?.startsWith('event-')
		? canonicalEventHref(trajectoryId, stable.slice('event-'.length))
		: undefined;
}

/**
 * Builds a shareable link for an event recorded by the backend. UI-generated rows
 * have no stable `eventId`, so they return `undefined`: they can still be targeted
 * inside the current page by their DOM id, but they are not safe to share as links.
 */
export function eventPermalink(
	trajectoryId: string,
	event: Pick<DetailEvent, 'eventId'>
): string | undefined {
	return event.eventId ? canonicalEventHref(trajectoryId, event.eventId) : undefined;
}

/**
 * Update the current reader URL after an in-page focus. Unused by this viewer.
 * A row with any harness identity — its own `eventId`, or the `causationId` a
 * synthesized adjudication marker carries — keeps the `?event=` query as well as
 * its canonical fragment, for a run page that resolves the event from that query
 * on reload rather than through a client index. A row with neither still removes
 * any stale harness query, so a reload cannot resolve a different event than the
 * fragment names.
 */
export function focusedEventHref(
	current: string,
	trajectoryId: string,
	event: Pick<DetailEvent, 'eventId' | 'index' | 'causationId'>
): string {
	const url = new URL(current, 'http://sondera.local');
	url.pathname = `/trajectories/${encodeURIComponent(trajectoryId)}`;
	const harnessId = event.eventId ?? event.causationId;
	if (harnessId) {
		url.searchParams.set('event', harnessId);
		url.hash = `event-${encodeURIComponent(harnessId)}`;
	} else {
		url.searchParams.delete('event');
		url.hash = `evt-${event.index}`;
	}
	return `${url.pathname}${url.search}${url.hash}`;
}

/**
 * The URL for "nothing addressable is focused" — no query, no fragment. Unused by
 * this viewer.
 *
 * The alternative a caller reaches for is a positional fragment, and that is the
 * one thing no shareable URL may carry: `evt-<n>` indexes a client projection,
 * so pasted anywhere else it names a different event or none. When the focused
 * index matches no row, there is no address to publish, and saying nothing is
 * the honest answer. Clearing rather than leaving the URL alone also drops a
 * stale `?event=`/`#event-` from an earlier focus, which would otherwise make a
 * reload resolve an event the view is no longer showing.
 */
export function clearedEventHref(current: string, trajectoryId: string): string {
	const url = new URL(current, 'http://sondera.local');
	url.pathname = `/trajectories/${encodeURIComponent(trajectoryId)}`;
	url.searchParams.delete('event');
	url.hash = '';
	return `${url.pathname}${url.search}`;
}

export type LegacyStableHashDisposition =
	{ kind: 'none' } | { kind: 'focus'; event: DetailEvent } | { kind: 'upgrade'; eventId: string };

/** Decide a hash-only stable link before any miss toast is emitted. A page-zero
 * hit can focus immediately and synchronise its query; a miss must navigate once
 * to the `?event=` form, for a run page whose loader fetches the page containing
 * the target. Unused by this viewer, whose run page reads neither the hash nor the
 * query. Positional hashes are not legacy stable links and are intentionally
 * ignored here. */
export function legacyStableHashDisposition(
	detail: Pick<TrajectoryDetail, 'events'>,
	hash: string | null | undefined,
	canonicalQuery: string | null | undefined
): LegacyStableHashDisposition {
	if (canonicalQuery || !isEventAddressFragment(hash)) return { kind: 'none' };
	const address = parseEventAddress(hash);
	if (address?.kind !== 'harness') return { kind: 'none' };
	const event = resolveEvent(detail, hash);
	return event ? { kind: 'focus', event } : { kind: 'upgrade', eventId: address.eventId };
}

/** Read and validate the server-visible half of a canonical event URL. */
export function canonicalEventQuery(value: string | null | undefined): string | null {
	const address = parseEventAddress(value);
	return address?.kind === 'harness' ? address.eventId : null;
}

/**
 * Find an address within a candidate list, in the order that is correct for an
 * operator. `ledger` is the full assembled array and is consulted only for the
 * marker redirect; `candidates` is what the caller can actually return or focus
 * (the view passes the whole ledger; another caller may pass a view with folded
 * markers stripped out).
 *
 * Returns an index into `candidates`, or -1.
 */
export function matchEventIndex(
	candidates: readonly DetailEvent[],
	ledger: readonly DetailEvent[],
	address: EventAddress
): number {
	if (address.kind === 'positional') {
		const hit = candidates.findIndex((e) => e.index === address.index);
		if (hit >= 0) return hit;
	} else {
		const hit = candidates.findIndex((e) => e.eventId === address.eventId);
		if (hit >= 0) return hit;
	}
	// The address may name a folded adjudication marker. Redirect to the causation
	// event it ruled on — that is where the verdict is surfaced, and where an
	// operator expects to land.
	const marker = ledger.find(
		(e) =>
			e.role === 'adjudication' &&
			(address.kind === 'positional' ? e.index === address.index : e.eventId === address.eventId)
	);
	if (marker?.causationId) {
		return candidates.findIndex((e) => e.eventId === marker.causationId);
	}
	return -1;
}

/**
 * Resolve an address to the event's POSITIONAL index in the run — the value the
 * view uses for its `evt-<n>` DOM anchor and for `TrajUI.focusedIndex`. `null`
 * when the address names nothing in the fetched ledger (e.g. an id past the
 * page's event cap), which callers surface rather than swallow.
 */
export function resolveEventIndex(
	detail: Pick<TrajectoryDetail, 'events'>,
	raw: string | null | undefined
): number | null {
	const address = parseEventAddress(raw);
	if (!address) return null;
	const at = matchEventIndex(detail.events, detail.events, address);
	return at >= 0 ? detail.events[at].index : null;
}

/** Resolve an address to the event itself, for callers that need its fields. */
export function resolveEvent(
	detail: Pick<TrajectoryDetail, 'events'>,
	raw: string | null | undefined
): DetailEvent | null {
	const address = parseEventAddress(raw);
	if (!address) return null;
	const at = matchEventIndex(detail.events, detail.events, address);
	return at >= 0 ? detail.events[at] : null;
}
