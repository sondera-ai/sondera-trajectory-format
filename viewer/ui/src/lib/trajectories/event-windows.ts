/**
 * Bounded windows of source events for the trajectory reader.
 *
 * Unused by this viewer apart from the `EventReaderProgress` type: its reader
 * reads pages forward from the first and never loads a window elsewhere in the
 * run. The functions serve a reader whose server answers a targeted lookup — one
 * page containing a known harness event — which this viewer's server does not.
 * Such a page may be far from the normal first page, so it must never be flattened
 * into a pretend complete ledger: callers keep the resulting windows separate and
 * render an explicit omission between non-adjacent pages.
 *
 * This module deliberately knows nothing about protobufs or Svelte.  It protects
 * the ordering and de-duplication contract at the boundary where server pages
 * enter the app, and is directly testable on its own.
 */

export interface SourcePage<T> {
	/** Opaque cursor used to request this page's predecessor, when the server supplied
	    one. This viewer's event pages carry no previous-page token. */
	previousPageToken?: string;
	/** Opaque cursor used to request this page's successor, when the server supplied one. */
	nextPageToken?: string;
	/** Absolute source-row start supplied by the server. Never inferred from a token. */
	pageStart: number;
	/** Source rows represented by this page. Defaults to `items.length`; callers
	    that carry grouped presentation windows keep the original source span. */
	sourceCount?: number;
	totalSize: number;
	items: readonly T[];
	/** Harness id the server acknowledged for a targeted lookup. This viewer's event
	    request takes no event id and its response returns none. */
	resolvedEventId?: string;
}

export interface SourceWindow<T> extends SourcePage<T> {
	/** The canonical harness id which caused this window to be loaded, if any. */
	requestedEventId?: string;
}

export interface WindowLedger<T> {
	windows: readonly SourceWindow<T>[];
	/** Whether one or more source rows are deliberately absent between windows. */
	hasOmittedGaps: boolean;
}

export interface SourcePageRange {
	pageStart: number;
	sourceCount: number;
	previousPageToken?: string;
	nextPageToken?: string;
}

/** The source-event facts the reader can state without mistaking its current
 * presentation window for the whole trajectory. `loadedSourceCount` is the
 * union of loaded source ranges, not the number of mapped UI rows (which may
 * also include synthetic decision markers). */
export interface SourceWindowCoverage {
	totalSize: number;
	loadedSourceCount: number;
	earlierOmittedCount: number;
	laterOmittedCount: number;
}

/** Compute reader progress and the two outer omission boundaries from the
 * server's absolute source ranges. Interior gaps deliberately remain the caller's
 * presentation concern, because it knows where each independently mapped page
 * is rendered. */
export function sourceWindowCoverage(
	pages: readonly Pick<
		SourcePageRange & { totalSize: number },
		'pageStart' | 'sourceCount' | 'totalSize'
	>[]
): SourceWindowCoverage {
	const totalSize = pages.reduce((largest, page) => Math.max(largest, page.totalSize), 0);
	const ranges = pages
		.map((page) => ({
			start: Math.max(0, page.pageStart),
			end: Math.max(0, page.pageStart + page.sourceCount)
		}))
		.filter((range) => range.end > range.start)
		.sort((a, b) => a.start - b.start);
	const merged: { start: number; end: number }[] = [];
	for (const range of ranges) {
		const previous = merged.at(-1);
		if (previous && range.start <= previous.end) previous.end = Math.max(previous.end, range.end);
		else merged.push({ ...range });
	}
	const loadedSourceCount = merged.reduce((count, range) => count + (range.end - range.start), 0);
	const first = merged[0];
	const last = merged.at(-1);
	return {
		totalSize,
		loadedSourceCount,
		earlierOmittedCount: first?.start ?? 0,
		laterOmittedCount: Math.max(0, totalSize - (last?.end ?? 0))
	};
}

/** Progress supplied to the one visible reader toolbar. The optional match count
 * is the sum of rows that each loaded stream actually renders under the shared
 * controls; it is intentionally not inferred from source-event identity. */
export interface EventReaderProgress {
	loadedSourceCount: number;
	totalSize: number;
	matchingRowCount?: number;
	/** Rows the shared filters hide across the same loaded streams. */
	hiddenRowCount?: number;
}

export type HarnessId<T> = (item: T) => string | undefined;

/** Synthetic markers have no harness identity. Namespace their DOM ids by source
 * page so two independently mapped windows can never both claim `evt-1`. */
export const windowDomNamespace = (pageStart: number): string => `trajectory-window-${pageStart}`;
export const windowSyntheticDomId = (pageStart: number, index: number): string =>
	`${windowDomNamespace(pageStart)}-evt-${index}`;

/** Only source-backed rows can publish a cross-page URL. A synthetic marker's
 * positional index is local to its independently mapped window; publishing it
 * would reload as the same index in page zero and silently land elsewhere. */
export function publishableWindowFocus<T extends { eventId?: string }>(event: T): T | undefined {
	return event.eventId ? event : undefined;
}

/** Classify presentation pages without promoting the first available target page
 * to the initial page. When page zero is absent, the first extra window needs an
 * explicit leading omission marker. */
export function classifySourceWindows<T extends { pageStart: number }>(
	items: readonly T[]
): {
	initial: T | undefined;
	extras: T[];
	leadingOmittedThrough: number | undefined;
} {
	const ordered = [...items].sort((a, b) => a.pageStart - b.pageStart);
	const initial = ordered.find((item) => item.pageStart === 0);
	const extras = ordered.filter((item) => item !== initial);
	return {
		initial,
		extras,
		leadingOmittedThrough: !initial && extras[0]?.pageStart > 0 ? extras[0].pageStart : undefined
	};
}

const endOf = <T>(page: Pick<SourcePage<T>, 'pageStart' | 'sourceCount' | 'items'>) =>
	page.pageStart + (page.sourceCount ?? page.items.length);

/** Hide a paging direction when its adjacent source range is already present.
 * Tokens stay opaque: adjacency is derived only from the server's absolute
 * `pageStart` and returned source count. */
export function unloadedPageTokens(
	current: SourcePageRange,
	loaded: readonly SourcePageRange[]
): Pick<SourcePageRange, 'previousPageToken' | 'nextPageToken'> {
	const currentEnd = current.pageStart + current.sourceCount;
	const previousLoaded = loaded.some(
		(page) =>
			page.pageStart !== current.pageStart &&
			page.pageStart + page.sourceCount === current.pageStart
	);
	const nextLoaded = loaded.some(
		(page) => page.pageStart !== current.pageStart && page.pageStart === currentEnd
	);
	return {
		previousPageToken: previousLoaded ? undefined : current.previousPageToken,
		nextPageToken: nextLoaded ? undefined : current.nextPageToken
	};
}

/** A target lookup is usable only when the server acknowledged the requested stable id
 * and returned that source event in the same page.  A missing acknowledgement is an
 * old/unsupported client-server pair, never evidence that the event does not exist.
 * Applies only to a server that answers targeted lookups; this viewer's does not. */
export function isAcknowledgedTargetPage<T>(
	page: SourcePage<T>,
	requestedEventId: string,
	harnessId: HarnessId<T>
): boolean {
	return (
		page.resolvedEventId === requestedEventId &&
		page.items.some((item) => harnessId(item) === requestedEventId)
	);
}

/**
 * Insert a server page without changing the server's ordering. Overlapping pages are
 * coalesced only when their source ranges touch; duplicate harness rows are removed
 * on first occurrence. Distinct non-adjacent pages remain distinct windows so callers
 * cannot accidentally compute run-wide facts over a sparse union.
 */
export function insertSourcePage<T>(
	ledger: WindowLedger<T>,
	page: SourceWindow<T>,
	harnessId: HarnessId<T>
): WindowLedger<T> {
	const ordered = [...ledger.windows, page].sort((a, b) => a.pageStart - b.pageStart);
	const windows: SourceWindow<T>[] = [];
	for (const incoming of ordered) {
		const previous = windows.at(-1);
		if (!previous || incoming.pageStart > endOf(previous)) {
			windows.push({ ...incoming, items: [...incoming.items] });
			continue;
		}

		// The ranges overlap or touch. Preserve the earliest page's order and append only
		// rows which were not already represented. Do not sort by timestamp: timestamps
		// can tie, and the server's order (`seq` order on this viewer's server) is the
		// one to keep.
		const seen = new Set(previous.items.map(harnessId).filter((id): id is string => !!id));
		const additions = incoming.items.filter((item) => {
			const id = harnessId(item);
			if (!id) return true;
			if (seen.has(id)) return false;
			seen.add(id);
			return true;
		});
		previous.items = [...previous.items, ...additions];
		previous.sourceCount = Math.max(endOf(previous), endOf(incoming)) - previous.pageStart;
		previous.nextPageToken = incoming.nextPageToken;
		previous.totalSize = Math.max(previous.totalSize, incoming.totalSize);
		previous.resolvedEventId ??= incoming.resolvedEventId;
		previous.requestedEventId ??= incoming.requestedEventId;
	}

	return {
		windows,
		hasOmittedGaps: windows.some((window, index) => {
			const next = windows[index + 1];
			return !!next && endOf(window) < next.pageStart;
		})
	};
}

/** First and target windows are intentionally separate when a gap remains. */
export function createWindowLedger<T>(
	initial: SourceWindow<T>,
	target: SourceWindow<T> | undefined,
	harnessId: HarnessId<T>
): WindowLedger<T> {
	return target
		? insertSourcePage({ windows: [initial], hasOmittedGaps: false }, target, harnessId)
		: { windows: [initial], hasOmittedGaps: false };
}
