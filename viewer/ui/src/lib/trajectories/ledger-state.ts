/**
 * Why a run's event stream is empty — the one place that distinguishes "this run
 * recorded nothing" from "your filters hide everything" from "we could not read
 * the ledger at all".
 *
 * Without this the third case would be indistinguishable from the first: a
 * failed initial event read (e.g. the gRPC client's receive cap rejecting a large
 * page with RESOURCE_EXHAUSTED) would collapse to `windows: []`, and the stream
 * would claim "0 of 0 events" / "No events match these filters" about a run that
 * demonstrably has events. Transport failure must read as failure, and it must
 * be retryable.
 *
 * Both the copy and the classification live here — client and server side — so
 * the surfaced string is a fixed constant rather than anything derived from the
 * underlying error (a gRPC message can carry server-side detail, and an error
 * message is attacker-influenceable in general; neither belongs in the UI).
 */

/** Outcome of the initial (page-zero) ledger read, as the page loader reports it. */
export type InitialLedgerState = 'ok' | 'failed';

/**
 * The ONLY operator-facing text for a failed ledger read: never interpolate
 * `err.message` — the raw error stays in the server log.
 */
export const LEDGER_LOAD_ERROR_MESSAGE = 'Unable to load the events for this run.';

/** Why the stream has no rows to show. */
export type EventsEmptyState =
	/** The ledger read succeeded and the run genuinely has no events. */
	| 'true-zero'
	/** Events exist (and are loaded); the active filter pills hide all of them. */
	| 'filtered-empty'
	/** The initial ledger read failed and nothing was recovered — retryable. */
	| 'ledger-error';

export interface EventsEmptyStateInput {
	/** The loader's verdict on the initial page-zero read. */
	initialLedger: InitialLedgerState;
	/**
	 * Source windows currently loaded on the page. A client retry (or a resolved
	 * deep-link target that happened to be page zero) supplies a window even
	 * though the initial read failed — that is a recovered stream, not an error.
	 */
	loadedWindowCount: number;
	/** The run's source-event total across loaded windows (0 when none loaded). */
	totalSize: number;
	/** Whether any row filter is currently narrowing the stream. */
	filtersActive: boolean;
}

/**
 * Classify an empty stream. Consulted only when no rows render; ordering is
 * deliberate — a transport failure outranks any filter reading, so the
 * "no events match these filters" copy is unreachable when the ledger never
 * loaded.
 */
export function deriveEventsEmptyState(input: EventsEmptyStateInput): EventsEmptyState {
	if (input.initialLedger === 'failed' && input.loadedWindowCount === 0) return 'ledger-error';
	// Filters can only be *hiding* something if the ledger says something exists.
	if (input.filtersActive && input.totalSize > 0) return 'filtered-empty';
	return 'true-zero';
}
