// A model call that carries no text of its own: a source that records the
// model's reply as separate events (text, reasoning, tool calls) still records
// one call per reply line, which would read as an empty row before each of
// them. Transcript leaves such a call out; Trace shows it in its own place.
// No `$lib` imports, so node tests load this file directly.

import type { EventView } from './types';

export const MODEL_CALL_KIND = 'observation/model_call';

/** Whether `e` is a model call with no response text. */
export function isBareModelCall(e: Pick<EventView, 'kind' | 'opaque' | 'display'>): boolean {
	return e.kind === MODEL_CALL_KIND && !e.opaque && !e.display.content;
}

/** The altitude that draws `event`: Trace for an event Transcript leaves
    out, else `altitude` unchanged. */
export function altitudeShowing<A extends string>(
	event: { transcriptHidden?: boolean } | undefined,
	altitude: A | 'trace'
): A | 'trace' {
	return event?.transcriptHidden && altitude === 'transcript' ? 'trace' : altitude;
}
