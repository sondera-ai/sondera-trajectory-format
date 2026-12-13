import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { streamDetail } from '../src/lib/viewer/detail.ts';
import { streamUnits } from '../src/lib/components/trajectory/util.ts';
import type { EventView } from '../src/lib/viewer/types.ts';
import type { Trajectory } from '../src/lib/types.ts';

const trajectory = { id: 't', startedAt: '2026-12-01T00:00:00Z' } as unknown as Trajectory;

function ev(
	seq: number,
	kind: string,
	category: EventView['display']['category'],
	variant: string,
	actor: string,
	callId?: string,
	content?: string
): EventView {
	return {
		name: `trajectories/t/events/e${seq}`,
		eventId: `e${seq}`,
		seq,
		generation: 0,
		kind,
		role: 'agent',
		actor: 'agent',
		actorType: 'agent',
		rawEvents: [],
		opaque: false,
		schemaMajor: 5,
		schemaMinor: 0,
		display: {
			category,
			variant,
			actor,
			callId,
			summary: content ?? kind,
			content,
			closing: false,
			contentByReference: false
		},
		recordJson: ''
	};
}

const call = (seq: number, id: string) =>
	ev(seq, 'action/invoke', 'action', 'toolCall', 'assistant', id, 'call');
const result = (seq: number, id: string) =>
	ev(seq, 'observation/tool_result', 'observation', 'toolOutput', 'tool', id, 'out');
const bareModelCall = (seq: number) =>
	ev(seq, 'observation/model_call', 'observation', 'prompt', 'assistant');

/** The event ids each altitude draws, in order. */
function drawn(events: EventView[], altitude: 'transcript' | 'trace'): string[] {
	const detail = streamDetail(trajectory, events);
	return streamUnits(detail.units, altitude, {
		actor: 'all',
		variant: 'all',
		decision: 'all'
	}).flatMap((u) => u.rows.map((r) => r.e.eventId ?? ''));
}

describe('a model call with no text', () => {
	// Calls A and B, B's result, A's result, then a bare model call M.
	const events = [call(0, 'A'), call(1, 'B'), result(2, 'B'), result(3, 'A'), bareModelCall(4)];

	it('keeps its recorded place in Trace, after both results', () => {
		const order = drawn(events, 'trace');
		assert.ok(order.includes('e4'));
		assert.ok(order.indexOf('e4') > order.indexOf('e2'));
		assert.ok(order.indexOf('e4') > order.indexOf('e3'));
	});

	it('takes no row in Transcript', () => {
		assert.ok(!drawn(events, 'transcript').includes('e4'));
	});
});
