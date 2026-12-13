import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
	HIDE_RUNTIME_FILTER,
	eventsFilter,
	recordsHref,
	runtimeRecords,
	unreadKinds
} from '../src/lib/viewer/runtime-records.ts';
import { fileChangeOf } from '../src/lib/viewer/file-change.ts';
import { altitudeShowing, isBareModelCall } from '../src/lib/viewer/model-calls.ts';

const coverage = (seq: number, unread: unknown[]) => ({
	seq,
	resultJson: JSON.stringify({ kind: 'coverage', data: { unread, raw_total: 10, raw_read: 5 } })
});

describe('runtime records', () => {
	it('are absent, so nothing is filtered, when the trajectory holds none', () => {
		assert.equal(runtimeRecords([], 0, false), null);
		// Coverage tallies the whole raw stream, a subagent's records included:
		// a parent holding none of its own has nothing to hide or show.
		const subagentOnly = [coverage(1, [{ native_kind: 'ai-title', count: 1, benign: true }])];
		assert.equal(runtimeRecords(subagentOnly, 0, false), null);
		assert.equal(eventsFilter(null), '');
	});

	it("count the trajectory's own records and are hidden by default on the server", () => {
		const records = runtimeRecords(
			[
				coverage(1, [
					{ native_kind: 'ai-title', count: 3, benign: true },
					{ native_kind: 'repl-mode', count: 2, benign: false },
					{ native_kind: 'unflagged', count: 1 }
				])
			],
			4,
			false
		);
		assert.ok(records);
		assert.equal(records.hidden, true);
		assert.equal(records.total, 4, "the trajectory's own count, not the stream's");
		assert.equal(records.unclassified, 3);
		assert.deepEqual(
			records.kinds.map((k) => k.nativeKind),
			['ai-title', 'repl-mode', 'unflagged']
		);
		assert.equal(eventsFilter(records), HIDE_RUNTIME_FILTER);
	});

	it('are counted even when no coverage record names them', () => {
		const records = runtimeRecords([], 2, false);
		assert.equal(records?.total, 2);
		assert.deepEqual(records?.kinds, []);
	});

	it('read nothing hidden when shown', () => {
		const records = runtimeRecords(
			[coverage(1, [{ native_kind: 'x', count: 1, benign: true }])],
			1,
			true
		);
		assert.equal(records?.hidden, false);
		assert.equal(eventsFilter(records), '');
	});

	it('take their kinds from the newest coverage record', () => {
		const records = runtimeRecords(
			[
				coverage(2, [{ native_kind: 'new', count: 1, benign: true }]),
				coverage(1, [{ native_kind: 'old', count: 9, benign: true }])
			],
			1,
			false
		);
		assert.deepEqual(
			records?.kinds.map((k) => k.nativeKind),
			['new']
		);
	});

	it('ignore a coverage record that does not parse', () => {
		assert.deepEqual(unreadKinds('not json'), []);
		assert.deepEqual(runtimeRecords([{ seq: 1, resultJson: '{' }], 1, false)?.kinds, []);
	});

	it('toggle through the query, keeping the store and dropping an event link', () => {
		const shown = recordsHref('/trajectories/t?store=1&event=e#event-e', true);
		const params = new URLSearchParams(shown.split('?')[1]);
		assert.equal(shown.split('?')[0], '/trajectories/t');
		assert.equal(params.get('store'), '1');
		assert.equal(params.get('records'), 'shown');
		assert.equal(params.has('event'), false);
		assert.equal(recordsHref(shown, false), '/trajectories/t?store=1');
	});
});

describe('file changes', () => {
	it('name writes, edits and deletes, and nothing else', () => {
		assert.equal(fileChangeOf('write'), 'write');
		assert.equal(fileChangeOf('edit'), 'edit');
		assert.equal(fileChangeOf('delete'), 'delete');
		assert.equal(fileChangeOf(undefined), undefined);
		assert.equal(fileChangeOf(''), undefined);
		assert.equal(fileChangeOf('rename'), undefined);
	});
});

describe('bare model calls', () => {
	const call = (content?: string, opaque = false) => ({
		kind: 'observation/model_call',
		opaque,
		display: { content } as never
	});
	it('are model calls with no response text', () => {
		assert.equal(isBareModelCall(call()), true);
		assert.equal(isBareModelCall(call('the reply')), false);
		assert.equal(isBareModelCall(call(undefined, true)), false);
		assert.equal(
			isBareModelCall({ kind: 'observation/reasoning', opaque: false, display: {} as never }),
			false
		);
	});
});

describe('the altitude a focused event needs', () => {
	it('is Trace for an event Transcript leaves out', () => {
		assert.equal(altitudeShowing({ transcriptHidden: true }, 'transcript'), 'trace');
	});
	it("keeps the reader's altitude otherwise", () => {
		assert.equal(altitudeShowing({}, 'transcript'), 'transcript');
		assert.equal(altitudeShowing({ transcriptHidden: true }, 'trace'), 'trace');
		assert.equal(altitudeShowing(undefined, 'transcript'), 'transcript');
	});
});
