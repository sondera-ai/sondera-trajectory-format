import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { linkedEventId, readUntil } from '../src/lib/viewer/linked-event.ts';

describe('linkedEventId', () => {
	it('reads the event a canonical link names', () => {
		assert.equal(linkedEventId('?event=ev-1', '#event-ev-1'), 'ev-1');
	});
	it('reads a fragment-only link', () => {
		assert.equal(linkedEventId('', '#event-ev-2'), 'ev-2');
	});
	it('prefers the query to the fragment', () => {
		assert.equal(linkedEventId('?store=s&event=ev-3', '#event-other'), 'ev-3');
	});
	it('decodes a percent-encoded id', () => {
		assert.equal(linkedEventId('?event=a%2Fb', ''), 'a/b');
	});
	it('names no event for a positional anchor, another fragment, or none', () => {
		assert.equal(linkedEventId('', '#evt-12'), null);
		assert.equal(linkedEventId('', '#section'), null);
		assert.equal(linkedEventId('?store=s', ''), null);
	});
});

describe('readUntil', () => {
	/** Windows of ids; `next` appends the next one. */
	function pages(windows: string[][], fail = -1) {
		const loaded: string[] = [];
		let read = 0;
		return {
			loaded,
			reads: () => read,
			more: () => read < windows.length,
			next: async () => {
				if (read === fail) return false;
				loaded.push(...windows[read++]);
				return true;
			}
		};
	}

	it('reads windows until the event is loaded, and no further', async () => {
		const p = pages([['a'], ['b'], ['c'], ['d']]);
		const found = await readUntil(() => p.loaded.includes('c'), p.more, p.next);
		assert.equal(found, 'found');
		assert.equal(p.reads(), 3);
	});
	it('reads nothing when the event is already loaded', async () => {
		const p = pages([['a']]);
		assert.equal(await readUntil(() => true, p.more, p.next), 'found');
		assert.equal(p.reads(), 0);
	});
	it('gives up when no window is left', async () => {
		const p = pages([['a'], ['b']]);
		assert.equal(await readUntil(() => p.loaded.includes('z'), p.more, p.next), 'exhausted');
		assert.equal(p.reads(), 2);
	});
	it('stops on a failed read without calling the event missing', async () => {
		const p = pages([['a'], ['b'], ['c']], 1);
		assert.equal(await readUntil(() => p.loaded.includes('c'), p.more, p.next), 'failed');
		assert.equal(p.reads(), 1);
	});
});
