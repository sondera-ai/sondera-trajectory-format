import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
	G_PREFIX_MS,
	HOTKEYS,
	HOTKEY_GROUPS,
	isInteractiveTarget,
	isTypingTarget,
	keyLabel,
	notableLaneMarks,
	resolveShellHotkey,
	resolveTrajectoryHotkey,
	shellHotkeyReader,
	stepMarkedEvent
} from '../src/lib/viewer/hotkeys.ts';
import {
	SIDEBAR_COLLAPSED_KEY,
	readSidebarCollapsed,
	storeSidebarCollapsed
} from '../src/lib/viewer/sidebar.ts';
import type { LanesView } from '../src/lib/viewer/types.ts';

const key = (
	k: string,
	mods: { meta?: boolean; ctrl?: boolean; alt?: boolean; shift?: boolean } = {}
) => ({
	key: k,
	metaKey: !!mods.meta,
	ctrlKey: !!mods.ctrl,
	altKey: !!mods.alt,
	shiftKey: !!mods.shift
});

const mac = { mac: true, typing: false, afterG: false };
const win = { mac: false, typing: false, afterG: false };

describe('STF Viewer shell hotkeys', () => {
	it('⌘B / Ctrl+B toggles the sidebar everywhere, including while typing', () => {
		assert.equal(resolveShellHotkey(key('b', { meta: true }), mac), 'toggle-sidebar');
		assert.equal(resolveShellHotkey(key('B', { ctrl: true }), win), 'toggle-sidebar');
		assert.equal(
			resolveShellHotkey(key('b', { meta: true }), { ...mac, typing: true }),
			'toggle-sidebar'
		);
		// Opposite platform modifier does not trigger.
		assert.equal(resolveShellHotkey(key('b', { ctrl: true }), mac), null);
		assert.equal(resolveShellHotkey(key('b', { meta: true }), win), null);
		assert.equal(resolveShellHotkey(key('b', { meta: true, shift: true }), mac), null);
	});

	it('bare keys never fire while typing in a field', () => {
		for (const k of ['?', 'g']) {
			assert.equal(resolveShellHotkey(key(k), { ...mac, typing: true }), null, k);
		}
	});

	it('? opens shortcuts and bare lowercase g starts the prefix (Shift+G does not)', () => {
		assert.equal(resolveShellHotkey(key('?'), mac), 'help');
		assert.equal(resolveShellHotkey(key('g'), mac), 'go-prefix');
		assert.equal(resolveShellHotkey(key('G', { shift: true }), mac), null);
	});

	it('g then s/t/g jumps to Stores, Trajectories, or top; other letters do nothing', () => {
		const afterG = { ...mac, afterG: true };
		assert.equal(resolveShellHotkey(key('s'), afterG), 'go-stores');
		assert.equal(resolveShellHotkey(key('t'), afterG), 'go-trajectories');
		assert.equal(resolveShellHotkey(key('g'), afterG), 'go-top');
		assert.equal(resolveShellHotkey(key('z'), afterG), null);
	});

	it('holds the g prefix for G_PREFIX_MS then lets it lapse', (t) => {
		t.mock.timers.enable({ apis: ['setTimeout'] });
		const press = (k: string, mods: { meta?: boolean } = {}) => ({
			...key(k, mods),
			target: null
		});
		const read = shellHotkeyReader(true);
		assert.equal(read(press('g')), 'go-prefix');
		t.mock.timers.tick(G_PREFIX_MS - 1);
		assert.equal(read(press('t')), 'go-trajectories');
		assert.equal(read(press('t')), null);

		assert.equal(read(press('g')), 'go-prefix');
		t.mock.timers.tick(G_PREFIX_MS);
		assert.equal(read(press('t')), null);
	});

	it('help sheet lists unique entries in known groups with platform key labels', () => {
		assert.equal(new Set(HOTKEYS.map((h) => h.id)).size, HOTKEYS.length);
		for (const h of HOTKEYS) {
			assert.ok(HOTKEY_GROUPS.includes(h.group), h.id);
		}
		assert.equal(keyLabel('mod', true), '⌘');
		assert.equal(keyLabel('mod', false), 'Ctrl');
		assert.equal(keyLabel('B', true), 'B');
	});
});

describe('STF Viewer trajectory hotkeys', () => {
	it('⌘F / Ctrl+F opens find even while typing', () => {
		assert.equal(
			resolveTrajectoryHotkey(key('f', { meta: true }), { mac: true, typing: true }),
			'find'
		);
		assert.equal(
			resolveTrajectoryHotkey(key('f', { ctrl: true }), { mac: false, typing: true }),
			'find'
		);
		assert.equal(
			resolveTrajectoryHotkey(key('f', { ctrl: true }), { mac: true, typing: false }),
			null
		);
	});

	it('resolves stream navigation, disclosure, altitude, find, and end keys', () => {
		const opts = { mac: true, typing: false, interactive: false };
		assert.equal(resolveTrajectoryHotkey(key('/'), opts), 'find');
		assert.equal(resolveTrajectoryHotkey(key('j'), opts), 'next-event');
		assert.equal(resolveTrajectoryHotkey(key('k'), opts), 'prev-event');
		assert.equal(resolveTrajectoryHotkey(key('J', { shift: true }), opts), 'next-mark');
		assert.equal(resolveTrajectoryHotkey(key('K', { shift: true }), opts), 'prev-mark');
		assert.equal(resolveTrajectoryHotkey(key('o'), opts), 'toggle-expand');
		assert.equal(resolveTrajectoryHotkey(key('Enter'), opts), 'toggle-expand');
		assert.equal(resolveTrajectoryHotkey(key('r'), opts), 'toggle-raw');
		assert.equal(resolveTrajectoryHotkey(key('t'), opts), 'toggle-altitude');
		assert.equal(resolveTrajectoryHotkey(key('n'), opts), 'next-match');
		assert.equal(resolveTrajectoryHotkey(key('N', { shift: true }), opts), 'prev-match');
		assert.equal(resolveTrajectoryHotkey(key('G', { shift: true }), opts), 'last-event');
	});

	it('does not hijack Enter on interactive elements or bare keys while typing', () => {
		assert.equal(
			resolveTrajectoryHotkey(key('Enter'), { mac: true, typing: false, interactive: true }),
			null
		);
		for (const k of ['/', 'j', 'k', 'J', 'K', 'o', 'r', 't', 'n', 'N', 'G']) {
			assert.equal(resolveTrajectoryHotkey(key(k), { mac: true, typing: true }), null, k);
		}
	});

	it('detects typing and interactive targets', () => {
		assert.equal(isTypingTarget({ tagName: 'INPUT' } as unknown as EventTarget), true);
		assert.equal(
			isTypingTarget({ tagName: 'DIV', getAttribute: () => 'textbox' } as unknown as EventTarget),
			true
		);
		assert.equal(isTypingTarget({ tagName: 'DIV' } as unknown as EventTarget), false);
		assert.equal(isTypingTarget(null), false);

		assert.equal(isInteractiveTarget({ closest: () => ({}) } as unknown as EventTarget), true);
		assert.equal(isInteractiveTarget({ closest: () => null } as unknown as EventTarget), false);
		assert.equal(isInteractiveTarget(null), false);
	});
});

describe('notable lane marks', () => {
	const lanes: LanesView = {
		labels: [
			{
				key: 'source_outcome',
				marks: [
					{
						event: 't/events/e10',
						seq: 10,
						state: 'negative',
						witness: false,
						derivedResult: 'd1'
					},
					{
						event: 't/events/e20',
						seq: 20,
						state: 'positive',
						witness: false,
						derivedResult: 'd2'
					},
					{ event: 't/events/e12', seq: 12, state: 'unknown', witness: true, derivedResult: 'd3' }
				]
			}
		],
		engines: [
			{
				engine: { name: 'cedar', version: '1' },
				marks: [
					{
						event: 't/events/e5',
						seq: 5,
						outcome: 'allow',
						mode: 'govern',
						runProfile: 'replay',
						determining: [],
						derivedResult: 'd4'
					},
					{
						event: 't/events/e12',
						seq: 12,
						outcome: 'deny',
						mode: 'govern',
						runProfile: 'replay',
						determining: [],
						derivedResult: 'd5'
					},
					{
						event: 't/events/e30',
						seq: 30,
						outcome: 'defer',
						mode: 'govern',
						runProfile: 'replay',
						determining: [],
						derivedResult: 'd6'
					}
				]
			}
		],
		agreements: []
	};

	it('collects positive/witness labels and deny/defer firings deduplicated and sorted by seq', () => {
		assert.deepEqual(notableLaneMarks(lanes), [
			{ seq: 12, event: 't/events/e12' },
			{ seq: 20, event: 't/events/e20' },
			{ seq: 30, event: 't/events/e30' }
		]);
		assert.deepEqual(notableLaneMarks(undefined), []);
	});

	it('steps forward and backward across marks with wraparound', () => {
		const marks = notableLaneMarks(lanes);
		assert.equal(stepMarkedEvent([], null, 1), null);
		assert.equal(stepMarkedEvent(marks, null, 1)?.seq, 12);
		assert.equal(stepMarkedEvent(marks, null, -1)?.seq, 30);
		assert.equal(stepMarkedEvent(marks, 12, 1)?.seq, 20);
		assert.equal(stepMarkedEvent(marks, 30, 1)?.seq, 12);
		assert.equal(stepMarkedEvent(marks, 20, -1)?.seq, 12);
		assert.equal(stepMarkedEvent(marks, 12, -1)?.seq, 30);
	});
});

describe('sidebar collapsed persistence', () => {
	it('reads and writes collapsed state and degrades safely on storage errors', () => {
		const map = new Map<string, string>();
		const store = {
			getItem: (k: string) => map.get(k) ?? null,
			setItem: (k: string, v: string) => {
				map.set(k, v);
			}
		};
		assert.equal(readSidebarCollapsed(store), false);
		storeSidebarCollapsed(true, store);
		assert.equal(map.get(SIDEBAR_COLLAPSED_KEY), '1');
		assert.equal(readSidebarCollapsed(store), true);
		storeSidebarCollapsed(false, store);
		assert.equal(readSidebarCollapsed(store), false);

		const broken = {
			getItem: () => {
				throw new Error('denied');
			},
			setItem: () => {
				throw new Error('denied');
			}
		};
		assert.equal(readSidebarCollapsed(broken), false);
		assert.doesNotThrow(() => storeSidebarCollapsed(true, broken));
	});
});
