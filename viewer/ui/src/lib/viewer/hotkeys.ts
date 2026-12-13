/**
 * STF Viewer keyboard shortcuts: one table (what the help sheet lists) and pure
 * resolvers (what a keydown means in the shell and in the trajectory reader).
 *
 * Modifier chords (⌘B / Ctrl B, ⌘F / Ctrl F) work everywhere, including while
 * typing. Bare keys (?, G then a letter, j/k/o/r/t//) never fire while focus is
 * in a text field.
 */
import type { LanesView } from './types';

export type ShellHotkeyAction =
	'toggle-sidebar' | 'help' | 'go-stores' | 'go-trajectories' | 'go-top';

export type TrajectoryHotkeyAction =
	| 'find'
	| 'next-event'
	| 'prev-event'
	| 'next-mark'
	| 'prev-mark'
	| 'toggle-expand'
	| 'toggle-raw'
	| 'toggle-altitude'
	| 'next-match'
	| 'prev-match'
	| 'last-event';

export type HotkeyGroup = 'General' | 'Go to' | 'Trajectory';

export interface HotkeyEntry {
	id: string;
	/** Keys as shown; `mod` renders ⌘ on macOS and Ctrl elsewhere. */
	keys: string[];
	/** How multi-key entries join in the help sheet. */
	join?: 'chord' | 'then' | 'or';
	label: string;
	group: HotkeyGroup;
}

export const HOTKEYS: HotkeyEntry[] = [
	{
		id: 'toggle-sidebar',
		keys: ['mod', 'B'],
		label: 'Collapse or expand the sidebar',
		group: 'General'
	},
	{ id: 'help', keys: ['?'], label: 'Keyboard shortcuts', group: 'General' },
	{ id: 'go-stores', keys: ['G', 'S'], join: 'then', label: 'Stores', group: 'Go to' },
	{
		id: 'go-trajectories',
		keys: ['G', 'T'],
		join: 'then',
		label: 'Trajectories',
		group: 'Go to'
	},
	{
		id: 'step-event',
		keys: ['j', 'k'],
		join: 'or',
		label: 'Next / previous event',
		group: 'Trajectory'
	},
	{
		id: 'step-mark',
		keys: ['J', 'K'],
		join: 'or',
		label: 'Next / previous marked event',
		group: 'Trajectory'
	},
	{
		id: 'toggle-expand',
		keys: ['o', 'Enter'],
		join: 'or',
		label: 'Expand or collapse focused event',
		group: 'Trajectory'
	},
	{ id: 'toggle-raw', keys: ['r'], label: 'Toggle raw event details', group: 'Trajectory' },
	{
		id: 'toggle-altitude',
		keys: ['t'],
		label: 'Switch Transcript / Trace',
		group: 'Trajectory'
	},
	{ id: 'find', keys: ['/'], label: 'Find in trajectory', group: 'Trajectory' },
	{
		id: 'step-match',
		keys: ['n', 'N'],
		join: 'or',
		label: 'Next / previous find match',
		group: 'Trajectory'
	},
	{
		id: 'go-top',
		keys: ['g', 'g'],
		join: 'then',
		label: 'First loaded event',
		group: 'Trajectory'
	},
	{ id: 'last-event', keys: ['G'], label: 'Last loaded event', group: 'Trajectory' }
];

export const HOTKEY_GROUPS: readonly HotkeyGroup[] = ['General', 'Go to', 'Trajectory'];

/** Dispatched on `window` when `g g` runs so the trajectory reader jumps to event 0. */
export const TOP_EVENT = 'stf-viewer:top';

const GO: Record<string, ShellHotkeyAction> = {
	s: 'go-stores',
	t: 'go-trajectories',
	g: 'go-top'
};

export interface KeyInput {
	key: string;
	metaKey: boolean;
	ctrlKey: boolean;
	altKey: boolean;
	shiftKey?: boolean;
}

export type ShellHotkeyResult = ShellHotkeyAction | 'go-prefix' | null;

/**
 * Resolve a shell-level keydown. `mac` selects ⌘ vs Ctrl as the chord modifier;
 * `typing` is true while focus is in a text field; `afterG` is true while waiting
 * for the second key after a bare lowercase `g`.
 */
export function resolveShellHotkey(
	e: KeyInput,
	opts: { mac: boolean; typing: boolean; afterG: boolean }
): ShellHotkeyResult {
	const mod = opts.mac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
	const lower = e.key.toLowerCase();
	if (mod && !e.altKey && !e.shiftKey) {
		if (lower === 'b') return 'toggle-sidebar';
		return null;
	}
	if (e.metaKey || e.ctrlKey || e.altKey || opts.typing) return null;
	if (opts.afterG) return GO[lower] ?? null;
	if (e.key === 'g') return 'go-prefix';
	if (e.key === '?') return 'help';
	return null;
}

/**
 * Resolve a trajectory-reader keydown. Call only when the shell did not consume
 * the event (`!e.defaultPrevented`).
 */
export function resolveTrajectoryHotkey(
	e: KeyInput,
	opts: { mac: boolean; typing: boolean; interactive?: boolean }
): TrajectoryHotkeyAction | null {
	const mod = opts.mac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
	if (mod && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'f') {
		return 'find';
	}
	if (opts.typing || e.metaKey || e.ctrlKey || e.altKey) return null;

	switch (e.key) {
		case '/':
			return 'find';
		case 'j':
			return 'next-event';
		case 'k':
			return 'prev-event';
		case 'J':
			return 'next-mark';
		case 'K':
			return 'prev-mark';
		case 'o':
			return 'toggle-expand';
		case 'Enter':
			return opts.interactive ? null : 'toggle-expand';
		case 'r':
			return 'toggle-raw';
		case 't':
			return 'toggle-altitude';
		case 'n':
			return 'next-match';
		case 'N':
			return 'prev-match';
		case 'G':
			return 'last-event';
		default:
			return null;
	}
}

/** A keycap label as the help sheet and tooltips render it. */
export const keyLabel = (k: string, mac: boolean): string =>
	k === 'mod' ? (mac ? '⌘' : 'Ctrl') : k;

/** Focus is in something that takes text: bare keys belong to it. */
export function isTypingTarget(target: EventTarget | null): boolean {
	const el = target as HTMLElement | null;
	if (!el || typeof el.tagName !== 'string') return false;
	return (
		el.isContentEditable ||
		['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName) ||
		el.getAttribute?.('role') === 'textbox'
	);
}

/** Focus is on a native interactive element whose own Enter activation should win. */
export function isInteractiveTarget(target: EventTarget | null): boolean {
	const el = target as HTMLElement | null;
	if (!el || typeof el.closest !== 'function') return false;
	return Boolean(
		el.closest(
			'a, button, summary, input, textarea, select, [role="button"], [role="tab"], [role="menuitem"]'
		)
	);
}

/** How long after `g` a second key still completes a two-key shortcut. */
export const G_PREFIX_MS = 1200;

export const isMacPlatform = (): boolean =>
	typeof navigator !== 'undefined' &&
	/mac|iphone|ipad/i.test(navigator.platform || navigator.userAgent);

/**
 * Stateful keydown reader for the shell: resolves a key to its action, holding
 * the `g` prefix for `G_PREFIX_MS`.
 */
export function shellHotkeyReader(
	mac: boolean
): (e: KeyInput & { target: EventTarget | null }) => ShellHotkeyResult {
	let afterG = false;
	let timer: ReturnType<typeof setTimeout> | undefined;
	return (e) => {
		const result = resolveShellHotkey(e, { mac, typing: isTypingTarget(e.target), afterG });
		clearTimeout(timer);
		afterG = false;
		if (result === 'go-prefix') {
			afterG = true;
			timer = setTimeout(() => (afterG = false), G_PREFIX_MS);
		}
		return result;
	};
}

export interface NotableMark {
	event: string;
	seq: number;
}

/**
 * Notable event marks across label and engine lanes, deduplicated by sequence
 * number in ascending record order (positive/witness label marks and engine
 * deny/defer firings).
 */
export function notableLaneMarks(lanes: LanesView | undefined): NotableMark[] {
	if (!lanes) return [];
	const bySeq = new Map<number, string>();
	for (const lane of lanes.labels) {
		for (const m of lane.marks) {
			if ((m.state === 'positive' || m.witness) && !bySeq.has(m.seq)) {
				bySeq.set(m.seq, m.event);
			}
		}
	}
	for (const lane of lanes.engines) {
		for (const m of lane.marks) {
			if ((m.outcome === 'deny' || m.outcome === 'defer') && !bySeq.has(m.seq)) {
				bySeq.set(m.seq, m.event);
			}
		}
	}
	return [...bySeq.entries()].sort((a, b) => a[0] - b[0]).map(([seq, event]) => ({ seq, event }));
}

/**
 * Next or previous notable mark relative to `currentSeq`, wrapping at the ends.
 */
export function stepMarkedEvent(
	marks: readonly NotableMark[],
	currentSeq: number | null,
	direction: 1 | -1
): NotableMark | null {
	if (!marks.length) return null;
	if (currentSeq == null) return direction > 0 ? marks[0] : marks[marks.length - 1];
	if (direction > 0) {
		return marks.find((m) => m.seq > currentSeq) ?? marks[0];
	}
	for (let i = marks.length - 1; i >= 0; i--) {
		if (marks[i].seq < currentSeq) return marks[i];
	}
	return marks[marks.length - 1];
}
