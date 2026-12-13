/* The reading state every event component in one stream shares. The stream sets
   it once with getters, so components read live values without each prop being
   threaded through every level. */
import { getContext, setContext } from 'svelte';
import type { DetailEvent } from '$lib/mock/trajectory-detail';
import type { PolicyLink } from '$lib/trajectories/policy-link';
import type { TrajectorySignal } from '$lib/types';
import type { Altitude, TrajUI } from '../util';

export interface StreamContext {
	readonly altitude: Altitude;
	readonly ui: TrajUI;
	readonly query: string;
	readonly activeIndex: number;
	readonly reveal: 'summary' | 'payloads';
	readonly trajectoryId: string;
	/** The run's recorded start, the origin of every event's offset. */
	readonly startedAt: string;
	readonly domNamespace: string;
	/** Events after this index are still streaming. */
	readonly settledThrough: number;
	/** Whether rows show their judged read without being opened (Trace can hide them). */
	readonly showJudged: boolean;
	onFocus(address: string): void;
	/** The link for a recorded policy handle, once per handle. */
	policyLink(handle: string): PolicyLink;
	/** The run scan's findings that cite this event, most severe first. */
	findingsAt(index: number): readonly TrajectorySignal[];
}

const KEY = Symbol('trajectory-stream');

export function setStreamContext(ctx: StreamContext): void {
	setContext(KEY, ctx);
}

export function streamContext(): StreamContext {
	const ctx = getContext<StreamContext | undefined>(KEY);
	if (!ctx) throw new Error('Trajectory event components render inside TrajectoryStream.');
	return ctx;
}

/** Harness identity is the only DOM id that stays valid across server pages;
    synthetic markers fall back to a positional anchor. */
export function domId(ctx: StreamContext, e: DetailEvent): string {
	if (e.eventId) return `event-${e.eventId}`;
	return `${ctx.domNamespace ? `${ctx.domNamespace}-` : ''}evt-${e.index}`;
}

/** Whether an event's body is open: a per-event click wins over the run-wide
    Payloads baseline. */
export function isOpen(ctx: StreamContext, e: DetailEvent): boolean {
	return ctx.ui.expanded[e.index] ?? ctx.reveal === 'payloads';
}

export function toggleOpen(ctx: StreamContext, e: DetailEvent): void {
	ctx.ui.expanded[e.index] = !isOpen(ctx, e);
	ctx.ui.focusedIndex = e.index;
}

/**
 * Set each attribute on the elements under `root` that carry the event's
 * `data-event-index`, and clear it everywhere else. Hover and focus move often;
 * flagging the few matching elements keeps that O(1) in Svelte work instead of
 * re-rendering every row that would otherwise read the shared index.
 */
export function flagEvents(root: ParentNode, flags: Record<string, number | null>): void {
	for (const [attr, index] of Object.entries(flags)) {
		for (const el of root.querySelectorAll(`[${attr}]`)) el.removeAttribute(attr);
		if (index == null) continue;
		for (const el of root.querySelectorAll(`[data-event-index="${index}"]`))
			el.setAttribute(attr, '');
	}
}

/** Pointer handlers that share the hovered event with the lanes. */
export function hoverHandlers(ctx: StreamContext, e: DetailEvent) {
	return {
		onmouseenter: () => (ctx.ui.hoveredIndex = e.index),
		onmouseleave: () => {
			if (ctx.ui.hoveredIndex === e.index) ctx.ui.hoveredIndex = null;
		}
	};
}

/** The kind of turn Transcript draws an event as: a person's message, the
    model's words, its reasoning, a tool call, or the run's own bookkeeping. */
export type TurnKind = 'user' | 'assistant' | 'reasoning' | 'call' | 'system';

export function turnKind(e: DetailEvent): TurnKind {
	if (e.variant === 'thought') return 'reasoning';
	if (e.variant === 'prompt')
		return e.actor === 'user' ? 'user' : e.actor === 'system' ? 'system' : 'assistant';
	if (e.role === 'initiative' && e.actor !== 'system') return 'call';
	return 'system';
}

/** Who acted and what the turn is, in words, so a turn never relies on its look. */
export const TURN_LABEL: Record<TurnKind, string> = {
	user: 'User',
	assistant: 'Assistant',
	reasoning: 'Reasoning',
	call: 'Tool call',
	system: 'System'
};
