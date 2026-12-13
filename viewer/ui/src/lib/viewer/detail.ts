// The viewer's events as the trajectory components' stream detail, so they
// render an STF trajectory unchanged. The server derives each event's display
// fields; this only names them in the components' view model and lets
// `assembleDetail` fold them into action units.
import {
	actorOf,
	assembleDetail,
	labelOf,
	roleOf,
	TrajectoryEventCategory as Cat,
	type DetailEvent,
	type EventActor,
	type EventVariant,
	type TrajectoryDetail
} from '$lib/mock/trajectory-detail';
import type { Trajectory } from '$lib/types';
import { isBareModelCall } from './model-calls';
import type { EventView, TrajectoryView } from './types';

const CATEGORY: Record<EventView['display']['category'], Cat> = {
	action: Cat.TRAJECTORY_EVENT_CATEGORY_ACTION,
	observation: Cat.TRAJECTORY_EVENT_CATEGORY_OBSERVATION,
	control: Cat.TRAJECTORY_EVENT_CATEGORY_CONTROL,
	state: Cat.TRAJECTORY_EVENT_CATEGORY_STATE,
	unspecified: Cat.TRAJECTORY_EVENT_CATEGORY_OBSERVATION
};

const ACTORS: ReadonlySet<string> = new Set(['system', 'user', 'assistant', 'tool']);

const timeOf = (e: EventView): number => Date.parse(e.occurTime ?? '');

/** The run in the components' `Trajectory` shape. It carries no decision: a
    label is not a verdict, and engine decisions read in their own lanes. Its
    title is the task the source names, else the source's own id; its duration is unknown (NaN, shown
    as a dash) when the source recorded no times. */
export function trajectoryOf(t: TrajectoryView): Trajectory {
	const start = Date.parse(t.startTime ?? '');
	const last = Date.parse(t.lastEventTime ?? '');
	return {
		id: t.id,
		agentId: t.agent,
		startedAt: t.startTime ?? '',
		...(t.lastEventTime ? { updatedAt: t.lastEventTime } : {}),
		status: t.status,
		durationMs: Number.isFinite(start) && Number.isFinite(last) ? Math.max(0, last - start) : NaN,
		decision: 'unadjudicated',
		eventCount: t.eventCount,
		policyHits: [],
		score: 0,
		summary: t.task ?? t.legacyId ?? ''
	};
}

/** The loaded events, oldest first, as the components' stream detail. An event
    the source recorded no time for takes its predecessor's offset. */
export function streamDetail(trajectory: Trajectory, loaded: EventView[]): TrajectoryDetail {
	const start = Date.parse(trajectory.startedAt);
	let lastAt = Number.isFinite(start) ? start : NaN;
	// The next recorded time after each event, read back to front.
	const nextTimes: number[] = new Array(loaded.length).fill(NaN);
	for (let i = loaded.length - 2; i >= 0; i--) {
		const t = timeOf(loaded[i + 1]);
		nextTimes[i] = Number.isFinite(t) ? t : nextTimes[i + 1];
	}
	const events: DetailEvent[] = loaded.map((e, index) => {
		const category = CATEGORY[e.display.category];
		const variant = (e.display.variant || undefined) as EventVariant | undefined;
		const at = Number.isFinite(timeOf(e)) ? timeOf(e) : lastAt;
		const nextAt = nextTimes[index];
		lastAt = at;
		const label = labelOf({ category, variant });
		return {
			id: `evt-${index}`,
			index,
			category,
			variant,
			role: roleOf(category, variant),
			actor: ACTORS.has(e.display.actor)
				? (e.display.actor as EventActor)
				: actorOf(category, variant),
			eventId: e.eventId,
			callId: e.display.callId,
			fileChange: e.display.fileChange,
			causationId: e.display.causationEventId,
			transcriptHidden: isBareModelCall(e) || undefined,
			closing: e.display.closing || undefined,
			name: e.opaque ? e.kind : label,
			at: Number.isFinite(at) ? new Date(at).toISOString() : trajectory.startedAt,
			elapsedMs: Number.isFinite(at) && Number.isFinite(start) ? Math.max(0, at - start) : 0,
			durationMs: Number.isFinite(at) && Number.isFinite(nextAt) ? Math.max(0, nextAt - at) : 0,
			mode: 'unrecorded',
			summary: e.opaque
				? `${e.kind} · schema ${e.schemaMajor}.${e.schemaMinor}, newer than this viewer reads`
				: e.display.summary,
			content: e.display.content,
			detail: e.kind,
			raw: { kind: e.kind, role: e.role, actor: e.actor, seq: e.seq }
		};
	});
	return assembleDetail(trajectory, events, {
		isLive: false,
		liveCursor: events.length,
		deriveRunSummary: false
	});
}
