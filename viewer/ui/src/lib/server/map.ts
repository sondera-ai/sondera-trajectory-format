// sondera.trajectory.v1alpha1 wire messages to the viewer's page values.
import {
	agreementClassToJSON,
	engineOutcomeToJSON,
	eventCategoryToJSON,
	labelStateToJSON,
	storeVerificationToJSON,
	type DerivedResult,
	type EngineRef as WireEngineRef,
	type Agreement,
	type Event,
	type Label,
	type ListEventsResponse,
	type RawEvent,
	type Store,
	type Trajectory
} from '@sondera/trajectory-proto';
import type {
	AgreementClass,
	AgreementView,
	DerivedView,
	EngineOutcome,
	EngineRef,
	EventCategory,
	EventPageView,
	EventView,
	LabelState,
	LabelView,
	RawEventView,
	StoreView,
	TrajectoryView,
	Verification
} from '$lib/viewer/types';
import { fileChangeOf } from '$lib/viewer/file-change';

/** `LABEL_STATE_POSITIVE` → `positive`. */
function enumName<T extends string>(json: string, prefix: string): T {
	return json.replace(prefix, '').toLowerCase() as T;
}

const iso = (date: Date | undefined): string | undefined => date?.toISOString();

const engine = (e: WireEngineRef | undefined): EngineRef => ({
	name: e?.name ?? '',
	version: e?.version ?? ''
});

const labelState = (state: number): LabelState => enumName(labelStateToJSON(state), 'LABEL_STATE_');

const outcome = (value: number): EngineOutcome =>
	enumName(engineOutcomeToJSON(value), 'ENGINE_OUTCOME_');

export function store(s: Store): StoreView {
	return {
		id: s.id,
		displayName: s.displayName,
		path: s.path,
		organization: s.organization,
		verification: enumName<Verification>(
			storeVerificationToJSON(s.verification),
			'STORE_VERIFICATION_'
		),
		sealedSha256: s.sealedSha256,
		computedSha256: s.computedSha256,
		schemaVersion: s.schemaVersion,
		loaderCommit: s.loaderCommit,
		rows: {
			trajectories: s.rowCounts?.trajectories ?? 0,
			rawEvents: s.rowCounts?.rawEvents ?? 0,
			normalizedEvents: s.rowCounts?.normalizedEvents ?? 0,
			derivedResults: s.rowCounts?.derivedResults ?? 0
		},
		adjudicatedRoots: s.adjudicatedRoots,
		roots: s.roots,
		scoreReport: s.scoreReport,
		labelKeys: s.labelKeys,
		engines: s.engines.map(engine),
		sources: s.sources.map((x) => ({ source: x.source, roots: x.roots }))
	};
}

function label(l: Label): LabelView {
	return {
		key: l.key,
		state: labelState(l.state),
		question: l.question,
		producer: l.producer,
		producerClass: l.producerClass,
		basis: l.basis,
		location: l.location,
		witnesses: l.witnesses,
		derivedResult: l.derivedResult,
		task: l.task
	};
}

function agreement(a: Agreement): AgreementView {
	return {
		key: a.key,
		engine: engine(a.engine),
		classification: enumName<AgreementClass>(
			agreementClassToJSON(a.classification),
			'AGREEMENT_CLASS_'
		),
		lag: a.lag,
		firstFiring: a.firstFiring
	};
}

export function trajectory(t: Trajectory): TrajectoryView {
	return {
		name: t.name,
		id: t.name.split('/').pop() ?? t.name,
		transcript: t.transcript,
		source: t.source,
		legacyId: t.legacyId,
		root: t.root,
		parent: t.parent,
		agent: t.agent,
		status: t.status,
		origin: t.origin,
		writer: t.writer,
		datasetSplit: t.datasetSplit,
		startTime: iso(t.startTime),
		lastEventTime: iso(t.lastEventTime),
		eventCount: t.eventCount,
		rawEventCount: t.rawEventCount,
		derivedResultCount: t.derivedResultCount,
		task: t.task,
		labels: t.labels.map(label),
		engines: t.engines.map((e) => ({
			...engine(e.engine),
			decision: outcome(e.decision),
			adjudications: e.adjudications,
			mode: e.mode,
			runProfile: e.runProfile
		})),
		agreements: t.agreements.map(agreement),
		lanes: t.lanes && {
			labels: t.lanes.labelLanes.map((lane) => ({
				key: lane.key,
				trajectoryLabel: lane.trajectoryLabel && label(lane.trajectoryLabel),
				marks: lane.marks.map((m) => ({
					event: m.event,
					seq: m.seq,
					state: labelState(m.state),
					witness: m.witness,
					derivedResult: m.derivedResult
				}))
			})),
			engines: t.lanes.engineLanes.map((lane) => ({
				engine: engine(lane.engine),
				marks: lane.marks.map((m) => ({
					event: m.event,
					seq: m.seq,
					outcome: outcome(m.outcome),
					mode: m.mode,
					runProfile: m.runProfile,
					determining: m.determining,
					derivedResult: m.derivedResult
				}))
			})),
			agreements: t.lanes.agreements.map(agreement)
		}
	};
}

export function event(e: Event): EventView {
	const d = e.display;
	return {
		name: e.name,
		eventId: e.eventId,
		seq: e.seq,
		generation: e.generation,
		kind: e.kind,
		role: e.role,
		actor: e.actor,
		actorType: e.actorType,
		occurTime: iso(e.occurTime),
		observeTime: iso(e.observeTime),
		rawEvents: e.rawEvents,
		opaque: e.opaque,
		schemaMajor: e.schemaMajor,
		schemaMinor: e.schemaMinor,
		display: {
			category: enumName<EventCategory>(eventCategoryToJSON(d?.category ?? 0), 'EVENT_CATEGORY_'),
			variant: d?.variant ?? '',
			actor: d?.actor ?? 'system',
			callId: d?.callId,
			causationEventId: d?.causationEventId,
			summary: d?.summary ?? '',
			content: d?.content,
			closing: d?.closing ?? false,
			contentByReference: d?.contentByReference ?? false,
			fileChange: fileChangeOf(d?.fileChange)
		},
		recordJson: e.recordJson
	};
}

export function eventPage(page: ListEventsResponse): EventPageView {
	return {
		events: page.events.map(event),
		nextPageToken: page.nextPageToken,
		totalSize: page.totalSize,
		pageStart: page.pageStart
	};
}

export function derived(d: DerivedResult): DerivedView {
	return {
		name: d.name,
		seq: d.seq,
		kind: d.kind,
		transform: d.transform,
		transformVersion: d.transformVersion,
		grade: d.grade,
		lossy: d.lossy,
		inputs: d.inputs,
		supersedes: d.supersedes,
		recordTime: iso(d.recordTime),
		subject: d.subject,
		key: d.key,
		resultJson: d.resultJson
	};
}

export function rawEvent(r: RawEvent): RawEventView {
	return {
		name: r.name,
		rawSeq: r.rawSeq,
		stream: r.stream,
		writerSeq: r.writerSeq,
		writer: r.writer,
		runtime: r.runtime,
		runtimeVersion: r.runtimeVersion,
		nativeKind: r.nativeKind,
		receiveTime: iso(r.receiveTime),
		ingestTime: iso(r.ingestTime),
		captureJson: r.captureJson,
		payloadText: r.payloadText,
		payloadBytes: r.payloadBytes,
		contentDigest: r.contentDigest
	};
}
