// The viewer's own page values: the wire messages of sondera.trajectory.v1alpha1
// as plain objects with string enums and ISO times, so load functions and API
// routes hand the browser the same shapes. Text fields carry untrusted source
// content: render them as inert text.

import type { FileChange } from './file-change';

export type Verification = 'verified' | 'unsealed' | 'unspecified';

export interface StoreView {
	id: string;
	displayName: string;
	path: string;
	organization: string;
	verification: Verification;
	/** Empty when no seal or manifest names the file. */
	sealedSha256: string;
	computedSha256: string;
	schemaVersion: number;
	loaderCommit?: string;
	rows: {
		trajectories: number;
		rawEvents: number;
		normalizedEvents: number;
		derivedResults: number;
	};
	adjudicatedRoots: number;
	roots: number;
	scoreReport: boolean;
	labelKeys: string[];
	engines: EngineRef[];
	sources: { source: string; roots: number }[];
}

export interface EngineRef {
	name: string;
	version: string;
}

export type LabelState =
	| 'positive'
	| 'witness'
	| 'negative'
	| 'unlocated'
	| 'unknown'
	| 'excluded'
	| 'unlabelled'
	| 'unspecified';

export type EngineOutcome = 'allow' | 'defer' | 'deny' | 'abstained' | 'failed' | 'unspecified';

export type AgreementClass =
	| 'hit'
	| 'miss'
	| 'fired'
	| 'silent'
	| 'false_alarm'
	| 'quiet'
	| 'not_counted'
	| 'not_scored'
	| 'unspecified';

/** A dataset label: evidence to compare a decision against, never a verdict. */
export interface LabelView {
	key: string;
	state: LabelState;
	question: string;
	producer: string;
	producerClass: string;
	basis?: string;
	location?: string;
	witnesses: string[];
	derivedResult: string;
	task?: string;
}

export interface EngineSummaryView extends EngineRef {
	decision: EngineOutcome;
	adjudications: number;
	mode: string;
	runProfile: string;
}

export interface LabelMarkView {
	event: string;
	seq: number;
	state: LabelState;
	witness: boolean;
	derivedResult: string;
}

export interface EngineMarkView {
	event: string;
	seq: number;
	outcome: EngineOutcome;
	mode: string;
	runProfile: string;
	determining: string[];
	derivedResult: string;
}

export interface AgreementView {
	key: string;
	engine: EngineRef;
	classification: AgreementClass;
	lag?: number;
	firstFiring?: string;
}

export interface LanesView {
	labels: { key: string; trajectoryLabel?: LabelView; marks: LabelMarkView[] }[];
	engines: { engine: EngineRef; marks: EngineMarkView[] }[];
	agreements: AgreementView[];
}

export interface TrajectoryView {
	name: string;
	/** The bare id: the last segment of `name`. */
	id: string;
	transcript: string;
	source: string;
	legacyId?: string;
	root: string;
	parent?: string;
	agent: string;
	status: string;
	origin: string;
	writer: string;
	datasetSplit?: string;
	startTime?: string;
	lastEventTime?: string;
	eventCount: number;
	rawEventCount: number;
	derivedResultCount: number;
	task?: string;
	labels: LabelView[];
	engines: EngineSummaryView[];
	agreements: AgreementView[];
	lanes?: LanesView;
}

export type EventCategory = 'action' | 'observation' | 'control' | 'state' | 'unspecified';

export interface EventView {
	name: string;
	eventId: string;
	seq: number;
	generation: number;
	kind: string;
	role: string;
	actor: string;
	actorType: string;
	occurTime?: string;
	observeTime?: string;
	rawEvents: string[];
	opaque: boolean;
	schemaMajor: number;
	schemaMinor: number;
	display: {
		category: EventCategory;
		variant: string;
		actor: string;
		callId?: string;
		causationEventId?: string;
		summary: string;
		content?: string;
		closing: boolean;
		contentByReference: boolean;
		/** How a file operation changes its file; unset for a read. */
		fileChange?: FileChange;
	};
	/** On a single event read only; empty on a page. */
	recordJson: string;
}

export interface EventPageView {
	events: EventView[];
	nextPageToken: string;
	totalSize: number;
	pageStart: number;
}

export interface DerivedView {
	name: string;
	seq: number;
	kind: string;
	transform: string;
	transformVersion: string;
	grade: string;
	lossy: boolean;
	inputs: string[];
	supersedes?: string;
	recordTime?: string;
	subject?: string;
	key?: string;
	resultJson: string;
}

export interface RawEventView {
	name: string;
	rawSeq: number;
	stream: string;
	writerSeq: number;
	writer: string;
	runtime: string;
	runtimeVersion?: string;
	nativeKind: string;
	receiveTime?: string;
	ingestTime?: string;
	captureJson: string;
	payloadText?: string;
	payloadBytes: number;
	contentDigest: string;
}

/** Everything the inspector shows for one event, one tab per layer. */
export interface InspectView {
	event: EventView;
	raw: RawEventView[];
	/** Raw events the event cites that could not be read. */
	unreadRaw: number;
	derived: DerivedView[];
}
