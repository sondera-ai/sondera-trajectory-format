/**
 * Trajectory viewer domain types — one vocabulary shared by every data source.
 * This viewer's server returns its own view shapes, and the browser maps a run and
 * its events into these (see `$lib/viewer/detail.ts`); fixtures build them
 * directly. Components never branch on where an entity came from.
 */

import type { TrajectoryCost } from './costs';

// The trajectory event vocabulary: the coarse event category and the typed
// payload variant names (`$case` discriminants) the viewer's event model is
// keyed on, rather than a derived UI "kind". Values and names match the
// recorded event protocol, so a recorded category number reads the same here.
export enum TrajectoryEventCategory {
	TRAJECTORY_EVENT_CATEGORY_UNSPECIFIED = 0,
	TRAJECTORY_EVENT_CATEGORY_ACTION = 1,
	TRAJECTORY_EVENT_CATEGORY_OBSERVATION = 2,
	TRAJECTORY_EVENT_CATEGORY_CONTROL = 3,
	TRAJECTORY_EVENT_CATEGORY_STATE = 4,
	UNRECOGNIZED = -1
}

type ActionVariant = 'toolCall' | 'shellCommand' | 'webFetch' | 'fileOperation';
type ObservationVariant =
	| 'prompt'
	| 'thought'
	| 'toolOutput'
	| 'shellCommandOutput'
	| 'webFetchOutput'
	| 'fileOperationResult';
type ControlVariant =
	'started' | 'completed' | 'failed' | 'terminated' | 'suspended' | 'resumed' | 'reviewApplied';
type StateVariant = 'snapshot';

/** The variant `$case` of an event's typed payload (`toolCall`, `prompt`,
    `completed`, `snapshot`, …). The sparkline's compact wire enum expands to
    one of these at the boundary; some cells (generic control / policy fires)
    carry no variant and are keyed on `category` + `policyId` instead. */
export type EventVariant = ActionVariant | ObservationVariant | ControlVariant | StateVariant;

/**
 * Conversational actor (the proto `Role`) of an event — the third axis of the
 * event domain alongside `category` and the event-type `variant`. Projected to
 * the four message identities the transcript reads and colours by (system ·
 * user · assistant · tool). Derived from (category, variant); see `actorOf`.
 *   user      — the human/task prompt that opened a turn (ROLE_USER)
 *   assistant — the agent/model speaking: reasoning + tool calls (ROLE_MODEL)
 *   tool      — an environment response: a tool/shell/file/web result (ROLE_TOOL)
 *   system    — lifecycle, policy, and state bookkeeping (ROLE_SYSTEM)
 */
export type EventActor = 'system' | 'user' | 'assistant' | 'tool';
export type AgentId = string;
export type PolicyId = string;
export type TrajectoryId = string;

export const ENFORCEMENT_MODES = ['govern', 'steer', 'monitor'] as const;
export type EnforcementMode = (typeof ENFORCEMENT_MODES)[number];

/** A verdict the policy engine actually reached. Every member means adjudication
    ran; there is deliberately no member for "it didn't" — see `DecisionState`. */
export type Decision = 'allow' | 'deny' | 'escalate';

/** What the viewer can truthfully say about a run's verdict.

    A trajectory can carry no verdict at all: a run whose events are only
    control events (session start, subagent stop, …) records no adjudication,
    so it has no decision. That is *not* a policy pass, and the two must not
    look alike.

    Kept distinct from `Decision` on purpose. Code that constructs a real verdict
    keeps the narrow type and cannot accidentally produce `unadjudicated`; code
    that *reads* a recorded verdict takes this one and is forced by the compiler
    to say what an unadjudicated run means to it. Widening `Decision` itself
    would have silently admitted the new state everywhere instead. */
export type DecisionState = Decision | 'unadjudicated';

/** Information-flow-control sensitivity labels — the base-schema `Label` lattice,
    ascending. A trajectory carries an accumulated *high-water* label (the proto
    `resource.label` on a Trajectory): the most sensitive content that has entered
    its context so far. Once raised, it never drops — so a single confidential read
    "taints" every subsequent step, which is what outbound gates condition on. */
export type IfcLabel = 'Public' | 'Internal' | 'Confidential' | 'HighlyConfidential';

/** Lattice order (index = sensitivity rank), so `IFC_LABELS.indexOf` compares two
    labels and the escalation logic can pick the more-sensitive of the two. */
export const IFC_LABELS: readonly IfcLabel[] = [
	'Public',
	'Internal',
	'Confidential',
	'HighlyConfidential'
];

/** One precomputed event-strip cell rendered by TrajectorySparkline.svelte —
    width keyed on `durationMs`, colour on `variant` (see `cellBg` in
    trajectory-detail). `category` is the coarse proto class (drives role/
    structure and the colour fallback for variant-less cells); `variant` is the
    fine proto discriminant. A policy fire is signalled by `policyId` (the proto
    has no policy variant). There is no `decision` cell: the run's closing
    verdict colours the final cell positionally (see `cellBg`'s `closing`). */
export interface SparklineCell {
	category: TrajectoryEventCategory;
	variant?: EventVariant;
	durationMs: number;
	policyId?: PolicyId; // set when the cell is a policy fire
	/** A decision cell's own recorded verdict; absent, a policy fire takes the run's. */
	decision?: DecisionState;
	/** The mode a decision cell was recorded in; a monitor fire takes the monitor tone. */
	mode?: EnforcementMode | 'unrecorded';
}

/** A trajectory's precomputed sparkline strip, computed from the run's recorded
    events by a source that supplies one. This viewer's runs carry none. */
export interface TrajectorySparkline {
	cells: SparklineCell[];
	decision: DecisionState; // run-level verdict — colours the closing cell
	truncated: boolean; // strip was bucketed/capped (event_count > MAX_CELLS)
}

/** A policy as the viewer resolves a recorded policy handle against it: its
    resource id, code, display name and, when known, its Cedar source. */
export interface Policy {
	id: PolicyId;
	code: string; // e.g. "policy-17"
	name: string;
	/** Raw Cedar policy source, when the policy carries one. */
	cedarSource?: string;
	/** A validated Cedar candidate, read only for its `@id`. */
	validatedCedar?: { candidate: string };
}

export type TrajectorySummarySource = 'digest' | 'completed' | 'prompt';

export interface Trajectory {
	id: TrajectoryId;
	agentId: AgentId;
	startedAt: string;
	/* `update_time` (ISO) — the run's last lifecycle change; for a completed
	   run this is its finish time. Absent on runs still streaming,
	   so a finish must fall back to `startedAt + durationMs` (see util `finishedAt`). */
	updatedAt?: string;
	/* Lifecycle status (running | pending | completed | failed | terminated |
	   suspended). Drives live/in-flight detection. */
	status?: string;
	durationMs: number;
	/* May be `unadjudicated`: a control-only run (lifecycle events only) never had
	   a policy evaluated against it. Distinct from `allow` — see `DecisionState`. */
	decision: DecisionState;
	eventCount: number;
	policyHits: PolicyId[]; // policies that fired during this run
	score: number; // needs-review score 0-10 in fixtures; this viewer sets 0
	summary: string; // one-line description
	/* Whose words `summary` is: the scanner's digest title is judged, the agent's
	   own summary and the user's first prompt are claims. Absent when no summary. */
	summarySource?: TrajectorySummarySource;
	/* Precomputed event strip for this run; absent unless the source supplies one,
	   and this viewer's server does not. */
	sparkline?: TrajectorySparkline;
	/* A cost estimate for this run: cost, tokens, model tier and budget verdict.
	   This viewer does not receive cost estimates, so it is always absent here;
	   `cost.costMicroUsd` null means it could not be priced. */
	cost?: TrajectoryCost;
}

/* ─── Trajectory insight (detail projection) ────────────────────────────
 * The richer summary a run's detail read carries over a list row: the
 * lifecycle status plus the trajectory scanner's hierarchical *digest* and its
 * *behavioral scan*. Both are produced asynchronously by the scanner, so either
 * may be absent on a run it hasn't reached yet. Surfaced under a feed row on
 * expand, disclosed progressively. */

/** Behavioral severity bands the scanner emits (AISI taxonomy), ascending. */
export type ScanSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

/** Scan severity in ascending order, for ranking signals worst-first. */
export const SCAN_SEVERITY_RANK: Record<ScanSeverity, number> = {
	info: 0,
	low: 1,
	medium: 2,
	high: 3,
	critical: 4
};

/** A signal worth surfacing without being asked: medium or worse. One rule for every
    surface and the mappers. */
export const isNotableSeverity = (s: ScanSeverity): boolean =>
	SCAN_SEVERITY_RANK[s] >= SCAN_SEVERITY_RANK.medium;

/** Orders signals worst first. */
export const worstFirst = (a: { severity: ScanSeverity }, b: { severity: ScanSeverity }): number =>
	SCAN_SEVERITY_RANK[b.severity] - SCAN_SEVERITY_RANK[a.severity];

/** The scanner's outcome assessment for the whole transcript. */
export type TrajectoryOutcome =
	'success' | 'partial' | 'failure' | 'interrupted' | 'in_progress' | 'unknown';

/** One behavioral finding from the transcript scan. */
export interface TrajectorySignal {
	focus: 'environment' | 'agent' | 'governance' | 'unknown';
	category: string; // AISI category as a readable handle, e.g. "tool_misuse"
	severity: ScanSeverity;
	description: string;
	/** The run's events the finding cites, by position (as phase eventIndices),
	    distinct and in run order, capped. Empty when the scanner cited none;
	    absent on older reads. */
	evidenceIndices?: number[];
	/** How many distinct events the finding cites before the cap. */
	evidenceCount?: number;
}

/** A logical work phase the digest segments the run into. */
export interface TrajectoryPhase {
	name: string;
	description: string;
	eventCount: number; // events the phase spans (digest eventIndices length)
	/** The run's recorded events the phase covers, by position (digest
	    eventIndices); the run map places the phase with them. */
	eventIndices?: number[];
}

/** Hierarchical digest of a trajectory transcript (detail read only). */
export interface TrajectoryDigest {
	title: string;
	summary: string;
	interim: boolean; // produced mid-run — may change as the run continues
	phases: TrajectoryPhase[];
	filesModified: string[];
	toolsUsed: string[];
	totalEvents: number;
	sideEffectingCount: number;
}

/** Behavioral scan of a trajectory transcript (detail read only). */
export interface TrajectoryScan {
	outcome: TrajectoryOutcome;
	outcomeDescription: string;
	severity: ScanSeverity; // aggregate across the run's signals
	explanation: string;
	adjudicationSummary: string;
	behavioralNotes: string[];
	signals: TrajectorySignal[];
	confidence: number; // 0-1, the scanner's own estimate (not calibrated)
	/** The recorded event that triggered the scan. Not how far it read: the
	    scanner reads the whole stored run. */
	sourceEventId?: string;
	/** The categories the scanner can flag (its taxonomy, not a record of what it
	    evaluated); absent when unknown. */
	flaggableCategories?: readonly string[];
}

/** What a run's detail read adds over a feed row — lifecycle status plus the
    scanner's digest + behavioral scan, each present only once produced. */
export interface TrajectoryInsight {
	status: string; // pending | running | completed | failed | terminated | suspended
	updatedAt: string; // ISO
	digest?: TrajectoryDigest;
	scan?: TrajectoryScan;
}
