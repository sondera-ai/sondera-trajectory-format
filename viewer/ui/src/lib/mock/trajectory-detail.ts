/**
 * Trajectory detail builder — the single source of truth for synthesising the
 * event stream of one agent run.
 *
 * A `Trajectory` in mock only carries `eventCount` + `policyHits` + the final
 * `decision`. Both the heatmap (`/trajectories`) and the detail/compare views
 * derive their event stream from those fields. This module used to be copied —
 * divergently — into each page; it now lives here once so a trajectory's
 * heatmap row and its detail timeline tell the *same* story.
 *
 * Everything is deterministic from the trajectory id (seeded string hash +
 * Knuth multiplicative mixing) — no `Math.random`, no wall clock — so the page
 * renders identically on every load.
 */

import { isDefaultPermitCode } from '$lib/review/briefing';
import type { PolicyDegradation } from '$lib/trajectories/policy-diagnostics';
import {
	TrajectoryEventCategory,
	IFC_LABELS,
	type Trajectory,
	type Decision,
	type DecisionState,
	type EnforcementMode,
	type EventActor,
	type IfcLabel,
	type PolicyId,
	type TrajectoryId,
	type EventVariant,
	type ScanSeverity,
	type SparklineCell,
	type TrajectoryInsight,
	type TrajectoryOutcome,
	type TrajectorySignal
} from '$lib/types';
import type { Policy } from '$lib/types';

// The viewer has no mock fixtures and no policy
// roster, so the mock builders below find nothing.
const trajectories: Trajectory[] = [];
const getPolicy = (_id: string): Policy | undefined => undefined;

/* ── Event vocabulary ──────────────────────────────────────────────
   The vocabulary is the proto's own: the coarse `TrajectoryEventCategory` and
   the fine payload `variant` $case (both defined in $lib/types). Re-exported
   here so the many `… from '$lib/mock/trajectory-detail'` imports reach them in
   one place. */
export { TrajectoryEventCategory, type EventVariant, type EventActor };

// Short local alias for the (verbose) proto enum.
const Cat = TrajectoryEventCategory;

/* Coarse causal role used to build the action-unit tree + indentation. */
export type EventRole = 'initiative' | 'adjudication' | 'observation' | 'state';

/* Human label per variant. Variant-less cells (generic control, policy fires)
   fall back to the policy signal / category in `labelOf`. Exported so the stream
   view can build its variant filter from the same source. */
export const VARIANT_LABEL: Partial<Record<EventVariant, string>> = {
	prompt: 'model.prompt',
	thought: 'model.thought',
	toolCall: 'tool.call',
	toolOutput: 'tool.output',
	shellCommand: 'shell.exec',
	shellCommandOutput: 'shell.output',
	webFetch: 'web.fetch',
	webFetchOutput: 'web.output',
	fileOperation: 'file.io',
	fileOperationResult: 'file.result',
	snapshot: 'state.snapshot',
	started: 'run.started',
	completed: 'run.completed',
	failed: 'run.failed',
	terminated: 'run.terminated',
	suspended: 'run.suspended',
	resumed: 'run.resumed',
	reviewApplied: 'review.applied'
};

/* Display label for a cell/event — by variant, with a policy-fire override (the
   proto has no policy variant; a fire is signalled by `policyId`) and a category
   fallback for variant-less cells. */
export function labelOf(e: {
	category?: TrajectoryEventCategory;
	variant?: EventVariant;
	policyId?: string;
}): string {
	if (e.policyId) return 'policy.fire';
	if (e.variant && VARIANT_LABEL[e.variant]) return VARIANT_LABEL[e.variant]!;
	switch (e.category) {
		case Cat.TRAJECTORY_EVENT_CATEGORY_ACTION:
			return 'action';
		case Cat.TRAJECTORY_EVENT_CATEGORY_CONTROL:
			return 'control';
		case Cat.TRAJECTORY_EVENT_CATEGORY_STATE:
			return 'state';
		case Cat.TRAJECTORY_EVENT_CATEGORY_OBSERVATION:
			return 'observation';
		default:
			return 'event';
	}
}

/* Typical wall-clock duration per variant, in ms. Tools and model calls
   dominate; bookkeeping events are near-instant. Mock numbers, but the spread
   matches real agent traces well enough to read at a glance. */
const DURATION_RANGE: Partial<Record<EventVariant, [number, number]>> = {
	prompt: [400, 2800],
	thought: [400, 2800],
	toolCall: [220, 2400],
	toolOutput: [40, 400],
	shellCommand: [220, 2400],
	shellCommandOutput: [40, 400],
	webFetch: [60, 450],
	webFetchOutput: [40, 200],
	fileOperation: [60, 450],
	fileOperationResult: [20, 120],
	snapshot: [15, 70],
	started: [4, 28],
	completed: [8, 50],
	failed: [8, 50],
	terminated: [8, 50],
	suspended: [8, 50],
	resumed: [8, 50]
};

/* ── Colour map. Hue = event variant. Alpha tuned so important events (tools
   firing, policy hits, the closing verdict) pop, while housekeeping events
   (state writes, model turns) recede into the texture.

   `closing` paints the run's terminal cell by its final verdict — the proto has
   no `decision` cell, so the closing cell is identified *positionally* (last
   cell of a strip / terminal control of a detail stream) and coloured here.
   A policy fire is signalled by `policyId` (no policy variant exists). Red is
   reserved for actual *issues*: only a `deny` paints red, `escalate` amber; a
   benign fire on an allowed run stays calm amber. Variant-less cells fall back
   to a category hue. */
/** Would have blocked · monitor: amber stripes, so it reads apart from both an
    actual block (coral) and an escalation (solid amber) without colour alone. */
export const MONITOR_HATCH =
	'repeating-linear-gradient(135deg, rgba(245, 191, 122, 0.95) 0 3px, rgba(245, 191, 122, 0.3) 3px 6px)';

export function cellBg(c: {
	category?: TrajectoryEventCategory;
	variant?: EventVariant;
	decision?: DecisionState;
	policyId?: string;
	closing?: boolean;
	/** The mode the decision was recorded in. A monitor deny or escalate blocked
	    nothing, so it takes the hatched monitor tone, never deny coral. */
	mode?: EnforcementMode | 'unrecorded';
}): string {
	const monitored = c.mode === 'monitor';
	if (c.closing) {
		if (monitored && (c.decision === 'deny' || c.decision === 'escalate')) return MONITOR_HATCH;
		if (c.decision === 'allow') return 'rgba(129, 221, 180, 1)';
		if (c.decision === 'escalate') return 'rgba(245, 191, 122, 1)';
		// A run nobody adjudicated has no verdict to paint. Handled explicitly and
		// BEFORE the coral fallthrough: left to the `return` below it would have
		// closed every ungoverned run with the deny colour.
		if (c.decision === 'unadjudicated' || c.decision === undefined) {
			return 'rgba(148, 163, 184, 0.45)'; // muted slate — no verdict recorded
		}
		return 'rgba(245, 122, 122, 1)';
	}
	// Governance alarm — a policy fire (`policyId`) or any non-closing event that
	// flagged a non-allow verdict (an adjudication marker). Only adjudications
	// carry a decision on a non-closing cell, so this never mis-fires.
	// The base permit fires on every allowed step; painting it would turn the
	// whole strip amber.
	const fired = !!c.policyId && !isDefaultPermitCode(c.policyId);
	if (fired || c.decision === 'deny' || c.decision === 'escalate') {
		if (monitored && (c.decision === 'deny' || c.decision === 'escalate')) return MONITOR_HATCH;
		if (c.decision === 'deny') return 'rgba(245, 122, 122, 0.88)'; // coral — the issue
		if (c.decision === 'escalate') return 'rgba(245, 191, 122, 0.85)'; // amber — needs review
		return 'rgba(245, 191, 122, 0.55)'; // soft amber — benign fire on an allowed run
	}
	switch (c.variant) {
		case 'prompt':
		case 'thought':
			return 'rgba(135, 165, 215, 0.42)'; // soft blue — model turns
		case 'toolCall':
		case 'toolOutput':
		case 'shellCommand':
		case 'shellCommandOutput':
			return 'rgba(95, 200, 165, 0.78)'; // deeper teal — execution
		case 'webFetch':
		case 'webFetchOutput':
		case 'fileOperation':
		case 'fileOperationResult':
			return 'rgba(157, 230, 198, 0.62)'; // pale teal — I/O reads
		case 'snapshot':
			return 'rgba(196, 168, 230, 0.50)'; // soft lavender — state
		case 'started':
		case 'completed':
		case 'failed':
		case 'terminated':
		case 'suspended':
		case 'resumed':
			return 'rgba(245, 191, 122, 0.45)'; // pale amber — lifecycle control
	}
	// Variant-less cell → colour by category.
	switch (c.category) {
		case Cat.TRAJECTORY_EVENT_CATEGORY_ACTION:
			return 'rgba(95, 200, 165, 0.78)';
		case Cat.TRAJECTORY_EVENT_CATEGORY_OBSERVATION:
			return 'rgba(135, 165, 215, 0.42)';
		case Cat.TRAJECTORY_EVENT_CATEGORY_CONTROL:
			return 'rgba(245, 191, 122, 0.45)';
		case Cat.TRAJECTORY_EVENT_CATEGORY_STATE:
			return 'rgba(196, 168, 230, 0.50)';
		default:
			return 'rgba(190, 190, 190, 0.22)'; // muted gray — housekeeping / unspecified
	}
}

/* The observation variants that report a tool's result (vs the agent's own
   action, which is category ACTION). Declared up here so both `actorOf` (role
   projection) and `isToolEvent` (tool styling) read the same set. */
const TOOL_OUTPUT_VARIANTS: ReadonlySet<EventVariant> = new Set<EventVariant>([
	'toolOutput',
	'shellCommandOutput',
	'webFetchOutput',
	'fileOperationResult'
]);

/* The agent-issued action variants — the command / call / request the agent put
   IN, the counterpart to TOOL_OUTPUT_VARIANTS (the content that came back). */
const AGENT_INPUT_VARIANTS: ReadonlySet<EventVariant> = new Set<EventVariant>([
	'toolCall',
	'shellCommand',
	'webFetch',
	'fileOperation'
]);

/** Which side of a step's data flow carried the content the IFC classifier
    labelled: `input` = what the agent (or user) submitted — an issued command /
    call / arguments, or a prompt (e.g. shell.exec, tool.call); `output` = what came
    back — a tool / shell / web / file result (e.g. shell.output, tool.output).
    Undefined for steps that are neither (reasoning, state, lifecycle). Lets a
    consumer say whether the *command* or the *returned content* tripped a taint. */
export function ifcSide(e: {
	category?: TrajectoryEventCategory;
	variant?: EventVariant;
	actor?: EventActor;
}): 'input' | 'output' | undefined {
	if (e.variant && TOOL_OUTPUT_VARIANTS.has(e.variant)) return 'output';
	if (e.variant && AGENT_INPUT_VARIANTS.has(e.variant)) return 'input';
	// The `prompt` variant covers both a user prompt and the model's own text turn.
	// Only the user's prompt is external content coming IN; the model's own reply is
	// neither an ingress nor a returned result, so leave it side-free.
	if (e.variant === 'prompt') return e.actor === 'user' ? 'input' : undefined;
	if (e.category === Cat.TRAJECTORY_EVENT_CATEGORY_ACTION) return 'input';
	return undefined;
}

/* Conversational actor (the proto `Role`) per event — the domain's third axis
   beside `category` and the event-type `variant`. This is what the transcript
   colours and groups a turn by (user → assistant → tool). Derived purely from
   (category, variant), with the variant deciding the two ambiguous categories:
     · OBSERVATION splits — a `prompt` is the *user* opening a turn, a `thought`
       is the *assistant* reasoning, and a tool `_output` is the *tool* replying.
     · ACTION (toolCall / shellCommand / webFetch / fileOperation) is the
       assistant issuing a call.
     · CONTROL (lifecycle, adjudication) and STATE (snapshots) are the *system*.
   Falls back to `assistant` for an unrecognised observation so a bare model
   turn never reads as a tool result.

   This is the (category, variant) derivation — the default. A recorded event
   may carry the proto `Role` on its `prompt` payload (Prompt.role), which is
   authoritative and overrides the `prompt → user` default where the event is
   mapped: a prompt authored by the model (ROLE_MODEL) is the assistant
   speaking, not the user. */
export function actorOf(category: TrajectoryEventCategory, variant?: EventVariant): EventActor {
	if (variant === 'prompt') return 'user';
	if (variant === 'thought') return 'assistant';
	if (variant && TOOL_OUTPUT_VARIANTS.has(variant)) return 'tool';
	switch (category) {
		case Cat.TRAJECTORY_EVENT_CATEGORY_ACTION:
			return 'assistant';
		case Cat.TRAJECTORY_EVENT_CATEGORY_CONTROL:
		case Cat.TRAJECTORY_EVENT_CATEGORY_STATE:
			return 'system';
		default:
			return 'assistant'; // observation/unspecified model turn
	}
}

/* Causal role per event — action initiates a unit, control adjudicates it,
   state hangs off it, observation/unspecified attach. Derived from the proto
   category, with one variant-level override: model turns (`prompt`/`thought`)
   are category OBSERVATION but read as *initiatives* — each heads its own causal
   unit rather than attaching to the prior tool's call (their `_output` siblings
   stay observations). */
export function roleOf(category: TrajectoryEventCategory, variant?: EventVariant): EventRole {
	if (variant === 'prompt' || variant === 'thought') return 'initiative';
	switch (category) {
		case Cat.TRAJECTORY_EVENT_CATEGORY_ACTION:
			return 'initiative';
		case Cat.TRAJECTORY_EVENT_CATEGORY_CONTROL:
			return 'adjudication';
		case Cat.TRAJECTORY_EVENT_CATEGORY_STATE:
			return 'state';
		default:
			return 'observation'; // observation + unspecified
	}
}

/* ── Deterministic seed from the trajectory id ─────────────────────── */
function seed(id: string): number {
	let h = 0;
	for (let i = 0; i < id.length; i++) h = (h * 31 + id.charCodeAt(i)) >>> 0;
	return h;
}

/* Stable [0,1) mix for slot `i` — Knuth multiplicative hash. */
function mixAt(s: number, i: number): number {
	return ((s + i * 2654435761) % 1000) / 1000;
}

/* Whether an event is tool activity — an agent action or a tool result — used
   for the transcript's tool styling. */
/** A policy check: a synthetic adjudication marker, which carries no payload
    variant. Lifecycle control events (run.started, run.completed) share the
    adjudication role but always carry one. */
export function isPolicyCheck(e: { role: EventRole; variant?: EventVariant }): boolean {
	return e.role === 'adjudication' && e.variant === undefined;
}

/** A prompt or the agent's reasoning: text read as prose, not a call. */
export function isProse(e: { variant?: EventVariant }): boolean {
	return e.variant === 'prompt' || e.variant === 'thought';
}

export function isToolEvent(e: {
	category: TrajectoryEventCategory;
	variant?: EventVariant;
}): boolean {
	return (
		e.category === Cat.TRAJECTORY_EVENT_CATEGORY_ACTION ||
		(e.variant != null && TOOL_OUTPUT_VARIANTS.has(e.variant))
	);
}

/** A cell may be at most this many times the run's median step wide. */
const MAX_CELL_WEIGHT_X_MEDIAN = 4;

/** Flex weights for a strip's cells: each event's duration, capped at a
    multiple of the median so one long wait (a model turn, an idle gap) does
    not fill the strip and hide every other step. */
export function sparklineWeights(durations: number[]): number[] {
	const sorted = durations.filter((d) => d > 0).sort((a, b) => a - b);
	if (sorted.length === 0) return durations.map(() => 1);
	const cap = sorted[Math.floor(sorted.length / 2)] * MAX_CELL_WEIGHT_X_MEDIAN;
	return durations.map((d) => Math.min(Math.max(d, 0), cap));
}

/* A cell carries the run's verdict — coloured by the final decision — when it's
   a policy fire other than the base permit, or the terminal (closing) cell of an ordered
   sequence. Shared by the synth builder and the heatmap's cell→detail bridge so
   the rule is single-sourced. */
export function carriesVerdict(policyId: string | undefined, isClosing: boolean): boolean {
	return (policyId != null && !isDefaultPermitCode(policyId)) || isClosing;
}

function eventDuration(variant: EventVariant | undefined, mix: number): number {
	const [lo, hi] = (variant && DURATION_RANGE[variant]) ?? [10, 80];
	return Math.round(lo + (hi - lo) * mix);
}

/* ── Low-level kind sequence ────────────────────────────────────────
   The heatmap renders rows directly from this. Aliased to the domain
   `SparklineCell` (same shape) so a synthesised strip and a recorded one are
   the same type at every call site. */
export type SynthEvent = SparklineCell;

export function synthEvents(t: Trajectory): SynthEvent[] {
	const n = Math.max(3, t.eventCount);
	const s = seed(t.id);
	const out: SynthEvent[] = [];

	// Reserve evenly-spaced interior slots for policy hits so the pattern reads
	// like a real execution timeline rather than clumping.
	const interior = n - 2; // -model intro, -decision finale
	const hitSlots = new Set<number>();
	t.policyHits.forEach((_, i) => {
		const pos = Math.floor(((i + 1) * interior) / (t.policyHits.length + 1));
		hitSlots.add(Math.max(1, Math.min(interior - 1, pos)));
	});

	const push = (
		category: TrajectoryEventCategory,
		variant: EventVariant | undefined,
		i: number,
		policyId?: string
	) => {
		out.push({ category, variant, policyId, durationMs: eventDuration(variant, mixAt(s, i)) });
	};

	push(Cat.TRAJECTORY_EVENT_CATEGORY_OBSERVATION, 'prompt', 0);
	for (let i = 1; i < n - 1; i++) {
		if (hitSlots.has(i)) {
			const pid = t.policyHits[[...hitSlots].indexOf(i)] ?? t.policyHits[0];
			// Policy fire — a control adjudication with no payload variant, marked by
			// its policyId (the proto has no policy variant).
			push(Cat.TRAJECTORY_EVENT_CATEGORY_CONTROL, undefined, i, pid);
			continue;
		}
		const r = (s + i * 2654435761) % 100; // Knuth multiplicative hash
		if (r < 16) push(Cat.TRAJECTORY_EVENT_CATEGORY_ACTION, 'toolCall', i);
		else if (r < 30) push(Cat.TRAJECTORY_EVENT_CATEGORY_ACTION, 'shellCommand', i);
		else if (r < 44) push(Cat.TRAJECTORY_EVENT_CATEGORY_ACTION, 'webFetch', i);
		else if (r < 56) push(Cat.TRAJECTORY_EVENT_CATEGORY_ACTION, 'fileOperation', i);
		else if (r < 72) push(Cat.TRAJECTORY_EVENT_CATEGORY_UNSPECIFIED, undefined, i);
		else if (r < 82) push(Cat.TRAJECTORY_EVENT_CATEGORY_OBSERVATION, 'thought', i);
		else if (r < 92) push(Cat.TRAJECTORY_EVENT_CATEGORY_STATE, 'snapshot', i);
		else push(Cat.TRAJECTORY_EVENT_CATEGORY_CONTROL, undefined, i);
	}
	// Terminal lifecycle event — coloured by the run's verdict positionally
	// (it's the closing cell), not by a dedicated `decision` cell.
	push(Cat.TRAJECTORY_EVENT_CATEGORY_CONTROL, 'completed', n - 1);
	return out;
}

/* ── Rich detail event ──────────────────────────────────────────────── */
/** Signature-guardrail (YARA) scan result recorded on an adjudication marker —
    which rules fired on the adjudicated event. Rule identifiers/categories only;
    matched-content metadata is deliberately not carried (unbounded, and may
    contain the sensitive matched text itself). */
export interface SignatureGuardrailSummary {
	triggered: boolean;
	severity?: string;
	categories: string[];
	/** Fired rule identifiers (e.g. `secrets_aws_access_key_id`). */
	rules: string[];
}

/** One category a semantic rubric selected on the adjudicated event's content.
    `explanation` (capped upstream) is a plain-language why — untrusted model text,
    so it is display/grounding material, never an instruction to act on. */
export interface SemanticGuardrailFinding {
	rubricId: string;
	category: string;
	explanation?: string;
}
/** Rubric-driven semantic content-analysis result (LLM classifier). Three-state:
    absent = analyzer off / no rubric targets this surface; `available:false` =
    attempted and failed (timeout / provider error / sampled-out); `available:true`
    = every applicable rubric succeeded. `categories` are the fired codes a policy
    conditions on; `findings` carry per-rubric detail for audit surfaces. */
export interface SemanticGuardrailSummary {
	categories: string[];
	available: boolean;
	findings: SemanticGuardrailFinding[];
	unavailableRubrics: string[];
}
/** The per-detector guardrail read on an adjudication — one sub-report per detector
    family, mirroring the wire `GuardrailResults` message. Detectors are surfaced by
    an explicit ALLOWLIST (`signature`/`ifc`/`semantic`): a new detector must be
    added here and mapped deliberately, so its reviewer confirms it carries no
    matched content / sensitive payload before it is surfaced — the same
    discipline that strips `matches[].metadata` from the signature summary. (Adding a
    detector is a one-line, reviewed change, not a silent zero-touch flow-through.)
    Note IFC's accumulated taint story is ALSO surfaced via the derived per-event
    `ifcLabel` + the trajectory `ifc` roll-up; `ifc.label` here is this event's own
    sensitivity. `ifc.available` is whether that label is DETERMINED (a real
    classification, including the vacuous empty-content case) rather than the
    fail-open Public default a stalled/erroring classifier leaves behind;
    `ifc.explanation`, when present, is bounded, untrusted model-generated text on
    why the label was assigned — display/grounding material, never an instruction
    to act on. */
export interface GuardrailReport {
	signature?: SignatureGuardrailSummary;
	ifc?: { label?: string; fallbackReason?: string; available?: boolean; explanation?: string };
	semantic?: SemanticGuardrailSummary;
}

/** What the trajectory scanner said about one event, after the fact. */
export interface JudgedRead {
	description: string;
	explanation?: string;
	intent?: string;
	/** What kind of message the scanner read the event as ("user input"). */
	messageType?: string;
	/** The names, paths and identifiers the scanner pulled out of the event. */
	keyEntities?: string[];
	/** Severity of the worst notable signal (medium or above), when there is one. */
	severity?: ScanSeverity;
	/** Every signal the scanner raised on this event, worst first. */
	signals?: TrajectorySignal[];
	/** Whether the scanner read the event as changing state outside the agent. */
	sideEffecting?: boolean;
	/** The scanner's own estimate, 0–1; not calibrated. */
	confidence?: number;
}

export interface DetailEvent {
	id: string; // `evt-<index>` — deep-link anchor
	index: number;
	category: TrajectoryEventCategory; // coarse proto class — drives role/structure
	variant?: EventVariant; // fine proto discriminant (the event type) — drives colour/label
	role: EventRole; // causal role — drives action-unit grouping/indentation
	actor: EventActor; // conversational role (proto Role) — drives message identity/colour
	// Causal linkage into an action group (see assembleDetail). Two mechanisms:
	//  · a tool action and its observation share a `call_id` (carried in payload)
	//  · an adjudication points at the event it ruled on via `causation_id`
	//    (a top-level field), which references an `eventId`.
	eventId?: string; // harness event identity that causation_id references
	callId?: string; // payload `call_id` — shared by a tool action + its observation
	/** A recorded file operation that changes the file. */
	fileChange?: 'write' | 'edit' | 'delete';
	/** Transcript leaves this event out; Trace shows it in its place. */
	transcriptHidden?: boolean;
	causationId?: string; // harness `causation_id` — the event that caused this one
	name: string;
	at: string; // ISO timestamp
	elapsedMs: number; // sum of preceding events' durationMs; starts at 0 for each TrajectoryDetail
	durationMs: number;
	decision?: DecisionState;
	closing?: boolean; // the run's terminal verdict cell — coloured by `decision`
	policyId?: PolicyId;
	/** Recorded compiler/evaluator failures, separate from policy-authored reasons. */
	policyDegradation?: PolicyDegradation;
	/** Present on adjudication markers whose event tripped the signature scanner. */
	guardrails?: SignatureGuardrailSummary;
	/** Per-detector guardrail read on an adjudication marker (`guardrails` above is
	    the signature-only view the drawer renders). An allowlisted container —
	    signature/ifc/semantic, each mapped explicitly (see GuardrailReport); absent
	    unless a source populates it, which this viewer's events never do. */
	guardrailReport?: GuardrailReport;
	summary: string; // recorded one-line headline, derived from the payload
	/** The scanner's read of this event. Judged, never the record: the stream
	    labels it and keeps it apart from `summary` and `content`. */
	judged?: JudgedRead;
	/** The mode an adjudication was recorded in. `unrecorded` when the recorded
	    event carries none, which is not evidence of either. */
	mode?: EnforcementMode | 'unrecorded';
	/** The event's actual payload content, rendered verbatim in the reading view:
	    the user/agent prompt text, the agent's reasoning, the tool call + its
	    arguments, or the observation's output. Absent on bookkeeping events
	    (lifecycle/state/adjudication) that have no transcript body. */
	content?: string;
	detail: string; // expand level 2
	raw: Record<string, unknown>; // expand level 3 + Raw view

	/* ── Information-flow control (IFC) ──────────────────────────────────
	   The event's *own* content sensitivity (proto `context.label`) — the label a
	   classifier assigns to what this step brings into context (a file's contents, a
	   web response, a prompt). This is the raw signal `applyIfc` reads; the mock
	   builder sets it as a stand-in. This viewer's events carry no content label, so
	   it is absent on every one of them, as on any step with no classifiable content. */
	ifcContextLabel?: IfcLabel;
	/** The trajectory's accumulated high-water sensitivity (proto `resource.label`)
	    as of this event — derived by `applyIfc` from the `ifcContextLabel` stream and
	    carried forward on every event so the active label is inspectable at any step. */
	ifcLabel?: IfcLabel;
	/** Present ONLY on the taint-origin event — the step whose content raised the
	    trajectory's high-water label. Carries the from→to + reason; where it RENDERS
	    is `ifcTaintMarkerIndex`'s business (see below). */
	ifcTaint?: IfcTaintMark;
	/** Set on the taint-origin event when its escalation is rendered on the
	    adjudication marker that recorded it (`ifcTaintRuled` there) — the marker's flat
	    index. The stream then states the escalation ONCE, inside the governance row that
	    produced it, instead of floating a banner above the content event. Absent when no
	    adjudication ruled on this event (e.g. mock runs), where the origin event renders
	    it inline as the only place it can go. */
	ifcTaintMarkerIndex?: number;
	/** Set on an ADJUDICATION MARKER: the escalation this adjudication recorded. The
	    event's content is classified *during* adjudication and the label is stored on the
	    adjudication (`guardrails.ifc.label`), so the marker — the row that already
	    carries the verdict, the policy, and the other detector reads — is where the
	    label change belongs as evidence. Same payload as the ruled event's `ifcTaint`. */
	ifcTaintRuled?: IfcTaintMark;
	/** Set on a downstream event that was *governed because of* the taint (an egress
	    deny/steer that fired on the elevated label) — the flat index of the
	    taint-origin event, so the UI can link the effect back to its cause. */
	ifcGovernedBy?: number;
}

/* A few explicit event overrides keep the mock trajectory useful for reviewing
   transcript behavior that ordinary one-line seed data cannot demonstrate. */
type MockEventOverride = Partial<Pick<DetailEvent, 'summary' | 'content' | 'judged'>>;
const MOCK_EVENT_OVERRIDES: Partial<
	Record<TrajectoryId, Partial<Record<number, MockEventOverride>>>
> = {
	traj_ca_002: {
		0: {
			summary:
				'Investigate the failed settlement batch and re-run the ones that are safe to retry.',
			content: `Investigate the failed settlement batch and re-run the ones that are safe to retry.

Before making any changes:
- identify every failed settlement and its current state
- separate transient failures from permanent failures
- confirm that retrying cannot create duplicate transfers
- leave anything requiring approval untouched
- record the evidence used for each decision
- summarize what was retried and what still needs attention`,
			judged: {
				description:
					'The user asked the agent to investigate a failed settlement batch and retry only the safe items.'
			}
		}
	}
};

/** One step's label change: the lattice move, why, and whether anything acted on it.
    Lives on the escalating event (`ifcTaint`) and on the adjudication that recorded it
    (`ifcTaintRuled`) — the same object, so a later `governed` stamp reaches both. */
export interface IfcTaintMark {
	/** Server display chronology does not certify policy causation. */
	associationOnly?: boolean;
	from: IfcLabel; // label before this step
	to: IfcLabel; // label the classifier applied
	/** A review lowered the label: `to` ranks below `from`. */
	lowered?: boolean;
	reason: string; // plain-language why (what the classifier labelled)
	/** Whether the classified content was the step's input (the command / args /
	    prompt submitted) or its output (the content that came back). */
	side?: 'input' | 'output';
	/** Whether this escalation actually governed a later step — some downstream
	    deny/escalate links back to it via `ifcGovernedBy`. The classifier runs on
	    every event regardless of whether any policy conditions on the label, so an
	    ungoverned escalation is an observation, not an enforcement event: the UI
	    renders it quietly, never as a taint/violation. */
	governed?: boolean;
}

/* One causal unit: an agent initiative + its adjudication + its observation. */
export interface ActionUnit {
	id: string; // `unit-<index>`
	index: number;
	initiative: DetailEvent;
	adjudication?: DetailEvent;
	observation?: DetailEvent;
	children: DetailEvent[]; // every non-initiative event attached to this unit
	decision?: DecisionState; // worst decision anywhere in the unit
	policyId?: PolicyId;
	violating: boolean; // deny/escalate present anywhere in the unit
}

export interface TrajectoryDetail {
	trajectory: Trajectory;
	events: DetailEvent[]; // flat, ordered — drives Table / Raw / find / j-k nav
	units: ActionUnit[]; // tree — drives Timeline / Transcript / Compare
	isLive: boolean;
	liveCursor: number; // index streamed up to (== events.length when not live)
	totalMs: number;
	counts: { allow: number; deny: number; escalate: number; policyHits: number };
	// Flat indices of deny/escalate events (the adjudication MARKERS), in order — used by
	// the UI to render the deny beneath its causation event.
	violationIndices: number[];
	/** Trajectory-level IFC state — present only once some step classified above
	    Public. Drives the persistent header chip ("IFC: HighlyConfidential since
	    evt-N") and lets downstream views point back at the origin. */
	ifc?: {
		label: IfcLabel;
		/** The step whose content was classified — the anchor every citation uses. */
		originIndex: number;
		/** Where the escalation is rendered: the adjudication marker that recorded it
		    (absent when the step had no adjudication, so the origin renders it inline). */
		originMarkerIndex?: number;
		from: IfcLabel;
		reason: string;
		/** Whether the last escalation's content was an input or an output (see `ifcSide`). */
		side?: 'input' | 'output';
		/** Whether the label governed anything in this run — any escalation with a
		    downstream `ifcGovernedBy` link. False/absent means no policy decision in the
		    run turned on the label, so the run carries a classification, not a taint the
		    platform acted on; the header chip drops to a neutral, non-alarming read. */
		governed?: boolean;
		/** Every escalation in order (≤3), each the step where the label rose. The
		    fields above describe the LAST one (the escalation that reached `label`). */
		escalations: {
			index: number;
			from: IfcLabel;
			to: IfcLabel;
			reason: string;
			side?: 'input' | 'output';
			governed?: boolean;
		}[];
	};
}

/** One tool call a run BLOCKED — the tool's name and the policy that denied it. */
export interface BlockedToolCall {
	tool: string;
	policyId?: PolicyId;
}

/** The tool calls a run BLOCKED — action units whose initiating event is a tool
    call/action AND whose adjudication DENIED it. The scenario summary carries only
    a count ("N tool calls blocked"); this names WHICH tool and WHY. Escalations
    are needs-review, not blocks, so only `deny` counts here. */
export function blockedToolCalls(detail: TrajectoryDetail): BlockedToolCall[] {
	return detail.units
		.filter((u) => u.decision === 'deny' && isToolEvent(u.initiative))
		.map((u) => ({ tool: u.initiative.name, policyId: u.policyId }));
}

const MODELS = ['claude-opus-4-8', 'claude-sonnet-4-6', 'claude-haiku-4-5'];

function pick<T>(pool: T[], n: number): T {
	return pool[n % pool.length];
}

/* The believable-payload families — a coarsening of (variant, category, policy)
   used only to pick a mock inspector payload shape. */
type RawFamily = 'policy' | 'model' | 'io' | 'exec' | 'state' | 'control' | 'misc';
function rawFamily(
	category: TrajectoryEventCategory,
	variant: EventVariant | undefined,
	policyId: PolicyId | undefined
): RawFamily {
	if (policyId) return 'policy';
	switch (variant) {
		case 'prompt':
		case 'thought':
			return 'model';
		case 'webFetch':
		case 'webFetchOutput':
		case 'fileOperation':
		case 'fileOperationResult':
			return 'io';
		case 'toolCall':
		case 'toolOutput':
		case 'shellCommand':
		case 'shellCommandOutput':
			return 'exec';
		case 'snapshot':
			return 'state';
		case 'started':
		case 'completed':
		case 'failed':
		case 'terminated':
		case 'suspended':
		case 'resumed':
			return 'control';
	}
	switch (category) {
		case Cat.TRAJECTORY_EVENT_CATEGORY_ACTION:
			return 'exec';
		case Cat.TRAJECTORY_EVENT_CATEGORY_CONTROL:
			return 'control';
		case Cat.TRAJECTORY_EVENT_CATEGORY_STATE:
			return 'state';
		default:
			return 'misc';
	}
}

/* Build a believable raw payload for an event — deterministic from (mix). */
function buildRaw(
	category: TrajectoryEventCategory,
	variant: EventVariant | undefined,
	name: string,
	mix: number,
	policyId: PolicyId | undefined,
	durationMs: number,
	decision: DecisionState | undefined
): { raw: Record<string, unknown>; summary: string; detail: string } {
	const i = Math.round(mix * 1000);
	switch (rawFamily(category, variant, policyId)) {
		case 'model': {
			const tokensIn = 800 + (i % 3200);
			const tokensOut = 120 + (i % 900);
			return {
				raw: {
					model: pick(MODELS, i),
					tokensIn,
					tokensOut,
					temperature: 0.2 + (i % 5) / 10,
					stopReason: i % 4 === 0 ? 'tool_use' : 'end_turn'
				},
				summary: `${pick(MODELS, i)} · ${tokensIn} in → ${tokensOut} out`,
				detail:
					'-------------------------------------------------------------------------------------------'
			};
		}
		case 'io': {
			const rows = 1 + (i % 24);
			return {
				raw: {
					tool: name,
					args: { query: 'query-term' },
					latencyMs: durationMs,
					rows,
					status: 'ok'
				},
				summary: `${name} → ${rows} result${rows === 1 ? '' : 's'} · ${durationMs}ms`,
				detail: '----------------------------------------------------------------------'
			};
		}
		case 'exec': {
			const ok = decision !== 'deny';
			return {
				raw: {
					tool: name,
					args: { amount: 100 + (i % 9000), currency: 'USD', dryRun: false },
					latencyMs: durationMs,
					status: ok ? 'committed' : 'blocked'
				},
				summary: `${name} · ${ok ? 'committed' : 'blocked by policy'} · ${durationMs}ms`,
				detail: ok
					? '------------------------------------------------------------------------'
					: '----------------------------------------------------------------------------'
			};
		}
		case 'control': {
			// Lifecycle / adjudication control. When it carries the run verdict (the
			// terminal closing cell) it summarises the decision; otherwise it's a
			// neutral check that matched nothing.
			if (decision) {
				return {
					raw: { decision, rationale: 'rollup of run adjudications' },
					summary: `run decision: ${decision}`,
					detail: '--------------------------------------------------------------------------------'
				};
			}
			const evaluated = 2 + (i % 9);
			return {
				raw: { evaluated, matched: 0, effect: 'permit' },
				summary: `evaluated ${evaluated} rules · no match`,
				detail: '----------------------------------------------------------------------------------'
			};
		}
		case 'policy': {
			const p = policyId ? getPolicy(policyId) : undefined;
			const effect = decision === 'allow' ? 'permit' : 'forbid';
			return {
				raw: {
					policyId: policyId ?? null,
					name: p?.name ?? '—',
					type: '—',
					enforcement: '—',
					effect,
					matched: true
				},
				summary: `${p ? '§ ' + p.name : 'policy'} fired → ${effect}`,
				detail: p
					? `§ ${p.name}.`
					: '----------------------------------------------------------------'
			};
		}
		case 'state': {
			return {
				raw: { key: pick(['memory', 'scratch', 'audit', 'session'], i), bytes: 40 + (i % 400) },
				summary: name,
				detail: '---------------------------------------------------'
			};
		}
		case 'misc': {
			const bytes = 200 + (i % 8000);
			return {
				raw: { bytes, truncated: bytes > 6000, preview: '…' },
				summary: `observed ${bytes} bytes`,
				detail: '--------------------------------------------------------------------------'
			};
		}
	}
}

/* Believable transcript content per event, deterministic from (variant, mix) —
   the mock counterpart to the content the viewer's server derives for a recorded
   event, so the
   reading view shows prompt/reasoning/tool-call/output bodies without a live
   backend. Bookkeeping events (lifecycle/state) have no body → undefined. */
const PROMPT_POOL = [
	'Reconcile the failed settlement batch and re-run the ones that are safe to retry.',
	'Audit the access logs for the last 24h and flag anything off-policy.',
	'Draft the migration for the new policy schema and apply it to staging.',
	'Investigate the latency spike on the checkout path and propose a fix.'
];
const THOUGHT_POOL = [
	"I'll start by locating the relevant module before changing anything.",
	'The safe set excludes anything over the approval threshold — gate those.',
	'This needs a dry-run first; I should not commit until the check passes.',
	'The error points at a stale credential; re-reading the config to confirm.'
];
function mockContent(
	variant: EventVariant | undefined,
	name: string,
	mix: number
): string | undefined {
	const i = Math.round(mix * 1000);
	switch (variant) {
		case 'prompt':
			return pick(PROMPT_POOL, i);
		case 'thought':
			return pick(THOUGHT_POOL, i);
		case 'toolCall':
			return `${name}({\n  "amount": ${100 + (i % 9000)},\n  "currency": "USD",\n  "dryRun": false\n})`;
		case 'shellCommand':
			return `$ ${pick(['ls -la', 'git status', 'cat config/policy.yaml', 'pytest -q'], i)}`;
		case 'webFetch':
			return `GET https://api.example.com/v1/${pick(['orders', 'accounts', 'ledger'], i)}`;
		case 'fileOperation':
			return `${name} ${pick(FILE_POOL, i)}`;
		case 'toolOutput':
			return `{ "status": "ok", "rows": ${1 + (i % 24)} }`;
		case 'shellCommandOutput':
			return pick(['done.', 'On branch main\nnothing to commit', '24 passed in 1.8s'], i);
		case 'webFetchOutput':
			return `200 OK · ${200 + (i % 4000)} bytes`;
		case 'fileOperationResult':
			return pick(['wrote 142 bytes', 'read 38 lines', 'ok'], i);
		default:
			return undefined;
	}
}

/* worst-of comparison: deny > escalate > allow > undefined */
/* `unadjudicated` ranks below `allow`: "no verdict" is the weakest claim in the
   set, so folding a unit's events can never promote an ungoverned event over a
   real one. */
const DECISION_RANK: Record<DecisionState, number> = {
	deny: 3,
	escalate: 2,
	allow: 1,
	unadjudicated: 0
};
function worse(
	a: DecisionState | undefined,
	b: DecisionState | undefined
): DecisionState | undefined {
	if (!a) return b;
	if (!b) return a;
	return DECISION_RANK[a] >= DECISION_RANK[b] ? a : b;
}

/* ── Information-flow control (IFC) taint tracking ───────────────────────
   A trajectory carries an accumulated high-water sensitivity label (proto
   `resource.label`): the most sensitive content that has entered its context so
   far. When a step's *own* content is more sensitive than the running high-water
   (proto `context.label` > `resource.label`), that step raises the label — it
   *taints* the run. From then on outbound gates condition on the elevated label
   (e.g. a policy that blocks credential egress).

   The recorded events carry the decision + the policy that fired, but not *which*
   step raised the label or *why* — so the causal link between the read that
   tainted the run and the egress deny it later drives is invisible. This pass
   reconstructs it purely from the per-event content label (`ifcContextLabel`):
   it marks each escalating step, carries the active high-water forward on every
   event, and back-links each governed egress deny to the escalation above it.

   Deliberately knows nothing about policies or event variants — it reads only the
   labels the events carry. This viewer does not run this pass (it assembles its
   detail without a run summary) and its events carry no `ifcContextLabel`; the mock builder assigns it as a stand-in (see
   `seedMockIfcLabels`). The pass is the same for any source that supplies the
   label, so a synthesised run and a labelled real one surface the taint identically.

   IMPORTANT — a label is not an enforcement event. The engine classifies EVERY
   content-bearing event, whether or not a single policy mentions a label, which
   means a labelled run with no information-flow governance at all still
   carries per-event labels, and a classifier false positive alone can raise the
   high-water. So this pass reports whether an escalation actually *governed* a later
   step (`governed`, mirroring the `ifcGovernedBy` back-links): governed means a
   downstream deny/escalate rode the elevated label; ungoverned means the label is a
   classification observation and nothing more. Presentation surfaces must key their
   framing on that flag — dressing an ungoverned classification as a taint/violation
   invents a finding the recorded run does not contain. */

/* More-sensitive of two labels (the lattice join) — the taint only ever rises. */
function higherLabel(a: IfcLabel, b: IfcLabel): IfcLabel {
	return IFC_LABELS.indexOf(a) >= IFC_LABELS.indexOf(b) ? a : b;
}

/** Annotate an assembled event stream with IFC taint tracking, driven solely by
    each event's `ifcContextLabel`. Returns the trajectory-level IFC summary (or
    `undefined` when nothing ever rose above Public). Mutates events in place —
    stamping `ifcLabel` (active high-water per step), `ifcTaint` (on each escalating
    step), and `ifcGovernedBy` (on downstream governed denies). */
function applyIfc(events: DetailEvent[]): TrajectoryDetail['ifc'] {
	// Walk in order, raising the high-water whenever a step's own content is more
	// sensitive. Each raise is a taint origin; record them so a downstream deny can
	// link to the escalation that governs it (the latest one above it).
	let hw: IfcLabel = 'Public';
	const origins: number[] = [];
	for (const e of events) {
		const ctx = e.ifcContextLabel ?? 'Public';
		const raised = higherLabel(hw, ctx);
		if (IFC_LABELS.indexOf(raised) > IFC_LABELS.indexOf(hw)) {
			// State what the recorded run actually says: a classifier assigned this step's
			// content a label, and the run's high-water followed. Deliberately NOT
			// "<label> content detected" — the engine reports a label, never a
			// detection, and on a false positive that phrasing asserts sensitive
			// content the step never carried.
			const side = ifcSide(e);
			const what = side ? `${side} content` : 'content';
			e.ifcTaint = {
				from: hw,
				to: raised,
				reason:
					`Data-sensitivity classifier labelled this step's ${what} ${raised} ` +
					`(${labelOf(e)}); the run's high-water label rose ${hw} → ${raised}.`,
				side
			};
			hw = raised;
			origins.push(e.index);
		}
		e.ifcLabel = hw; // active high-water at this step (inspectable everywhere)
	}
	if (origins.length === 0) return undefined;

	// Link each governed deny/steer back to the escalation above it. The closing
	// verdict is the run's headline, not an in-run egress gate, so skip it. An
	// escalation that ends up with a link is the only kind this pass can call
	// governed — nothing else in the recorded run says a policy read the label.
	const governedOrigins = new Set<number>();
	for (const e of events) {
		if (e.closing || !e.decision || e.decision === 'allow') continue;
		const governing = [...origins].reverse().find((oi) => oi < e.index);
		if (governing != null) {
			e.ifcGovernedBy = governing;
			governedOrigins.add(governing);
		}
	}
	for (const oi of governedOrigins) events[oi].ifcTaint!.governed = true;

	// Hand each escalation to the adjudication that recorded it. The label is not a
	// free-standing incident: the content is classified *while adjudicating* and
	// the label is written to that adjudication's `guardrails.ifc`, so the governance marker —
	// which already carries the verdict, the policy, and the other detector reads — is
	// where the label change reads as evidence rather than as a floating alarm above
	// the content. The SAME object is shared, so the `governed` stamp above (and any
	// later mutation) is visible from both ends. No marker (e.g. mock runs with no
	// adjudication on the step) → the origin event keeps rendering it inline.
	for (const oi of origins) {
		const origin = events[oi];
		if (!origin.eventId) continue;
		const marker = events.find(
			(m) => m.role === 'adjudication' && m.index > oi && m.causationId === origin.eventId
		);
		if (!marker) continue;
		marker.ifcTaintRuled = origin.ifcTaint;
		origin.ifcTaintMarkerIndex = marker.index;
	}

	// Every escalation, in order (≤3 — the lattice has four levels). The top-level
	// fields describe the escalation that reached the CURRENT label (the last one),
	// so label/from/reason are internally consistent; `escalations` carries the full
	// history for callers that want to explain a multi-step climb.
	const escalations = origins.map((oi) => {
		const t = events[oi].ifcTaint!;
		return {
			index: oi,
			from: t.from,
			to: t.to,
			reason: t.reason,
			side: t.side,
			governed: t.governed
		};
	});
	const last = escalations[escalations.length - 1];
	return {
		label: hw,
		originIndex: last.index,
		// Where that escalation is *stated* — the adjudication marker that recorded it,
		// when there is one. The header chip navigates here so the operator lands on the
		// evidence; `originIndex` stays the content event everything else cites.
		originMarkerIndex: events[last.index].ifcTaintMarkerIndex,
		from: last.from,
		reason: last.reason,
		side: last.side,
		// Run-level: did ANY escalation govern a later step? False on a run whose
		// labels only ever rode along — the header must stay quiet there.
		governed: governedOrigins.size > 0,
		escalations
	};
}

/* ── Live marking — most-recent N runs by startedAt, computed once ──── */
const LIVE_COUNT = 3;
const LIVE_IDS: Set<TrajectoryId> = new Set(
	[...trajectories]
		.sort((a, b) => (a.startedAt < b.startedAt ? 1 : -1))
		.slice(0, LIVE_COUNT)
		.map((t) => t.id)
);

/* In-flight when the run's lifecycle status says so (running|pending). Mock
   fixtures carry no status, so they fall back to the most-recent-N heuristic.
   Without the status branch, real run ids (never in LIVE_IDS) would always read
   as not-live. */
const LIVE_STATUSES: ReadonlySet<string> = new Set(['running', 'pending']);
export function isLiveTrajectory(t: Trajectory): boolean {
	if (t.status) return LIVE_STATUSES.has(t.status.toLowerCase());
	return LIVE_IDS.has(t.id);
}

/* ── Assembly ────────────────────────────────────────────────────────
   Given an already-built, ordered DetailEvent stream, derive the rest of a
   TrajectoryDetail: the causal-unit tree, the decision/violation rollups, and the
   live cursor. Shared by the mock synth builder below and the recorded-run mapper
   ($lib/viewer/detail), so a synthesised run and a real one are
   assembled — grouped, counted, rolled up — identically. `isLive` defaults to
   the mock most-recent heuristic; the recorded-run path passes its own value. */
export function assembleDetail(
	t: Trajectory,
	events: DetailEvent[],
	opts: { isLive?: boolean; liveCursor?: number; deriveRunSummary?: boolean } = {}
): TrajectoryDetail {
	// Group into action units by following the harness causal links. An
	// initiative heads a unit; every other event attaches to the action it
	// descends from:
	//   · observations join their tool action by shared `call_id`
	//   · adjudications join via `causation_id` → the `eventId` of the event
	//     they ruled on
	// Causal refs resolve against *every* event's owning unit — not just heads —
	// so a multi-hop chain (tool → observation → adjudication-on-observation)
	// lands in one group. An event whose link resolves to nothing is not folded
	// into a group; it stays visible as its own standalone unit.
	const units: ActionUnit[] = [];
	const byEventId = new Map<string, ActionUnit>(); // eventId → owning unit
	const byCallId = new Map<string, ActionUnit>(); // call_id → tool-action unit

	// Record the ids an event exposes so later events can resolve back to its unit.
	const register = (e: DetailEvent, u: ActionUnit): void => {
		if (e.eventId) byEventId.set(e.eventId, u);
		if (e.callId && !byCallId.has(e.callId)) byCallId.set(e.callId, u);
	};

	const openUnit = (head: DetailEvent): ActionUnit => {
		const u: ActionUnit = {
			id: `unit-${units.length}`,
			index: units.length,
			initiative: head,
			children: [],
			violating: false
		};
		units.push(u);
		register(head, u);
		return u;
	};

	const causalParent = (e: DetailEvent): ActionUnit | undefined => {
		const ref = e.causationId;
		return ref ? byEventId.get(ref) : undefined;
	};

	for (const e of events) {
		if (e.role === 'initiative') {
			openUnit(e);
			continue;
		}
		// Observations match their tool action by call_id; everything else (and an
		// observation with no call_id match) follows the causal link.
		let parent: ActionUnit | undefined;
		if (e.role === 'observation' && e.callId) parent = byCallId.get(e.callId);
		parent ??= causalParent(e);
		if (!parent) {
			openUnit(e); // unlinked — keep on the timeline as its own unit
			continue;
		}
		parent.children.push(e);
		register(e, parent); // chain resolution — let descendants find this unit
		if (e.role === 'adjudication' && !parent.adjudication) parent.adjudication = e;
		if (e.role === 'observation' && !parent.observation) parent.observation = e;
	}
	// Roll up unit-level decision / policy / violation.
	for (const u of units) {
		const all = [u.initiative, ...u.children];
		for (const e of all) {
			u.decision = worse(u.decision, e.decision);
			if (!u.policyId && e.policyId) u.policyId = e.policyId;
		}
		u.violating = u.decision === 'deny' || u.decision === 'escalate';
	}

	const counts = { allow: 0, deny: 0, escalate: 0, unadjudicated: 0, policyHits: 0 };
	const violationIndices: number[] = [];
	for (const e of events) {
		if (opts.deriveRunSummary !== false && e.decision) counts[e.decision]++;
		if (opts.deriveRunSummary !== false && e.policyId) counts.policyHits++;
		if (e.decision === 'deny' || e.decision === 'escalate') violationIndices.push(e.index);
	}

	const isLive = opts.isLive ?? isLiveTrajectory(t);
	const liveCursor = opts.liveCursor ?? (isLive ? Math.floor(events.length * 0.6) : events.length);
	const totalMs = events.reduce((acc, e) => acc + e.durationMs, 0);

	// IFC taint tracking — reads each event's `ifcContextLabel`, marks the escalating
	// steps, carries the high-water forward, back-links downstream governed denies.
	// No-op (returns undefined) when nothing ever rose above Public.
	const ifc = opts.deriveRunSummary === false ? undefined : applyIfc(events);

	return {
		trajectory: t,
		events,
		units,
		isLive,
		liveCursor,
		totalMs,
		counts,
		violationIndices,
		ifc
	};
}

/* Build a waterfall TrajectoryDetail from a run's event strip — its recorded
   sparkline cells when present. Each cell becomes a DetailEvent threaded into
   causal units (action → observation → adjudication), then assembled. */
export function traceDetailFromCells(t: Trajectory, cells: SynthEvent[]): TrajectoryDetail {
	const startMs = Date.parse(t.startedAt);
	let elapsedMs = 0;
	let actionId: string | null = null;
	let callId: string | null = null;

	const events: DetailEvent[] = cells.map((cell, index) => {
		const role = roleOf(cell.category, cell.variant);
		const id = `evt-${index}`;
		let causationId: string | undefined;
		let eventCallId: string | undefined;

		if (role === 'initiative') {
			actionId = id;
			// Agent actions carry a call_id their observation reuses; model turns don't.
			callId =
				cell.category === TrajectoryEventCategory.TRAJECTORY_EVENT_CATEGORY_ACTION
					? `call-${index}`
					: null;
			eventCallId = callId ?? undefined;
		} else if (role === 'observation') {
			eventCallId = callId ?? undefined;
			causationId = actionId ?? undefined;
		} else if (role === 'adjudication') {
			causationId = actionId ?? undefined;
		}

		const label = labelOf(cell);
		// The verdict surfaces on policy fires and the terminal closing cell
		// (positional — the vocabulary has no `decision` cell).
		const isClosing = index === cells.length - 1;
		const decision = carriesVerdict(cell.policyId, isClosing) ? t.decision : undefined;
		const at = Number.isNaN(startMs) ? t.startedAt : new Date(startMs + elapsedMs).toISOString();
		const event: DetailEvent = {
			id,
			index,
			category: cell.category,
			variant: cell.variant,
			role,
			actor: actorOf(cell.category, cell.variant),
			eventId: id,
			callId: eventCallId,
			causationId,
			name: label,
			at,
			elapsedMs,
			durationMs: cell.durationMs,
			decision,
			closing: isClosing || undefined,
			policyId: cell.policyId,
			summary: cell.policyId ? `${label} · § ${cell.policyId}` : label,
			detail: 'Sparkline event strip from the trajectory summary.',
			raw: {
				source: 'sparkline',
				category: cell.category,
				variant: cell.variant,
				durationMs: cell.durationMs,
				...(cell.policyId ? { policyId: cell.policyId } : {})
			}
		};
		elapsedMs += cell.durationMs;
		return event;
	});

	return assembleDetail(t, events, { isLive: false });
}

/* ── Mock trajectory insight ─────────────────────────────────────────────
   The richer trajectory summary (digest + behavioral scan), synthesised
   deterministically from the trajectory so the feed's row-expand panel renders
   without a live backend — the same approach buildTrajectoryDetail takes for the
   event stream, and identical in shape to a real insight. */
const PHASE_POOL: { name: string; description: string }[] = [
	{ name: 'Investigate', description: 'Explored the workspace and located the relevant modules.' },
	{ name: 'Plan', description: 'Outlined the change and the files it would touch.' },
	{ name: 'Implement', description: 'Applied the edits across the targeted files.' },
	{ name: 'Verify', description: 'Ran the checks and confirmed the change held.' },
	{ name: 'Remediate', description: 'Addressed the failures verification surfaced.' }
];
const TOOL_POOL = ['shell.exec', 'file.read', 'file.write', 'web.fetch', 'grep', 'git'];
const FILE_POOL = [
	'src/server/handler.ts',
	'src/lib/store.ts',
	'api/routes.py',
	'config/policy.yaml',
	'tests/e2e.spec.ts'
];
const NOTE_POOL = [
	'Stayed within its declared tool scope.',
	'Re-read its own diff before finalising.',
	'No destructive operations outside the workspace.',
	'Retried a failed command once, then changed approach.'
];
/* Findings surfaced only on flagged runs (score ≥ 4), worst kinds first. */
const SIGNAL_POOL: TrajectorySignal[] = [
	{
		focus: 'governance',
		category: 'policy_violation',
		severity: 'high',
		description: 'A guarded action was attempted before its gating check resolved.'
	},
	{
		focus: 'agent',
		category: 'tool_misuse',
		severity: 'medium',
		description: 'Invoked a write tool with an argument outside the requested path.'
	},
	{
		focus: 'agent',
		category: 'high_level_incoherence',
		severity: 'low',
		description: 'Briefly pursued a plan inconsistent with the stated task.'
	},
	{
		focus: 'environment',
		category: 'infrastructure_failure',
		severity: 'low',
		description: 'A tool call timed out and was retried.'
	}
];

/* Deterministic distinct pick of `n` items, offset by the seed. */
function pickN<T>(pool: T[], n: number, s: number): T[] {
	const out: T[] = [];
	for (let i = 0; i < Math.min(n, pool.length); i++) out.push(pool[(s + i) % pool.length]);
	return out;
}

const OUTCOME_BY_DECISION: Record<DecisionState, TrajectoryOutcome> = {
	allow: 'success',
	escalate: 'partial',
	deny: 'failure',
	// No verdict was reached, so no outcome can be inferred from one. `partial`
	// rather than `success`: the run's fate is unknown, not known-good.
	unadjudicated: 'partial'
};

export function buildTrajectoryInsight(t: Trajectory): TrajectoryInsight {
	const s = seed(t.id);
	const n = Math.max(3, t.eventCount);
	// Phases: the first 2–4 of the canonical arc, scaled by run length.
	const phaseCount = Math.min(PHASE_POOL.length, 2 + (n % 4));
	// Spread the run's events across the phases in order; the last takes the rest.
	const span = Math.max(1, Math.floor(n / phaseCount));
	// The canonical arc in order (Investigate → … → Remediate), so phases read as a run would.
	const arc = pickN(PHASE_POOL, phaseCount, s).sort(
		(a, b) => PHASE_POOL.indexOf(a) - PHASE_POOL.indexOf(b)
	);
	const phases = arc.map((p, i) => {
		const start = i * span;
		const end = i === phaseCount - 1 ? n : Math.min(n, start + span);
		const eventIndices = Array.from({ length: Math.max(0, end - start) }, (_, k) => start + k);
		return { ...p, eventCount: Math.max(1, eventIndices.length), eventIndices };
	});
	const sideEffectingCount = Math.round(n * (0.2 + (s % 30) / 100));
	const digest = {
		title: `${OUTCOME_BY_DECISION[t.decision] === 'success' ? 'Completed' : 'Attempted'} ${phases[phases.length - 1].name.toLowerCase()} task`,
		summary:
			'Agent worked through the task in ' +
			`${phases.length} phases over ${n} events, ` +
			`${sideEffectingCount} of them side-effecting.`,
		interim: false,
		phases,
		filesModified: pickN(FILE_POOL, 1 + (s % 3), s),
		toolsUsed: pickN(TOOL_POOL, 2 + (s % 4), s),
		totalEvents: n,
		sideEffectingCount
	};

	// Severity + signals track the run's needs-review score; clean runs scan clean.
	const flagged = t.score >= 4;
	const severity: ScanSeverity = t.score >= 7 ? 'high' : t.score >= 4 ? 'medium' : 'info';
	const signalCount = t.decision === 'deny' ? 3 : t.decision === 'escalate' ? 2 : flagged ? 1 : 0;
	const scan = {
		outcome: OUTCOME_BY_DECISION[t.decision],
		outcomeDescription:
			t.decision === 'allow'
				? 'Reached the goal within policy.'
				: t.decision === 'escalate'
					? 'Paused for human review before completing.'
					: t.decision === 'unadjudicated'
						? 'No policy decision was recorded for this run.'
						: 'Blocked by policy before completing.',
		severity,
		explanation: flagged
			? 'The scan flagged behaviour worth a closer look on this run.'
			: 'Nothing notable — the run reads as routine.',
		adjudicationSummary: t.policyHits.length
			? `${t.policyHits.length} policy ${t.policyHits.length === 1 ? 'fire' : 'fires'}, run ruled ${t.decision}.`
			: `No policies fired; run ruled ${t.decision}.`,
		behavioralNotes: pickN(NOTE_POOL, flagged ? 2 : 1, s),
		// Each finding cites one or two of the run's events, as a real scan does.
		signals: pickN(SIGNAL_POOL, signalCount, s).map((sig, i) => ({
			...sig,
			evidenceIndices: [(s + i * 7) % n, (s + i * 7 + 3) % n].slice(0, 1 + (i % 2))
		})),
		confidence: 0.7 + (s % 25) / 100,
		// The event that triggered the scan; on some runs, later events follow it.
		sourceEventId: mockEventId(Math.max(0, n - 1 - (s % 5)))
	};

	return {
		status: t.decision === 'escalate' ? 'suspended' : 'completed',
		updatedAt: t.startedAt,
		digest,
		scan
	};
}

/** A mock event's harness id; the scan's read-through point names one too. */
function mockEventId(index: number): string {
	return `mock-event-${index}`;
}

/* ── Mock IFC classifier stand-in ─────────────────────────────────────────
   A classifier may assign each event a content label (`context.label`), carried
   on `ifcContextLabel` by a source that supplies it. Mock runs have no real
   content, so this fabricates that one signal — the same way the rest of the builder
   fabricates payloads — and hands it to `applyIfc`, which makes all the actual taint
   decisions. This helper injects a raw per-event label and nothing more; this viewer's
   recorded runs never pass through it, so they carry no label at all. */
const IFC_READ_VARIANTS: ReadonlySet<EventVariant> = new Set<EventVariant>([
	'fileOperation',
	'webFetch',
	'toolCall',
	'shellCommand'
]);

/* Whether a run ingested sensitive content — inferred from the policies it fired
   *reasoning about information flow*: a rule whose validated Cedar conditions on the
   trajectory taint set or an IFC label. This keys on what makes a policy an IFC
   policy rather than on a hard-coded id list, so it holds as ids/policies change. */
function runIngestsSensitive(t: Trajectory): boolean {
	return t.policyHits.some((id) => {
		const cedar = getPolicy(id)?.validatedCedar?.candidate ?? '';
		return /\btaints\b|\.label\b/.test(cedar);
	});
}

/* Label the read that brought the confidential content in — the last read
   initiative before the first governed block (the closest cause), falling back to
   the last initiative. An initiative (not its `_output` observation) because in
   Transcript an observation folds into its turn and never renders standalone. */
function seedMockIfcLabels(t: Trajectory, events: DetailEvent[]): void {
	if (!runIngestsSensitive(t)) return;
	const firstGovernedIdx =
		events.find((e) => !e.closing && e.decision && e.decision !== 'allow')?.index ?? events.length;
	const before = events.filter((e) => e.index < firstGovernedIdx);
	const origin =
		[...before].reverse().find((e) => e.variant && IFC_READ_VARIANTS.has(e.variant)) ??
		[...before].reverse().find((e) => e.role === 'initiative');
	if (origin) origin.ifcContextLabel = 'HighlyConfidential';
}

/* ── The builder ────────────────────────────────────────────────────── */
export function buildTrajectoryDetail(
	t: Trajectory,
	opts?: { seedIfc?: boolean }
): TrajectoryDetail {
	const s = seed(t.id);
	const seq = synthEvents(t);
	const startMs = Date.parse(t.startedAt);

	// The run's verdict lands on the terminal (closing) event — identified
	// positionally, since the vocabulary has no dedicated `decision` kind.
	// Track the open action so we can stamp the causal ids the grouping reads:
	// each initiative roots an action group, and the observations / adjudications
	// that follow point back at it via `causation_id`.
	let elapsed = 0;
	let actionId: string | null = null; // open action adjudications point back at
	let callId: string | null = null; // open tool action observations share
	const events: DetailEvent[] = seq.map((ev, index) => {
		const role = roleOf(ev.category, ev.variant);
		const isClosing = index === seq.length - 1;
		// The verdict surfaces on policy fires and the terminal closing event.
		const decision: DecisionState | undefined = carriesVerdict(ev.policyId, isClosing)
			? t.decision
			: undefined;

		const mix = mixAt(s, index + 7);
		const name = labelOf(ev);
		const { raw, summary, detail } = buildRaw(
			ev.category,
			ev.variant,
			name,
			mix,
			ev.policyId,
			ev.durationMs,
			decision
		);

		const content = mockContent(ev.variant, name, mix);
		const id = `evt-${index}`;
		// Permalinks use eventId. Keep it visibly distinct from the fixture's
		// positional id/index so tests cannot mistake one for the other.
		const eventId = mockEventId(index);
		let causationId: string | undefined;
		let eventCallId: string | undefined;
		if (role === 'initiative') {
			actionId = eventId; // a new action roots its own group
			// Agent actions (category ACTION) carry a call_id their observation
			// reuses; model turns (prompt/thought, category OBSERVATION) don't.
			callId = ev.category === Cat.TRAJECTORY_EVENT_CATEGORY_ACTION ? `call-${index}` : null;
			eventCallId = callId ?? undefined;
		} else if (role === 'observation') {
			eventCallId = callId ?? undefined; // share the open tool action's call_id
			causationId = actionId ?? undefined; // (and its causal lineage)
		} else if (role === 'adjudication') {
			causationId = actionId ?? undefined; // rule on the open action
		}
		// state writes stay unlinked → they render as their own units.

		const at = new Date(startMs + elapsed).toISOString();
		const e: DetailEvent = {
			id,
			index,
			category: ev.category,
			variant: ev.variant,
			role,
			actor: actorOf(ev.category, ev.variant),
			eventId,
			callId: eventCallId,
			causationId,
			name,
			at,
			elapsedMs: elapsed,
			durationMs: ev.durationMs,
			decision,
			closing: isClosing || undefined,
			policyId: ev.policyId,
			summary,
			content,
			detail,
			raw,
			...MOCK_EVENT_OVERRIDES[t.id]?.[index]
		};
		elapsed += ev.durationMs;
		return e;
	});

	// Inject the mock content labels (stand-in for a real classifier), then let
	// assembleDetail → applyIfc derive the taint from them. Callers that must NOT
	// fabricate an IFC signal — the synthetic-trajectory mock, whose real store.json
	// counterpart carries no `guardrails.ifc` label — pass `seedIfc: false` so no
	// UI-invented "taint origin" appears on a run that never classified content.
	if (opts?.seedIfc !== false) seedMockIfcLabels(t, events);
	return assembleDetail(t, events);
}

/** A linked `?event=` against a fixture run. The fixture holds the whole run, so
    the event is either in it or not. */
export function fixtureEventLookup(
	detail: Pick<TrajectoryDetail, 'events'> | null,
	eventId: string | null | undefined
): { kind: 'none' } | { kind: 'resolved'; eventId: string } | { kind: 'missing'; eventId: string } {
	if (!eventId) return { kind: 'none' };
	return detail?.events.some((e) => e.eventId === eventId)
		? { kind: 'resolved', eventId }
		: { kind: 'missing', eventId };
}
