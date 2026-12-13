/**
 * Spend: what a run is estimated to have cost. This viewer does not receive
 * cost estimates: its server's contract carries no cost, so nothing here is
 * ever populated.
 *
 * Money is carried in micro-US dollars, so no rounding happens before display.
 * An estimate that could not be priced is `null`, never 0: zero means "priced,
 * and free".
 */

/** How complete a run's estimate is. */
export type CostEstimateState = 'complete' | 'partial' | 'unavailable' | 'unknown';
export type ModelTier = 'economy' | 'standard' | 'premium';
/** The budget verdict recorded for a run. */
export type BudgetAssessment =
	| 'within-budget'
	| 'cost-cap-exceeded'
	| 'time-cap-exceeded'
	| 'model-tier-exceeded'
	| 'model-unknown'
	| 'estimate-unavailable';
export type CostDriverKind =
	'failed-spend' | 'terminated-spend' | 'repeated-tool-errors' | 'suspected-loop';
export type CostAttribution = 'verified-user' | 'agent-only' | 'organization-only' | 'unattributed';

export interface CostDriver {
	kind: CostDriverKind;
	/** How many times it was seen, when counted. */
	count?: number;
	/** Events that evidence it, as `evt-<n>` anchors. */
	evidenceEventIds: string[];
	/** Diagnostic drivers are heuristics (a suspected loop); factual ones are recorded. */
	diagnostic: boolean;
}

export interface ModelCost {
	model: string;
	inputTokens: number;
	outputTokens: number;
	costMicroUsd: number | null;
}

/** One run's cost estimate. */
export interface TrajectoryCost {
	costMicroUsd: number | null;
	inputTokens: number;
	outputTokens: number;
	state: CostEstimateState;
	/** The estimate is older than the run's latest events. */
	stale: boolean;
	highestTier: ModelTier | null;
	elapsedSeconds: number | null;
	/** The run's ledger has a terminal lifecycle event. */
	closed: boolean;
	assessment: BudgetAssessment | null;
	/** The version of the budget that made the verdict. */
	budgetVersion: string | null;
	attribution: CostAttribution;
	/** Issuer-asserted cost-centre claim: unattested, so never a gate. */
	teamId: string | null;
	/** The verified user the run is attributed to, when attribution is verified-user. */
	verifiedUserId: string | null;
	/** The agent the run is attributed to. */
	attributedAgentId: string | null;
	/** What the estimate was computed with, so a figure can be traced. */
	priceCatalogVersion: string | null;
	estimatorVersion: string | null;
	/** The agent sent a usage report the estimate could not use (≠ sent nothing). */
	selfReportUnusable: boolean;
	selfReportAvailable: boolean;
	/** The latest event folded into the estimate (ISO); how far a stale one lags. */
	lastEventAt: string | null;
	/** Events the estimate could not price, by reason. */
	gaps: { unknownModel: number; unpriced: number; truncated: number };
	/** What the agent said it spent, kept separate from the estimate. */
	selfReportedMicroUsd: number | null;
	selfReportedInputTokens: number | null;
	selfReportedOutputTokens: number | null;
	drivers: CostDriver[];
	models: ModelCost[];
	/** When the estimate was last computed (ISO). */
	projectedAt: string | null;
}
