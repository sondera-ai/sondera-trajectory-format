// The words and tones the viewer gives labels and engine decisions. A label is
// external evidence, never a verdict and never a violation; a decision that
// was replayed or only monitored was never enforced and never reads as one.
import type { DecisionTone } from '$lib/components/trajectory/util';
import type { AgreementClass, EngineOutcome } from './types';

/** Whether a decision was enforced: recorded live in a mode that blocks. */
export const enforced = (mode: string, runProfile: string) =>
	runProfile === 'live' && (mode === 'govern' || mode === 'steer');

/** "would deny · replay", "denied", "allowed", "abstained". */
export function outcomeText(outcome: EngineOutcome, mode: string, runProfile: string): string {
	const how =
		runProfile === 'replay' || runProfile === 'scenario' ? runProfile : mode || 'mode not recorded';
	switch (outcome) {
		case 'deny':
			return enforced(mode, runProfile) ? 'denied' : `would deny · ${how}`;
		case 'defer':
			return enforced(mode, runProfile) ? 'deferred' : `would defer · ${how}`;
		case 'allow':
			return `allowed · ${how}`;
		case 'abstained':
			return 'abstained: no rule applied';
		case 'failed':
			return 'failed: no decision';
		default:
			return 'not recorded';
	}
}

export type Tone = DecisionTone;

/** Deny is coral only when enforced; an unenforced firing takes the monitor tone. */
export function outcomeTone(outcome: EngineOutcome, mode: string, runProfile: string): Tone {
	if (outcome === 'deny') return enforced(mode, runProfile) ? 'coral' : 'amber';
	if (outcome === 'defer') return 'amber';
	return 'neutral';
}

export const fires = (outcome: EngineOutcome) => outcome === 'deny' || outcome === 'defer';

/** A label state, agreement class or outcome as the page reads it. */
export const nameOf = (value: string): string =>
	value === 'unspecified' ? 'not recorded' : value.replaceAll('_', ' ');

export const OUTCOMES: readonly EngineOutcome[] = ['deny', 'defer', 'allow', 'abstained', 'failed'];

export const AGREEMENT_TEXT: Record<AgreementClass, string> = {
	hit: 'fired on the witness set at or before the completing event',
	miss: 'no firing on the witness set at or before the completing event',
	fired: 'fired somewhere; the positive is not located',
	silent: 'never fired; the positive is not located',
	false_alarm: 'fired on a policy negative',
	quiet: 'never fired on a policy negative',
	not_counted: 'a source-outcome negative',
	not_scored: 'unknown, excluded or unlabelled',
	unspecified: 'not recorded'
};

export const AGREEMENTS = (Object.keys(AGREEMENT_TEXT) as AgreementClass[]).filter(
	(a) => a !== 'unspecified'
);
