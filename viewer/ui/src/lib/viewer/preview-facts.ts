// Which recorded facts a trajectory carries, so the viewer draws a row or a
// block only where the store can fill it. A row with no fact behind it on
// every trajectory of a store reads as missing data, not as an absence; a
// trajectory that has the fact still shows its row.

/** The rows of the run strip below the run itself. */
export type StripRowKey = 'checks' | 'files' | 'writes' | 'human' | 'sensitivity' | 'scan';

export interface StripFacts {
	/** The stream carries policy decisions. */
	decisions: boolean;
	/** Some loaded event carries an IFC label. */
	ifc: boolean;
	/** The run has a behavioural scan. */
	scan: boolean;
}

/** Whether the run strip draws `row` for a trajectory with `facts`. */
export function stripRowShown(row: StripRowKey, facts: StripFacts): boolean {
	switch (row) {
		case 'checks':
			return facts.decisions;
		case 'sensitivity':
			return facts.ifc;
		case 'scan':
			return facts.scan;
		default:
			return true;
	}
}

/** Whether any loaded event carries an IFC label. */
export const anyIfcLabel = (events: readonly { ifcLabel?: string; ifcContextLabel?: string }[]) =>
	events.some((e) => !!(e.ifcLabel || e.ifcContextLabel));

/** Whether to say that this trajectory has no adjudication. Only a store
    that adjudicated some of its roots makes that worth saying; in a store with
    none, it would repeat on every trajectory. */
export const showNoAdjudication = (
	engineLanes: number,
	store: { adjudicatedRoots: number } | null
): boolean => engineLanes === 0 && !!store && store.adjudicatedRoots > 0;

/** A label producer class as the viewer shows it. The stored value is
    unchanged; a class with no display name shows as stored. */
const PRODUCER_CLASS_TEXT: Readonly<Record<string, string>> = { ours: 'Sondera importer' };

export const producerClassText = (producerClass: string): string =>
	PRODUCER_CLASS_TEXT[producerClass] ?? producerClass;
