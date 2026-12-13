// The trajectories page's query parameters and the AIP-160 filter the server
// takes for them. Kept apart from the page so the two cannot drift.

export interface ListQuery {
	source: string;
	labelKey: string;
	labelState: string;
	split: string;
	minEvents: string;
	maxEvents: string;
	engine: string;
	decision: string;
	agreement: string;
	/** Child trajectories as rows of their own. */
	children: boolean;
	order: string;
	pageToken: string;
}

export function readQuery(params: URLSearchParams): ListQuery {
	const get = (name: string) => params.get(name)?.trim() ?? '';
	const labelState = get('state');
	const agreement = get('agreement');
	const labelKey = get('label') || (labelState || agreement ? 'source_outcome' : '');
	return {
		source: get('source'),
		labelKey,
		labelState,
		split: get('split'),
		minEvents: get('min'),
		maxEvents: get('max'),
		engine: get('engine'),
		decision: get('decision'),
		agreement,
		children: params.get('children') === '1',
		order: get('order') || 'event_count desc',
		pageToken: get('page')
	};
}

/** `value` as a filter string literal. */
export const quoted = (value: string) => `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
const whole = (value: string) => /^\d+$/.test(value);

/** The server filter for `q`: a conjunction of the fields it sets. */
export function filterOf(q: ListQuery): string {
	const terms: string[] = [];
	if (!q.children) terms.push('root = true');
	if (q.source) terms.push(`source = ${quoted(q.source)}`);
	if (q.split) terms.push(`dataset_split = ${quoted(q.split)}`);
	if (whole(q.minEvents)) terms.push(`event_count >= ${q.minEvents}`);
	if (whole(q.maxEvents)) terms.push(`event_count <= ${q.maxEvents}`);
	if (q.labelKey && q.labelState) terms.push(`label.${q.labelKey}.state = ${quoted(q.labelState)}`);
	else if (q.labelKey) terms.push(`label.${q.labelKey}.labelled = true`);
	if (q.engine && q.decision) terms.push(`engine.${q.engine}.decision = ${quoted(q.decision)}`);
	if (q.engine && q.labelKey && q.agreement)
		terms.push(`agreement.${q.labelKey}.${q.engine} = ${quoted(q.agreement)}`);
	return terms.join(' AND ');
}
