/**
 * Trajectory feed filter — a query language for a trajectory feed.
 *
 * Unused by this viewer: nothing calls this module except `emptyFeedReason` in
 * the trajectory component utilities, which nothing calls either. The viewer's
 * trajectory list builds its own server filter in `$lib/viewer/list-query.ts`,
 * and its server accepts none of the clauses this module compiles. The module is
 * kept as written: ONE parser, meant to be shared by a feed's filter box, its
 * cohort chips and saved views, so a saved query and a clicked chip mean exactly
 * the same thing. Below, "the server" means a server that takes the clauses the
 * server-reach section lists; this viewer's server is not one.
 *
 * Grammar — case-insensitive, whitespace-separated, clauses AND together:
 *
 *   key:value          a field clause (see TRAJECTORY_FILTER_FIELDS)
 *   key:a,b            value list — OR within the key
 *   -key:value         negation
 *   events:>100        comparators: > >= < <= and bare = on numeric keys
 *   events:20..80      inclusive range
 *   duration:>30s      duration units: ms · s · m · h (bare number = seconds)
 *   since:2h           started within a trailing window (s · m · h · d)
 *   since:{instant}    …or at/after an absolute instant; `until:` bounds the
 *                      other end, exclusive, so adjacent windows tile
 *   empty:false        exclude runs that recorded no activity
 *   "web fetch"        quoted phrase — free text, `:` inside is not a key
 *   anything else      free text over the row's summary line, agent name, run id
 *
 * Unrecognised keys and out-of-vocabulary enum values are REPORTED, not applied.
 * A query like `status:deny` — the lifecycle key carrying a decision value — used
 * to strand the operator on an empty feed with no explanation, which reads as a
 * broken filter. Ignoring the bad clause and surfacing `problems` keeps the feed
 * honest: a monitoring surface must never quietly show zero rows.
 *
 * NO `score:` / `review:` KEYS — deliberately. A run's `score` is not a
 * needs-review score: this viewer sets it to 0 on every run, and a source that
 * derives it from the verdict alone (allow 1.0 · escalate 0.5 · deny 0.0) gives
 * a 0–1 value where HIGHER means more permitted. Keys
 * written for a 0–10 "higher = more concerning" scale would be *unsatisfiable*:
 * `score:>=7` cannot match a field whose ceiling is 1.0, and `review:true`
 * (score ≥ 4) can never be true. A filter that silently matches
 * nothing is worse than a missing one. Re-add only once that field carries a
 * needs-review score; this viewer has no score column or Score sort either.
 */

import type { Trajectory } from '$lib/types';

export type FilterKey =
	| 'decision'
	| 'budget'
	| 'status'
	| 'hits'
	| 'live'
	| 'policy'
	| 'agent'
	| 'fleet'
	| 'model'
	| 'id'
	| 'events'
	| 'duration'
	| 'since'
	| 'until'
	| 'empty';

/** How a key's value is read — drives validation and the hint popover's copy. */
export type FilterKind = 'enum' | 'bool' | 'text' | 'number' | 'duration' | 'window';

export interface FilterFieldSpec {
	key: FilterKey;
	kind: FilterKind;
	/** Accepted values for enum/bool keys — also the "did you mean" vocabulary. */
	values?: readonly string[];
	example: string;
	description: string;
	/** What the keys panel appends when this key is clicked, when that differs from
	    `example`. A free-text key's example value is illustrative — inserting it
	    verbatim would filter to nothing — so those insert the bare `key:` and let
	    the operator type the value. */
	insert?: string;
}

const BOOLS = ['true', 'false'] as const;
/**
 * What `decision:` accepts — the three verdicts policy can actually reach, and
 * the whole filter vocabulary.
 *
 * `unadjudicated` is deliberately NOT filterable. It is not a wire value: the
 * proto carries `DECISION_UNSPECIFIED` and `decisionState` folds that to
 * `unadjudicated` so a run policy never evaluated is not reported as allowed. That fold is a display contract, not a query vocabulary —
 * runs still render "not evaluated" and the cohort strip still counts them, but
 * the grammar offers no clause for a state the server has no clause for either.
 */
export const DECISION_VALUES = ['allow', 'deny', 'escalate'] as const;
/* The spending-budget verdict: `over` is any cap exceeded (cost, time,
   model tier), `within` within every cap, `unknown` assessed but the model or
   estimate could not be determined. A run with no assessment matches none. */
export const BUDGET_VALUES = ['over', 'within', 'unknown'] as const;
/* Trajectory lifecycle states (TrajectorySummary.status). Kept as the
   validation vocabulary even though matching is a plain string compare — the
   field is a free string on the run, so a value outside this set is
   reported as a typo rather than silently matching nothing. */
export const STATUS_VALUES = [
	'pending',
	'running',
	'completed',
	'failed',
	'terminated',
	'suspended'
] as const;

/** The whole filter vocabulary, in the order the hint popover lists it. */
export const TRAJECTORY_FILTER_FIELDS: readonly FilterFieldSpec[] = [
	{
		key: 'decision',
		kind: 'enum',
		values: DECISION_VALUES,
		example: 'decision:deny',
		description: 'run verdict'
	},
	{
		key: 'budget',
		kind: 'enum',
		values: BUDGET_VALUES,
		example: 'budget:over',
		description: 'spending budget verdict'
	},
	{
		key: 'hits',
		kind: 'bool',
		values: BOOLS,
		example: 'hits:true',
		description: 'a forbid policy fired'
	},
	{
		key: 'policy',
		kind: 'text',
		example: 'policy:no-secrets',
		insert: 'policy:',
		description: 'this policy fired in the run'
	},
	{
		key: 'status',
		kind: 'enum',
		values: STATUS_VALUES,
		example: 'status:running',
		description: 'lifecycle status'
	},
	{
		key: 'live',
		kind: 'bool',
		values: BOOLS,
		example: 'live:true',
		description: 'still in flight'
	},
	{
		key: 'agent',
		kind: 'text',
		example: 'agent:claude-code',
		insert: 'agent:',
		description: 'agent name or id'
	},
	{
		key: 'fleet',
		kind: 'text',
		example: 'fleet:trading',
		insert: 'fleet:',
		description: 'a fleet the agent is in'
	},
	{
		key: 'model',
		kind: 'text',
		example: 'model:opus',
		insert: 'model:',
		description: "the agent's model"
	},
	{
		key: 'id',
		kind: 'text',
		example: 'id:43b6c1',
		insert: 'id:',
		description: 'run id, as the row shows it'
	},
	{ key: 'events', kind: 'number', example: 'events:>100', description: 'event count' },
	{
		key: 'duration',
		kind: 'duration',
		example: 'duration:>30s',
		description: 'wall-clock runtime'
	},
	{ key: 'since', kind: 'window', example: 'since:2h', description: 'started within the window' },
	{
		key: 'until',
		kind: 'window',
		example: 'until:2026-08-19T00:00:00Z',
		insert: 'until:',
		description: 'started before this instant'
	},
	{
		key: 'empty',
		kind: 'bool',
		values: BOOLS,
		example: 'empty:false',
		description: 'runs with no recorded activity'
	}
];

const FIELD_BY_KEY = new Map<string, FilterFieldSpec>(
	TRAJECTORY_FILTER_FIELDS.map((f) => [f.key, f])
);

/* ── Tokenizing ──────────────────────────────────────────────────────────── */

interface Token {
	/** Quotes stripped — `agent:"a b"` yields `agent:a b`. */
	raw: string;
	/** Opened WITH a quote, so the whole token is a free-text phrase and is never
	    parsed as a clause. A quote *after* `key:` is a quoted VALUE, not a phrase —
	    the distinction matters because real agent and fleet names contain spaces
	    ("my coding agent 01", "Research fleet"), and `agent:my coding agent 01`
	    would otherwise shred into one clause plus three stray search terms. */
	quoted: boolean;
	/** Offset of the token's first character in the query. */
	start: number;
	/** Offset just past its last character. */
	end: number;
}

/** Split on whitespace, keeping `"…"` runs whole. Unbalanced quotes are tolerated
    (the operator is mid-type): the trailing run stays one token. */
function tokenize(query: string): Token[] {
	const out: Token[] = [];
	let cur = '';
	let inQuote = false;
	let phrase = false;
	let start = 0;
	const flush = (end: number) => {
		if (cur) out.push({ raw: cur, quoted: phrase, start, end });
		cur = '';
		phrase = false;
	};
	for (let i = 0; i < query.length; i++) {
		const ch = query[i];
		if (ch === '"') {
			// A quote at the very start of a token opens a free-text phrase; one that
			// opens mid-token (after `key:`) just quotes that clause's value.
			if (!inQuote && cur === '') {
				start = i;
				phrase = true;
			}
			inQuote = !inQuote;
			continue;
		}
		if (!inQuote && /\s/.test(ch)) {
			flush(i);
			continue;
		}
		if (cur === '' && !phrase) start = i;
		cur += ch;
	}
	flush(query.length);
	return out;
}

const CLAUSE_RE = /^(-?)([A-Za-z]+):(.*)$/;

/** Values of one clause: comma-separated, empty parts dropped, lowercased. */
function splitValues(raw: string): string[] {
	return raw
		.split(',')
		.map((v) => v.trim().toLowerCase())
		.filter((v) => v.length > 0);
}

/** Re-quote a value on the way back out if it carries whitespace, so the result
    round-trips through `tokenize` as one clause. */
function quoteValue(v: string): string {
	return /\s/.test(v) ? `"${v}"` : v;
}

/* ── Numeric / duration / window values ──────────────────────────────────── */

type Comparator = 'eq' | 'gt' | 'gte' | 'lt' | 'lte' | 'range';

interface NumericTerm {
	op: Comparator;
	a: number;
	/** Upper bound, `range` only. */
	b?: number;
	/**
	 * Absolute epoch ms, `window` keys only — set when the operator gave an
	 * instant (`since:2026-08-19T00:00:00Z`) instead of a trailing window
	 * (`since:2h`).
	 *
	 * Both spellings exist because they answer different questions and only one of
	 * them survives being sent to someone else. A trailing window is what an
	 * operator means while watching ("the last two hours"); an instant is what a
	 * link has to carry, because a relative window re-resolves on the recipient's
	 * clock and shows them a different set of runs than the sender saw. The
	 * controls therefore resolve their relative picks to an instant at click time
	 * — see `resolveQueryWindows`.
	 */
	at?: number;
}

const DURATION_UNITS: Record<string, number> = { ms: 1, s: 1_000, m: 60_000, h: 3_600_000 };
const WINDOW_UNITS: Record<string, number> = {
	s: 1_000,
	m: 60_000,
	h: 3_600_000,
	d: 86_400_000
};

/** Parse a scalar for a numeric key. `units` set ⇒ a bare number takes
    `bareUnit` (seconds for durations, so `duration:>30` reads as 30s). */
function parseScalar(
	raw: string,
	units?: Record<string, number>,
	bareUnit = 's'
): number | undefined {
	const m = /^(\d+(?:\.\d+)?)([a-z]*)$/.exec(raw);
	if (!m) return undefined;
	const n = Number(m[1]);
	if (!Number.isFinite(n)) return undefined;
	if (!units) return m[2] ? undefined : n;
	const unit = m[2] || bareUnit;
	const mult = units[unit];
	return mult === undefined ? undefined : n * mult;
}

/**
 * An instant, for a `window` key. Accepts what `Date` accepts and normalizes to
 * epoch ms; rejects a bare number so `since:2` stays a two-second window rather
 * than becoming 1970.
 */
function parseInstant(raw: string): number | undefined {
	if (!/[-:T]/.test(raw)) return undefined;
	const at = Date.parse(raw);
	return Number.isNaN(at) ? undefined : at;
}

/** Parse one numeric term: `7`, `>=7`, `<3`, `3..8` (units applied per key). */
function parseNumericTerm(raw: string, units?: Record<string, number>): NumericTerm | undefined {
	if (units === WINDOW_UNITS) {
		const at = parseInstant(raw);
		if (at !== undefined) return { op: 'eq', a: 0, at };
	}
	const range = /^(.+?)\.\.(.+)$/.exec(raw);
	if (range) {
		const a = parseScalar(range[1], units);
		const b = parseScalar(range[2], units);
		if (a === undefined || b === undefined) return undefined;
		return { op: 'range', a: Math.min(a, b), b: Math.max(a, b) };
	}
	const cmp = /^(>=|<=|>|<|=)?(.+)$/.exec(raw);
	if (!cmp) return undefined;
	const a = parseScalar(cmp[2], units);
	if (a === undefined) return undefined;
	const op: Comparator =
		cmp[1] === '>'
			? 'gt'
			: cmp[1] === '>='
				? 'gte'
				: cmp[1] === '<'
					? 'lt'
					: cmp[1] === '<='
						? 'lte'
						: 'eq';
	return { op, a };
}

function numericMatches(value: number, term: NumericTerm): boolean {
	switch (term.op) {
		case 'eq':
			return value === term.a;
		case 'gt':
			return value > term.a;
		case 'gte':
			return value >= term.a;
		case 'lt':
			return value < term.a;
		case 'lte':
			return value <= term.a;
		case 'range':
			return value >= term.a && value <= (term.b ?? term.a);
	}
}

/* ── Parse result ────────────────────────────────────────────────────────── */

interface Clause {
	key: FilterKey;
	negated: boolean;
	/** Lowercased literals, for enum/bool/text keys. */
	values: string[];
	/** Parsed terms, for numeric/duration/window keys. */
	terms: NumericTerm[];
}

/** A clause that was dropped, and why — rendered next to the filter box. */
export interface FilterProblem {
	/** The token as typed, e.g. `status:deny`. */
	token: string;
	message: string;
}

export interface ParsedTrajectoryQuery {
	clauses: Clause[];
	/** Free-text terms (quoted phrases kept whole), lowercased. */
	text: string[];
	problems: FilterProblem[];
	/** No clause, no free text — the unfiltered feed. */
	empty: boolean;
}

const EMPTY_PARSE: ParsedTrajectoryQuery = { clauses: [], text: [], problems: [], empty: true };

/** Why an enum/bool value was rejected — with a cross-key nudge for the mistake
    that actually happens: reaching for `status:` to mean the verdict. */
function invalidValueMessage(spec: FilterFieldSpec, value: string): string {
	if (spec.key === 'status' && (DECISION_VALUES as readonly string[]).includes(value)) {
		return `“${value}” is a verdict, not a lifecycle status — did you mean decision:${value}?`;
	}
	return `not a ${spec.key} value — try ${spec.values?.join(' · ')}`;
}

export function parseTrajectoryQuery(query: string): ParsedTrajectoryQuery {
	if (!query || !query.trim()) return EMPTY_PARSE;
	const clauses: Clause[] = [];
	const text: string[] = [];
	const problems: FilterProblem[] = [];

	for (const tk of tokenize(query)) {
		const m = tk.quoted ? null : CLAUSE_RE.exec(tk.raw);
		if (!m) {
			text.push(tk.raw.toLowerCase());
			continue;
		}
		const [, dash, rawKey, rawValue] = m;
		const key = rawKey.toLowerCase();
		const spec = FIELD_BY_KEY.get(key);
		if (!spec) {
			problems.push({
				token: tk.raw,
				message: `unknown filter “${key}” — see the keys below`
			});
			continue;
		}
		const values = splitValues(rawValue);
		// A valueless `key:` is half-typed, not wrong — the keys panel inserts exactly
		// that for the free-text keys. Ignore it silently rather than scolding the
		// operator mid-keystroke.
		if (values.length === 0) continue;
		const negated = dash === '-';

		if (spec.kind === 'enum' || spec.kind === 'bool') {
			const bad = values.filter((v) => !spec.values!.includes(v));
			if (bad.length) {
				problems.push({ token: tk.raw, message: invalidValueMessage(spec, bad[0]) });
				continue;
			}
			clauses.push({ key: spec.key, negated, values, terms: [] });
			continue;
		}

		if (spec.kind === 'text') {
			clauses.push({ key: spec.key, negated, values, terms: [] });
			continue;
		}

		const units =
			spec.kind === 'duration' ? DURATION_UNITS : spec.kind === 'window' ? WINDOW_UNITS : undefined;
		const terms: NumericTerm[] = [];
		let bad: string | undefined;
		for (const v of values) {
			const term = parseNumericTerm(v, units);
			if (!term) {
				bad = v;
				break;
			}
			terms.push(term);
		}
		if (bad !== undefined) {
			problems.push({
				token: tk.raw,
				message:
					spec.kind === 'window'
						? `“${bad}” is not a window — try ${spec.example} (s · m · h · d)`
						: spec.kind === 'duration'
							? `“${bad}” is not a duration — try ${spec.example} (ms · s · m · h)`
							: `“${bad}” is not a number — try ${spec.example}`
			});
			continue;
		}
		clauses.push({ key: spec.key, negated, values, terms });
	}

	return {
		clauses,
		text,
		problems,
		empty: clauses.length === 0 && text.length === 0
	};
}

/* ── Typeahead ───────────────────────────────────────────────────────────────
   How an operator finds out what they can filter by: they start typing and the
   box tells them. A reference card only helps someone who already suspects a
   vocabulary exists, so the keys (and, where the feed knows them, the real
   values) are offered inline against whatever token the caret sits in. */

/** Longest VALUE list we hand back — a fleet or policy set can be large, and the
    popover has to stay scannable. Keys are never capped: there are only a handful
    and the whole point of an empty box is to show the operator all of them. */
const MAX_VALUE_SUGGESTIONS = 8;

export interface FilterSuggestion {
	/** The full replacement for the token being edited. */
	insert: string;
	/** What the popover SHOWS, which is not what it splices: a key row reads
	    `policy:`, a value row reads just `forbid-rm-rf`. The operator has already
	    typed the key — repeating it on every row costs the width a real policy
	    handle needs, and in a 300px dropdown that is the difference between one
	    line and four. */
	label: string;
	/** Secondary line: the key's description. Empty on value rows — the key's gloss
	    is about the key, so restating it against each of its values says nothing
	    ("forbid-rm-rf · this policy fired in the run") while pushing the value that
	    the operator is actually reading out of the row. */
	detail: string;
	kind: 'key' | 'value';
	/** The insert leaves the clause incomplete (a bare `key:`), so the caller
	    should keep the popover open for the value that comes next. */
	partial: boolean;
}

export interface FilterSuggestResult {
	suggestions: FilterSuggestion[];
	/** `[start, end)` of the token the suggestions replace. */
	range: [number, number];
}

/** The token `caret` sits in, or `undefined` when it sits in whitespace (which
    means the operator is starting a fresh clause). Quote-aware via `tokenize`, so
    the caret inside `agent:"my coding agent 01"` still resolves to that one
    clause instead of the run between two spaces. */
function tokenAt(query: string, caret: number): Token | undefined {
	return tokenize(query).find((t) => caret >= t.start && caret <= t.end);
}

function keySuggestions(prefix: string, dash: string): FilterSuggestion[] {
	const p = prefix.toLowerCase();
	return TRAJECTORY_FILTER_FIELDS.filter((f) => f.key.startsWith(p)).map((f) => ({
		insert: `${dash}${f.key}:`,
		label: `${dash}${f.key}:`,
		detail: f.description,
		kind: 'key' as const,
		partial: true
	}));
}

/**
 * What to offer for the token under `caret`.
 *
 * · empty token → every key, so focusing the box answers "what can I filter by?"
 * · a bare word → the keys it prefixes (`s` ⇒ since · status). No match
 *   means the operator is typing free text, so nothing is offered rather than a
 *   list they have to dismiss.
 * · after `key:` → that key's values. Enum/bool keys carry their own; the rest
 *   come from `valuesFor`, which the page fills from the loaded feed so the
 *   suggestions are agents and policies that actually ran. A numeric key has no
 *   value set, so its example stands in as a template.
 *
 * Comma lists complete only the last value and keep the committed ones, and a
 * leading `-` is preserved, so typeahead composes with the rest of the grammar.
 */
export function suggestFilter(
	query: string,
	caret: number,
	valuesFor?: (key: FilterKey) => readonly string[]
): FilterSuggestResult {
	const c = Math.max(0, Math.min(caret, query.length));
	const tk = tokenAt(query, c);
	// Splicing a suggestion replaces the whole token, quotes included.
	const range: [number, number] = tk ? [tk.start, tk.end] : [c, c];
	// A `"…"` phrase is free text by construction — nothing to complete.
	if (tk?.quoted) return { suggestions: [], range };
	// `tk.raw` already has its quotes stripped, so a quoted value prefix-matches.
	const token = tk?.raw ?? '';
	const m = CLAUSE_RE.exec(token);
	if (!m) {
		const dash = token.startsWith('-') ? '-' : '';
		return { suggestions: keySuggestions(token.slice(dash.length), dash), range };
	}
	const [, dash, rawKey, rawValue] = m;
	const spec = FIELD_BY_KEY.get(rawKey.toLowerCase());
	// A key that isn't (yet) real: keep completing the key itself.
	if (!spec) return { suggestions: keySuggestions(rawKey, dash), range };

	const parts = rawValue.split(',');
	const prefix = (parts.pop() ?? '').trim().toLowerCase();
	const kept = parts.map((p) => p.trim()).filter(Boolean);
	const pool = spec.values ?? valuesFor?.(spec.key) ?? [];
	if (pool.length === 0) {
		// No value set to draw from. A number/duration/window key gets its example
		// as a shape to copy; a free-text key (policy, id) gets nothing, because a
		// made-up value would read as a real one.
		const templated = spec.kind === 'number' || spec.kind === 'duration' || spec.kind === 'window';
		return {
			suggestions:
				templated && !prefix
					? [
							{
								insert: `${dash}${spec.example}`,
								// A template, not a value the feed has — it keeps its gloss,
								// because the shape (`>100`) is the whole point of the row.
								label: spec.example,
								detail: spec.description,
								kind: 'value',
								partial: false
							}
						]
					: [],
			range
		};
	}
	const taken = new Set(kept.map((k) => k.toLowerCase()));
	const suggestions = pool
		.filter((v) => !taken.has(v.toLowerCase()) && v.toLowerCase().startsWith(prefix))
		.slice(0, MAX_VALUE_SUGGESTIONS)
		.map((v) => ({
			insert: `${dash}${spec.key}:${[...kept, v].map(quoteValue).join(',')}`,
			// Just the value being completed — the committed ones stay in the box, and
			// the key is already typed. Unquoted: the quoting is a grammar detail of
			// the insert, not something to read.
			label: v,
			detail: '',
			kind: 'value' as const,
			partial: false
		}));
	return { suggestions, range };
}

/* ── Matching ────────────────────────────────────────────────────────────── */

/** Facts a run's row shows that don't live on the Trajectory itself. Every field
    is optional: the defaults keep the parser usable (and testable) without the
    agent roster or the forbid-policy list loaded. */
export interface TrajectoryFilterContext {
	/** The summary the row actually displays — free text matches what's on screen. */
	summaryOf?: (t: Trajectory) => string;
	/** How many of the run's policy hits are forbid (prohibition) policies. */
	forbidHits?: (t: Trajectory) => number;
	/** The run's agent, resolved for `agent:` / `fleet:` / `model:`. */
	agentOf?: (t: Trajectory) => { name: string; model: string; fleets: string[] } | undefined;
	/** Whether the run is still in flight, for `live:`. */
	isLive?: (t: Trajectory) => boolean;
	/** Clock for `since:` / `until:` — injectable so tests are deterministic. */
	now?: () => number;
	/**
	 * Whether the run recorded no activity, for `empty:` — `undefined` where that
	 * cannot be established.
	 *
	 * Supplied rather than computed here because the answer is whatever the row
	 * itself draws (`runShape`), and this module stays free of component imports so
	 * it remains the pure grammar. A caller that omits it gets no `empty:`
	 * narrowing at all, which is the same "report what you cannot answer" rule the
	 * rest of the grammar follows.
	 */
	isEmpty?: (t: Trajectory) => boolean | undefined;
}

const LIVE_STATUSES = new Set(['running', 'pending']);

function ctxSummary(ctx: TrajectoryFilterContext, t: Trajectory): string {
	return (ctx.summaryOf?.(t) ?? t.summary ?? '').toLowerCase();
}

function includesAny(haystack: string, values: string[]): boolean {
	const h = haystack.toLowerCase();
	return values.some((v) => h.includes(v));
}

function wantsTrue(values: string[]): boolean {
	return values.includes('true');
}

function matchClause(t: Trajectory, c: Clause, ctx: TrajectoryFilterContext): boolean {
	switch (c.key) {
		case 'decision':
			return c.values.includes(t.decision);
		case 'budget': {
			const a = t.cost?.assessment;
			const verdict = !a
				? null
				: a === 'within-budget'
					? 'within'
					: a === 'model-unknown' || a === 'estimate-unavailable'
						? 'unknown'
						: 'over';
			return verdict !== null && c.values.includes(verdict);
		}
		case 'status':
			return c.values.includes((t.status ?? '').toLowerCase());
		case 'hits': {
			const hits = ctx.forbidHits?.(t) ?? t.policyHits.length;
			return hits > 0 === wantsTrue(c.values);
		}
		case 'live': {
			const live = ctx.isLive?.(t) ?? LIVE_STATUSES.has((t.status ?? '').toLowerCase());
			return live === wantsTrue(c.values);
		}
		case 'policy':
			return t.policyHits.some((p) => includesAny(p, c.values));
		case 'id':
			// Every surface prints a leading substring of the raw id, so what is on
			// screen is always a substring of what is in the data.
			return includesAny(t.id, c.values);
		case 'agent': {
			const a = ctx.agentOf?.(t);
			return includesAny(t.agentId, c.values) || (a ? includesAny(a.name, c.values) : false);
		}
		case 'fleet': {
			const a = ctx.agentOf?.(t);
			return a ? a.fleets.some((f) => includesAny(f, c.values)) : false;
		}
		case 'model': {
			const a = ctx.agentOf?.(t);
			return a ? includesAny(a.model, c.values) : false;
		}
		case 'empty': {
			// Undefined where emptiness cannot be established — a row whose strip has
			// not been fetched, or a caller that supplied no `isEmpty`. Absence of a
			// fetched strip is not evidence of absence of work, so the clause declines
			// to claim the row either way and keeps it: this grammar reports what it
			// cannot answer rather than guessing, and a feed that never fetches strips
			// must not silently empty itself.
			const empty = ctx.isEmpty?.(t);
			if (empty === undefined) return true;
			return empty === wantsTrue(c.values);
		}
		case 'events':
			return c.terms.some((term) => numericMatches(t.eventCount, term));
		case 'duration':
			return c.terms.some((term) => numericMatches(t.durationMs, term));
		case 'since': {
			const started = Date.parse(t.startedAt);
			if (Number.isNaN(started)) return false;
			const now = ctx.now?.() ?? Date.now();
			// A lower bound either way: an instant is used as given, a trailing
			// window resolves against `now` (so `since:2h` means the last two hours).
			return c.terms.some((term) => started >= (term.at ?? now - term.a));
		}
		case 'until': {
			const started = Date.parse(t.startedAt);
			if (Number.isNaN(started)) return false;
			const now = ctx.now?.() ?? Date.now();
			// Exclusive, so `since:X until:Y` and `since:Y` tile without listing the
			// boundary run twice — the half-open rule `serverReachFromQuery` assumes
			// of the server.
			return c.terms.some((term) => started < (term.at ?? now - term.a));
		}
	}
}

/** Does the run satisfy the whole parsed query? Clauses AND, values within a
    clause OR, free-text terms all have to hit somewhere on the row.

    `serverHandled` names positive clauses a REAL server response already
    answered with better information than this row carries. `filterTrajectories`,
    its only caller, never passes it. Re-deriving those in
    the browser is not a harmless double-check: it makes the visible count
    disagree with the total the server paged against. Negated clauses always stay
    local, since negation is not equivalent to the positive server predicate.

    Only `empty:` qualifies today. The others compile to a server form that is
    equivalent-or-BROADER — strict duration bounds become inclusive ones, an
    `agent:` substring becomes one exact id — so the local pass still has to trim
    the result, and running it can only remove rows the server over-returned. */
export function matchesTrajectoryQuery(
	t: Trajectory,
	parsed: ParsedTrajectoryQuery,
	ctx: TrajectoryFilterContext = {},
	serverHandled?: ReadonlySet<FilterKey>
): boolean {
	if (parsed.empty) return true;
	for (const c of parsed.clauses) {
		if (!c.negated && serverHandled?.has(c.key)) continue;
		if (matchClause(t, c, ctx) === c.negated) return false;
	}
	if (parsed.text.length) {
		const a = ctx.agentOf?.(t);
		const haystack = [ctxSummary(ctx, t), t.id, t.agentId, a?.name ?? '', a?.model ?? '']
			.join(' ')
			.toLowerCase();
		for (const term of parsed.text) if (!haystack.includes(term)) return false;
	}
	return true;
}

/**
 * The values the loaded feed actually contains, per key — what typeahead offers
 * for the keys with no fixed vocabulary. Suggesting the agents, fleets, models
 * and policies that really ran beats any hand-written example: every suggestion
 * is guaranteed to match at least one row.
 *
 * `id` is deliberately absent (one value per run is not a vocabulary), as are the
 * numeric keys (a range, not a set).
 */
export function collectFilterValues(
	rows: readonly Trajectory[],
	ctx: TrajectoryFilterContext = {}
): Partial<Record<FilterKey, string[]>> {
	const status = new Set<string>();
	const agent = new Set<string>();
	const fleet = new Set<string>();
	const model = new Set<string>();
	const policy = new Set<string>();
	for (const t of rows) {
		if (t.status) status.add(t.status.toLowerCase());
		for (const p of t.policyHits) policy.add(p);
		const a = ctx.agentOf?.(t);
		// Fall back to the bare agent id when the roster hasn't resolved — better a
		// real id to complete than an empty list.
		agent.add(a?.name || t.agentId);
		if (a?.model) model.add(a.model);
		for (const f of a?.fleets ?? []) fleet.add(f);
	}
	const sorted = (s: Set<string>) => [...s].sort((x, y) => x.localeCompare(y));
	return {
		status: sorted(status),
		agent: sorted(agent),
		fleet: sorted(fleet),
		model: sorted(model),
		policy: sorted(policy)
	};
}

/** Narrow a roster by a raw query string. Parse once, then filter. */
export function filterTrajectories(
	rows: readonly Trajectory[],
	query: string,
	ctx: TrajectoryFilterContext = {}
): Trajectory[] {
	const parsed = parseTrajectoryQuery(query);
	if (parsed.empty) return [...rows];
	return rows.filter((t) => matchesTrajectoryQuery(t, parsed, ctx));
}

/* ── Server reach ────────────────────────────────────────────────────────── */

/**
 * The subset of a parsed query a server that takes these clauses can evaluate
 * itself. This viewer's server takes none of them.
 *
 * Structural on purpose: this module is the query language and must not depend
 * on the server layer, which accepts it because the field names line up.
 */
export interface ServerReachableFilter {
	/** Bare agent ids the operator's substring names — see `FilterRoster`. */
	agents?: string[];
	/** Bare fleet ids, resolved the same way. */
	fleets?: string[];
	/** Verdicts the clause admits. `unadjudicated` stays in the type but the
	    filter vocabulary no longer offers it, so `serverReachFromQuery` never
	    emits it: the value is a display fold over `DECISION_UNSPECIFIED`, and
	    `decision = unadjudicated` is a clause such a server cannot answer. The
	    width is kept deliberately — it is what stops a hand-built filter from
	    reaching the wire with it unnoticed. */
	decisions?: ('allow' | 'deny' | 'escalate' | 'unadjudicated')[];
	/** Lifecycle states, OR'd. Such a server compares them case-insensitively. */
	statuses?: string[];
	since?: string;
	until?: string;
	minDurationMs?: number;
	maxDurationMs?: number;
	hasActivity?: boolean;
	/** `budget = over|within|unknown`, on a stored budget assessment. This viewer's
	    runs carry none. */
	budget?: (typeof BUDGET_VALUES)[number];
}

/**
 * The agent and fleet roster, supplied so `agent:` and `fleet:` can reach a
 * server that takes them.
 *
 * These two are substring matches in this grammar and exact resource ids on the
 * server. Compiling `agent:claude` — a value matching eleven agents — into one
 * id would answer a broad question with a narrow page and call it complete, so
 * the roster is what licenses the compile: only a value that identifies exactly
 * one member of the roster becomes a clause.
 *
 * Structural, so this module keeps its independence from `$lib/types` and from
 * the server layer: any shape carrying ids and names satisfies it.
 */
export interface FilterRoster {
	agents?: readonly { id: string; name?: string }[];
	fleets?: readonly { id: string }[];
	/**
	 * Whether the server understands the multi-value grammar — comma lists on
	 * `agent`/`fleet`/`decision`, and `status`.
	 *
	 * Default false, so a clause the server may not parse is never emitted by
	 * accident. Off, those clauses stay page-local: narrower, and correct.
	 */
	listFilters?: boolean;
	/** The server answers `budget` clauses and `estimated_cost` ordering (this
	    viewer's does neither). Off,
	    `budget:` stays page-local. */
	costListing?: boolean;
}

/**
 * A compiled value list in canonical form: sorted and deduplicated.
 *
 * Every list clause the server takes is an OR, so `deny,escalate` and
 * `escalate,deny` are the same request. Three things downstream compare these
 * lists as strings and would otherwise treat the two spellings as different
 * work: `serverFilterKey` (which decides whether a commit refetches), the wire
 * filter a caller builds, and any list memo keyed on it. Sorting once here is what makes the
 * three agree.
 *
 * It also decouples the compiled form from an input order nobody controls. The
 * agent list comes from iterating the roster, so a roster that listed the same
 * agents in a different order would otherwise produce a
 * different key and spend a round trip proving the answer had not changed.
 *
 * The operator's own spelling is untouched: a filter rail reads its labels off
 * the raw query, not off this.
 */
function canonical(values: readonly string[]): string[] {
	return [...new Set(values)].sort();
}

/**
 * Every id a value names, or an empty list when it names none.
 *
 * Mirrors the local matcher's predicate exactly — `includesAny` over the same
 * fields, values already lowercased by the parser — because equivalence with the
 * local pass is the whole licence for compiling the clause at all.
 *
 * It returns the SET rather than a sole match, which is what lets an ambiguous
 * value compile. `agent:claude` naming eleven agents used to stay page-local,
 * since one exact id would have answered a broad question with a narrow page;
 * eleven ids answer it exactly. The empty case still stays local: a value that
 * names nothing is a typo or an agent the roster no longer carries, and
 * compiling it would turn "no agent matches this text" into a request for an
 * agent that does not exist — both render as an empty feed with no way to tell
 * them apart.
 *
 * Order and repeats are not this function's problem: both callers wrap it in
 * `canonical`, which sorts through a Set.
 */
function allMatches(
	values: readonly string[],
	entries: readonly { id: string; name?: string }[]
): string[] {
	const out: string[] = [];
	for (const e of entries) {
		const haystack = `${e.id} ${e.name ?? ''}`.toLowerCase();
		if (values.some((v) => haystack.includes(v))) out.push(e.id);
	}
	return out;
}

/** Whether compiling `parsed` reads the roster: only a non-negated `agent:` or
    `fleet:` clause resolves through it in {@link serverReachFromQuery}. */
export function queryNeedsRoster(parsed: ParsedTrajectoryQuery): boolean {
	return parsed.clauses.some((c) => !c.negated && (c.key === 'agent' || c.key === 'fleet'));
}

/**
 * Compile the part of a query the server answers over EVERY STORED RUN.
 *
 * Unused by this viewer: `serverFilterKey` calls it, `needsServerRefetch` calls
 * that, and nothing in this viewer calls `needsServerRefetch`. This viewer's
 * server answers none of these clauses.
 *
 * Every clause the server has a predicate for is compiled here, so a narrowing
 * an operator applies is answered against every run rather than against the
 * fifty rows that happen to be loaded. That is the point: an empty result then
 * means "no such run exists", which is an answer, instead of "no such run is on
 * this page", which is an artifact of paging.
 *
 * The cost is that these clauses refetch — a chip click is a round trip, not a
 * re-derive. `serverFilterKey` carries every field below precisely so that
 * happens; a key blind to one of them would shallow-route and leave the previous
 * clause's rows on screen under the new clause's label.
 *
 * A clause compiles only when the server form is equivalent-or-broader, because
 * callers may mark a compiled clause server-handled and skip the local pass:
 *
 * - `since:` / `until:` — resolved against `now` here, so the request carries an
 *   absolute instant. See `resolveQueryWindows` for why that matters for a
 *   shared link. One term only; several would be an OR of windows.
 * - `empty:` — `empty:false` is `has_activity = true`. Server-side because the
 *   rows it hides are not in the page at all, so revealing them is a fetch.
 * - `decision:` — every value or none. The server ORs a verdict list, so a
 *   partial compile would strand the values it dropped and narrow further than
 *   the operator asked. The vocabulary is the three real verdicts;
 *   `unadjudicated` is a display fold over `DECISION_UNSPECIFIED` and never
 *   compiles, because the server has no clause that answers it.
 * - `duration:` — `>`/`>=` become `min_duration_ms`, `<`/`<=` become
 *   `max_duration_ms`, a range becomes both. The server's bounds are inclusive
 *   where `>`/`<` are strict, so the server side is deliberately the broader one
 *   and the local pass trims the boundary row.
 * - `agent:` / `fleet:` — only with a `roster`, which turns a substring into the
 *   set of resource ids it names. Substring here, exact ids there; `allMatches`
 *   is what makes the two equivalent, and sending the whole set is what lets an
 *   ambiguous value like `agent:claude` compile instead of falling back to the
 *   loaded page. Without a roster both stay page-local.
 *
 * - `status:` — every value, OR'd. The parser has already rejected anything
 *   outside the lifecycle vocabulary, so each one is a state the server knows.
 *
 * STILL PAGE-LOCAL, because the server has no clause for them at all:
 * `hits:`, `policy:`, `model:`, `id:`, `events:` and free text.
 */
export function serverReachFromQuery(
	parsed: ParsedTrajectoryQuery,
	now: number = Date.now(),
	roster: FilterRoster = {}
): ServerReachableFilter {
	const out: ServerReachableFilter = {};
	for (const c of parsed.clauses) {
		// Negation has no server form: `-decision:allow` is not the complement of
		// any single-verdict predicate the server offers.
		if (c.negated) continue;
		switch (c.key) {
			case 'agent': {
				if (!roster.agents?.length) continue;
				const ids = canonical(allMatches(c.values, roster.agents));
				// A single id is the one-agent clause, which needs no list grammar.
				// More than one does.
				if (ids.length === 1 || (ids.length > 1 && roster.listFilters)) out.agents = ids;
				break;
			}
			case 'fleet': {
				/* Resolved over fleet IDS only — deliberately narrower than the agent
				   case. The local matcher tests `agent.fleets`, a list of ids carrying
				   no names, so admitting a name match here would compile a clause the
				   local pass then rejects on every row, emptying the feed. */
				if (!roster.fleets?.length) continue;
				const ids = canonical(
					allMatches(
						c.values,
						roster.fleets.map((f) => ({ id: f.id }))
					)
				);
				if (ids.length === 1 || (ids.length > 1 && roster.listFilters)) out.fleets = ids;
				break;
			}
			case 'decision': {
				/* Every value or none. The server ORs a decision list, so a partial
				   compile would strand the values it dropped and narrow further than
				   the operator asked. */
				/* Counted BEFORE deduplication. `canonical` collapses repeats, so
				   comparing a deduped length against the written one would read
				   `decision:deny,deny` as "one value was rejected" and drop a clause
				   the operator legitimately wrote. */
				const recognised = c.values.filter((v) =>
					(DECISION_VALUES as readonly string[]).includes(v)
				);
				if (recognised.length !== c.values.length || recognised.length === 0) break;
				const admitted = canonical(recognised);
				/* A single verdict needs no list grammar; a list does. */
				const needsListGrammar = admitted.length > 1;
				if (!needsListGrammar || roster.listFilters) {
					out.decisions = admitted as ServerReachableFilter['decisions'];
				}
				break;
			}
			case 'status': {
				/* ANY status clause needs the list grammar.

				   The parser has already rejected anything outside `STATUS_VALUES`
				   and reported it, so every value here is one the server will know. */
				if (c.values.length && roster.listFilters) out.statuses = canonical(c.values);
				break;
			}
			case 'budget': {
				// One verdict, on a server that knows the clause; otherwise the
				// local pass narrows the loaded rows.
				if (c.values.length === 1 && roster.costListing)
					out.budget = c.values[0] as ServerReachableFilter['budget'];
				break;
			}
			case 'empty': {
				if (c.values.length !== 1) continue;
				out.hasActivity = c.values[0] === 'false';
				break;
			}
			case 'since':
			case 'until': {
				// Several terms would be an OR of windows, which the server cannot
				// express; the local pass still applies them all.
				if (c.terms.length !== 1) continue;
				const term = c.terms[0];
				const at = new Date(term.at ?? now - term.a).toISOString();
				if (c.key === 'since') out.since = at;
				else out.until = at;
				break;
			}
			case 'duration': {
				/* Bounds intersect rather than overwrite, because clauses AND. Last
				   -wins answered `duration:>1m duration:>2m` with the wider `>1m`,
				   dropping half of what was typed and showing runs the query
				   excluded. Narrowing is the only reading consistent with the rest
				   of the grammar. */
				const raiseMin = (v: number) => {
					out.minDurationMs = out.minDurationMs === undefined ? v : Math.max(out.minDurationMs, v);
				};
				const lowerMax = (v: number) => {
					out.maxDurationMs = out.maxDurationMs === undefined ? v : Math.min(out.maxDurationMs, v);
				};
				for (const term of c.terms) {
					if (term.op === 'gt' || term.op === 'gte') raiseMin(term.a);
					else if (term.op === 'lt' || term.op === 'lte') lowerMax(term.a);
					else if (term.op === 'range') {
						raiseMin(term.a);
						if (term.b !== undefined) lowerMax(term.b);
					}
					// `eq` has no server form — a duration equal to a value is a
					// degenerate range the server cannot express, so it stays local.
				}
				break;
			}
			default:
				// events / policy / hits / live / model / id and free text: no
				// server predicate exists, so these still match over the loaded rows.
				break;
		}
	}
	return out;
}

/**
 * Clauses in a COMMITTED query that carry a key but no value, as written.
 *
 * `parseTrajectoryQuery` drops these silently, and should: the keys panel inserts
 * exactly `key:` and scolding an operator mid-keystroke for text they are still
 * typing is worse than saying nothing. But silence stops being right the moment
 * the query is committed to a URL and sent to the server — `q=empty:` compiles to
 * an EMPTY filter, so the feed is completely unfiltered while the box still shows
 * `empty:` and the operator has every reason to believe something is applied.
 * That is the silently-unfiltered feed this grammar exists to prevent, and a
 * dropped clause always leaves the list broader than asked for.
 *
 * So the distinction is not "is it wrong" but "is it still being typed". Callers
 * that hold a live query stay quiet; a loader, which only ever sees a committed
 * one, reports it. Unused by this viewer.
 *
 * Unknown keys are excluded — `parseTrajectoryQuery` already reports those, and
 * naming them twice would read as two separate mistakes.
 */
export function incompleteClauses(query: string): string[] {
	const out: string[] = [];
	for (const tk of tokenize(query)) {
		if (tk.quoted) continue;
		const m = CLAUSE_RE.exec(tk.raw);
		if (!m || !FIELD_BY_KEY.has(m[2].toLowerCase())) continue;
		const values = m[3]
			.split(',')
			.map((v) => v.trim())
			.filter(Boolean);
		if (values.length === 0) out.push(tk.raw);
	}
	return out;
}

/** Whether a filter pane is already at the fresh-feed default.

    The preset is supplied by `activeWindowPreset`, so this works for both the
    relative opening spelling and the resolved instant carried after a control
    commits. Requiring exactly the positive `since` and `empty:false` clauses
    keeps Reset available for every page-local, negated, malformed, or duplicate
    clause instead of maintaining a partial list of keys here. */
export function isDefaultTrajectoryFilterQuery(
	query: string,
	preset: string | undefined,
	defaultPreset: string
): boolean {
	if (preset !== defaultPreset || incompleteClauses(query).length > 0) return false;
	const parsed = parseTrajectoryQuery(query);
	if (parsed.problems.length > 0 || parsed.text.length > 0 || parsed.clauses.length !== 2) {
		return false;
	}
	let sawSince = false;
	let sawHidden = false;
	for (const clause of parsed.clauses) {
		if (clause.negated || clause.values.length !== 1) return false;
		if (clause.key === 'since') sawSince = true;
		else if (clause.key === 'empty' && clause.values[0] === 'false') sawHidden = true;
		else return false;
	}
	return sawSince && sawHidden;
}

/** Positive clauses a real server response answered exactly enough to skip in
    the browser matcher.

    Unused by this viewer, which receives no such response.

    Activity is the only one. Its server predicate reads authoritative
    action/observation counts and enforced-verdict state that the row simply
    does not carry, so the browser's strip projection is the worse of the two
    answers, and re-filtering in the browser would let the shown count disagree
    with the server's total. One evaluator, and it is the one holding the counts.

    Requires exactly one compatible positive clause, so a contradictory
    hand-written query such as `empty:false empty:true` keeps its AND semantics
    rather than having half of it skipped. */
export function serverHandledFilterKeys(
	parsed: ParsedTrajectoryQuery,
	reach: ServerReachableFilter,
	real: boolean
): ReadonlySet<FilterKey> {
	const keys = new Set<FilterKey>();
	if (!real || reach.hasActivity === undefined) return keys;
	/* Keyed by field, so it can only skip ALL positive clauses for that field. A
	   mixed-sign query still needs the local predicate for its negated half;
	   marking the key handled would skip only the positive half and break AND
	   semantics wherever the projection differs from the server's. */
	if (parsed.clauses.some((clause) => clause.negated && clause.key === 'empty')) return keys;
	const positive = parsed.clauses.filter((clause) => !clause.negated && clause.key === 'empty');
	if (positive.length !== 1) return keys;
	const [clause] = positive;
	if (clause.values.length === 1 && (clause.values[0] === 'false') === reach.hasActivity) {
		keys.add('empty');
	}
	return keys;
}

/**
 * The compiled server request for a query, as a comparable string.
 *
 * Two queries with the same key produce the same server request, so
 * whatever differs between them is page-local — matched in the browser over rows
 * that are already loaded — and there is nothing to refetch. That is what lets a
 * caller update the URL by shallow routing instead of navigating: typing in the
 * filter box moves the live query on every keystroke, and each of those was a
 * loader run, a re-render of every row, and a history entry per character.
 *
 * `now` is shared by both sides of a comparison on purpose. A relative window
 * resolves against the clock here, so comparing `since:24h` with itself a
 * microsecond later would report a change that does not exist and spend a request
 * proving it.
 *
 * Every compiled clause appears in it, and it must: since these clauses reach
 * the server, swapping one CHANGES the request. A key blind to a field would
 * report "page-local", take the shallow path, and leave the previous clause's
 * rows on screen under the new clause's label.
 *
 * `roster` is shared for the same reason as `now`. It decides whether `agent:`
 * compiles at all, so it must be the same roster the compiler will use, or the
 * key describes a request nobody is going to make.
 */
export function serverFilterKey(
	query: string,
	now: number = Date.now(),
	roster: FilterRoster = {}
): string {
	const reach = serverReachFromQuery(parseTrajectoryQuery(query), now, roster);
	/* JSON, not a joined string. The previous encoding joined array elements with
	   `,` and fields with `|`, so an id containing either separator could make two
	   different reaches collapse to one key — and an equal key here means "do not
	   refetch", which leaves the feed showing the previous query's rows. Ids look
	   alphanumeric today, but that is an assumption about someone else's data, and
	   JSON keeps the boundaries whatever the values contain. The key stays opaque:
	   `needsServerRefetch` only ever compares it for equality. */
	return JSON.stringify([
		reach.agents ?? null,
		reach.fleets ?? null,
		reach.decisions ?? null,
		reach.statuses ?? null,
		reach.since ?? null,
		reach.until ?? null,
		reach.minDurationMs ?? null,
		reach.maxDurationMs ?? null,
		reach.hasActivity ?? null,
		reach.budget ?? null
	]);
}

/**
 * Whether committing `next` over `previous` needs a fresh read from the server.
 * Unused by this viewer.
 *
 * Takes both queries as arguments on purpose. The caller that decides this also
 * records what it is about to apply, and when the comparison read that record
 * back instead of a captured baseline it compared `next` with itself: every
 * change looked page-local, every commit took the shallow path, and the loader
 * stopped running altogether — the URL and the controls updated while the rows
 * stayed frozen on whatever the last full page load had fetched. Passing both
 * values explicitly is what makes that ordering mistake unavailable.
 *
 * `wasPaged` forces a read: dropping a `pageToken` returns the feed to page one,
 * which only the loader can do, even when the filter itself is unchanged.
 */
export function needsServerRefetch(
	previous: string,
	next: string,
	opts: { wasPaged?: boolean; now?: number; roster?: FilterRoster } = {}
): boolean {
	if (opts.wasPaged) return true;
	const now = opts.now ?? Date.now();
	const roster = opts.roster ?? {};
	return serverFilterKey(previous, now, roster) !== serverFilterKey(next, now, roster);
}

/**
 * Rewrite every relative window in a query as the instant it means right now.
 *
 * Meant to be called when a control commits — not when the query runs; nothing
 * in this viewer calls it. A trailing window is
 * the right thing to *type* and the wrong thing to *send*: `since:2h` re-resolves
 * on whoever opens the link, so the recipient of "here's the run I meant" sees a
 * different set of rows than the sender did. Resolving at commit keeps the typing affordance and makes the
 * resulting URL mean one fixed thing.
 *
 * Snapped down to the minute, because no operator means "the last two hours ± one
 * second".
 */
export function resolveQueryWindows(query: string, now: number = Date.now()): string {
	const parts: string[] = [];
	for (const tk of tokenize(query)) {
		const m = tk.quoted ? null : CLAUSE_RE.exec(tk.raw);
		const key = m?.[2].toLowerCase();
		if (!m || (key !== 'since' && key !== 'until')) {
			parts.push(serialize(tk));
			continue;
		}
		// Values keep the case they were written with: rewriting a query must not
		// restyle it, and an instant written `…T00:00:00Z` has to read back that way.
		const resolved = m[3]
			.split(',')
			.map((v) => v.trim())
			.filter(Boolean)
			.map((v) => {
				const term = parseNumericTerm(v, WINDOW_UNITS);
				// Already an instant, or not a window at all: leave it verbatim.
				if (!term || term.at !== undefined) return v;
				const at = new Date(now - term.a);
				at.setSeconds(0, 0);
				return at.toISOString();
			});
		parts.push(resolved.length ? `${m[1]}${key}:${resolved.join(',')}` : tk.raw);
	}
	return parts.join(' ');
}

/* ── Query editing (the cohort chips) ────────────────────────────────────── */

/** A token back to source form. A clause re-quotes only its spacey VALUES (case
    preserved — rewriting what the operator typed would be rude); a free-text
    phrase re-quotes whole. Without the clause arm, toggling a chip would turn
    `fleet:"Research fleet"` into `"fleet:Research fleet"` — a search string. */
function serialize(tk: Token): string {
	const m = tk.quoted ? null : CLAUSE_RE.exec(tk.raw);
	if (m) {
		const vals = m[3]
			.split(',')
			.map((v) => v.trim())
			.filter(Boolean)
			.map(quoteValue)
			.join(',');
		return vals ? `${m[1]}${m[2]}:${vals}` : tk.raw;
	}
	return tk.quoted || /\s/.test(tk.raw) ? `"${tk.raw}"` : tk.raw;
}

/**
 * The (non-negated) values a query carries for `key`, AS WRITTEN.
 *
 * Case is preserved, unlike inside the parser. The parser down-cases because
 * matching is case-insensitive and comparing lowered values against lowered
 * haystacks is the cheapest way to get that; but this accessor feeds the
 * CONTROLS, which have to show and round-trip the operator's own text — the same
 * rule `toggleQueryValue` already follows on the write side.
 *
 * Lowering here was a quiet source of bugs rather than a stylistic wrinkle. A
 * committed instant (`…T11:00:00.000Z`) came back as `…t11:00:00.000z`, so any
 * comparison against generated text silently never matched: the WHEN control's
 * equality fallback was dead code, and `resolveQueryWindows` had to avoid this
 * function entirely to keep from mangling what it rewrote. Value-shaped clauses
 * are compared by value at their call sites, which is correct regardless of
 * spelling; enum-shaped ones go through `queryHasValue`, which folds case itself.
 */
export function queryValues(query: string, key: FilterKey): string[] {
	const out: string[] = [];
	for (const tk of tokenize(query)) {
		if (tk.quoted) continue;
		const m = CLAUSE_RE.exec(tk.raw);
		if (!m || m[1] === '-' || m[2].toLowerCase() !== key) continue;
		out.push(
			...m[3]
				.split(',')
				.map((v) => v.trim())
				.filter(Boolean)
		);
	}
	return out;
}

/** Is `key:value` (positively) present? Value-list aware, so a chip still reads
    as lit under `decision:deny,escalate`. */
export function queryHasValue(query: string, key: FilterKey, value: string): boolean {
	const wanted = value.toLowerCase();
	return queryValues(query, key).some((v) => v.toLowerCase() === wanted);
}

/**
 * Toggle one value of `key` on the query, ADDITIVELY: clicking deny then
 * escalate yields `decision:deny,escalate` (the parser ORs within a key), which
 * is what a cohort strip is for — the old replace-on-click silently discarded
 * the first pick. Removing the last value drops the clause entirely.
 */
export function toggleQueryValue(query: string, key: FilterKey, value: string): string {
	const v = value.toLowerCase();
	const parts: (string | null)[] = [];
	// Values keep the case they were written with — matching is case-insensitive, so
	// down-casing "Research fleet" to "research fleet" would change nothing except the
	// query the operator is reading. Membership still compares case-insensitively.
	let values: string[] = [];
	let slot = -1;
	for (const tk of tokenize(query)) {
		const m = tk.quoted ? null : CLAUSE_RE.exec(tk.raw);
		if (m && m[1] !== '-' && m[2].toLowerCase() === key) {
			values.push(
				...m[3]
					.split(',')
					.map((x) => x.trim())
					.filter(Boolean)
			);
			// Rebuild the key's clause where it first appeared, so toggling doesn't
			// reshuffle the query the operator is reading.
			if (slot < 0) {
				slot = parts.length;
				parts.push(null);
			}
			continue;
		}
		parts.push(serialize(tk));
	}
	const at = values.findIndex((x) => x.toLowerCase() === v);
	values = at >= 0 ? values.filter((_, i) => i !== at) : [...values, value];
	// Re-quote spacey values so a rebuilt clause survives the next tokenize pass.
	const clause = values.length ? `${key}:${values.map(quoteValue).join(',')}` : null;
	if (slot < 0) {
		if (clause) parts.push(clause);
	} else {
		parts[slot] = clause;
	}
	return parts.filter((p): p is string => p !== null).join(' ');
}

/**
 * Replace `key`'s clause with a single value, or drop it when `value` is
 * undefined.
 *
 * The counterpart to `toggleQueryValue`, for the single-select controls. A
 * cohort chip strip is additive — clicking deny then escalate means both — but a
 * segmented control has one position, and making it additive would leave the
 * control lit on a value it no longer represents.
 *
 * Clause position is preserved, for the same reason toggling does: rewriting a
 * query must not reshuffle the text the operator is reading.
 */
export function setQueryValue(query: string, key: FilterKey, value?: string): string {
	const parts: (string | null)[] = [];
	let slot = -1;
	for (const tk of tokenize(query)) {
		const m = tk.quoted ? null : CLAUSE_RE.exec(tk.raw);
		if (m && m[1] !== '-' && m[2].toLowerCase() === key) {
			if (slot < 0) {
				slot = parts.length;
				parts.push(null);
			}
			continue;
		}
		parts.push(serialize(tk));
	}
	const clause = value === undefined ? null : `${key}:${quoteValue(value)}`;
	if (slot < 0) {
		if (clause) parts.push(clause);
	} else {
		parts[slot] = clause;
	}
	return parts.filter((p): p is string => p !== null).join(' ');
}

/**
 * The rows an agent filter must offer, for a facet list and the terms in play.
 *
 * Three groups, in order: the head of the facet list (the busiest agents, all a
 * 320px rail can show), any picked agent further down it, and — the reason this
 * is a function rather than a `slice` — every picked TERM the facet list has no
 * row for at all.
 *
 * That last group is a correctness requirement, not a nicety. Facets come from
 * the loaded rows, and `agent:` matches page-locally, so a pick can narrow the
 * page to nothing and thereby empty the very list that offered it: the header
 * still counted the clause, no row showed it, and the only way to clear it was
 * Reset, which also discards the window the operator had set. A term with no rows
 * here reports `count: 0` — the honest number, and the clue that the clause is
 * selecting nothing on this page.
 *
 * Matching is substring, like the clause itself: a hand-typed `agent:claude`
 * lights every claude-* row rather than sitting dark beside the rows it selects.
 */
export function agentFilterRows(
	facets: readonly { value: string; count: number }[],
	terms: readonly string[],
	limit: number
): { value: string; count: number; picked: boolean }[] {
	const lowered = terms.map((t) => t.toLowerCase());
	const picks = (value: string) => lowered.some((t) => value.toLowerCase().includes(t));
	const head = facets.slice(0, limit);
	const pinned = facets.slice(limit).filter((f) => picks(f.value));
	const orphans = lowered
		.filter((t) => !facets.some((f) => f.value.toLowerCase().includes(t)))
		.map((value) => ({ value, count: 0 }));
	return [...head, ...pinned, ...orphans].map((f) => ({ ...f, picked: picks(f.value) }));
}

/**
 * The free-text half of a query, as written, ready to put in a search field.
 *
 * `parseTrajectoryQuery().text` cannot serve this: it lowercases (matching is
 * case-insensitive, so the parser has no reason not to) and it drops the quotes
 * that made a phrase a phrase. A field bound to that would rewrite the
 * operator's own typing every time the query round-tripped — `"Deploy Job"`
 * coming back as `deploy job`, which is three terms, not one phrase.
 */
export function queryText(query: string): string {
	const parts: string[] = [];
	for (const tk of tokenize(query)) {
		if (!tk.quoted && CLAUSE_RE.test(tk.raw)) continue;
		parts.push(serialize(tk));
	}
	return parts.join(' ');
}

/**
 * Replace a query's free text, keeping every clause exactly where it sits.
 *
 * The counterpart to `setQueryValue` for the one control that edits no key. It
 * matters that the clauses do not move: the search field and the filter box edit
 * the SAME query, so a keystroke here must not reorder the text the operator is
 * reading in the box beside it.
 *
 * The replacement text is inserted verbatim, which means a value typed here is
 * parsed like anything else the operator could type — `decision:deny` entered in
 * the search field becomes that clause rather than a literal search for the
 * string. That is deliberate: two inputs over one grammar should not disagree
 * about what the grammar is.
 */
export function setQueryText(query: string, text: string): string {
	const parts: string[] = [];
	let slot = -1;
	for (const tk of tokenize(query)) {
		if (!tk.quoted && CLAUSE_RE.test(tk.raw)) {
			parts.push(serialize(tk));
			continue;
		}
		// Every free-text token collapses into the first one's position, so typing
		// does not walk the text to the end of the query as clauses are added.
		if (slot < 0) {
			slot = parts.length;
			parts.push('');
		}
	}
	const trimmed = text.trim();
	if (slot < 0) {
		if (trimmed) parts.push(trimmed);
	} else if (trimmed) {
		parts[slot] = trimmed;
	} else {
		parts.splice(slot, 1);
	}
	return parts.filter(Boolean).join(' ');
}
