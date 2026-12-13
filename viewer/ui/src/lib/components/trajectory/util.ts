/**
 * Shared formatters + a tiny interaction-state shape for the trajectory views.
 * Kept framework-agnostic so every view (Timeline / Transcript / Table / Raw /
 * Compare) speaks the same vocabulary.
 */
import {
	IFC_LABELS,
	TrajectoryEventCategory,
	type DecisionState,
	type EnforcementMode,
	type EventActor,
	type IfcLabel,
	type ScanSeverity,
	type TrajectoryDigest,
	type SparklineCell,
	type Trajectory,
	type TrajectoryInsight,
	type TrajectorySummarySource
} from '$lib/types';
import type { ActionUnit, DetailEvent, TrajectoryDetail } from '$lib/mock/trajectory-detail';
import type { SeverityLevel } from '$lib/components/ui/severity-indicator';
import { parseTrajectoryQuery, type FilterKey } from '$lib/trajectories/filter';
import { isValidDuration } from '$lib/duration';
import { isDefaultPermitCode, isSystemFinding } from '$lib/review/briefing';

export type BadgeTone = 'electric' | 'amber' | 'coral' | 'blue' | 'neutral' | 'violet';

/**
 * Tone for a label read, so a sensitivity label reads at a glance and colour stays
 * meaning-bearing: the top of the lattice is the alarm (coral),
 * Confidential warns (amber), Internal is informational (blue), and Public is the
 * calm baseline (neutral). Mirrors `decisionTone`'s intent — attention scales with
 * sensitivity.
 *
 * `governed` is not optional, and that is the point. The engine classifies EVERY
 * content-bearing event whether or not a policy conditions on the label, so a label
 * on its own says nothing about enforcement: painting it coral would dress a
 * classifier observation — a false positive included — as a breach. Attention is
 * spent only once some later deny/steer actually rode the label; until then the read
 * stays neutral. Every surface that paints a label (header chip, marker chip, inline
 * banner) goes through here, so they cannot drift apart on that distinction.
 */
export function ifcReadTone(label: IfcLabel, governed: boolean | undefined): BadgeTone {
	if (!governed) return 'neutral';
	switch (label) {
		case 'HighlyConfidential':
			return 'coral';
		case 'Confidential':
			return 'amber';
		case 'Internal':
			return 'blue';
		case 'Public':
			return 'neutral';
	}
}

/**
 * The one sentence every ungoverned-label surface says. Stated verbatim in the
 * marker, the inline fallback, and the header chip's tooltip — one wording, so an
 * operator reads the same fact wherever they meet the label.
 */
export const IFC_UNGOVERNED_NOTE =
	'Classification only — no policy decision in this run turned on the label.';

/** Lattice rank of an IFC label (Public = 0 … HighlyConfidential = 3). */
export function ifcRank(label: IfcLabel): number {
	return IFC_LABELS.indexOf(label);
}

export type TrajView = 'timeline' | 'transcript' | 'events' | 'raw';

/**
 * The needs-review line on a run's score, and the predicate that reads it.
 *
 * Unused by this viewer: nothing calls `needsReview`, and the viewer has no
 * score column or Score sort. The bands were written for the fixtures' 0–10
 * scale, where higher means more concerning. This viewer sets `score` to 0 on
 * every run, so `needsReview` would never be true there; a source that derives
 * the score from the verdict alone (allow 1.0 · escalate 0.5 · deny 0.0) gives a
 * 0–1 value where HIGHER means more permitted, which these bands do not fit
 * either.
 */
export const REVIEW_SCORE = 4;
export const needsReview = (t: Pick<Trajectory, 'score'>): boolean => t.score >= REVIEW_SCORE;

/**
 * Tone for a run's verdict. Exhaustive on purpose: the previous ternary chain was
 * total over the old three-member union, so widening the type would have compiled
 * clean while routing the new state into the final `coral` arm — painting a run
 * nobody evaluated in the deny colour. A switch makes the next member a build
 * error instead.
 *
 * `unadjudicated` is `neutral`, the design system's "generic label" tone: there is
 * no honest accent for "no verdict", and borrowing one that already encodes policy
 * state (electric=allow, amber=escalate, coral=deny) would trade a false green for
 * a false red. Coverage gaps belong in an aggregate count, not in 200 loud rows.
 */
export type DecisionTone = 'electric' | 'amber' | 'coral' | 'neutral';

/* Narrower than BadgeTone on purpose: these four are the only tones a verdict
   ever takes, and the narrow type is assignable to every tone union in the app
   (BadgeTone, case-file's Tone and VerdictTone), so one helper can serve all of
   them without a cast. */
export function decisionTone(d: DecisionState): DecisionTone {
	switch (d) {
		case 'allow':
			return 'electric';
		case 'escalate':
			return 'amber';
		case 'deny':
			return 'coral';
		case 'unadjudicated':
			return 'neutral';
	}
}

/**
 * The words a verdict chip shows. Single-sourced so every surface says the same
 * thing about an ungoverned run — "not evaluated" rather than the wire's
 * `unadjudicated`, which reads as jargon in a 10px chip.
 *
 * Kept deliberately generic: it does not name which event kinds bypass
 * adjudication.
 */
export function decisionLabel(d: DecisionState): string {
	switch (d) {
		case 'allow':
			return 'allow';
		case 'escalate':
			return 'escalate';
		case 'deny':
			return 'deny';
		case 'unadjudicated':
			return 'not evaluated';
	}
}

/**
 * Whether a feed row shows a verdict chip at all.
 *
 * A real verdict always does. The one case that does not is a run that was never
 * adjudicated AND has no work to show: the row already says "no events recorded",
 * and repeating "not evaluated" beside it states the same thing twice. When most
 * runs look like that, the chip stops being a signal and becomes the page's
 * background texture, and the feed reads as though nothing ran at all.
 *
 * Dropping it is also the more honest encoding. A chip means the engine reached a
 * verdict; absence means it did not. That reads unambiguously *because* the
 * "no events recorded" text is present to carry it.
 *
 * The chip is kept when an ungoverned run DID work, with a real strip and
 * duration. Those are the rows that most need to be seen, and with the other
 * chips gone they stand out instead of hiding among them. Blanket-dropping the
 * chip would have left exactly those rows with no governance signal and no
 * explanatory text either, since "no events recorded" is false for them — the
 * ambiguous-absence failure this component family exists to avoid.
 *
 * Row-level only. The hover card is a focused single-run view where repetition
 * costs nothing, so it always states the verdict.
 */
export function showsVerdictChip(decision: DecisionState, shape: RunShapeKind): boolean {
	return !(decision === 'unadjudicated' && shape === 'lifecycle-only');
}

/**
 * The past participle, for prose that narrates what happened to a run — always
 * used after "was", so one form serves both a statement ("This run was denied")
 * and a question ("Why was this run denied?").
 *
 * Exists because the detail page built this by appending "d" to the wire value,
 * which yields "allowd", "denyd" and "unadjudicatedd" — wrong for three of the
 * four states. English is irregular here and the enum is not a stem, so the
 * mapping has to be written out.
 */
export function decisionPast(d: DecisionState): string {
	switch (d) {
		case 'allow':
			return 'allowed';
		case 'deny':
			return 'denied';
		case 'escalate':
			return 'escalated';
		case 'unadjudicated':
			return 'never evaluated';
	}
}

/* Shared units for compact and expanded run durations. */
const DURATION_UNITS = [
	{ short: 'w', one: 'week', other: 'weeks', milliseconds: 604_800_000 },
	{ short: 'd', one: 'day', other: 'days', milliseconds: 86_400_000 },
	{ short: 'h', one: 'hour', other: 'hours', milliseconds: 3_600_000 },
	{ short: 'm', one: 'minute', other: 'minutes', milliseconds: 60_000 },
	{ short: 's', one: 'second', other: 'seconds', milliseconds: 1_000 },
	{ short: 'ms', one: 'millisecond', other: 'milliseconds', milliseconds: 1 }
] as const;

const SECONDS_INDEX = DURATION_UNITS.findIndex(({ short }) => short === 's');

function durationValues(ms: number) {
	let remaining = Math.floor(ms);
	return DURATION_UNITS.map((unit) => {
		const value = Math.floor(remaining / unit.milliseconds);
		remaining %= unit.milliseconds;
		return { ...unit, value };
	});
}

/** Compact duration — "0.5s", "1m 5s", "3w 2d 4h". Under a minute it reads in
 *  tenths of a second; above, in the three largest units that carry a value. */
export function fmtTrajectoryDuration(ms: number): string {
	if (!isValidDuration(ms)) return '—';
	const seconds = Math.round(ms / 100) / 10;
	if (seconds < 60) return `${seconds.toFixed(1)}s`;

	const values = durationValues(Math.round(ms / 1000) * 1000);
	const shown = values.filter(({ short, value }) => short !== 'ms' && value > 0).slice(0, 3);
	// Minutes are never the smallest unit shown — a bare "2h 5m" reads as truncated.
	if (shown.at(-1)!.short === 'm') shown.push(values[SECONDS_INDEX]);
	return shown.map(({ short, value }) => `${value}${short}`).join(' ');
}

/** Preserve millisecond precision for individual events in the network trace. */
export function fmtEventDuration(ms: number): string {
	if (!isValidDuration(ms)) return '—';
	if (ms < 1_000) return `${ms}ms`;
	return `${(ms / 1_000).toFixed(1)}s`;
}

export type DurationPart = { value: string; unit: string };

/** Tooltip rows, such as 2 hours / 5 minutes / 0 seconds / 0 milliseconds. */
export function fmtDurationParts(ms: number): DurationPart[] {
	if (!isValidDuration(ms)) return [];
	const values = durationValues(ms);
	const from = values.findIndex(({ value }, i) => value > 0 || i === SECONDS_INDEX);
	return values.slice(from).map(({ value, one, other }) => ({
		value: String(value),
		unit: value === 1 ? one : other
	}));
}

/** A run's finish time as an ISO string. Prefers the recorded close
 *  (`updatedAt` = `update_time`, authoritative once the run completes); falls back
 *  to `startedAt + durationMs` for fixtures / runs that don't carry it. Only
 *  meaningful for a completed run — a live run has no finish yet, so callers gate
 *  on live state before showing it. */
export function finishedAt(t: {
	startedAt: string;
	durationMs: number;
	updatedAt?: string;
}): string {
	if (t.updatedAt) return t.updatedAt;
	const start = Date.parse(t.startedAt);
	if (Number.isNaN(start) || !isValidDuration(t.durationMs)) return t.startedAt;
	return new Date(start + t.durationMs).toISOString();
}

/* ── Timestamp display ──────────────────────────────────────────────────────
   Runs are stamped two ways: a *relative* reading for at-a-glance recency
   ("2 hours ago"), with the *exact* wall-clock on hover for when precision
   matters. Formatters are native-Intl (no date lib) and locale-aware. */

/** Exact, unambiguous stamp for a hover/title — e.g. "Jun 29, 2026, 2:23:45 PM UTC".
 *  Uses explicit components rather than date/timeStyle: the two can't be combined
 *  with `timeZoneName`, and we want the zone spelled out so the stamp is absolute. */
const EXACT_FMT = new Intl.DateTimeFormat('en-US', {
	year: 'numeric',
	month: 'short',
	day: 'numeric',
	hour: 'numeric',
	minute: '2-digit',
	second: '2-digit',
	timeZone: 'UTC',
	timeZoneName: 'short'
});
export function fmtExact(iso: string): string {
	const ms = Date.parse(iso);
	if (Number.isNaN(ms)) return iso;
	return EXACT_FMT.format(ms);
}

export function fmtIsoUtc(iso: string): string {
	const ms = Date.parse(iso);
	if (Number.isNaN(ms)) return iso;
	return new Date(ms).toISOString();
}

/** Memoized `Intl.DateTimeFormat`, keyed by zone + locale for one options set.
 *  Two reasons to cache: constructing a formatter costs far more than formatting
 *  with one, and the row stamps re-render on every `clock.now` tick across every
 *  visible run. An `undefined` zone resolves to the VIEWER's own zone — that is
 *  the default for every display stamp here, and the only zone a reader can check
 *  against their own clock. */
const zonedFmt = (options: Intl.DateTimeFormatOptions) => {
	const cache = new Map<string, Intl.DateTimeFormat>();
	return (timeZone?: string, locales: Intl.LocalesArgument = 'en-US'): Intl.DateTimeFormat => {
		const key = `${timeZone ?? ''}\u0000${String(locales)}`;
		let fmt = cache.get(key);
		if (!fmt) {
			fmt = new Intl.DateTimeFormat(locales, { ...options, timeZone });
			cache.set(key, fmt);
		}
		return fmt;
	};
};

/** Wall-clock HH:MM in the viewer's zone (24-hour), e.g. "08:25".
 *  `hourCycle: 'h23'` rather than `hour12: false`: the latter resolves to h24 on
 *  some ICU builds for en-US, which prints the midnight hour as "24:05". */
const HM_FMT = zonedFmt({ hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
export function fmtTime(iso: string, timeZone?: string, locales?: Intl.LocalesArgument): string {
	const ms = Date.parse(iso);
	if (Number.isNaN(ms)) return iso;
	return HM_FMT(timeZone, locales).format(ms);
}

/** Calendar date in the viewer's zone as `YYYY-MM-DD`. Keeps the ISO-ish shape
 *  the app already renders, but resolves the DAY in the reader's zone: a run
 *  at 19:00 in Chicago is not "tomorrow" just because UTC has rolled over. */
const DAY_FMT = zonedFmt({ year: 'numeric', month: '2-digit', day: '2-digit' });
export function fmtDate(
	iso: string,
	timeZone?: string,
	locales: Intl.LocalesArgument = 'en-CA'
): string {
	const ms = Date.parse(iso);
	if (Number.isNaN(ms)) return iso;
	return DAY_FMT(timeZone, locales).format(ms);
}

/* Build a local timestamp formatter. Production calls use the browser's locale
   and zone, so that formatter is cached. Tests can pass explicit values. */
const localStamp = (
	options: Intl.DateTimeFormatOptions,
	render: (formatter: Intl.DateTimeFormat, ms: number) => string = (formatter, ms) =>
		formatter.format(ms)
) => {
	let viewerFormatter: Intl.DateTimeFormat | undefined;
	return (iso: string, timeZone?: string, locales?: Intl.LocalesArgument): string => {
		const ms = Date.parse(iso);
		if (Number.isNaN(ms)) return iso;
		const formatter =
			timeZone === undefined && locales === undefined
				? (viewerFormatter ??= new Intl.DateTimeFormat(undefined, options))
				: new Intl.DateTimeFormat(locales, { ...options, timeZone });
		return render(formatter, ms);
	};
};

/** Standard date and time in the viewer's locale and local zone. */
export const fmtDateTimeLocal = localStamp({ dateStyle: 'medium', timeStyle: 'long' });

/** Local event timestamp with milliseconds and no separator between the date and time. */
export const fmtEventDateTimeLocal = localStamp(
	{
		year: 'numeric',
		month: 'short',
		day: 'numeric',
		hour: 'numeric',
		minute: '2-digit',
		second: '2-digit',
		fractionalSecondDigits: 3,
		timeZoneName: 'short'
	},
	(formatter, ms) => {
		const parts = formatter.formatToParts(ms);
		return parts
			.map((part, i) => {
				if (part.type === 'literal' && parts[i + 1]?.type === 'hour') return ' ';
				return part.value.replace(/[\u00a0\u202f]/g, ' ');
			})
			.join('');
	}
);

function timeZoneName(formatter: Intl.DateTimeFormat, value: Date): string {
	return formatter.formatToParts(value).find(({ type }) => type === 'timeZoneName')?.value ?? '';
}

function formatTimeRange(formatter: Intl.DateTimeFormat, start: Date, finish: Date): string {
	const startParts = formatter.formatToParts(start);
	const finishParts = formatter.formatToParts(finish);
	const dayPeriod = (parts: Intl.DateTimeFormatPart[]) =>
		parts.find(({ type }) => type === 'dayPeriod')?.value;
	const sharedDayPeriod = dayPeriod(startParts);
	if (!sharedDayPeriod || sharedDayPeriod !== dayPeriod(finishParts)) {
		return `${formatter.format(start)} – ${formatter.format(finish)}`;
	}

	const withoutDayPeriod = (parts: Intl.DateTimeFormatPart[]) =>
		parts
			.filter(({ type }) => type !== 'dayPeriod')
			.map(({ value }) => value)
			.join('')
			.trim();
	const range = `${withoutDayPeriod(startParts)} – ${withoutDayPeriod(finishParts)}`;
	const periodComesFirst =
		startParts.findIndex(({ type }) => type === 'dayPeriod') <
		startParts.findIndex(({ type }) => type === 'hour');
	return periodComesFirst ? `${sharedDayPeriod}${range}` : `${range} ${sharedDayPeriod}`;
}

/** Standard date/time range in the viewer's locale and local zone. Shared
 *  AM/PM and zone labels are printed once; changes remain explicit. */
export function fmtDateTimeRangeLocal(
	startIso: string,
	finishIso: string,
	timeZone?: string,
	locales?: Intl.LocalesArgument
): string {
	const start = Date.parse(startIso);
	const finish = Date.parse(finishIso);
	if (Number.isNaN(start) || Number.isNaN(finish)) return `${startIso} – ${finishIso}`;
	const startDate = new Date(start);
	const finishDate = new Date(finish);
	const date = new Intl.DateTimeFormat(locales, { dateStyle: 'medium', timeZone });
	const time = new Intl.DateTimeFormat(locales, {
		hour: 'numeric',
		minute: '2-digit',
		second: '2-digit',
		timeZone
	});
	const zonedTime = new Intl.DateTimeFormat(locales, {
		hour: 'numeric',
		timeZone,
		timeZoneName: 'short'
	});
	const startZone = timeZoneName(zonedTime, startDate);
	const finishZone = timeZoneName(zonedTime, finishDate);
	const startDay = date.format(startDate);
	const finishDay = date.format(finishDate);
	const sameDate = startDay === finishDay;

	if (sameDate && startZone === finishZone) {
		return `${startDay} ${formatTimeRange(time, startDate, finishDate)} ${finishZone}`;
	}
	if (sameDate) {
		return `${startDay} ${time.format(startDate)} ${startZone} – ${time.format(finishDate)} ${finishZone}`;
	}

	const startStamp = `${startDay} ${time.format(startDate)}`;
	const finishStamp = `${finishDay} ${time.format(finishDate)}`;
	if (startZone === finishZone) {
		return `${startStamp} – ${finishStamp} ${finishZone}`;
	}
	return `${startStamp} ${startZone} – ${finishStamp} ${finishZone}`;
}

/** Row stamp: date + wall-clock in the viewer's zone — "Aug 17, 14:32". The
 *  separator between date and time is ICU's, not ours: it renders as ", " on
 *  some versions and " at " on others, so never assert it. */
const STAMP_FMT = zonedFmt({
	month: 'short',
	day: 'numeric',
	hour: '2-digit',
	minute: '2-digit',
	hourCycle: 'h23'
});
/** The same, with the year — used only when the run is not from this year, so
    the common case stays short and an old run is never mistaken for a recent
    one. */
const STAMP_FMT_DATED = zonedFmt({
	year: 'numeric',
	month: 'short',
	day: 'numeric',
	hour: '2-digit',
	minute: '2-digit',
	hourCycle: 'h23'
});

/** Year alone, for the same-year decision below — evaluated in the display zone. */
const YEAR_FMT = zonedFmt({ year: 'numeric' });

/**
 * A run's absolute date and time, for the row itself.
 *
 * Rows used to carry only a relative stamp ("3h", "2d") with the absolute one
 * behind a hover. That is unreadable as an audit record and unusable for the
 * thing operators actually do with it — finding the run that happened at a
 * particular time and sending it to someone. Relative stays alongside it as the
 * at-a-glance read; this is the one you can quote.
 *
 * Rendered in the VIEWER's zone. This row used to be UTC so that two people in
 * different offices read the same instant, but the stamp carried no zone label,
 * so every reader outside UTC saw a wall clock that contradicted the relative age
 * beside it. The cross-office property now lives where it can be stated
 * unambiguously: `fmtExact`, the hover stamp, which is UTC and zone-labelled.
 */
export function fmtStamp(
	iso: string,
	now: number = Date.now(),
	timeZone?: string,
	locales?: Intl.LocalesArgument
): string {
	const ms = Date.parse(iso);
	if (Number.isNaN(ms)) return '';
	// The year shows only when the run is not from the current year. Decide that in
	// the DISPLAY zone: comparing UTC years while rendering local ones would add or
	// drop the year for runs in the hours either side of New Year.
	const year = YEAR_FMT(timeZone, locales);
	const sameYear = year.format(ms) === year.format(now);
	return (sameYear ? STAMP_FMT : STAMP_FMT_DATED)(timeZone, locales).format(ms);
}

const REL_FMT = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
const REL_STEPS: [Intl.RelativeTimeFormatUnit, number][] = [
	['year', 31_536_000_000],
	['month', 2_592_000_000],
	['week', 604_800_000],
	['day', 86_400_000],
	['hour', 3_600_000],
	['minute', 60_000],
	['second', 1_000]
];
/** Relative reading of `iso` against `now` (ms) — e.g. "2 hours ago", "just now".
 *  `now` is passed in so a view can share one ticking clock and the value stays
 *  reactive (see `liveClock`); anything under a minute collapses to "just now". */
export function fmtRelative(iso: string, now: number): string {
	const ms = Date.parse(iso);
	if (Number.isNaN(ms)) return '';
	const delta = ms - now; // < 0 in the past
	if (Math.abs(delta) < 60_000) return 'just now';
	for (const [unit, size] of REL_STEPS) {
		if (Math.abs(delta) >= size) return REL_FMT.format(Math.round(delta / size), unit);
	}
	return 'just now';
}

/** Compact relative reading for dense rows — "5m", "2h", "3d", "now" (past only).
 *  The terse sibling of `fmtRelative`, for per-row feed metadata where the long
 *  "5 minutes ago" form doesn't fit; the full dated stamp lives in the hover. */
const REL_SHORT_STEPS: [string, number][] = [
	['y', 31_536_000_000],
	['mo', 2_592_000_000],
	['w', 604_800_000],
	['d', 86_400_000],
	['h', 3_600_000],
	['m', 60_000]
];
export function fmtRelativeShort(iso: string, now: number): string {
	const ms = Date.parse(iso);
	if (Number.isNaN(ms)) return '';
	const delta = Math.abs(ms - now);
	if (delta < 60_000) return 'now';
	// Floor, not round: a delta sits in a unit's branch only while it's below the
	// next unit's threshold, so rounding up (e.g. 23.9h → "24h", 360d → "12mo")
	// would overflow past that unit's own maximum instead of rolling over to "1d".
	for (const [unit, size] of REL_SHORT_STEPS) {
		if (delta >= size) return `${Math.floor(delta / size)}${unit}`;
	}
	return 'now';
}

/** A run's short handle: the tail of its session id. Run ids are time-ordered,
    so their head is a timestamp every run that hour shares ("01a176…"); the
    tail is the random part that tells runs apart. A child run shows its
    session's handle (runLabel adds the child). */
export function shortId(id: string): string {
	return (parseChildRunId(id)?.parentId ?? id).slice(-6);
}

/* ── Child-run ids ───────────────────────────────────────────────────────────
   Claude lifecycle hooks mint a child trajectory per subagent / teammate / task
   as `{parent}::{scope}::{child}`. Because
   the child id *starts with the parent id*, `shortId` — which keeps the first six
   characters — returns the identical label for a session and every child under
   it. Eight subagent spawns then read as eight copies of one run. The rows were
   never duplicated (the keyed `{#each}` uses the full id); only the label was. */

/** The scope segment vocabulary, fixed by the minting side. */
const CHILD_SCOPES = ['subagents', 'teammates', 'tasks'] as const;
export type ChildScope = (typeof CHILD_SCOPES)[number];

export interface ChildRunId {
	/** The owning session id — what `shortId` was already showing. */
	parentId: string;
	scope: ChildScope;
	/** Everything after the scope segment, verbatim. */
	child: string;
}

/**
 * Split a child trajectory id, or return null for an ordinary session id.
 *
 * Anchored on the scope vocabulary rather than splitting on `::`, because the
 * child segment can itself contain `::` — teammate ids look like
 * `{parent}::teammates::Team::Planner`, which a `split('::')` would truncate to
 * `Team`. Only the FIRST scope-shaped separator is honoured, so a parent id is
 * never re-interpreted from a child's own text.
 *
 * The child segment is returned verbatim: an agent type (`Explore`) or a
 * per-instance id (`id-<sha256>`); `runLabel` decides how much of it to show.
 */
export function parseChildRunId(id: string): ChildRunId | null {
	for (const scope of CHILD_SCOPES) {
		const marker = `::${scope}::`;
		const at = id.indexOf(marker);
		// `at > 0` — a leading marker would leave no parent id to own the child.
		if (at > 0) {
			return { parentId: id.slice(0, at), scope, child: id.slice(at + marker.length) };
		}
	}
	return null;
}

/**
 * The label a row shows for a run: the parent's short handle for a session, and
 * the same handle plus the child's scope for a child run, so a session and its
 * children never render identically.
 *
 * Two children that *are* the same run still share a label, and that is correct —
 * concurrent same-type subagents currently collapse onto one trajectory id
 * upstream, so they are one row, not two.
 *
 * A name-length child (an agent type, a teammate) shows whole; a longer one is
 * an opaque per-instance id and shows its last six characters, like `shortId`.
 */
export function runLabel(id: string): string {
	const child = parseChildRunId(id);
	if (!child) return shortId(id);
	const name = child.child.length > MAX_CHILD_LABEL ? `…${child.child.slice(-6)}` : child.child;
	return `${shortId(child.parentId)} ↳${name}`;
}

const MAX_CHILD_LABEL = 24;

/* ── Lifecycle-only runs ─────────────────────────────────────────────────────
   A run can reach the feed carrying nothing but lifecycle control events: a
   session that was created and never used, or a child run whose tool calls all
   landed on the parent. It has no work to draw and no wall-clock to report, and
   the honest read is to say so rather than render a strip with nothing in it
   beside a "0ms" that looks like a stopwatch failure. */

export type RunShapeKind =
	/** Has real work — draw the strip. */
	| 'worked'
	/** Lifecycle events only: nothing to draw, and no duration to report. */
	| 'lifecycle-only'
	/** The strip simply has not been fetched yet — say nothing, do not claim empty. */
	| 'pending-strip';

/**
 * Classify what a row can truthfully draw.
 *
 * Two different shapes both reach the client as "empty", and a guard on either
 * one alone misses most of them:
 *
 *   - zero cells — every event was distilled away. Only the first `Started` and
 *     last terminal control bookend are kept, so a `Suspended`-only teammate
 *     child earns no cell at all.
 *   - one or more cells that are all zero-duration control bookends — a
 *     SessionStart-only session, or a Started-only / Completed-only child. The
 *     cell's width comes from the gap to the *next* retained event, and there
 *     isn't one, so it is zero. CSS `min-width` still paints a 1-2px sliver.
 *
 * The second is the common case in recorded runs, and it is the one a
 * `cells.length === 0` check silently passes over.
 *
 * `pending-strip` is kept distinct from `lifecycle-only` because absence of a
 * fetched strip is not evidence of absence of work; claiming "no events" there
 * would fabricate a finding, which this component family does not do.
 */
export function runShape(
	sparkline: { cells: SparklineCell[] } | undefined,
	eventCount: number
): RunShapeKind {
	if (!sparkline) return eventCount > 0 ? 'pending-strip' : 'lifecycle-only';
	const { cells } = sparkline;
	if (cells.length === 0) return 'lifecycle-only';
	// Strictly CONTROL: an UNSPECIFIED cell is unknown, not known-empty, and
	// calling the row lifecycle-only on that basis would assert more than the data
	// supports. Unknown cells keep the strip.
	const allIdleControl = cells.every(
		(c) =>
			c.category === TrajectoryEventCategory.TRAJECTORY_EVENT_CATEGORY_CONTROL && c.durationMs === 0
	);
	return allIdleControl ? 'lifecycle-only' : 'worked';
}

/**
 * Whether a run counts as empty for an activity filter, judged from its row.
 * In a fetched sparkline, Action/Observation is activity; control/state is not.
 * Without a fetched strip, existing events are unknown rather than presumed idle.
 * Enforced verdicts are never empty, so this cannot hide deny/escalate evidence.
 */
export function isTrajectoryEmptyForFilter(t: Trajectory): boolean | undefined {
	if (t.decision === 'deny' || t.decision === 'escalate') return false;
	if (!t.sparkline) return t.eventCount === 0 ? true : undefined;
	if (
		t.sparkline.cells.some(
			(cell) =>
				cell.category === TrajectoryEventCategory.TRAJECTORY_EVENT_CATEGORY_ACTION ||
				cell.category === TrajectoryEventCategory.TRAJECTORY_EVENT_CATEGORY_OBSERVATION
		)
	) {
		return false;
	}
	if (
		t.sparkline.cells.some(
			(cell) => cell.category === TrajectoryEventCategory.TRAJECTORY_EVENT_CATEGORY_UNSPECIFIED
		)
	) {
		return undefined;
	}
	return true;
}

/* ── One-line run summary (single-sourced) ───────────────────────────────
   One function drives every surface that names a run, so it reads the same
   everywhere: the digest title when the detail view loaded one, else the run's
   recorded summary. Empty when neither exists: the app never builds a line
   from the verdict or policy hits. */
export function summaryLine(t: Trajectory, insight?: TrajectoryInsight | null): string {
	return insight?.digest?.title?.trim() || t.summary?.trim() || '';
}

/** What a surface that must name a run shows when it has no summary. */
export const NO_SUMMARY = 'No summary recorded';

/** Whose words a run's title or summary line are, in the fixed wording the
    reader sees. The scanner's digest is judged; the agent's closing summary
    and the user's first prompt are claims; none of them is the record. */
export interface SummaryProvenance {
	kind: 'judged' | 'claim' | 'unknown';
	label: string;
	detail: string;
}

const PROVENANCE: Record<TrajectorySummarySource | 'unknown', SummaryProvenance> = {
	digest: {
		kind: 'judged',
		label: 'Judged · scan digest',
		detail: "Written by Sondera's behavioral scanner: a model's reading of the run, not the record."
	},
	completed: {
		kind: 'claim',
		label: "Claim · agent's own summary",
		detail: "The agent's closing words. Check them against the events below."
	},
	prompt: {
		kind: 'claim',
		label: 'Claim · first prompt',
		detail: "No summary was produced; this is the user's first prompt, not what the run did."
	},
	unknown: {
		kind: 'unknown',
		label: 'Source not recorded',
		detail: 'The record does not say whose words these are. Treat them as a claim.'
	}
};

/** Provenance of the line {@link summaryLine} chose: the digest title when the
    scanner produced one (interim while the run continues), else the recorded
    source of the run's own summary. */
export function titleProvenance(
	t: Pick<Trajectory, 'summary' | 'summarySource'>,
	insight?: TrajectoryInsight | null
): SummaryProvenance {
	const digest = insight?.digest;
	if (digest?.title?.trim()) {
		return digest.interim
			? { ...PROVENANCE.digest, label: `${PROVENANCE.digest.label} · interim` }
			: PROVENANCE.digest;
	}
	return summaryProvenance(t);
}

/** Provenance of the run's own `summary` field. */
export function summaryProvenance(t: Pick<Trajectory, 'summarySource'>): SummaryProvenance {
	return PROVENANCE[t.summarySource ?? 'unknown'];
}

/** A system finding in words: `system/signature-scan-unavailable` reads
    "signature scan unavailable". */
export const findingLabel = (id: string): string => id.slice('system/'.length).replaceAll('-', ' ');

/** The policies that fired on a run, without the base permit (it fires on
    nearly every step and never says why a run went the way it did) and
    without system findings. */
export function firedPolicies(t: Pick<Trajectory, 'policyHits'>): string[] {
	return t.policyHits.filter((p) => !isDefaultPermitCode(p) && !isSystemFinding(p));
}

/** The system findings recorded on a run. */
export function systemFindings(t: Pick<Trajectory, 'policyHits'>): string[] {
	return t.policyHits.filter(isSystemFinding);
}

/** Elapsed offset as +M:SS.mmm — the natural reading for an in-run timestamp. */
export function fmtElapsed(ms: number): string {
	const m = Math.floor(ms / 60000);
	const s = Math.floor((ms % 60000) / 1000);
	const mm = ms % 1000;
	return `+${m}:${String(s).padStart(2, '0')}.${String(mm).padStart(3, '0')}`;
}

/** Does an event match a free-text find query? Searches the visible surfaces. */
export function matchesQuery(e: DetailEvent, q: string): boolean {
	if (!q) return false;
	const needle = q.toLowerCase();
	return (
		e.name.toLowerCase().includes(needle) ||
		(e.variant ?? '').toLowerCase().includes(needle) ||
		e.actor.includes(needle) ||
		e.summary.toLowerCase().includes(needle) ||
		(e.content ?? '').toLowerCase().includes(needle) ||
		(e.judged?.description ?? '').toLowerCase().includes(needle) ||
		(e.judged?.explanation ?? '').toLowerCase().includes(needle) ||
		(e.judged?.signals ?? []).some((s) => s.description.toLowerCase().includes(needle)) ||
		(e.decision ?? '').includes(needle) ||
		(e.policyId ?? '').toLowerCase().includes(needle)
	);
}

/** Split `text` into segments around case-insensitive matches of `query`, so a
 *  view can render <mark> spans without resorting to {@html}. Empty query → one
 *  non-hit segment. */
export function splitHighlight(text: string, query: string): { text: string; hit: boolean }[] {
	if (!query) return [{ text, hit: false }];
	const out: { text: string; hit: boolean }[] = [];
	const hay = text.toLowerCase();
	const needle = query.toLowerCase();
	let i = 0;
	while (i < text.length) {
		const at = hay.indexOf(needle, i);
		if (at === -1) {
			out.push({ text: text.slice(i), hit: false });
			break;
		}
		if (at > i) out.push({ text: text.slice(i, at), hit: false });
		out.push({ text: text.slice(at, at + needle.length), hit: true });
		i = at + needle.length;
	}
	return out;
}

/**
 * Shared, mutable interaction state. Created with `$state(...)` in the detail
 * page and passed by reference into every view, so switching views never loses
 * the user's place (focus, expanded rows, find query all persist).
 */
export interface TrajUI {
	focusedIndex: number;
	/**
	 * Bumped every time someone asks to be TAKEN to an event, as opposed to focus
	 * merely moving. The two are different: clicking the same deep link twice is a
	 * second navigation request, but `focusedIndex` doesn't change, so a scroll
	 * effect keyed on the index alone never re-runs and the click does nothing once
	 * you've scrolled away. Keyboard nav needs no bump — there the index really does
	 * change. Keeping this in the shared state means there is still exactly ONE
	 * scroll path, rather than a second imperative one that can drift from it.
	 */
	focusNonce: number;
	findQuery: string;
	activeMatch: number;
	expanded: Record<number, boolean>; // expanded to summary/detail
	deepExpanded: Record<number, boolean>; // deep-expanded to raw JSON
	/** The event under the pointer in either the stream or the lanes, so each
	    highlights the other's mark. */
	hoveredIndex: number | null;
}

export function newTrajUI(focusedIndex = 0): TrajUI {
	return {
		focusedIndex,
		focusNonce: 0,
		findQuery: '',
		activeMatch: 0,
		expanded: {},
		deepExpanded: {},
		hoveredIndex: null
	};
}

/**
 * The stream's decision filter. Shared because the detail surface owns the filter
 * values (a filter can hide the event a deep link is resolving to, so resolution
 * must be able to clear one) while the stream's toolbar drives them.
 */
/** `monitor` keeps units with a deny or escalate recorded in monitor mode: the
    verdicts that would have blocked but let the action run. */
export type DecisionFilter = 'all' | 'violation' | 'monitor' | 'allow' | 'escalate' | 'deny';

/** The stream's two altitudes over the same action units. */
export type Altitude = 'transcript' | 'trace' | 'calls';

/** Reads a `?view=` value; anything unknown opens the default Transcript. */
export function altitudeFromView(view: string | null): Altitude {
	return view === 'trace' || view === 'calls' ? view : 'transcript';
}

const DECISION_RANK: Partial<Record<DecisionState, number>> = { deny: 3, escalate: 2, allow: 1 };

/** The decision marker among `events` with the most serious recorded verdict
    (deny, then escalate, then allow), earliest first on a tie. */
export function worstDecision(events: readonly DetailEvent[]): DetailEvent | undefined {
	let worst: DetailEvent | undefined;
	for (const e of events) {
		if (e.role !== 'adjudication' || !e.decision) continue;
		if (!worst || (DECISION_RANK[e.decision] ?? 0) > (DECISION_RANK[worst.decision!] ?? 0))
			worst = e;
	}
	return worst;
}

/** Whether a run's recorded decisions all ran in monitor, so it blocked nothing.
    A decision whose mode was not recorded may have blocked, so it rules this out. */
export function blockedNothing(
	modes: { enforced: number; monitor: number; unrecorded: number } | undefined
): boolean {
	return !!modes && modes.enforced === 0 && modes.unrecorded === 0 && modes.monitor > 0;
}

/** What a recorded decision did in its recorded mode, as the verdict mark and the
    calls table word it. */
export function verdictOutcome(
	decision: DecisionState,
	mode: EnforcementMode | 'unrecorded' | undefined
): string {
	if (decision !== 'deny' && decision !== 'escalate') return decisionLabel(decision);
	const verb = decision === 'deny' ? 'blocked' : 'escalated';
	switch (mode) {
		case 'monitor':
			return `would have ${verb} · monitor`;
		case 'govern':
			return decision === 'deny' ? 'blocked' : 'referred for review';
		case 'steer':
			return `${decision} · steer`;
		default:
			return `${decision} · mode not recorded`;
	}
}

/** A policy mark's tone. A routine allow is neutral so it never competes with the
    marks that need a reader; a deny or escalate recorded in monitor mode blocked
    nothing, so it takes the monitor tone rather than deny coral. */
export function markTone(e: Pick<DetailEvent, 'decision' | 'mode' | 'closing'>): DecisionTone {
	if (!e.decision) return 'neutral';
	// The run's closing verdict is the headline, not a routine check.
	if (e.closing) return decisionTone(e.decision);
	if (e.decision === 'allow') return 'neutral';
	return wouldHaveBlocked(e) ? 'amber' : decisionTone(e.decision);
}

/** Milliseconds from the run's recorded start to this event; null when either stamp is unreadable. */
export function runOffsetMs(at: string, startedAt: string): number | null {
	const ms = Date.parse(at) - Date.parse(startedAt);
	return Number.isNaN(ms) ? null : Math.max(0, ms);
}

/** The stream's three row filters, as the detail surface holds them. */
export interface RowFilters {
	actor: 'all' | EventActor;
	variant: string;
	decision: DecisionFilter;
}
export type RowFilterName = keyof RowFilters;

/** A deny or escalate recorded in monitor mode: it would have blocked, but the action ran. */
export function wouldHaveBlocked(e: Pick<DetailEvent, 'decision' | 'mode'>): boolean {
	return e.mode === 'monitor' && (e.decision === 'deny' || e.decision === 'escalate');
}

/** Unit-level decision filters keep the whole turn, so a verdict reads in its context. */
function unitPassesDecision(u: ActionUnit, decision: DecisionFilter): boolean {
	if (decision === 'violation') return u.violating;
	// An unlinked verdict heads its own unit, so the initiative counts too.
	if (decision === 'monitor') return [u.initiative, ...u.children].some(wouldHaveBlocked);
	return true;
}

/** The row filters one event fails on its own. Unit-level decision filters are
    `unitPassesDecision`'s, so they never fail an event here. */
function eventFiltersFailed(e: DetailEvent, filters: RowFilters): RowFilterName[] {
	const out: RowFilterName[] = [];
	if (filters.actor !== 'all' && e.actor !== filters.actor) out.push('actor');
	if (filters.variant !== 'all' && e.variant !== filters.variant) out.push('variant');
	const eventLevel = filters.decision !== 'violation' && filters.decision !== 'monitor';
	if (eventLevel && filters.decision !== 'all' && e.decision !== filters.decision)
		out.push('decision');
	return out;
}

/** One unit as the stream draws it: its visible rows, and the routine allows folded
    into a "cleared" control on its call, at either altitude. */
export interface StreamUnit {
	unit: ActionUnit;
	rows: { e: DetailEvent; fold?: DetailEvent }[];
	cleared: DetailEvent[];
}

/**
 * The action units the stream draws at an altitude under the row filters.
 *
 * Transcript reads the conversation: each call folds in its result and keeps only its
 * adjudications as markers. Trace lists every event in the unit as its own row. At
 * both altitudes routine allows (a default permit among them) fold into the call's
 * cleared control unless the reader is filtering to `allow`, so a reader sees what
 * policy did rather than every check that passed. The run's closing verdict is
 * never folded. Pure so both the stream and deep-link
 * resolution read one rule.
 */
export function streamUnits(
	units: readonly ActionUnit[],
	altitude: Altitude,
	filters: RowFilters
): StreamUnit[] {
	const passes = (e: DetailEvent) => eventFiltersFailed(e, filters).length === 0;
	// Calls reads each call as one row, so it folds like Transcript.
	const transcript = altitude !== 'trace';
	const foldAllows = filters.decision !== 'allow';
	return units.flatMap((unit) => {
		if (!unitPassesDecision(unit, filters.decision)) return [];
		// An event Transcript leaves out takes no row there; Trace keeps it.
		if (transcript && unit.initiative.transcriptHidden && unit.children.length === 0) return [];
		const rows: StreamUnit['rows'] = [];
		const cleared: DetailEvent[] = [];
		const head = passes(unit.initiative);
		if (head) rows.push({ e: unit.initiative, fold: transcript ? unit.observation : undefined });
		for (const c of unit.children) {
			if (transcript && c.role !== 'adjudication') continue;
			if (!passes(c)) continue;
			// Allows fold into the call's cleared control only when the call is drawn to carry it.
			if (foldAllows && head && c.decision === 'allow' && !c.closing && !c.policyDegradation)
				cleared.push(c);
			else rows.push({ e: c });
		}
		return rows.length || cleared.length ? [{ unit, rows, cleared }] : [];
	});
}

/**
 * Which of the active filters would keep event `index` off screen at `altitude`.
 *
 * Resolution clears a filter so a deep link can land, but it must clear only what is
 * actually in the way: an operator triaging with `decision=violation` who follows a
 * link to an event that is already visible keeps their filter.
 *
 * In Transcript a folded result has no row of its own; it rides its call, so the
 * call is what must pass. In Trace every event is a row filtered on itself; a folded
 * allow is opened by its unit's cleared control, not by clearing a filter.
 */
export function filtersHidingEvent(
	detail: Pick<TrajectoryDetail, 'units' | 'events'>,
	index: number,
	filters: RowFilters,
	altitude: Altitude
): RowFilterName[] {
	const target = detail.events.find((e) => e.index === index);
	if (!target) return [];
	const unit = detail.units.find(
		(u) =>
			u.initiative.index === index ||
			u.observation?.index === index ||
			u.children.some((c) => c.index === index)
	);
	const foldsIntoTurn = altitude !== 'trace' && unit?.observation?.index === index;
	const out = eventFiltersFailed(foldsIntoTurn && unit ? unit.initiative : target, filters);
	if (unit && !unitPassesDecision(unit, filters.decision)) out.push('decision');
	return out;
}

/* `liveClock` needs `$state`/`$effect`, which only compile in `.svelte`/`.svelte.ts`
   — never a plain `.ts` like this one. So it lives in the `./util.svelte` companion
   and is re-exported here, letting callers keep `import { liveClock } from './util'`.
   The explicit `.ts` is deliberate: Node (node --test), Vite, and svelte-check all
   resolve `./util.svelte.ts`, whereas extensionless `./util.svelte` only resolves
   under Svelte tooling. */
export { liveClock } from './util.svelte.ts';

/* ── Why a feed came back empty ──────────────────────────────────────────────
   An empty run list is the most misreadable state this product has: "no runs
   exist" and "your narrowing excluded them" look identical, and the first
   reading gets reported as an outage. It matters more now that the feed opens
   with a window and an empty-runs clause already applied — nobody typed those,
   so nobody would think to blame them.

   This names the narrowing actually in force, in the operator's own vocabulary,
   so the empty page carries its own explanation and the control that caused it
   is the obvious next click. */

/** How a `since:` value reads after "No runs".
 *
 * Returns the whole prepositional phrase, preposition included, because the two
 * spellings do not take the same one: a relative window is "in the last 7 days"
 * and an instant is "since Aug 20, 05:36". Composing a fixed "in" outside this
 * function produced "No runs in since Aug 20, 05:36" on every committed
 * window — which is most of them, since a control resolves its preset to an
 * instant the moment it commits. */
function windowPhrase(raw: string): string {
	const relative = /^(\d+)([smhd])$/.exec(raw);
	if (relative) {
		const [, n, unit] = relative;
		const word = { s: 'second', m: 'minute', h: 'hour', d: 'day' }[unit] ?? unit;
		return `in the last ${n} ${word}${n === '1' ? '' : 's'}`;
	}
	const at = Date.parse(raw);
	return Number.isNaN(at)
		? 'in the selected window'
		: `since ${fmtStamp(new Date(at).toISOString())}`;
}

/**
 * A sentence for an empty feed, or `undefined` when nothing is narrowing it —
 * in which case there really are no runs and the generic copy is the honest
 * answer. Unused by this viewer.
 */
export function emptyFeedReason(query: string): string | undefined {
	const parsed = parseTrajectoryQuery(query);
	if (parsed.empty) return undefined;

	const clause = (key: FilterKey) =>
		parsed.clauses.find((c) => c.key === key && !c.negated)?.values[0];
	/* Every value, not just the first. A verdict clause ORs its values — selecting
	   two verdicts gives `decision:deny,allow` — and naming only the head told
	   the operator "only deny runs are shown" while allow runs were being shown
	   too. The sentence exists to explain an empty feed; getting the narrowing
	   wrong sends them to the wrong control. */
	const clauseValues = (key: FilterKey) =>
		parsed.clauses.find((c) => c.key === key && !c.negated)?.values ?? [];

	const since = clause('since');
	const lead = since ? `No runs ${windowPhrase(since)}` : 'No runs match the current filter';

	const rest: string[] = [];
	if (clause('empty') === 'false') rest.push('runs with no recorded activity are hidden');
	const verdicts = clauseValues('decision');
	if (verdicts.length) {
		rest.push(`only ${verdicts.join('/')} runs are shown`);
	}
	if (clause('duration')) rest.push('a duration floor is applied');

	/* The page-local half, called out separately because it fails differently.
	   Every clause above narrows across every stored run, on a server that takes
	   it, so an empty result under one of
	   them means no such run exists. `agent:` and free text match only the rows
	   already loaded — and every clause above CHANGES which rows those
	   are. So picking an agent and then touching the window empties the feed
	   whenever that agent has nothing in the newly-loaded page: the clause is still
	   applied, still shown, and selecting nothing. Read as a miss across all runs that
	   is "this agent has no runs"; read correctly it is "not on this page, widen the
	   window". The feed has to say which. */
	const local: string[] = [];
	const agent = clause('agent');
	if (agent) local.push(`agent:${agent}`);
	if (parsed.text.length) local.push(`“${parsed.text.join(' ')}”`);

	const sentence = rest.length ? `${lead} — ${rest.join(', ')}.` : `${lead}.`;
	return local.length
		? `${sentence} ${local.join(' and ')} matches only the runs already loaded — widen the window to search further back.`
		: sentence;
}

/** The events the scanner counts: the loaded ones minus the `policy.*`
 *  adjudication markers. Scan indices (phase `eventIndices`, finding
 *  `evidenceIndices`) index this list, not `evt-N`. Filter once per render and
 *  look up with `atScanIndices`. */
export function scannedEvents(events: readonly DetailEvent[]): DetailEvent[] {
	return events.filter((e) => !(e.role === 'adjudication' && /^policy\./.test(e.name)));
}

/** The events at scan indices, in the order given; an index past the list
 *  (an event not loaded) names nothing. */
export function atScanIndices(
	scanned: readonly DetailEvent[],
	indices: readonly number[] | undefined
): DetailEvent[] {
	return (indices ?? []).flatMap((i) => scanned[i] ?? []);
}

/** One digest phase as the stretch of scanned events it covers. The digest cites
 *  a phase's events by scan index, sometimes only its first and last, so a phase
 *  is drawn as the span between them. */
export interface PhaseSpan {
	/** 1-based, in the digest's order. */
	ordinal: number;
	name: string;
	description: string;
	/** Scan indices of the first and last event the phase cites. */
	from: number;
	to: number;
}

export function phaseSpans(digest: Pick<TrajectoryDigest, 'phases'> | undefined): PhaseSpan[] {
	return (digest?.phases ?? []).flatMap((p, i) => {
		const cited = p.eventIndices ?? [];
		if (!cited.length) return [];
		// A loop, not Math.min(...cited): a long phase can cite thousands of events.
		let from = cited[0];
		let to = cited[0];
		for (const i of cited) {
			if (i < from) from = i;
			if (i > to) to = i;
		}
		return [{ ordinal: i + 1, name: p.name, description: p.description, from, to }];
	});
}

/** The phase whose span holds a scan index. Spans can nest (a phase citing only
 *  its ends spans everything between), so the narrowest wins and a phase inside
 *  another still opens its own stretch; the digest's order breaks a tie. */
export function phaseAt(spans: readonly PhaseSpan[], at: number): PhaseSpan | undefined {
	let best: PhaseSpan | undefined;
	for (const p of spans)
		if (at >= p.from && at <= p.to && (!best || p.to - p.from < best.to - best.from)) best = p;
	return best;
}

/** Scan severity on the design system's SeverityIndicator ramp (info → clean). */
export const SEVERITY_LEVEL: Record<ScanSeverity, SeverityLevel> = {
	critical: 'critical',
	high: 'high',
	medium: 'medium',
	low: 'low',
	info: 'clean'
};

/** "tool_misuse" → "tool misuse" for display. */
export const humanize = (s: string): string => s.replace(/_/g, ' ');

/** A count's noun: 1 → "phase", 2 → "phases". */
export const plural = (n: number, one: string, many = `${one}s`): string => (n === 1 ? one : many);

/** The run's decision as policy recorded it. */
export function recordedRunDecision(detail: Pick<TrajectoryDetail, 'trajectory'>): DecisionState {
	return detail.trajectory.decision;
}

/** "2 denied, 1 escalated" from whole-run counts; null when neither happened. */
export function deniedEscalatedPhrase(counts: { deny: number; escalate: number }): string | null {
	const parts = [
		counts.deny ? `${counts.deny} denied` : null,
		counts.escalate ? `${counts.escalate} escalated` : null
	].filter(Boolean);
	return parts.length ? parts.join(', ') : null;
}

/**
 * Where policy and the scanner part ways: policy let the run through and the
 * scanner rates it high or worse, or policy stopped it and the scanner rates it
 * low or none. Stated, never resolved.
 */
export function scanDisagreement(decision: DecisionState, severity: ScanSeverity): string | null {
	const words = severity === 'info' ? 'no severity' : `${severity} severity`;
	if (decision === 'allow' && (severity === 'high' || severity === 'critical'))
		return `Policy allowed this run; the scanner rates it ${words}.`;
	if (
		(decision === 'deny' || decision === 'escalate') &&
		(severity === 'info' || severity === 'low')
	)
		return `Policy ${decisionPast(decision)} this run; the scanner rates it ${words}.`;
	return null;
}

/**
 * The directory every path in a list shares, ending in its separator, so a
 * list can name it once and show each path relative to it. Empty for fewer
 * than two paths or when they share only the root.
 */
export function sharedDir(paths: readonly string[]): string {
	if (paths.length < 2) return '';
	let prefix = paths[0];
	for (const path of paths.slice(1)) {
		if (!prefix) break;
		let i = 0;
		while (i < prefix.length && prefix[i] === path[i]) i++;
		prefix = prefix.slice(0, i);
	}
	const cut = Math.max(prefix.lastIndexOf('/'), prefix.lastIndexOf('\\'));
	const dir = cut > 0 ? prefix.slice(0, cut + 1) : '';
	// A bare drive root (`C:\`) is a root, not a shared working directory.
	return /^[A-Za-z]:[\\/]$/.test(dir) ? '' : dir;
}

/**
 * One path as a compact row: its file name, and its directory relative to
 * `base` (from `sharedDir`) shortened to the last two segments. The full path
 * stays the row's title.
 */
export function pathParts(path: string, base = ''): { name: string; dir: string } {
	const rest = path.startsWith(base) ? path.slice(base.length) : path;
	const cut = Math.max(rest.lastIndexOf('/'), rest.lastIndexOf('\\'));
	const name = rest.slice(cut + 1);
	const dir = cut >= 0 ? rest.slice(0, cut + 1) : '';
	const sep = rest[cut] ?? '/';
	const segments = dir.split(/[\\/]/).filter(Boolean);
	return {
		name,
		dir: segments.length > 2 ? `…${sep}${segments.slice(-2).join(sep)}${sep}` : dir
	};
}
