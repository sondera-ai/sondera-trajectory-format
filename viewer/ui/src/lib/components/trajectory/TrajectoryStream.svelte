<script lang="ts">
	/* The run's event stream at one of two altitudes over the same action units and
	   the same components (event/):

	     • Transcript — what the agent did and what stopped it: a card per call.
	     • Trace — what happened, in record order: a row per event.

	   One toolbar reframes it: altitude, Payloads, cleared checks, and the role, type
	   and decision filters. Find, focus and disclosure are shared per event, so
	   switching altitude keeps the reader's place. */
	import Braces from '@lucide/svelte/icons/braces';
	import Diamond from '@lucide/svelte/icons/diamond';
	import Check from '@lucide/svelte/icons/check';
	import ChevronDown from '@lucide/svelte/icons/chevron-down';
	import ShieldCheck from '@lucide/svelte/icons/shield-check';
	import {
		VARIANT_LABEL,
		type EventActor,
		type TrajectoryDetail
	} from '$lib/mock/trajectory-detail';
	import {
		phaseAt,
		phaseSpans,
		scannedEvents,
		streamUnits,
		type Altitude,
		type DecisionFilter,
		type PhaseSpan,
		type TrajUI
	} from './util';
	import {
		worstFirst,
		type TrajectoryDigest,
		type TrajectoryScan,
		type TrajectorySignal
	} from '$lib/types';
	import PhaseHeader from './event/PhaseHeader.svelte';
	import { tick, untrack } from 'svelte';
	import type { PolicyLink } from '$lib/trajectories/policy-link';
	import { Button } from '$lib/components/ui/button';
	import {
		DropdownMenu,
		DropdownMenuContent,
		DropdownMenuItem,
		DropdownMenuTrigger
	} from '$lib/components/ui/dropdown-menu';
	import { PillFilter } from '$lib/components/ui/pill-filter';
	import { Segmented } from '$lib/components/ui/segmented';
	import { TooltipProvider } from '$lib/components/ui/tooltip';
	import UnitFrame from './event/UnitFrame.svelte';
	import { flagEvents, setStreamContext } from './event/stream-context';
	import CallsTable from './CallsTable.svelte';
	import type { EventReaderProgress } from '$lib/trajectories/event-windows';
	import {
		deriveEventsEmptyState,
		LEDGER_LOAD_ERROR_MESSAGE,
		type EventsEmptyState
	} from '$lib/trajectories/ledger-state';

	let {
		detail,
		ui,
		query = '',
		activeIndex = -1,
		altitude = $bindable('transcript'),
		// Run-wide disclosure, owned by the detail surface so this toolbar and its
		// keyboard shortcuts flip the same baseline. 'payloads' opens every body.
		reveal = $bindable('summary'),
		// Owned upstream because a filter can hide the event a deep link is landing
		// on, and resolution has to be able to clear it.
		actorFilter = $bindable('all'),
		variantFilter = $bindable('all'),
		decisionFilter = $bindable('all'),
		clearedShown = $bindable(false),
		// Trace shows each event's judged read under its row by default; a reader
		// auditing the record alone can fold them away. Owned upstream so one toolbar
		// control reaches every loaded window. Transcript always shows them.
		judgedShown = $bindable(true),
		scanOffset = 0,
		showToolbar = true,
		showDecisions = true,
		showStreaming = true,
		domNamespace = '',
		progress,
		emptyState,
		ledgerRetry,
		onShownCount,
		onFocus,
		scan,
		digest,
		policyLink
	}: {
		detail: TrajectoryDetail;
		ui: TrajUI;
		query?: string;
		activeIndex?: number;
		altitude?: Altitude;
		reveal?: 'summary' | 'payloads';
		actorFilter?: 'all' | EventActor;
		variantFilter?: string;
		decisionFilter?: DecisionFilter;
		clearedShown?: boolean;
		judgedShown?: boolean;
		/** The run-wide scan index of this window's first scanned event: one source
		    row is one scanned event, so a window starting at source row N starts at
		    scan index N. Zero for a stream that starts at the run's first event. */
		scanOffset?: number;
		showToolbar?: boolean;
		/** Viewer: the policy-decision chips and the Cleared toggle. Off where the
		    stream carries no decisions (STF engine decisions read in their own lanes). */
		showDecisions?: boolean;
		/** Row-level streaming requires a real cursor. Pages pass false when run
		    status alone does not identify unsettled rows. */
		showStreaming?: boolean;
		domNamespace?: string;
		/** Source-event progress for the single visible toolbar. */
		progress?: EventReaderProgress;
		/** Why this stream is empty, when it is. Only the owning surface knows whether
		    the initial event read failed. */
		emptyState?: EventsEmptyState;
		ledgerRetry?: { loading?: boolean; onRetry: () => void };
		/** Reports this stream's rendered row count, and the count with no filter,
		    to the page-level toolbar, which sums them across loaded windows. */
		onShownCount?: (shown: number, unfiltered: number) => void;
		onFocus: (address: string) => void;
		/** The run's behavioral scan, whose findings are shown on the events they cite. */
		scan?: TrajectoryScan;
		/** The run's digest, whose phases open the stretches of the stream they cover. */
		digest?: TrajectoryDigest;
		/** Where a policy handle links and what it is called. */
		policyLink: (handle: string) => PolicyLink;
	} = $props();

	/* Scan indices (digest phases, finding evidence) count the scanned events
	   run-wide, as the scan reads them; an index outside the loaded events names
	   nothing. */
	const scanned = $derived(scannedEvents(detail.events));
	const scanIndexOf = $derived(new Map(scanned.map((e, i) => [e.index, scanOffset + i])));
	const atScanIndex = (i: number) => scanned[i - scanOffset];
	const phases = $derived(phaseSpans(digest));

	/* Each run-scan finding on every scan index it cites, worst first. Keyed by scan
	   index, it depends only on the scan, so loading more events never rebuilds it
	   and each event keeps the same list. */
	const findingsByScanIndex = $derived.by(() => {
		const byIndex = new Map<number, TrajectorySignal[]>();
		for (const sig of scan?.signals ?? [])
			for (const i of new Set(sig.evidenceIndices ?? [])) {
				const list = byIndex.get(i);
				if (list) list.push(sig);
				else byIndex.set(i, [sig]);
			}
		for (const list of byIndex.values()) list.sort(worstFirst);
		return byIndex;
	});
	const NO_FINDINGS: readonly TrajectorySignal[] = [];

	setStreamContext({
		findingsAt: (index) => {
			const at = scanIndexOf.get(index);
			return (at != null && findingsByScanIndex.get(at)) || NO_FINDINGS;
		},
		get showJudged() {
			return altitude === 'transcript' || judgedShown;
		},
		get altitude() {
			return altitude;
		},
		get ui() {
			return ui;
		},
		get query() {
			return query;
		},
		get activeIndex() {
			return activeIndex;
		},
		get reveal() {
			return reveal;
		},
		get trajectoryId() {
			return detail.trajectory.id;
		},
		get startedAt() {
			return detail.trajectory.startedAt;
		},
		get domNamespace() {
			return domNamespace;
		},
		get settledThrough() {
			return showStreaming && detail.isLive ? detail.liveCursor - 1 : Infinity;
		},
		onFocus: (address: string) => onFocus(address),
		policyLink: (handle: string) => policyLink(handle)
	});

	/* Per-unit override of the cleared baseline; a click wins either way. */
	let clearedOpen = $state<Record<string, boolean>>({});

	const filters = $derived({
		actor: actorFilter,
		variant: variantFilter,
		decision: decisionFilter
	});
	const groups = $derived(streamUnits(detail.units, altitude, filters));
	/* The digest phase opening each drawn unit, by its initiative's scan index, kept
	   only where it changes so a phase reads as one stretch. A unit the digest places
	   in no phase opens a "no phase" stretch once phases exist. */
	const phaseOpens = $derived.by(() => {
		const opens = new Map<string, PhaseSpan | undefined>();
		if (!phases.length) return opens;
		let previous: PhaseSpan | undefined | null = null;
		for (const g of groups) {
			const at = scanIndexOf.get(g.unit.initiative.index);
			const phase = at == null ? undefined : phaseAt(phases, at);
			if (phase !== previous) opens.set(g.unit.id, phase);
			previous = phase;
		}
		return opens;
	});
	const count = (gs: typeof groups) => gs.reduce((n, g) => n + g.rows.length + g.cleared.length, 0);
	const shownCount = $derived(count(groups));
	/* Depends only on the units and altitude, so a filter change never re-runs it. */
	const unfilteredCount = $derived(
		count(streamUnits(detail.units, altitude, { actor: 'all', variant: 'all', decision: 'all' }))
	);
	$effect(() => onShownCount?.(shownCount, unfilteredCount));

	const filtersAreActive = $derived(
		actorFilter !== 'all' || variantFilter !== 'all' || decisionFilter !== 'all'
	);
	/* Hide by default, count always: across every loaded window when the page sums
	   them, else this stream's own. */
	const hiddenCount = $derived(
		filtersAreActive ? (progress?.hiddenRowCount ?? unfilteredCount - shownCount) : 0
	);

	/* Which unit holds the focused event, so a focus move re-renders one unit. */
	const unitOfEvent = $derived(
		new Map(detail.units.flatMap((u) => [u.initiative, ...u.children].map((e) => [e.index, u.id])))
	);
	const focusUnit = $derived(unitOfEvent.get(ui.focusedIndex));
	const activeUnit = $derived(unitOfEvent.get(activeIndex));

	/* Trace rows are collapsed, so moving to a find match opens it: the hit may sit
	   in its body or judged read. A reader's own collapse (an explicit false) wins. */
	$effect(() => {
		const i = activeIndex;
		if (altitude !== 'trace' || !query || i < 0) return;
		untrack(() => {
			if (ui.expanded[i] === undefined) ui.expanded[i] = true;
		});
	});

	/* Hover and focus flag only their matching elements (and the lanes do the same). */
	let streamRoot = $state<HTMLElement>();
	$effect(() => {
		const flags = { 'data-hovered': ui.hoveredIndex, 'data-focused': ui.focusedIndex };
		const root = streamRoot;
		void groups;
		void altitude;
		if (root) void tick().then(() => flagEvents(root, flags));
	});
	function clearFilters() {
		actorFilter = 'all';
		variantFilter = 'all';
		decisionFilter = 'all';
	}

	const streamEmptyState = $derived(
		emptyState ??
			deriveEventsEmptyState({
				initialLedger: 'ok',
				loadedWindowCount: 1,
				totalSize: detail.events.length,
				filtersActive: filtersAreActive
			})
	);
	const ledgerFailed = $derived(streamEmptyState === 'ledger-error');

	const ALTITUDES = [
		{ value: 'transcript', label: 'Transcript' },
		{ value: 'trace', label: 'Trace' }
	];
	/* Trace reads every event, or one table row per call ("Calls"). */
	const TRACE_ROWS = [
		{ value: 'trace', label: 'Every event' },
		{ value: 'calls', label: 'Per call' }
	];
	const ACTORS: ('all' | EventActor)[] = ['all', 'user', 'assistant', 'tool', 'system'];
	const variants = $derived(['all', ...Object.keys(VARIANT_LABEL)]);
	const variantLabel = (v: string) =>
		v === 'all' ? 'all' : (VARIANT_LABEL[v as keyof typeof VARIANT_LABEL] ?? v);
	const DECISIONS: { value: DecisionFilter; label: string; title: string }[] = [
		{ value: 'all', label: 'all', title: 'Every decision' },
		{ value: 'violation', label: 'violations', title: 'Turns with a deny or escalate' },
		{
			value: 'monitor',
			label: 'would have blocked',
			title: 'Turns with a deny or escalate recorded in monitor mode: the action still ran'
		},
		{ value: 'allow', label: 'allow', title: 'Allowed checks' },
		{ value: 'escalate', label: 'escalate', title: 'Escalated checks' },
		{ value: 'deny', label: 'deny', title: 'Denied checks' }
	];

	// Below the run's slim summary bar while it shows.
	const TOOLBAR_TOP = 'var(--trajectory-pinned, 4.5rem)';
	let toolbarHeight = $state(0);
	const eventScrollMarginTop = $derived(
		showToolbar ? `calc(${TOOLBAR_TOP} + ${toolbarHeight}px + 0.25rem)` : '0px'
	);
</script>

{#snippet menu(
	label: string,
	value: string,
	options: string[],
	text: (v: string) => string,
	set: (v: string) => void
)}
	<DropdownMenu>
		<DropdownMenuTrigger>
			{#snippet child({ props })}
				<Button {...props} variant="ghost" class="border-border border" active={value !== 'all'}>
					<span class="text-fg-subtle">{label}</span>
					{text(value)}
					<ChevronDown class="size-3" />
				</Button>
			{/snippet}
		</DropdownMenuTrigger>
		<DropdownMenuContent align="start">
			{#each options as o (o)}
				<DropdownMenuItem onSelect={() => set(o)}>
					<span class="flex-1">{text(o)}</span>
					{#if o === value}<Check class="text-brand-electric! size-3" />{/if}
				</DropdownMenuItem>
			{/each}
		</DropdownMenuContent>
	</DropdownMenu>
{/snippet}

<!-- No toolbar on a failed ledger read: its filters would act on nothing. -->
{#if showToolbar && !ledgerFailed}
	<div
		data-testid="trajectory-toolbar"
		bind:clientHeight={toolbarHeight}
		style:top={TOOLBAR_TOP}
		class="bg-panel/85 shadow-elev-2 sticky z-10 mb-3 flex flex-col gap-2 rounded-sm px-2.5 py-2 font-sans text-xs backdrop-blur-sm"
	>
		<div class="flex flex-wrap items-center gap-2">
			<Segmented
				items={ALTITUDES}
				bind:value={
					() => (altitude === 'calls' ? 'trace' : altitude), (v) => (altitude = v as Altitude)
				}
				aria-label="Stream altitude"
			/>
			{#if altitude !== 'transcript'}
				<Segmented
					size="sm"
					items={TRACE_ROWS}
					bind:value={() => altitude, (v) => (altitude = v as Altitude)}
					aria-label="Trace rows"
				/>
			{/if}
			<Button
				variant="ghost"
				active={reveal === 'payloads'}
				onclick={() => (reveal = reveal === 'payloads' ? 'summary' : 'payloads')}
				class="border-border border"
				aria-pressed={reveal === 'payloads'}
				title="Open every event's recorded prompts and tool input and output"
			>
				<Braces class="size-3.5" />
				Payloads
			</Button>
			{#if showDecisions}<Button
					variant="ghost"
					active={clearedShown}
					onclick={() => {
						clearedShown = !clearedShown;
						clearedOpen = {};
					}}
					class="border-border border"
					aria-pressed={clearedShown}
					title="Show every call's cleared policy checks (default permits and other allows)"
				>
					<ShieldCheck class="size-3.5" />
					Cleared
				</Button>{/if}
			{#if altitude !== 'transcript'}
				<Button
					variant="ghost"
					active={judgedShown}
					onclick={() => (judgedShown = !judgedShown)}
					class="border-border border"
					aria-pressed={judgedShown}
					title="Show the scanner's read and run-scan findings under each event"
				>
					<Diamond class="size-3.5" />
					Judged
				</Button>
			{/if}
			{@render menu(
				'Role',
				actorFilter,
				ACTORS,
				(v) => v,
				(v) => (actorFilter = v as 'all' | EventActor)
			)}
			{@render menu('Type', variantFilter, variants, variantLabel, (v) => (variantFilter = v))}
			<span class="text-fg-subtle ml-auto flex items-center gap-2 font-mono tabular-nums">
				{#if hiddenCount > 0}
					<span data-testid="hidden-count">{hiddenCount} hidden</span>
					<button
						type="button"
						class="text-brand-electric font-sans hover:underline"
						onclick={clearFilters}>Clear</button
					>
					<span aria-hidden="true">·</span>
				{/if}
				{#if progress?.matchingRowCount != null}
					{progress.matchingRowCount} matching · {progress.loadedSourceCount} of {progress.totalSize}
					loaded
				{:else if progress}
					{progress.loadedSourceCount} of {progress.totalSize} events loaded
				{:else}
					{detail.events.length} events
				{/if}
			</span>
		</div>
		{#if showDecisions}<div
				class="flex flex-wrap items-center gap-1"
				role="group"
				aria-label="Decision"
			>
				{#each DECISIONS as d (d.value)}
					<PillFilter
						value={d.value}
						size="sm"
						selected={decisionFilter === d.value}
						title={d.title}
						onclick={() => (decisionFilter = d.value)}
					>
						{d.label}
					</PillFilter>
				{/each}
			</div>{/if}
	</div>
{/if}

<TooltipProvider delayDuration={200}>
	{#if ledgerFailed}
		<div
			class="border-hairline bg-well/30 text-fg-muted mx-3 my-6 flex flex-col items-start gap-2 rounded-md border p-3 font-mono text-xs"
			role="alert"
		>
			<span class="text-foreground">Events unavailable</span>
			<span>{LEDGER_LOAD_ERROR_MESSAGE}</span>
			{#if ledgerRetry}
				<Button
					variant="outline"
					loading={ledgerRetry.loading}
					onclick={() => ledgerRetry?.onRetry()}
				>
					Retry
				</Button>
			{/if}
		</div>
	{:else if shownCount === 0}
		<div class="text-fg-subtle px-3 py-10 text-center font-sans text-sm">
			{streamEmptyState === 'filtered-empty'
				? 'No events match these filters.'
				: 'No events recorded for this run.'}
		</div>
	{:else}
		{#if altitude === 'calls'}
			<div
				bind:this={streamRoot}
				style:--stream-scroll-mt={eventScrollMarginTop}
				data-testid="trajectory-stream"
				data-altitude={altitude}
			>
				<CallsTable
					{groups}
					{phaseOpens}
					{digest}
					startedAt={detail.trajectory.startedAt}
					activeIndex={query ? activeIndex : -1}
					{onFocus}
				/>
			</div>
		{:else}
			<div
				class="flex flex-col"
				class:stream-transcript={altitude === 'transcript'}
				class:stream-trace={altitude === 'trace'}
				style:--stream-scroll-mt={eventScrollMarginTop}
				bind:this={streamRoot}
				data-testid="trajectory-stream"
				data-altitude={altitude}
			>
				{#each groups as group (group.unit.id)}
					{@const id = group.unit.id}
					{#if phaseOpens.has(id)}
						{@const phase = phaseOpens.get(id)}
						<PhaseHeader
							{phase}
							total={digest?.phases.length ?? 0}
							interim={digest?.interim ?? false}
							first={phase && atScanIndex(phase.from)}
							last={phase && atScanIndex(phase.to)}
						/>
					{/if}
					{@const followsFocus =
						(id === focusUnit && group.cleared.some((c) => c.index === ui.focusedIndex)) ||
						(id === activeUnit && group.cleared.some((c) => c.index === activeIndex))}
					<UnitFrame
						{group}
						focusIndex={id === focusUnit ? ui.focusedIndex : null}
						clearedOpen={followsFocus || (clearedOpen[id] ?? clearedShown)}
						onToggleCleared={() => (clearedOpen[id] = !(clearedOpen[id] ?? clearedShown))}
					/>
				{/each}
			</div>
		{/if}
	{/if}
</TooltipProvider>

<style>
	/* Transcript shares the page's edges with the toolbar, lanes and Trace; prose
	   keeps its own reading measure inside a turn, machine text takes the width.
	   The cap only stops a very wide screen stretching a turn into one line. */
	.stream-transcript {
		gap: calc(var(--spacing) * 3);
		width: 100%;
		max-width: var(--container-6xl);
	}
	.stream-trace {
		border: 1px solid var(--hairline);
		border-radius: var(--radius-md);
		overflow: hidden;
	}
</style>
