<script lang="ts">
	/**
	 * One trajectory: the run header and event stream over the STF store, the
	 * label and engine lanes beside it, and the layer inspector for the focused
	 * event. Events load in windows of 250. Mount one per trajectory (key it on
	 * the trajectory's name).
	 */
	import { onMount, tick } from 'svelte';
	import { BackLink } from '$lib/components/ui/back-link';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Callout } from '$lib/components/ui/callout';
	import { Eyebrow } from '$lib/components/ui/eyebrow';
	import { Kbd } from '$lib/components/ui/kbd';
	import { KeyValue, type KeyValuePair } from '$lib/components/ui/key-value';
	import RunHeader from '$lib/components/trajectory/RunHeader.svelte';
	import RunStrip from '$lib/components/trajectory/RunStrip.svelte';
	import type { SummaryProvenance } from '$lib/components/trajectory/util';
	import TrajectoryStream from '$lib/components/trajectory/TrajectoryStream.svelte';
	import {
		matchesQuery,
		newTrajUI,
		type Altitude,
		type DecisionFilter
	} from '$lib/components/trajectory/util';
	import { resolveEventIndex } from '$lib/trajectories/event-address';
	import type { EventActor } from '$lib/types';
	import FindBar from '$lib/components/viewer/FindBar.svelte';
	import LaneBoard from '$lib/components/viewer/LaneBoard.svelte';
	import LayerInspector from '$lib/components/viewer/LayerInspector.svelte';
	import PaneResizer from '$lib/components/viewer/PaneResizer.svelte';
	import RuntimeRecords from '$lib/components/viewer/RuntimeRecords.svelte';
	import { eventsFilter, type RuntimeRecords as Records } from '$lib/viewer/runtime-records';
	import {
		TOP_EVENT,
		isInteractiveTarget,
		isMacPlatform,
		isTypingTarget,
		notableLaneMarks,
		resolveTrajectoryHotkey,
		stepMarkedEvent
	} from '$lib/viewer/hotkeys';
	import { readPaneWidth, storePaneWidth } from '$lib/viewer/pane-width';
	import { streamDetail, trajectoryOf } from '$lib/viewer/detail';
	import { linkedEventId, readUntil } from '$lib/viewer/linked-event';
	import { altitudeShowing } from '$lib/viewer/model-calls';
	import { withStore } from '$lib/viewer/store-param';
	import type { EventPageView, EventView, StoreView, TrajectoryView } from '$lib/viewer/types';

	let {
		trajectory: t,
		events,
		records = null,
		store
	}: {
		trajectory: TrajectoryView;
		events: EventPageView;
		/** Runtime records, hidden or shown; null when there are none. Every
		    window reads with the first one's filter. */
		records?: Records | null;
		store: StoreView | null;
	} = $props();
	const filter = $derived(eventsFilter(records));

	// svelte-ignore state_referenced_locally — the first window seeds the list; later windows append
	let loaded = $state<EventView[]>(events.events);
	// svelte-ignore state_referenced_locally
	let nextPage = $state(events.nextPageToken);
	let loading = $state(false);
	let failure = $state<string | null>(null);
	/** A lane mark's event while its window loads; then the stream's focus. */
	let pending = $state<string | null>(null);

	const ui = $state(newTrajUI(-1));
	let altitude = $state<Altitude>('transcript');
	let reveal = $state<'summary' | 'payloads'>('summary');
	let actorFilter = $state<'all' | EventActor>('all');
	let variantFilter = $state('all');
	let decisionFilter = $state<DecisionFilter>('all');
	let clearedShown = $state(false);
	let judgedShown = $state(true);

	const trajectory = $derived(trajectoryOf(t));
	// The title is the task the source names, else its own id for the run:
	// the record's words either way.
	const provenance = $derived<SummaryProvenance | undefined>(
		t.task
			? {
					kind: 'claim',
					label: `Task · named by ${t.source}`,
					detail: "The source's own task name, as it recorded it; not what the run did."
				}
			: t.legacyId
				? {
						kind: 'claim',
						label: `Run id · given by ${t.source}`,
						detail: "The source's own id for this run; the source names no task."
					}
				: undefined
	);
	const enginesRecorded = $derived(
		[...new Set(t.engines.map((e) => (e.runProfile === 'live' ? e.mode : e.runProfile)))].join(', ')
	);
	const detail = $derived(streamDetail(trajectory, loaded));

	const facts = $derived<KeyValuePair[]>([
		{ label: 'Source', value: t.source },
		{ label: 'Source id', value: t.legacyId ?? 'not recorded' },
		{ label: 'Task', value: t.task ?? 'not recorded' },
		{ label: 'Split', value: t.datasetSplit ?? 'not set' },
		{ label: 'Status', value: t.status },
		{ label: 'Origin', value: `${t.origin} · ${t.writer}` },
		{ label: 'Started', value: t.startTime ?? 'not recorded by source' },
		{
			label: 'Records',
			value: `${t.eventCount.toLocaleString('en-US')} events · ${t.rawEventCount.toLocaleString('en-US')} raw · ${t.derivedResultCount.toLocaleString('en-US')} derived`
		},
		{ label: 'Trajectory', value: t.name },
		{ label: 'Root', value: t.root === t.name ? 'this trajectory' : t.root },
		...(t.parent ? [{ label: 'Parent', value: t.parent }] : [])
	]);

	// The inspector reads the stream's focused event, however the focus moved:
	// a click on a turn, the keyboard, or a lane mark.
	const focusedEvent = $derived.by(() => {
		if (pending) return pending;
		const eventId = detail.events[ui.focusedIndex]?.eventId;
		return eventId ? `${t.name}/events/${eventId}` : null;
	});

	let inflight: Promise<boolean> | null = null;

	/** Reads the window at `token`; `size` reads that many events at once. A
	    call while a read is in flight waits for it instead. */
	function loadPage(token: string, size?: number): Promise<boolean> {
		if (inflight) return inflight;
		inflight = readPage(token, size).finally(() => (inflight = null));
		return inflight;
	}

	async function readPage(token: string, size?: number): Promise<boolean> {
		loading = true;
		failure = null;
		try {
			const res = await fetch(
				withStore(
					`/api/events?trajectory=${encodeURIComponent(t.id)}&page=${encodeURIComponent(token)}${size ? `&size=${size}` : ''}${filter ? `&filter=${encodeURIComponent(filter)}` : ''}`,
					store?.id
				)
			);
			if (!res.ok) throw new Error(`${res.status} ${await res.text()}`);
			const page = (await res.json()) as EventPageView;
			loaded = [...loaded, ...page.events];
			nextPage = page.nextPageToken;
			return true;
		} catch (err) {
			failure = err instanceof Error ? err.message : String(err);
			return false;
		} finally {
			loading = false;
		}
	}

	async function scrollEventIntoView(index: number, block: ScrollLogicalPosition = 'nearest') {
		const event = detail.events[index];
		if (!event) return;
		await tick();
		const id = event.eventId ? `event-${event.eventId}` : `evt-${index}`;
		const reduced =
			typeof window !== 'undefined' &&
			window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
		document.getElementById(id)?.scrollIntoView({ block, behavior: reduced ? 'auto' : 'smooth' });
	}

	async function focusIndex(index: number) {
		actorFilter = variantFilter = 'all';
		decisionFilter = 'all';
		altitude = altitudeShowing(detail.events[index], altitude);
		ui.expanded[index] = true;
		ui.focusedIndex = index;
		ui.focusNonce += 1;
		await scrollEventIntoView(index, 'center');
	}

	function focusAddress(address: string) {
		const index = resolveEventIndex(detail, address);
		if (index != null) void focusIndex(index);
	}

	/** A lane mark: read up to its event (the server caps a read at 1,000
	    events), then focus it. */
	async function selectEvent(name: string, seq: number) {
		pending = name;
		const lastSeq = () => loaded.at(-1)?.seq ?? -1;
		while (lastSeq() < seq && nextPage) {
			if (!(await loadPage(nextPage, seq - lastSeq()))) break;
		}
		const eventId = name.split('/events/')[1];
		const index = detail.events.findIndex((e) => e.eventId === eventId);
		pending = null;
		if (index >= 0) await focusIndex(index);
	}

	/* ── find & keyboard navigation ──────────────────────────────────────── */
	let findOpen = $state(false);
	const mac = isMacPlatform();

	const notableMarks = $derived(notableLaneMarks(t.lanes));
	const matches = $derived(
		ui.findQuery
			? detail.events.filter((e) => matchesQuery(e, ui.findQuery)).map((e) => e.index)
			: []
	);
	const activeMatchIndex = $derived(
		matches.length ? matches[Math.min(ui.activeMatch, matches.length - 1)] : -1
	);

	function focusActiveMatch() {
		const idx = activeMatchIndex;
		if (idx < 0) return;
		ui.focusedIndex = idx;
		ui.focusNonce += 1;
		void scrollEventIntoView(idx, 'center');
	}

	function move(delta: 1 | -1) {
		if (!detail.events.length) return;
		const next =
			ui.focusedIndex < 0
				? delta > 0
					? 0
					: detail.events.length - 1
				: Math.max(0, Math.min(detail.events.length - 1, ui.focusedIndex + delta));
		ui.focusedIndex = next;
		ui.focusNonce += 1;
		void scrollEventIntoView(next, 'nearest');
	}

	function jumpTo(index: number) {
		if (!detail.events.length) return;
		const next = Math.max(0, Math.min(detail.events.length - 1, index));
		ui.focusedIndex = next;
		ui.focusNonce += 1;
		void scrollEventIntoView(next, 'center');
	}

	function jumpMark(delta: 1 | -1) {
		const currentSeq = ui.focusedIndex >= 0 ? (loaded[ui.focusedIndex]?.seq ?? null) : null;
		const target = stepMarkedEvent(notableMarks, currentSeq, delta);
		if (target) void selectEvent(target.event, target.seq);
	}

	function cycleMatch(delta: 1 | -1) {
		if (!matches.length) return;
		ui.activeMatch = (ui.activeMatch + delta + matches.length) % matches.length;
		focusActiveMatch();
	}

	/** The event a link named that this trajectory does not hold. */
	let linkMiss = $state<string | null>(null);
	/** A linked event a failed read stopped short of: focused once a later
	    read loads it. */
	let linkRetry = $state<string | null>(null);
	$effect(() => {
		if (!linkRetry) return;
		const index = detail.events.findIndex((e) => e.eventId === linkRetry);
		if (index < 0) return;
		linkRetry = null;
		void focusIndex(index);
	});

	/** The event a link names (`?event=` or `#event-<id>`): read windows up to
	    it (the server caps a read at 1,000 events), then focus it. */
	async function focusLinkedEvent(eventId: string) {
		pending = `${t.name}/events/${eventId}`;
		const at = () => detail.events.findIndex((e) => e.eventId === eventId);
		const found = await readUntil(
			() => at() >= 0,
			() => !!nextPage,
			() => loadPage(nextPage!, 1000)
		);
		pending = null;
		if (found === 'found') await focusIndex(at());
		else if (found === 'exhausted') linkMiss = eventId;
		else linkRetry = eventId;
	}

	onMount(() => {
		const linked = linkedEventId(window.location.search, window.location.hash);
		if (linked) void focusLinkedEvent(linked);
		const onTop = () => jumpTo(0);
		window.addEventListener(TOP_EVENT, onTop);
		return () => window.removeEventListener(TOP_EVENT, onTop);
	});

	function onWindowKey(e: KeyboardEvent) {
		if (e.defaultPrevented || e.isComposing) return;
		if (document.querySelector('[data-viewer-hotkeys-dialog]')) return;
		if (findOpen && e.key === 'Escape') {
			findOpen = false;
			ui.findQuery = '';
			e.preventDefault();
			return;
		}
		const action = resolveTrajectoryHotkey(e, {
			mac,
			typing: isTypingTarget(e.target),
			interactive: isInteractiveTarget(e.target)
		});
		if (!action) return;
		e.preventDefault();
		switch (action) {
			case 'find':
				findOpen = true;
				break;
			case 'next-event':
				move(1);
				break;
			case 'prev-event':
				move(-1);
				break;
			case 'next-mark':
				jumpMark(1);
				break;
			case 'prev-mark':
				jumpMark(-1);
				break;
			case 'toggle-expand':
				if (ui.focusedIndex >= 0 && ui.focusedIndex < detail.events.length) {
					ui.expanded[ui.focusedIndex] = !(ui.expanded[ui.focusedIndex] ?? reveal === 'payloads');
				}
				break;
			case 'toggle-raw':
				if (ui.focusedIndex >= 0 && ui.focusedIndex < detail.events.length) {
					const next = !(ui.deepExpanded[ui.focusedIndex] ?? reveal === 'payloads');
					ui.deepExpanded[ui.focusedIndex] = next;
					if (next) ui.expanded[ui.focusedIndex] = true;
				}
				break;
			case 'toggle-altitude':
				altitude = altitude === 'transcript' ? 'trace' : 'transcript';
				break;
			case 'next-match':
				cycleMatch(1);
				break;
			case 'prev-match':
				cycleMatch(-1);
				break;
			case 'last-event':
				jumpTo(detail.events.length - 1);
				break;
		}
	}

	const policyLink = (handle: string) => ({ href: '', label: handle, resolved: false });

	const INSPECTOR_KEY = 'stf-viewer:inspector-width';
	const INSPECTOR_DEFAULT = 484;
	let inspectorEl = $state<HTMLElement>();
	let inspectorWidth = $state(readPaneWidth(INSPECTOR_KEY) ?? INSPECTOR_DEFAULT);
	function resizeInspector(px: number) {
		inspectorWidth = px;
		storePaneWidth(INSPECTOR_KEY, px);
	}
</script>

<svelte:window onkeydown={onWindowKey} />

<FindBar
	bind:open={findOpen}
	bind:query={ui.findQuery}
	bind:activeMatch={ui.activeMatch}
	matchCount={matches.length}
	onMatchChange={focusActiveMatch}
/>

<div class="page">
	<div class="page-toolbar">
		<BackLink href={withStore('/trajectories', store?.id)}>Trajectories</BackLink>
		<span class="text-fg-muted min-w-0 truncate font-mono text-xs">{t.legacyId ?? t.name}</span>
	</div>
	<div class="reader" style:--inspector-w="{inspectorWidth}px">
		<div class="page-scroll">
			<section class="page-section" aria-label="Run">
				<RunHeader {trajectory} agentIdFallback decisionBadge={false} {provenance}>
					{#snippet badges()}
						{#if t.engines.length}
							<Badge tone="neutral" variant="outline"
								>{t.engines.length} engines · {enginesRecorded}</Badge
							>
						{/if}
					{/snippet}
				</RunHeader>
			</section>

			<section class="page-section" aria-label="Lanes">
				<LaneBoard trajectory={t} {store} focused={focusedEvent} onSelect={selectEvent} />
			</section>

			<section class="page-section" aria-label="Run shape">
				<RunStrip
					{detail}
					{ui}
					decisions={false}
					defaultWidth={t.startTime ? 'time' : 'order'}
					onFocus={focusAddress}
				/>
				{#if loaded.length < events.totalSize}
					<span class="text-fg-subtle text-xs">
						Shape of the {loaded.length.toLocaleString('en-US')} loaded events; load more below to extend
						it.
					</span>
				{/if}
				<details class="text-sm">
					<summary class="text-fg-muted focus-ring w-fit cursor-pointer rounded-sm text-xs"
						>Record · {t.source} · {t.datasetSplit ?? 'split not set'} · {t.eventCount.toLocaleString(
							'en-US'
						)} events</summary
					>
					<div class="pt-3"><KeyValue pairs={facts} layout="columns" size="sm" /></div>
				</details>
			</section>

			<section class="page-section border-b-0" aria-label="Events">
				<div class="flex items-baseline justify-between">
					<Eyebrow>Events</Eyebrow>
					<span class="text-fg-muted font-mono text-xs tabular-nums">
						{loaded.length.toLocaleString('en-US')} of {events.totalSize.toLocaleString('en-US')} loaded
					</span>
				</div>
				{#if records}
					<RuntimeRecords {records} />
				{/if}
				{#if linkMiss}
					<Callout tone="coral" title="The linked event is not in this trajectory">
						No event {linkMiss} was found among its {loaded.length.toLocaleString('en-US')} loaded events.
						Is the viewer serving the store the link was made from?
					</Callout>
				{/if}
				{#if loaded.length === 0}
					<p class="text-fg-subtle text-sm">No normalized event recorded.</p>
				{:else}
					<div class="relative" style:--trajectory-pinned="0px">
						<TrajectoryStream
							{detail}
							{ui}
							query={ui.findQuery}
							activeIndex={activeMatchIndex}
							bind:altitude
							bind:reveal
							bind:actorFilter
							bind:variantFilter
							bind:decisionFilter
							bind:clearedShown
							bind:judgedShown
							{policyLink}
							onFocus={focusAddress}
							showDecisions={false}
							showStreaming={false}
						/>
					</div>
				{/if}
				{#if failure}
					<Callout tone="coral" title="Events could not be read">{failure}</Callout>
				{/if}
				{#if nextPage}
					<div>
						<Button
							size="sm"
							variant="outline"
							disabled={loading}
							onclick={() => loadPage(nextPage)}
						>
							{loading ? 'Loading…' : 'Load the next 250 events'}
						</Button>
					</div>
				{/if}
				<div
					class="border-hairline text-fg-subtle text-2xs flex flex-wrap items-center gap-x-3 gap-y-1 border-t pt-3 font-sans"
				>
					<span class="flex items-center gap-1"
						><Kbd size="xs">j</Kbd><Kbd size="xs">k</Kbd> step</span
					>
					<span class="flex items-center gap-1"
						><Kbd size="xs">J</Kbd><Kbd size="xs">K</Kbd> marked</span
					>
					<span class="flex items-center gap-1"><Kbd size="xs">o</Kbd> expand</span>
					<span class="flex items-center gap-1"><Kbd size="xs">r</Kbd> raw</span>
					<span class="flex items-center gap-1"><Kbd size="xs">t</Kbd> transcript/trace</span>
					<span class="flex items-center gap-1"><Kbd size="xs">/</Kbd> find</span>
					<span class="flex items-center gap-1"
						><Kbd size="xs">n</Kbd><Kbd size="xs">N</Kbd> match</span
					>
					<span class="flex items-center gap-1"
						><Kbd size="xs">g</Kbd><Kbd size="xs">g</Kbd>/<Kbd size="xs">G</Kbd> top/end</span
					>
					<span class="flex items-center gap-1"><Kbd size="xs">?</Kbd> shortcuts</span>
				</div>
			</section>
		</div>

		<aside class="inspector" bind:this={inspectorEl} aria-label="Inspector">
			<PaneResizer
				size={() => inspectorEl?.offsetWidth ?? inspectorWidth}
				min={352}
				max={1100}
				invert
				value={inspectorWidth}
				label="Resize the inspector"
				onchange={resizeInspector}
				onreset={() => resizeInspector(INSPECTOR_DEFAULT)}
			/>
			<div class="page-scroll page-section border-b-0">
				<LayerInspector event={focusedEvent} store={store?.id ?? null} />
			</div>
		</aside>
	</div>
</div>

<style>
	.reader {
		display: grid;
		flex: 1;
		grid-template-columns: minmax(0, 1fr) min(var(--inspector-w), 60%);
		min-height: 0;
	}
	.reader > .page-scroll {
		min-width: 0;
	}
	.inspector {
		position: relative;
		display: flex;
		flex-direction: column;
		min-width: 0;
		min-height: 0;
		border-left: 1px solid var(--hairline);
	}
	/* Narrow: the inspector becomes a sheet under the stream, never hidden. */
	@media (max-width: 70rem) {
		.reader {
			display: flex;
			flex-direction: column;
		}
		.reader > .page-scroll {
			flex: 1;
		}
		.inspector {
			flex: 0 0 auto;
			max-height: 45%;
			border-top: 1px solid var(--hairline);
			border-left: 0;
		}
		.inspector :global(.pane-resizer) {
			display: none;
		}
	}
</style>
