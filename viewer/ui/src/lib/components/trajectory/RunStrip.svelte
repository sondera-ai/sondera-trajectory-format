<script lang="ts">
	/* RunStrip — the loaded window as the feed's sparkline, grown into the run's
	   navigator. One cell per event; the judged phase band and decision marks sit
	   above it, recorded rows below it, every row on the strip's own cell widths so
	   a column reads as one event. Width follows wall-clock (as on the feed) or
	   record order, and the axis says which. It places events, it does not count
	   them: whole-run totals come from the run's rollup. */
	import { Eyebrow } from '$lib/components/ui/eyebrow';
	import { Segmented } from '$lib/components/ui/segmented';
	import {
		cellBg,
		MONITOR_HATCH,
		TrajectoryEventCategory,
		type DetailEvent,
		type TrajectoryDetail
	} from '$lib/mock/trajectory-detail';
	import type { EnforcementMode, TrajectoryDigest, TrajectoryScan } from '$lib/types';
	import { stripCell, stripWeights, type StripWidth } from '$lib/trajectories/run-strip';
	import { anyIfcLabel, stripRowShown, type StripRowKey } from '$lib/viewer/preview-facts';
	import TrajectorySparkline from './TrajectorySparkline.svelte';
	import { fmtIsoUtc, ifcRank, phaseAt, phaseSpans, scannedEvents, type TrajUI } from './util';

	let {
		detail,
		ui,
		digest,
		scan,
		scanOffset = 0,
		closingMode,
		decisions = true,
		defaultWidth = 'time',
		onFocus
	}: {
		detail: TrajectoryDetail;
		ui: TrajUI;
		digest?: TrajectoryDigest;
		scan?: TrajectoryScan;
		/** The run-wide scan index of this window's first scanned event. */
		scanOffset?: number;
		/** `monitor` when the run blocked nothing, so its closing cell reads so. */
		closingMode?: EnforcementMode;
		onFocus: (address: string) => void;
		/** Viewer: draw the decision row and its legend swatches. Off where the
		    stream carries no decisions. */
		decisions?: boolean;
		/** Viewer: `record` where the source recorded no times. */
		defaultWidth?: StripWidth;
	} = $props();

	// svelte-ignore state_referenced_locally — the host's default seeds the toggle
	let width = $state<StripWidth>(defaultWidth);

	const events = $derived(detail.events);
	const n = $derived(events.length);
	const dense = $derived(n > 160);
	const weights = $derived(
		stripWeights(
			events.map((e) => e.at),
			width
		)
	);
	const cells = $derived(events.map(stripCell));
	const closingIndex = $derived(events.findIndex((e) => e.closing));

	const open = (i: number) => onFocus(`evt-${events[i].index}`);
	const hover = (i: number | null) => (ui.hoveredIndex = i == null ? null : events[i].index);

	const isDecision = (e: DetailEvent) => e.role === 'adjudication' && !e.closing;
	const flagged = (e: DetailEvent) =>
		isDecision(e) && (e.decision === 'deny' || e.decision === 'escalate');

	/* Deny and escalate marks within one mark's width of a group's first merge into
	   it, shown once with a count on that first event, which a click opens. Marks
	   then sit at least a group apart, so a busy run still reads as a row of them. */
	let pinsWidth = $state(0);
	const PIN_GROUP_PX = 20;
	const pinGroups = $derived.by(() => {
		const total = weights.reduce((a, b) => a + b, 0) || 1;
		const groups: { members: number[]; start: number }[] = [];
		let x = 0;
		events.forEach((e, i) => {
			const center = ((x + weights[i] / 2) / total) * pinsWidth;
			x += weights[i];
			if (!flagged(e)) return;
			const last = groups.at(-1);
			if (last && center - last.start < PIN_GROUP_PX) last.members.push(i);
			else groups.push({ members: [i], start: center });
		});
		const byAnchor = new Map<number, number[]>();
		for (const g of groups) byAnchor.set(g.members[0], g.members);
		return byAnchor;
	});
	function pinTitle(members: number[]): string {
		const monitor = members.filter((i) => events[i].mode === 'monitor').length;
		const enforced = members.length - monitor;
		const policies = [...new Set(members.map((i) => events[i].policyId).filter(Boolean))];
		return [
			monitor && `${monitor} would have blocked · monitor`,
			enforced && `${enforced} blocked or escalated`,
			policies.length && policies.join(', '),
			members.length > 1 && 'opens the first'
		]
			.filter(Boolean)
			.join(' · ');
	}

	/* Judged phases, by scan index. Policy markers are not scanned, so each takes
	   the phase of the event before it. */
	const phaseRuns = $derived.by(() => {
		const spans = phaseSpans(digest);
		if (!spans.length) return [];
		const scanned = new Map(scannedEvents(events).map((e, i) => [e.index, scanOffset + i]));
		const runs: { name: string; title: string; grow: number; first: number; judged: boolean }[] =
			[];
		let last: ReturnType<typeof phaseAt>;
		events.forEach((e, i) => {
			const at = scanned.get(e.index);
			const phase = at === undefined ? last : phaseAt(spans, at);
			last = phase;
			const name = phase ? phase.name : 'not judged';
			const prev = runs.at(-1);
			if (prev && prev.name === name && prev.judged === !!phase) prev.grow += weights[i];
			else
				runs.push({
					name,
					title: phase
						? `Judged · digest · phase ${phase.ordinal} of ${spans.length}${digest?.interim ? ' · interim' : ''} — ${phase.description}`
						: 'The digest places these events in no phase',
					grow: weights[i],
					first: i,
					judged: !!phase
				});
		});
		return runs;
	});

	/* Events the run scan cites, by loaded position. */
	const cited = $derived.by(() => {
		const byScan = new Map(scannedEvents(events).map((e, i) => [scanOffset + i, e.index]));
		const out = new Map<number, string[]>();
		for (const s of scan?.signals ?? [])
			for (const at of s.evidenceIndices ?? []) {
				const index = byScan.get(at);
				if (index !== undefined)
					out.set(index, [...(out.get(index) ?? []), `${s.category} · ${s.severity}`]);
			}
		return out;
	});

	type Mark = { style?: string; tip: string } | null;
	type Row = {
		key: StripRowKey;
		label: string;
		hint: string;
		mark: (e: DetailEvent) => Mark;
		note?: string;
	};

	const anyIfc = $derived(anyIfcLabel(events));
	const allRows: Row[] = $derived([
		{
			key: 'checks',
			label: 'Checks',
			hint: 'Every recorded policy decision; allow is faint',
			mark: (e) =>
				isDecision(e)
					? {
							style: `background: ${cellBg({ decision: e.decision, policyId: e.policyId, mode: e.mode, category: TrajectoryEventCategory.TRAJECTORY_EVENT_CATEGORY_CONTROL })}`,
							tip: `${e.decision ?? 'decision not recorded'} · ${e.mode === 'unrecorded' || !e.mode ? 'mode not recorded' : e.mode}${e.policyId ? ` · ${e.policyId}` : ''}`
						}
					: null,
			note: events.some(isDecision) ? undefined : 'No policy decisions in the loaded events.'
		},
		{
			key: 'files',
			label: 'Files',
			hint: 'File operations and their results',
			mark: (e) =>
				e.variant === 'fileOperation' || e.variant === 'fileOperationResult'
					? { tip: e.summary }
					: null
		},
		{
			key: 'writes',
			label: 'Writes',
			hint: 'File writes, edits and deletes, from the recorded operation',
			mark: (e) => {
				const op = e.fileChange;
				return op ? { tip: `${op} · ${e.summary}` } : null;
			}
		},
		{
			key: 'human',
			label: 'Human',
			hint: 'Messages from a person',
			mark: (e) => (e.actor === 'user' ? { tip: e.summary } : null)
		},
		{
			key: 'sensitivity',
			label: 'Sensitivity',
			hint: 'The run’s IFC label as of each event, where above Public',
			mark: (e) =>
				e.ifcLabel && ifcRank(e.ifcLabel) > 0
					? {
							tip: `IFC ${e.ifcLabel}${e.ifcTaint ? ` · raised here from ${e.ifcTaint.from}` : ''}`
						}
					: null,
			note: events.some((e) => e.ifcLabel && ifcRank(e.ifcLabel) > 0)
				? undefined
				: 'Public on every loaded event that carries a label.'
		},
		{
			key: 'scan',
			label: '◇ Scan cites',
			hint: 'Events the behavioural scan cites. Judged, not recorded.',
			mark: (e) => {
				const c = cited.get(e.index);
				return c ? { tip: `Judged · cited by ${c.join(', ')}` } : null;
			},
			note: cited.size ? undefined : 'The scan cites none of the loaded events.'
		}
	]);
	/* A row the store cannot fill is not drawn; this trajectory's facts decide. */
	const rows = $derived(
		allRows.filter((row) => stripRowShown(row.key, { decisions, ifc: anyIfc, scan: !!scan }))
	);

	const legend = $derived([
		{ label: 'Model turns', bg: cellBg({ variant: 'prompt' }) },
		{ label: 'Execution', bg: cellBg({ variant: 'shellCommand' }) },
		{ label: 'File and web I/O', bg: cellBg({ variant: 'fileOperation' }) },
		{ label: 'Lifecycle · allowed check', bg: cellBg({ variant: 'started' }) },
		...(decisions
			? [
					{ label: 'Would have blocked · monitor', bg: MONITOR_HATCH },
					{ label: 'Blocked', bg: cellBg({ decision: 'deny', policyId: 'x' }) }
				]
			: [])
	]);
</script>

{#if n === 0}
	<p class="text-fg-subtle text-xs">No events recorded in the loaded window.</p>
{:else}
	<section aria-labelledby="run-shape" class="flex flex-col gap-3" class:dense>
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div class="flex flex-wrap items-center gap-x-3 gap-y-1">
				<Eyebrow id="run-shape">Run shape</Eyebrow>
				{#each legend as item (item.label)}
					<span class="text-fg-muted text-2xs inline-flex items-center gap-1.5 font-sans">
						<span class="swatch" style="background: {item.bg}"></span>{item.label}
					</span>
				{/each}
			</div>
			<Segmented
				size="sm"
				aria-label="Cell width"
				items={[
					{ value: 'time', label: 'Time to next event' },
					{ value: 'order', label: 'Record order' }
				]}
				bind:value={width}
			/>
		</div>

		<div class="grid grid-cols-[max-content_minmax(0,1fr)] items-center gap-x-3 gap-y-1.5">
			{#if phaseRuns.length}
				<span class="text-fg-subtle text-2xs font-sans tracking-wide uppercase">◇ Phases</span>
				<div class="flex gap-px" role="group" aria-label="Judged phases">
					{#each phaseRuns as p (p.first)}
						<button
							type="button"
							class="phase"
							class:is-unjudged={!p.judged}
							style="flex-grow: {p.grow};"
							title={p.title}
							onclick={() => open(p.first)}>{p.name}</button
						>
					{/each}
				</div>
			{/if}

			{#if decisions}<span class="text-fg-subtle text-2xs font-sans tracking-wide uppercase"
					>Decisions</span
				>
				<div class="cells flex h-3.5 items-end" bind:clientWidth={pinsWidth}>
					{#each events as e, i (e.id)}
						{@const members = pinGroups.get(i)}
						<span class="pin" style="flex-grow: {weights[i]};">
							{#if members}
								{@const enforced = members.some((m) => events[m].mode !== 'monitor')}
								<button
									type="button"
									class="pin-mark"
									class:is-monitor={!enforced}
									class:is-enforced={enforced}
									title={pinTitle(members)}
									aria-label={pinTitle(members)}
									onclick={() => open(members[0])}
									onmouseenter={() => hover(members[0])}
									onmouseleave={() => hover(null)}
									>{enforced ? '▼' : '▽'}{#if members.length > 1}<span class="pin-count"
											>{members.length}</span
										>{/if}</button
								>
							{/if}
						</span>
					{/each}
				</div>{/if}

			<span class="text-foreground text-xs font-medium">Run</span>
			<TrajectorySparkline
				events={cells}
				decision={detail.trajectory.decision}
				{closingIndex}
				{closingMode}
				{weights}
				interactive
				decisionInset
				selectedIndex={events.findIndex((e) => e.index === ui.focusedIndex)}
				hoveredIndex={events.findIndex((e) => e.index === ui.hoveredIndex)}
				class={dense ? 'h-3 gap-0' : 'h-3'}
				onCellClick={open}
				onCellEnter={(_, i) => hover(i)}
				onCellLeave={() => hover(null)}
			/>

			<span aria-hidden="true"></span>
			<span
				class="text-fg-subtle text-2xs flex items-center justify-between gap-3 font-mono tabular-nums"
			>
				{#if width === 'time'}
					<span title={fmtIsoUtc(events[0].at)}>{events[0].at.slice(11, 19)}</span>
					<span class="font-sans">width is the time until the next event, capped</span>
					<span title={fmtIsoUtc(events[n - 1].at)}>{events[n - 1].at.slice(11, 19)} UTC</span>
				{:else}
					<span>evt-{events[0].index}</span>
					<span class="font-sans">record order, not elapsed time</span>
					<span>evt-{events[n - 1].index}</span>
				{/if}
			</span>

			{#each rows as row (row.label)}
				<span class="text-fg-subtle text-2xs font-sans tracking-wide uppercase" title={row.hint}
					>{row.label}</span
				>
				<div class="flex flex-col gap-0.5">
					<div class="cells flex h-2.5" role="group" aria-label="{row.label} row">
						{#each events as e, i (e.id)}
							{@const m = row.mark(e)}
							{#if m}
								<button
									type="button"
									class="tick is-on"
									class:is-hovered={ui.hoveredIndex === e.index}
									style="flex-grow: {weights[i]}; {m.style ?? ''}"
									title="evt-{e.index} · {m.tip}"
									aria-label="Open evt-{e.index}: {m.tip}"
									onclick={() => open(i)}
									onmouseenter={() => hover(i)}
									onmouseleave={() => hover(null)}
								></button>
							{:else}
								<span class="tick" style="flex-grow: {weights[i]};"></span>
							{/if}
						{/each}
					</div>
					{#if row.note}<span class="text-fg-subtle text-2xs font-sans">{row.note}</span>{/if}
				</div>
			{/each}
		</div>
	</section>
{/if}

<style>
	/* Past a few hundred events the cells cannot all keep a visible minimum, so
	   they drop it and their gaps rather than spill past the panel. */
	.dense {
		--cell-min: 0px;
		--cell-gap: 0px;
	}
	.cells {
		gap: var(--cell-gap, 1px);
	}
	.swatch {
		display: inline-block;
		width: 12px;
		height: 10px;
		border-radius: 2px;
	}
	.phase {
		flex-basis: 0;
		min-width: var(--cell-min, 3px);
		overflow: hidden;
		padding: 2px 6px;
		border: 1px dashed var(--border-strong);
		border-radius: var(--radius-sm);
		color: var(--fg-muted);
		font-size: 11px;
		text-align: left;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.phase:hover,
	.phase:focus-visible {
		color: var(--foreground);
		background: var(--wash-subtle);
	}
	.phase.is-unjudged {
		color: var(--fg-subtle);
		border-color: var(--hairline);
	}
	.pin {
		flex-basis: 0;
		min-width: var(--cell-min, 3px);
		display: flex;
		justify-content: center;
		font-size: 11px;
		line-height: 1;
	}
	.pin-mark {
		display: inline-flex;
		align-items: baseline;
		gap: 1px;
		padding: 0;
		border: 0;
		background: none;
		font: inherit;
		white-space: nowrap;
		cursor: pointer;
	}
	.pin-mark:hover,
	.pin-mark:focus-visible {
		filter: brightness(1.25);
	}
	.pin-count {
		font-size: var(--text-2xs);
		font-variant-numeric: tabular-nums;
	}
	.is-monitor {
		color: var(--accent-amber);
	}
	.is-enforced {
		color: var(--accent-coral);
	}
	.tick {
		flex-basis: 0;
		min-width: var(--cell-min, 3px);
		border-radius: 1px;
		background: var(--wash-subtle);
	}
	.tick.is-on {
		background: var(--fg-muted);
		cursor: pointer;
	}
	.tick.is-on:hover,
	.tick.is-on:focus-visible,
	.tick.is-hovered {
		box-shadow: 0 0 0 1px var(--edge-glint);
	}
</style>
