<script lang="ts">
	/* CallsTable — the stream's Calls altitude: one row per action unit, read
	   across as what was asked, how policy decided it and what came back, under
	   the digest phase that holds it. The same units and filters as Transcript;
	   the agent's own words are marked a claim, and content stays inert text. */
	import {
		cellBg,
		labelOf,
		TrajectoryEventCategory as Cat,
		type DetailEvent
	} from '$lib/mock/trajectory-detail';
	import type { TrajectoryDigest } from '$lib/types';
	import { untrack } from 'svelte';
	import { domId, streamContext } from './event/stream-context';
	import UnitFrame from './event/UnitFrame.svelte';
	import {
		fmtElapsed,
		verdictOutcome,
		worstDecision,
		type PhaseSpan,
		type StreamUnit
	} from './util';

	let {
		groups,
		phaseOpens,
		digest,
		startedAt,
		activeIndex = -1,
		onFocus
	}: {
		groups: StreamUnit[];
		/** The digest phase each unit opens, where one changes. */
		phaseOpens: Map<string, PhaseSpan | undefined>;
		digest?: TrajectoryDigest;
		startedAt: string;
		/** The current find match, or -1. */
		activeIndex?: number;
		onFocus: (address: string) => void;
	} = $props();

	const ctx = streamContext();

	/* Calls opened in full, and their cleared checks, per unit. */
	let open = $state<Record<string, boolean>>({});
	let cleared = $state<Record<string, boolean>>({});

	/* Moving to a find match opens the call that holds it: the hit may sit in a
	   body the row does not show. A reader's own collapse (an explicit false) wins. */
	$effect(() => {
		const i = activeIndex;
		if (i < 0) return;
		const holder = groups.find(({ unit: u }) =>
			[u.initiative, ...u.children, ...(u.observation ? [u.observation] : [])].some(
				(e) => e.index === i
			)
		);
		if (!holder) return;
		untrack(() => {
			if (open[holder.unit.id] === undefined) open[holder.unit.id] = true;
		});
	});

	const firstLines = (s: string | undefined, n = 3) =>
		(s ?? '')
			.split('\n')
			.filter((l) => l.trim())
			.slice(0, n)
			.join('\n');

	const offset = (e: DetailEvent) =>
		fmtElapsed(Math.max(0, Date.parse(e.at) - Date.parse(startedAt)));

	function row(g: StreamUnit) {
		const u = g.unit;
		const all = [u.initiative, ...u.children];
		const decided = worstDecision(all);
		const policies = [
			...new Set(all.filter((e) => e.role === 'adjudication' && e.policyId).map((e) => e.policyId!))
		];
		const lead = u.initiative;
		const claim =
			lead.actor === 'assistant' && lead.category !== Cat.TRAJECTORY_EVENT_CATEGORY_ACTION;
		return {
			id: u.id,
			lead,
			all,
			kind:
				lead.variant === 'prompt'
					? lead.actor === 'user'
						? 'User says'
						: lead.actor === 'assistant'
							? 'Agent says'
							: labelOf(lead)
					: labelOf(lead),
			asked: firstLines(lead.content ?? lead.summary, 4) || lead.summary,
			claim,
			prose: lead.category !== Cat.TRAJECTORY_EVENT_CATEGORY_ACTION,
			decided,
			check: decided
				? verdictOutcome(decided.decision!, decided.mode)
				: lead.category === Cat.TRAJECTORY_EVENT_CATEGORY_ACTION
					? 'no check loaded'
					: '',
			flagged: decided?.decision === 'deny' || decided?.decision === 'escalate',
			monitor: decided?.mode === 'monitor',
			policies,
			cleared: g.cleared.length,
			back: u.observation
				? firstLines(u.observation.content ?? u.observation.summary, 3)
				: lead.category === Cat.TRAJECTORY_EVENT_CATEGORY_ACTION
					? 'no output recorded'
					: '',
			hasBack: !!u.observation,
			focused: all.some((e) => e.index === ctx.ui.focusedIndex)
		};
	}
	const rows = $derived(groups.map((g) => ({ g, r: row(g) })));
</script>

<div class="calls">
	<div class="head">
		<span>Strip</span>
		<span>Step</span>
		<span>Asked · recorded</span>
		<span>Checked · recorded</span>
		<span>Got back · recorded</span>
	</div>
	{#each rows as { g, r } (r.id)}
		{#if phaseOpens.has(g.unit.id)}
			{@const phase = phaseOpens.get(g.unit.id)}
			<div class="phase" title="Judged · digest — a model's grouping, not the record">
				<span class="phase-label"
					>◇ {phase
						? `Phase ${phase.ordinal}/${digest?.phases.length ?? 0}${digest?.interim ? ' · interim' : ''}`
						: 'No phase'}</span
				>
				<span class="phase-body">
					{#if phase}
						<span class="text-foreground font-medium">{phase.name}</span>
						<span class="text-fg-muted min-w-0 truncate" title={phase.description}
							>{phase.description}</span
						>
					{:else}
						<span class="text-fg-subtle">The digest places these calls in no phase.</span>
					{/if}
				</span>
			</div>
		{/if}
		<button
			type="button"
			class="row"
			class:is-focused={r.focused}
			class:is-open={open[r.id]}
			aria-expanded={!!open[r.id]}
			id={open[r.id] ? undefined : domId(ctx, r.lead)}
			onclick={() => {
				open[r.id] = !open[r.id];
				onFocus(`evt-${r.lead.index}`);
			}}
			onmouseenter={() => (ctx.ui.hoveredIndex = r.lead.index)}
			onmouseleave={() => {
				if (ctx.ui.hoveredIndex === r.lead.index) ctx.ui.hoveredIndex = null;
			}}
		>
			<!-- Anchors so a focus on any event of the call scrolls to its row. -->
			{#if !open[r.id]}
				{#each r.all.slice(1) as e (e.id)}<span class="anchor" id={domId(ctx, e)}></span>{/each}
				{#if g.unit.observation}<span class="anchor" id={domId(ctx, g.unit.observation)}
					></span>{/if}
			{/if}
			<span class="mini" aria-hidden="true">
				{#each r.all as e (e.id)}
					<span
						style="background: {cellBg({
							category: e.category,
							variant: e.variant,
							policyId: e.role === 'adjudication' ? e.policyId : undefined,
							decision: e.role === 'adjudication' ? e.decision : undefined,
							mode: e.role === 'adjudication' ? e.mode : undefined
						})}"
					></span>
				{/each}
			</span>
			<span class="flex flex-col gap-0.5">
				<span class="text-foreground text-xs font-medium">{r.kind}</span>
				<span class="text-fg-subtle text-2xs font-mono tabular-nums"
					>evt-{r.lead.index} · {offset(r.lead)}</span
				>
			</span>
			<span class="flex min-w-0 flex-col gap-1">
				<span class="asked" class:is-prose={r.prose} class:is-claim={r.claim}>{r.asked}</span>
				{#if r.claim}<span class="text-fg-subtle text-2xs">the agent’s words · a claim</span>{/if}
			</span>
			<span class="flex min-w-0 flex-col gap-1">
				{#if r.check}
					<span
						class="text-xs"
						class:text-accent-amber={r.flagged && r.monitor}
						class:text-accent-coral={r.flagged && !r.monitor}
						class:text-fg-subtle={!r.flagged}>{r.check}</span
					>
				{/if}
				{#each r.policies as p (p)}
					<span class="text-fg-muted text-2xs font-mono break-all">§ {p}</span>
				{/each}
				{#if r.cleared}
					<span class="text-fg-subtle text-2xs">{r.cleared} cleared</span>
				{/if}
			</span>
			<span class="back" class:is-missing={!r.hasBack}>{r.back}</span>
		</button>
		{#if open[r.id]}
			<!-- The call opened in full: the same unit Transcript draws, with its
			     output, decision marks, cleared checks and raw payloads. -->
			<div class="detail">
				<UnitFrame
					group={g}
					focusIndex={r.focused ? ctx.ui.focusedIndex : null}
					clearedOpen={cleared[r.id] ?? false}
					onToggleCleared={() => (cleared[r.id] = !(cleared[r.id] ?? false))}
				/>
			</div>
		{/if}
	{/each}
</div>

<style>
	.calls {
		border: 1px solid var(--hairline);
		border-radius: var(--radius-md);
		overflow: hidden;
	}
	.head,
	.row {
		display: grid;
		grid-template-columns: 48px 132px minmax(0, 1.4fr) minmax(0, 1fr) minmax(0, 1fr);
		gap: 12px;
		padding: 10px 14px;
		align-items: start;
	}
	.head {
		border-bottom: 1px solid var(--hairline);
		color: var(--fg-subtle);
		font-size: 11px;
		letter-spacing: 0.12em;
		text-transform: uppercase;
	}
	/* Phases and opened calls sit on the table's own columns: the label under
	   Strip and Step, everything else from the Asked column on. */
	.phase {
		display: grid;
		grid-template-columns: 48px 132px minmax(0, 1fr);
		column-gap: 12px;
		align-items: baseline;
		padding: 8px 14px;
		border-bottom: 1px solid var(--hairline);
		background: var(--well);
		font-size: 12px;
	}
	.phase-label {
		grid-column: 1 / 3;
		color: var(--fg-subtle);
		font-size: 11px;
		letter-spacing: 0.06em;
		text-transform: uppercase;
		white-space: nowrap;
	}
	.phase-body {
		display: flex;
		align-items: baseline;
		gap: 10px;
		min-width: 0;
	}
	.row {
		position: relative;
		width: 100%;
		border-bottom: 1px solid var(--hairline);
		text-align: left;
		scroll-margin-top: var(--stream-scroll-mt, 0);
	}
	.row:last-child {
		border-bottom: 0;
	}
	.row:hover {
		background: var(--wash-subtle);
	}
	.row:focus-visible {
		outline: none;
		box-shadow: inset var(--ring-focus);
	}
	.row.is-focused {
		background: var(--element-selected);
	}
	.row.is-open {
		border-bottom-color: transparent;
	}
	.detail {
		/* 14 + 48 + 12 + 132 + 12: the Asked column's left edge. */
		padding: 4px 14px 14px 218px;
		border-bottom: 1px solid var(--hairline);
		background: var(--element-selected);
	}
	/* The row already shows the call's time and role; the opened call drops
	   its own gutter and starts on the Asked column. */
	.detail :global(.turn) {
		display: block;
	}
	.detail :global(.turn > :first-child),
	.detail :global(.turn::before) {
		display: none;
	}
	.anchor {
		position: absolute;
		top: 0;
		scroll-margin-top: var(--stream-scroll-mt, 0);
	}
	.mini {
		display: flex;
		gap: 1px;
		height: 14px;
		margin-top: 3px;
	}
	.mini > span {
		flex: 1;
		border-radius: 1px;
	}
	.asked,
	.back {
		display: -webkit-box;
		overflow: hidden;
		-webkit-box-orient: vertical;
		-webkit-line-clamp: 4;
		line-clamp: 4;
		font-family: var(--font-mono);
		font-size: 11.5px;
		line-height: 1.45;
		white-space: pre-wrap;
		word-break: break-word;
		color: var(--foreground);
	}
	.asked.is-prose {
		font-family: var(--font-sans);
		font-size: 12.5px;
	}
	.asked.is-claim {
		color: var(--fg-muted);
		font-style: italic;
	}
	.back {
		-webkit-line-clamp: 3;
		line-clamp: 3;
		color: var(--fg-muted);
	}
	.back.is-missing {
		color: var(--fg-subtle);
		font-family: var(--font-sans);
		font-size: 12px;
	}
</style>
