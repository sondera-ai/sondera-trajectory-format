<script lang="ts">
	/**
	 * A run's header: its title and whose words it is, the copyable run id, the
	 * recorded verdict, the agent, when it ran, and the summary as supporting
	 * prose. It reads the run alone; the page adds its IFC chip through `badges` and its
	 * live controls through `actions`.
	 */
	import type { Snippet } from 'svelte';
	import AgentChip from '$lib/components/AgentChip.svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Eyebrow } from '$lib/components/ui/eyebrow';
	import { TooltipProvider } from '$lib/components/ui/tooltip';
	import type { Trajectory, TrajectoryInsight } from '$lib/types';
	import Copy from '@lucide/svelte/icons/copy';
	import Check from '@lucide/svelte/icons/check';
	import Sparkles from '@lucide/svelte/icons/sparkles';
	import Quote from '@lucide/svelte/icons/quote';
	import CircleHelp from '@lucide/svelte/icons/circle-help';
	import DurationValue from './DurationValue.svelte';
	import HoverValue from './HoverValue.svelte';
	import LiveBadge from './LiveBadge.svelte';
	import {
		decisionLabel,
		decisionTone,
		finishedAt,
		fmtDateTimeLocal,
		fmtDateTimeRangeLocal,
		fmtIsoUtc,
		NO_SUMMARY,
		summaryLine,
		summaryProvenance,
		titleProvenance,
		type SummaryProvenance
	} from './util';

	let {
		trajectory,
		insight = null,
		live = false,
		agent,
		agentIdFallback = false,
		badges,
		actions,
		decisionBadge = true,
		provenance
	}: {
		trajectory: Trajectory;
		insight?: TrajectoryInsight | null;
		live?: boolean;
		/** The agent's record, linked when known. */
		agent?: { id: string; name: string };
		/** Without a record, show the run's agent id rather than a dash: for
		    hosts that have no agent records to look up. */
		agentIdFallback?: boolean;
		badges?: Snippet;
		actions?: Snippet;
		/** Viewer: the run's decision badge. Off where the run carries no
		    recorded decision. */
		decisionBadge?: boolean;
		/** Viewer: whose words the title are, where the host knows better than
		    the run's own summary sources. */
		provenance?: SummaryProvenance;
	} = $props();

	const finishedAtIso = $derived(finishedAt(trajectory));
	// Leads with the behavioural-scan digest title when the scanner has produced
	// one, else the run's one-line summary, else says it has none — never the raw
	// id, which is the de-emphasized, copyable line below.
	const runTitle = $derived(summaryLine(trajectory, insight) || NO_SUMMARY);
	const titleSource = $derived(provenance ?? titleProvenance(trajectory, insight));
	const summarySource = $derived(summaryProvenance(trajectory));

	// Copy-the-id affordance: flip to a tick, reset.
	let idCopied = $state(false);
	let idCopyTimer: ReturnType<typeof setTimeout> | undefined;
	async function copyId() {
		try {
			await navigator.clipboard.writeText(trajectory.id);
			idCopied = true;
			clearTimeout(idCopyTimer);
			idCopyTimer = setTimeout(() => (idCopied = false), 1500);
		} catch {
			/* clipboard unavailable — the id text is still selectable */
		}
	}
</script>

<!-- Neutral on purpose: colour on this page means a verdict, and provenance is
     not one. The icon and the words carry the difference. -->
{#snippet provenanceLabel(p: SummaryProvenance)}
	<span
		class="text-fg-subtle inline-flex w-fit items-center gap-1.5 font-sans text-xs"
		data-provenance={p.kind}
		title={p.detail}
	>
		{#if p.kind === 'judged'}
			<Sparkles class="size-3.5 shrink-0" aria-hidden="true" />
		{:else if p.kind === 'claim'}
			<Quote class="size-3.5 shrink-0" aria-hidden="true" />
		{:else}
			<CircleHelp class="size-3.5 shrink-0" aria-hidden="true" />
		{/if}
		{p.label}
	</span>
{/snippet}

<header class="border-hairline flex items-start justify-between gap-4 border-b pb-5">
	<div class="flex flex-col gap-2">
		<Eyebrow tone="electric">Trajectory</Eyebrow>
		<h1 class="text-foreground max-w-prose text-2xl leading-tight font-semibold tracking-tight">
			{runTitle}
		</h1>
		<!-- Whose words the title are. The scanner's digest is judged and the
		     agent's summary or first prompt is a claim; neither is the record,
		     so the line under the headline says which one the reader is seeing. -->
		{#if runTitle !== NO_SUMMARY}
			{@render provenanceLabel(titleSource)}
		{/if}
		<div class="flex flex-wrap items-center gap-x-3 gap-y-2">
			<button
				type="button"
				class="run-id"
				onclick={copyId}
				title="Copy trajectory ID · {trajectory.id}"
			>
				<span class="font-mono text-xs tabular-nums">{trajectory.id}</span>
				{#if idCopied}
					<Check class="text-brand-electric size-3 shrink-0" />
				{:else}
					<Copy class="size-3 shrink-0 opacity-60" />
				{/if}
			</button>
			{#if decisionBadge}<Badge shape="dot" tone={decisionTone(trajectory.decision)}
					>{decisionLabel(trajectory.decision)}</Badge
				>{/if}
			{#if live}<LiveBadge size="md" />{/if}
			{@render badges?.()}
		</div>
		<!-- Local start/end times, with exact UTC values in the tooltip.
		     Live runs have no end time or duration yet. -->
		<TooltipProvider delayDuration={200}>
			<div class="flex flex-wrap items-center gap-x-3 gap-y-1">
				<span class="text-fg-subtle font-sans text-xs">agent</span>
				{#if agent}
					<AgentChip name={agent.name} id={agent.id} />
				{:else if agentIdFallback && trajectory.agentId}
					<span class="text-fg-muted font-mono text-xs">{trajectory.agentId}</span>
				{:else}
					<span class="text-fg-subtle font-sans text-xs">—</span>
				{/if}
				<span class="text-fg-subtle">·</span>
				<HoverValue class="text-fg-subtle font-mono text-xs tabular-nums">
					{#if live}
						started {fmtDateTimeLocal(trajectory.startedAt)}
					{:else}
						{fmtDateTimeRangeLocal(trajectory.startedAt, finishedAtIso)}
					{/if}
					{#snippet hover()}
						<div class="grid grid-cols-[auto_auto] gap-x-3">
							<span>Started:</span>
							<span class="text-right">{fmtIsoUtc(trajectory.startedAt)}</span>
							{#if !live}
								<span>Finished:</span>
								<span class="text-right">{fmtIsoUtc(finishedAtIso)}</span>
							{/if}
						</div>
					{/snippet}
				</HoverValue>
				{#if !live}
					<span class="text-fg-subtle">·</span>
					<DurationValue
						ms={trajectory.durationMs}
						class="text-fg-subtle font-mono text-xs tabular-nums"
					/>
				{/if}
			</div>
		</TooltipProvider>
		<!-- The run summary as supporting prose — only when it isn't already the
		     headline (i.e. the title came from the scan digest), so it never repeats. -->
		{#if trajectory.summary && trajectory.summary !== runTitle}
			<div class="flex max-w-prose flex-col gap-1">
				{@render provenanceLabel(summarySource)}
				<p class="text-fg-muted text-sm">{trajectory.summary}</p>
			</div>
		{/if}
	</div>
	{@render actions?.()}
</header>

<style>
	.run-id {
		display: inline-flex;
		align-items: center;
		gap: 0.4rem;
		padding: 0.15rem 0.45rem;
		border-radius: 4px;
		color: var(--fg-subtle);
		border: 1px solid transparent;
		transition:
			background-color var(--dur-fast) var(--ease-standard),
			border-color var(--dur-fast) var(--ease-standard),
			color var(--dur-fast) var(--ease-standard);
	}
	.run-id:hover {
		color: var(--fg-muted);
		background: var(--wash-subtle);
		border-color: var(--hairline);
	}
</style>
