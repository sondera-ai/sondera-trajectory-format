<script lang="ts">
	/* A digest phase, opening the stretch of the stream it covers. Judged, so it
	   leads with its provenance and says when the digest is interim; it cites its
	   first and last events so the reader can check the span against the record.
	   Transcript reads it as a one-line
	   section rule; Trace as one row in the table. Units the digest places in no phase
	   open with a "no phase" header instead, never folded into a neighbour. */
	import type { DetailEvent } from '$lib/mock/trajectory-detail';
	import type { PhaseSpan } from '../util';
	import JudgedIcon from './JudgedIcon.svelte';
	import { streamContext } from './stream-context';

	let {
		phase,
		total,
		interim,
		first,
		last
	}: {
		/** Undefined for a stretch the digest places in no phase. */
		phase?: PhaseSpan;
		total: number;
		interim: boolean;
		/** The first and last cited events, when they are loaded. */
		first?: DetailEvent;
		last?: DetailEvent;
	} = $props();
	const ctx = streamContext();
	const trace = $derived(ctx.altitude === 'trace');
	const heading = $derived(
		[
			'Judged',
			'digest',
			phase ? `phase ${phase.ordinal} of ${total}` : 'no phase',
			phase && interim && 'interim'
		]
			.filter(Boolean)
			.join(' · ')
	);
	/* What the row shows; the full provenance rides the ◇ mark's hovercard. */
	const short = $derived(
		[phase ? `Phase ${phase.ordinal}/${total}` : 'No phase', phase && interim && 'interim']
			.filter(Boolean)
			.join(' · ')
	);
	const title = $derived(
		`A phase from Sondera's digest of the run, written by a model after the fact${
			interim ? ' while the run was still going; it may change' : ''
		}. It groups events; it is not the record.`
	);
</script>

{#snippet cite(e: DetailEvent)}
	<button
		type="button"
		class="text-fg-subtle hover:text-foreground focus-ring rounded-sm font-mono tabular-nums"
		onclick={() => ctx.onFocus(`evt-${e.index}`)}>evt-{e.index}</button
	>
{/snippet}

{#snippet span()}
	{#if first || last}
		<span class="text-2xs inline-flex shrink-0 items-baseline gap-1">
			{#if first}{@render cite(first)}{/if}
			{#if last && last !== first}<span class="text-fg-subtle">–</span>{@render cite(last)}{/if}
		</span>
	{/if}
{/snippet}

{#snippet label(extra = '')}
	<JudgedIcon {heading} note={title} class="shrink-0 {extra}">
		<span class="text-fg-subtle text-2xs mt-0.5 font-sans tracking-wide whitespace-nowrap uppercase"
			>{short}</span
		>
	</JudgedIcon>
{/snippet}

{#if trace}
	<div class="row trace" data-testid="phase-header" data-phase={phase ? undefined : 'none'}>
		{@render label()}
		{@render body()}
	</div>
{:else}
	<!-- Transcript: on the turns' own grid. The label sits in the time column with
	     its ◇ on the timeline; the phase reads in the content column. -->
	<div class="section" data-testid="phase-header" data-phase={phase ? undefined : 'none'}>
		<div class="flex justify-end pr-[3px]">{@render label('flex-row-reverse')}</div>
		<div class="flex min-w-0 items-baseline gap-2">{@render body()}</div>
	</div>
{/if}

{#snippet body()}
	{#if phase}
		<span class="text-foreground shrink-0 font-sans text-xs font-medium">{phase.name}</span>
		<span class="text-fg-muted min-w-0 flex-1 truncate font-sans text-xs" title={phase.description}
			>{phase.description}</span
		>
		{@render span()}
	{:else}
		<span class="text-fg-subtle font-sans text-xs">The digest places these events in no phase.</span
		>
	{/if}
{/snippet}

<style>
	.row {
		display: flex;
		align-items: baseline;
		gap: calc(var(--spacing) * 2);
	}
	.row.trace {
		padding: calc(var(--spacing) * 1.5) calc(var(--spacing) * 2.5);
		background: var(--elev-2);
		border-bottom: 1px solid var(--hairline);
	}
	/* Transcript reads a phase as a section rule on the turns' grid. */
	.section {
		display: grid;
		grid-template-columns: calc(var(--spacing) * 24) minmax(0, 1fr);
		column-gap: calc(var(--spacing) * 2);
		align-items: baseline;
		margin-top: calc(var(--spacing) * 2);
		padding-top: calc(var(--spacing) * 3);
		border-top: 1px solid var(--hairline);
	}
	.section:first-child {
		margin-top: 0;
		padding-top: 0;
		border-top: 0;
	}
</style>
