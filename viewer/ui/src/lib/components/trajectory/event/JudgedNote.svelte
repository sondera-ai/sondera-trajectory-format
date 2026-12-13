<script lang="ts">
	/* The scanner's read of one event, in one line: the judged mark, then the
	   scanner's description. Who wrote it, the intent it inferred, its explanation,
	   side effects and confidence (not calibrated) sit in the mark's hovercard.
	   Medium-or-worse signals follow on the scan's severity scale; opening the
	   event adds the quieter ones. */
	import type { DetailEvent, JudgedRead } from '$lib/mock/trajectory-detail';
	import { isNotableSeverity } from '$lib/types';
	import { plural } from '../util';
	import Highlight from './Highlight.svelte';
	import JudgedIcon from './JudgedIcon.svelte';
	import SignalLine from './SignalLine.svelte';

	let {
		event,
		judged,
		open,
		of
	}: {
		event: DetailEvent;
		judged: JudgedRead;
		open: boolean;
		/** Names what was read when a turn carries more than one read ("output"). */
		of?: string;
	} = $props();

	const signals = $derived(judged.signals ?? []);
	const notable = $derived(signals.filter((s) => isNotableSeverity(s.severity)));
	const shown = $derived(open ? signals : notable);
	const quiet = $derived(signals.length - notable.length);
	const sideEffects = $derived(
		judged.sideEffecting != null && (judged.sideEffecting ? 'read as side-effecting' : 'none read')
	);
	const confidence = $derived(
		judged.confidence != null && `${judged.confidence.toFixed(2)} · not calibrated`
	);
	/* Opening the event shows the details inline too, so a reader without hover
	   (touch, or a pointer-free review) still reaches them. */
	const openDetail = $derived(
		[
			judged.messageType && `read as ${judged.messageType}`,
			judged.intent && `intent: ${judged.intent}`,
			sideEffects,
			confidence && `confidence ${confidence}`
		].filter(Boolean)
	);
</script>

<!-- Opened, the read becomes its own quiet, dashed panel so it never competes
     with the recorded body under it; collapsed it stays one line. -->
<div class="note flex flex-col gap-1" class:is-open={open} data-testid="judged-note">
	<div class="flex items-start gap-1.5">
		<JudgedIcon
			class="flex-1"
			heading={['Judged', 'scanner', of].filter(Boolean).join(' · ')}
			note="Written by Sondera's trajectory scanner after the run. It describes the event; it is not the record and not a verdict."
			details={[
				['Read as', judged.messageType],
				['Intent', judged.intent],
				['Key entities', judged.keyEntities?.join(', ')],
				['Explanation', judged.explanation],
				['Side effects', sideEffects],
				['Confidence', confidence],
				['Quieter signals', !open && quiet > 0 && `${quiet} info or low; open the event to read`]
			]}
		>
			{#if open}
				<!-- Opened, the mark carries its provenance as a heading, so every line
				     of the read below starts on the same edge as the recorded body. -->
				<span class="text-fg-subtle text-2xs font-sans tracking-wide uppercase"
					>{['Judged', 'scanner', of].filter(Boolean).join(' · ')}</span
				>
			{:else}
				<p class="text-fg-muted m-0 min-w-0 flex-1 font-sans text-xs leading-relaxed break-words">
					<Highlight text={judged.description} index={event.index} />
					{#if quiet > 0}<span class="text-fg-subtle text-2xs ml-1.5 whitespace-nowrap"
							>+{quiet} quieter {plural(quiet, 'signal')}</span
						>{/if}
				</p>
			{/if}
		</JudgedIcon>
	</div>
	{#if open}
		<p class="text-fg-muted m-0 font-sans text-xs leading-relaxed break-words">
			<Highlight text={judged.description} index={event.index} />
		</p>
	{/if}
	{#each shown as signal, i (i)}
		<div class:pl-4={!open}><SignalLine {signal} index={event.index} /></div>
	{/each}
	{#if open && (judged.explanation || openDetail.length || judged.keyEntities?.length)}
		<div class="flex flex-col gap-1.5 font-sans text-xs leading-relaxed">
			{#if judged.explanation}
				<p class="text-fg-subtle m-0">
					<Highlight text={judged.explanation} index={event.index} />
				</p>
			{/if}
			{#if openDetail.length}
				<p class="m-0 flex flex-wrap gap-1">
					{#each openDetail as d (d)}<span class="chip">{d}</span>{/each}
				</p>
			{/if}
			{#if judged.keyEntities?.length}
				<p class="m-0 flex flex-wrap items-baseline gap-1">
					<span class="text-fg-subtle mr-0.5">key entities</span>
					{#each judged.keyEntities as k (k)}<span class="chip font-mono">{k}</span>{/each}
				</p>
			{/if}
		</div>
	{/if}
</div>

<style>
	/* The panel's padding sits outside the text edge, so its lines align with the
	   recorded body under it. */
	.note.is-open {
		margin-inline: calc(var(--spacing) * -2.5);
		padding: calc(var(--spacing) * 2) calc(var(--spacing) * 2.5);
		border: 1px dashed var(--border-strong);
		border-radius: var(--radius-sm);
	}
	.chip {
		padding: 1px 6px;
		border-radius: 999px;
		box-shadow: inset 0 0 0 1px var(--hairline);
		color: var(--fg-subtle);
		font-size: var(--text-2xs);
	}
</style>
