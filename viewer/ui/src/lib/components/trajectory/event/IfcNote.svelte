<script lang="ts">
	/* An IFC label change stated on the content event itself. Only where no
	   adjudication recorded it; otherwise the policy mark states it. Governed: a
	   later step was denied or escalated on the label, so
	   this is a taint origin. Ungoverned: the classifier labelled the step and
	   nothing acted on it, said neutrally with no alarm colour. */
	import Biohazard from '@lucide/svelte/icons/biohazard';
	import Tag from '@lucide/svelte/icons/tag';
	import type { IfcTaintMark } from '$lib/mock/trajectory-detail';
	import { IFC_UNGOVERNED_NOTE, ifcReadTone } from '../util';

	let { taint }: { taint: IfcTaintMark } = $props();
	const governed = $derived(taint.governed === true);
</script>

<div class="ifc" data-tone={ifcReadTone(taint.to, governed)}>
	{#if governed}
		<Biohazard class="mt-0.5 size-3.5 shrink-0" />
	{:else}
		<Tag class="mt-0.5 size-3.5 shrink-0" />
	{/if}
	<div class="flex min-w-0 flex-col gap-0.5">
		<span class="text-2xs font-sans font-medium tracking-wide uppercase">
			{governed
				? `Taint origin · IFC ${taint.from} → ${taint.to}`
				: taint.lowered
					? `IFC lowered · ${taint.from} → ${taint.to}`
					: `IFC classification · ${taint.to}`}
		</span>
		{#if taint.reason}<span class="text-xs leading-snug opacity-90">{taint.reason}</span>{/if}
		{#if !governed && !taint.lowered}
			<span class="text-fg-subtle text-xs leading-snug">
				{taint.associationOnly
					? 'Display-order classification; inspect policy evidence to determine IFC involvement.'
					: IFC_UNGOVERNED_NOTE}
			</span>
		{/if}
	</div>
</div>

<style>
	.ifc {
		display: flex;
		align-items: flex-start;
		gap: calc(var(--spacing) * 2);
		padding: calc(var(--spacing) * 1.5) calc(var(--spacing) * 2.5);
		border-radius: var(--radius-sm);
		border: 1px solid var(--hairline);
	}
	.ifc[data-tone='coral'] {
		--tone: var(--accent-coral);
	}
	.ifc[data-tone='amber'] {
		--tone: var(--accent-amber);
	}
	.ifc[data-tone='blue'] {
		--tone: var(--accent-blue);
	}
	.ifc[data-tone='coral'],
	.ifc[data-tone='amber'],
	.ifc[data-tone='blue'] {
		color: var(--tone);
		background: color-mix(in srgb, var(--tone) 10%, transparent);
	}
	.ifc[data-tone='neutral'] {
		color: var(--fg-muted);
		background: var(--wash-subtle);
	}
</style>
