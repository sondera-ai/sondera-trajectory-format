<script lang="ts">
	/*
	 * Display: 2h 5m 3s
	 * Tooltip:
	 *   2 hours
	 *   5 minutes
	 *   3 seconds
	 *   0 milliseconds
	 */
	import HoverValue from './HoverValue.svelte';
	import { fmtDurationParts, fmtTrajectoryDuration } from './util';
	import { isValidDuration } from '$lib/duration';

	let { ms, class: className = '' }: { ms: number; class?: string } = $props();
	const parts = $derived(fmtDurationParts(ms));
</script>

{#if isValidDuration(ms)}
	<HoverValue class={className}>
		{fmtTrajectoryDuration(ms)}
		{#snippet hover()}
			<div class="grid grid-cols-[auto_auto] gap-x-1.5">
				{#each parts as part (part.unit)}
					<span class="text-right">{part.value}</span>
					<span>{part.unit}</span>
				{/each}
			</div>
		{/snippet}
	</HoverValue>
{:else}
	<span class="select-text {className}">—</span>
{/if}
