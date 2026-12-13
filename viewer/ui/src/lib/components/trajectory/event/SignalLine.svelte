<script lang="ts">
	/* One scanner signal: its severity on the scan's scale, its
	   category and the scanner's words. Shared by an event's own signals and the
	   run-scan findings that cite the event. Scanner text quoting the transcript
	   stays plain text. */
	import { SeverityIndicator } from '$lib/components/ui/severity-indicator';
	import type { TrajectorySignal } from '$lib/types';
	import { humanize, SEVERITY_LEVEL } from '../util';
	import Highlight from './Highlight.svelte';

	let {
		signal,
		index,
		searchable = true
	}: {
		signal: TrajectorySignal;
		index: number;
		/** False for text find does not search (a run-scan finding), so it is never
		    highlighted as a match the stream cannot step to. */
		searchable?: boolean;
	} = $props();
</script>

<div class="flex min-w-0 flex-1 items-baseline gap-2" data-testid="signal-line">
	<SeverityIndicator
		level={SEVERITY_LEVEL[signal.severity]}
		variant="dot"
		size="sm"
		class="shrink-0"
	/>
	<span class="text-foreground shrink-0 font-sans text-xs">{humanize(signal.category)}</span>
	<p class="text-fg-muted max-w-3xl min-w-0 flex-1 font-sans text-xs leading-relaxed break-words">
		{#if searchable}<Highlight text={signal.description} {index} />{:else}{signal.description}{/if}
	</p>
</div>
