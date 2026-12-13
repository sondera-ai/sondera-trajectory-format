<script lang="ts">
	/* Find-query highlighting for one event's text. The active match is solid. */
	import { splitHighlight } from '../util';
	import { streamContext } from './stream-context';

	let { text, index }: { text: string; index: number } = $props();
	const ctx = streamContext();
</script>

{#each splitHighlight(text, ctx.query) as seg}{#if seg.hit}<mark
			class="bg-accent-amber/30 text-foreground rounded-xs"
			class:bg-accent-amber={index === ctx.activeIndex}>{seg.text}</mark
		>{:else}{seg.text}{/if}{/each}
