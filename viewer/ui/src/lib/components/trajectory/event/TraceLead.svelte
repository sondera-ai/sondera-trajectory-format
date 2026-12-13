<script lang="ts">
	/* The leading cells of a Trace row: disclosure chevron, positional address, and
	   the indent that marks a child of its call. One copy, so every row's columns
	   line up. Renders inside the row's toggle button. */
	import ChevronRight from '@lucide/svelte/icons/chevron-right';
	import CornerDownRight from '@lucide/svelte/icons/corner-down-right';

	let { index, open, indented }: { index: number; open: boolean; indented: boolean } = $props();
</script>

<ChevronRight
	class="text-fg-subtle size-3 shrink-0 transition-transform {open ? 'rotate-90' : ''}"
/>
<span class="text-fg-subtle text-2xs w-12 shrink-0 font-mono tabular-nums">evt-{index}</span>
<span class="text-fg-subtle w-4 shrink-0" aria-hidden="true"
	>{#if indented}<CornerDownRight class="size-3" />{/if}</span
>
