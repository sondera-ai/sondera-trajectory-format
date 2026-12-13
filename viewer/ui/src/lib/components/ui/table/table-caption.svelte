<script lang="ts">
	import type { Snippet } from 'svelte';
	import { cn } from '$lib/utils';
	let { class: className, children }: { class?: string; children?: Snippet } = $props();
</script>

<caption class={cn('text-fg-muted mt-4 text-xs', className)}>
	{@render children?.()}
</caption>
