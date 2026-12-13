<script lang="ts">
	import type { HTMLThAttributes } from 'svelte/elements';
	import type { Snippet } from 'svelte';
	import { cn } from '$lib/utils';
	let { class: className, children, ...rest }: HTMLThAttributes & { children?: Snippet } = $props();
</script>

<th
	class={cn(
		'font-display text-fg-muted text-2xs h-8 px-3 text-left align-middle font-medium tracking-[0.12em] uppercase',
		className
	)}
	{...rest}
>
	{@render children?.()}
</th>
