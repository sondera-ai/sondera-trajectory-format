<script lang="ts">
	import type { HTMLAttributes } from 'svelte/elements';
	import type { Snippet } from 'svelte';
	import { cn } from '$lib/utils';
	let {
		class: className,
		children,
		...rest
	}: HTMLAttributes<HTMLTableRowElement> & { children?: Snippet } = $props();
</script>

<tr
	class={cn(
		'border-hairline border-b transition-colors',
		'hover:bg-brand-electric/5 data-[state=selected]:bg-brand-electric/12',
		className
	)}
	{...rest}
>
	{@render children?.()}
</tr>
