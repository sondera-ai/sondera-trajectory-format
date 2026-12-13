<script lang="ts">
	import type { HTMLAttributes } from 'svelte/elements';
	import type { Snippet } from 'svelte';
	import { cn } from '$lib/utils';
	let {
		class: className,
		children,
		...rest
	}: HTMLAttributes<HTMLTableSectionElement> & { children?: Snippet } = $props();
</script>

<thead class={cn('border-hairline border-b [&_tr]:border-b-0', className)} {...rest}>
	{@render children?.()}
</thead>
