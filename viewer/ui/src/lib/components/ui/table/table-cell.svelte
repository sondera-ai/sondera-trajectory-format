<script lang="ts">
	import type { HTMLTdAttributes } from 'svelte/elements';
	import type { Snippet } from 'svelte';
	import { cn } from '$lib/utils';
	let { class: className, children, ...rest }: HTMLTdAttributes & { children?: Snippet } = $props();
</script>

<td class={cn('text-foreground p-3 align-middle text-sm', className)} {...rest}>
	{@render children?.()}
</td>
