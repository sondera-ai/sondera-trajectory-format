<script lang="ts" module>
	import type { Snippet } from 'svelte';
	export type TabsListProps = { class?: string; children?: Snippet };
</script>

<script lang="ts">
	import { cn } from '$lib/utils';
	import { useTabsContext } from './context';
	let { class: className, children }: TabsListProps = $props();
	const ctx = useTabsContext();
</script>

{#if ctx.variant === 'segmented'}
	<div
		role="tablist"
		class={cn(
			'border-hairline bg-well inline-flex items-center gap-0.5 rounded-lg border p-0.5',
			'shadow-control-inset',
			className
		)}
	>
		{@render children?.()}
	</div>
{:else}
	<div role="tablist" class={cn('border-hairline flex items-center gap-1 border-b', className)}>
		{@render children?.()}
	</div>
{/if}
