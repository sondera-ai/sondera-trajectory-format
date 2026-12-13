<script lang="ts" module>
	import type { Snippet } from 'svelte';
	export type TabsTriggerProps = {
		value: string;
		disabled?: boolean;
		class?: string;
		children?: Snippet;
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';
	import { useTabsContext } from './context';
	let { value, disabled, class: className, children }: TabsTriggerProps = $props();
	const ctx = useTabsContext();
	const active = $derived(ctx.value() === value);
</script>

{#if ctx.variant === 'segmented'}
	<button
		type="button"
		role="tab"
		aria-selected={active}
		{disabled}
		onclick={() => ctx.setValue(value)}
		class={cn(
			'inline-flex h-7 items-center gap-1.5 rounded-md px-3 text-xs font-medium tracking-tight transition-all',
			'focus-ring outline-none',
			active ? 'bg-card text-foreground shadow-control' : 'text-fg-muted hover:text-foreground',
			'disabled:opacity-50',
			className
		)}
	>
		{@render children?.()}
	</button>
{:else}
	<button
		type="button"
		role="tab"
		aria-selected={active}
		{disabled}
		onclick={() => ctx.setValue(value)}
		class={cn(
			'-mb-px inline-flex h-8 items-center gap-1.5 border-b-2 px-3 text-xs font-medium tracking-tight transition-colors',
			'focus-visible:bg-card/40 outline-none',
			active
				? 'border-brand-electric text-foreground'
				: 'text-fg-muted hover:text-foreground border-transparent',
			'disabled:opacity-50',
			className
		)}
	>
		{@render children?.()}
	</button>
{/if}
