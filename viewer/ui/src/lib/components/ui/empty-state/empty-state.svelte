<script lang="ts" module>
	import type { Component, Snippet } from 'svelte';
	import type { HTMLAttributes } from 'svelte/elements';

	/**
	 * EmptyState — a centered placeholder for "no results / not available yet".
	 * Consolidates the repeated centered-mono-text empty states. `bordered` adds
	 * the dashed-hairline box.
	 */
	export type EmptyStateProps = HTMLAttributes<HTMLDivElement> & {
		icon?: Component;
		title?: string;
		description?: string;
		bordered?: boolean;
		action?: Snippet;
		children?: Snippet;
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';

	let {
		icon: Icon,
		title,
		description,
		bordered = false,
		action,
		children,
		class: className,
		...rest
	}: EmptyStateProps = $props();
</script>

<div
	class={cn(
		'flex flex-col items-center justify-center gap-2 px-4 py-12 text-center',
		bordered && 'border-hairline rounded-md border border-dashed',
		className
	)}
	{...rest}
>
	{#if Icon}<Icon class="text-fg-subtle size-6" />{/if}
	{#if title}<span class="text-fg-muted font-sans text-sm font-medium">{title}</span>{/if}
	{#if description}
		<span class="text-fg-subtle max-w-sm font-sans text-xs leading-relaxed">{description}</span>
	{/if}
	{#if children}{@render children()}{/if}
	{#if action}<div class="mt-1">{@render action()}</div>{/if}
</div>
