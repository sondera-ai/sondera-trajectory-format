<script lang="ts" module>
	import type { Component } from 'svelte';
	import type { HTMLAttributes } from 'svelte/elements';

	/**
	 * Segmented — a single-select segmented control for a view switch
	 * (table ⇄ cards), a sort lever (recent / score / slowest / busiest) or lens
	 * tabs.
	 * Recessed well track; the active segment gets the raised (neumorphic) thumb.
	 * Single-select via aria-pressed (the app's segmented-toggle convention).
	 */
	export type SegmentedItem = { value: string; label: string; icon?: Component };
	export type SegmentedProps = Omit<HTMLAttributes<HTMLDivElement>, 'onchange'> & {
		items: SegmentedItem[];
		value?: string;
		size?: 'sm' | 'md';
		iconOnly?: boolean;
		onValueChange?: (value: string) => void;
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';

	let {
		items,
		value = $bindable(),
		size = 'md',
		iconOnly = false,
		onValueChange,
		class: className,
		...rest
	}: SegmentedProps = $props();

	const pad = $derived(
		iconOnly
			? size === 'sm'
				? 'size-6'
				: 'size-7'
			: size === 'sm'
				? 'px-2 py-1 text-xs'
				: 'px-2.5 py-1.5 text-xs'
	);

	// element refs for roving focus (APG radiogroup keyboard pattern)
	let btns: HTMLButtonElement[] = [];

	function select(v: string) {
		value = v;
		onValueChange?.(v);
	}

	function handleKeydown(e: KeyboardEvent) {
		const i = items.findIndex((it) => it.value === value);
		let n = i;
		switch (e.key) {
			case 'ArrowRight':
			case 'ArrowDown':
				n = i < 0 ? 0 : (i + 1) % items.length;
				break;
			case 'ArrowLeft':
			case 'ArrowUp':
				n = i < 0 ? items.length - 1 : (i - 1 + items.length) % items.length;
				break;
			case 'Home':
				n = 0;
				break;
			case 'End':
				n = items.length - 1;
				break;
			default:
				return;
		}
		e.preventDefault();
		select(items[n].value);
		btns[n]?.focus();
	}
</script>

<!-- single-select radiogroup with roving tabindex + arrow-key nav (ARIA APG) -->
<div
	role="radiogroup"
	class={cn(
		'border-hairline bg-well shadow-control-inset inline-flex items-center gap-0.5 rounded-lg border p-1',
		className
	)}
	{...rest}
	onkeydown={handleKeydown}
>
	{#each items as item, i (item.value)}
		{@const Icon = item.icon}
		{@const selected = value === item.value}
		<button
			bind:this={btns[i]}
			type="button"
			role="radio"
			aria-checked={selected}
			aria-label={iconOnly ? item.label : undefined}
			tabindex={selected || (value === undefined && i === 0) ? 0 : -1}
			onclick={() => select(item.value)}
			class={cn(
				'inline-flex items-center justify-center gap-1.5 rounded-md font-sans transition-colors',
				'focus-ring outline-none',
				pad,
				selected ? 'bg-card text-foreground shadow-control' : 'text-fg-subtle hover:text-foreground'
			)}
		>
			{#if Icon}<Icon class="size-4" />{/if}
			{#if !iconOnly}{item.label}{/if}
		</button>
	{/each}
</div>
