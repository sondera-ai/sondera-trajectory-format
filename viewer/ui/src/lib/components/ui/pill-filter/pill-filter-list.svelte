<script lang="ts" module>
	import type { HTMLAttributes } from 'svelte/elements';
	import type { Component } from 'svelte';
	import type { PillFilterTone, PillFilterSize } from './pill-filter.svelte';

	/**
	 * PillFilterList — a multi-select bar of PillFilters above a list or table.
	 *
	 * Owns the active Set: on every toggle it emits a NEW Set (so `bind:value`
	 * and `$derived` consumers react) via `bind:value` and `onChange`. Rendered
	 * as an ARIA `toolbar` with roving tabindex — Tab moves in/out of the bar,
	 * ←/→ (and ↑/↓) move between pills, Home/End jump to the ends, Space/Enter
	 * toggle. Disabled options are skipped by keyboard nav.
	 */
	export type PillFilterOption = {
		value: string;
		label: string;
		count?: number;
		/** Per-option tone; falls back to the list `tone`. */
		tone?: PillFilterTone;
		/** Leading icon (lucide component). */
		icon?: Component;
		disabled?: boolean;
	};

	export type PillFilterListProps = Omit<HTMLAttributes<HTMLDivElement>, 'onchange'> & {
		options: PillFilterOption[];
		/** Active values (two-way bindable). Multi-select. */
		value?: Set<string>;
		/** Called with the next active Set whenever a pill toggles. */
		onChange?: (value: Set<string>) => void;
		size?: PillFilterSize;
		/** Fallback tone for options that don't declare one. */
		tone?: PillFilterTone;
		/** Accessible name for the toolbar. */
		label?: string;
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';
	import PillFilter from './pill-filter.svelte';

	let {
		options,
		value = $bindable(new Set<string>()),
		onChange,
		size = 'md',
		tone = 'electric',
		label = 'Filters',
		class: className,
		...rest
	}: PillFilterListProps = $props();

	let root: HTMLDivElement;

	// roving-tabindex: `rovingIndex` tracks the last-focused pill; the single tab
	// stop resolves to it, or the first enabled option if it points at a disabled
	// one — so Tab always lands on a focusable pill.
	let rovingIndex = $state(0);
	const tabStop = $derived(
		options[rovingIndex] && !options[rovingIndex].disabled
			? rovingIndex
			: options.findIndex((o) => !o.disabled)
	);

	function toggle(v: string) {
		const next = new Set(value);
		if (next.has(v)) next.delete(v);
		else next.add(v);
		value = next;
		onChange?.(next);
	}

	function pills(): HTMLButtonElement[] {
		return root ? [...root.querySelectorAll<HTMLButtonElement>('[data-pill]')] : [];
	}

	function focusAt(i: number) {
		rovingIndex = i;
		pills()[i]?.focus();
	}

	function move(dir: 1 | -1 | 'home' | 'end') {
		const n = options.length;
		if (!n) return;
		const enabled = (k: number) => !options[k]?.disabled;
		let i = rovingIndex;
		if (dir === 'home') {
			i = options.findIndex((o) => !o.disabled);
		} else if (dir === 'end') {
			i = -1;
			for (let k = n - 1; k >= 0; k--)
				if (enabled(k)) {
					i = k;
					break;
				}
		} else {
			for (let step = 0; step < n; step++) {
				i = (i + dir + n) % n;
				if (enabled(i)) break;
			}
		}
		if (i >= 0) focusAt(i);
	}

	function handleKeydown(e: KeyboardEvent) {
		switch (e.key) {
			case 'ArrowRight':
			case 'ArrowDown':
				e.preventDefault();
				move(1);
				break;
			case 'ArrowLeft':
			case 'ArrowUp':
				e.preventDefault();
				move(-1);
				break;
			case 'Home':
				e.preventDefault();
				move('home');
				break;
			case 'End':
				e.preventDefault();
				move('end');
				break;
		}
	}

	// Keep roving index in sync when focus lands on a pill by pointer/Tab.
	function handleFocusIn(e: FocusEvent) {
		const idx = pills().indexOf(e.target as HTMLButtonElement);
		if (idx >= 0) rovingIndex = idx;
	}
</script>

<div
	bind:this={root}
	role="toolbar"
	aria-label={label}
	aria-orientation="horizontal"
	class={cn('flex flex-wrap items-center gap-2', className)}
	onkeydown={handleKeydown}
	onfocusin={handleFocusIn}
	{...rest}
>
	{#each options as opt, i (opt.value)}
		<PillFilter
			data-pill="true"
			value={opt.value}
			selected={value.has(opt.value)}
			count={opt.count}
			tone={opt.tone ?? tone}
			{size}
			disabled={opt.disabled}
			tabindex={i === tabStop ? 0 : -1}
			onclick={() => toggle(opt.value)}
		>
			{#snippet icon()}
				{#if opt.icon}
					{@const Icon = opt.icon}
					<Icon />
				{/if}
			{/snippet}
			{opt.label}
		</PillFilter>
	{/each}
</div>
