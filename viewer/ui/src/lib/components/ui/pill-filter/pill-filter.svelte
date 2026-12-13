<script lang="ts" module>
	import type { HTMLButtonAttributes } from 'svelte/elements';
	import type { Snippet } from 'svelte';

	/**
	 * PillFilter — a single toggleable filter pill for the bar above a list or table.
	 *
	 * A rounded-full pill toggle button (`aria-pressed`) that reads its selection off
	 * `data-active`. At rest it is quiet chrome — a hairline ring on a transparent
	 * ground, muted text. Selected, it takes a tone wash + tone text + tone ring
	 * (the default `electric` gives the canonical "electric wash + brand text"),
	 * so a bar of pills stays neutral until the user commits a filter, and the
	 * meaning is carried by colour only where it matters.
	 *
	 *   tone   the SELECTED colour — match to meaning, never decoration:
	 *            electric (default) → allow / healthy    coral → deny / destructive
	 *            amber → escalate / monitor              blue  → info / observe
	 *            violet → numeric / rare                 neutral → plain (monochrome)
	 *   count  optional trailing count Badge (match count …).
	 *   size   sm (h-7) · md (h-8, default).
	 *
	 * Controlled: it does NOT own its own toggle — pass `selected` and handle
	 * `onclick`. Compose `PillFilterList` for a multi-select bar that manages the
	 * active Set for you.
	 */
	export type PillFilterTone = 'neutral' | 'electric' | 'amber' | 'blue' | 'coral' | 'violet';
	export type PillFilterSize = 'sm' | 'md';

	export type PillFilterProps = Omit<HTMLButtonAttributes, 'class'> & {
		/** Stable identity — used by PillFilterList to track selection. */
		value?: string;
		/** Selected/active state (controlled). */
		selected?: boolean;
		/** Optional trailing count badge. */
		count?: number;
		tone?: PillFilterTone;
		size?: PillFilterSize;
		/** Leading icon snippet (size it with `size-4`/`size-3.5` — handled here). */
		icon?: Snippet;
		children?: Snippet;
		class?: string;
	};

	/** Selected (data-active) wash + text + ring per tone. Neutral stays
	    monochrome; the coloured tones follow badge/chip soft semantics. */
	export const pillActiveTone: Record<PillFilterTone, string> = {
		neutral: 'border-border-strong bg-element-active text-foreground',
		electric: 'border-brand-electric/40 bg-brand-electric/12 text-brand-electric',
		amber: 'border-accent-amber/40 bg-accent-amber/12 text-accent-amber',
		blue: 'border-accent-blue/40 bg-accent-blue/12 text-accent-blue',
		coral: 'border-accent-coral/40 bg-accent-coral/12 text-accent-coral',
		violet: 'border-accent-violet/40 bg-accent-violet/15 text-accent-violet'
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';
	import { Badge } from '../badge';

	let {
		value,
		selected = false,
		count,
		tone = 'electric',
		size = 'md',
		icon,
		class: className,
		disabled,
		children,
		...rest
	}: PillFilterProps = $props();

	const sizeClass = $derived(
		size === 'sm'
			? 'h-7 gap-1 px-2.5 text-xs [&_svg]:size-3.5'
			: 'h-8 gap-1.5 px-3 text-sm [&_svg]:size-4'
	);
</script>

<button
	type="button"
	{value}
	aria-pressed={selected}
	data-active={selected ? 'true' : undefined}
	{disabled}
	class={cn(
		'relative inline-flex shrink-0 items-center justify-center rounded-full border font-sans font-medium tracking-[0.01em] whitespace-nowrap select-none',
		'transition-[background-color,color,border-color] duration-[var(--dur-fast)] ease-(--ease-standard)',
		'focus-ring outline-none',
		'disabled:pointer-events-none disabled:opacity-50',
		'[&_svg]:shrink-0',
		sizeClass,
		selected
			? pillActiveTone[tone]
			: 'border-border text-fg-muted hover:border-border-strong hover:bg-element-hover hover:text-foreground bg-transparent',
		className
	)}
	{...rest}
>
	{@render icon?.()}
	{@render children?.()}
	{#if count !== undefined}
		<!-- Count Badge tuned to inherit the pill's tone (currentColor wash), so it
		     reads as part of the pill in every tone / rest state instead of a
		     competing neutral chip. -->
		<Badge
			shape="rounded"
			class="min-w-[1.375rem] justify-center rounded-full bg-current/15 px-1.5 py-0 text-current"
		>
			{count}
		</Badge>
	{/if}
</button>
