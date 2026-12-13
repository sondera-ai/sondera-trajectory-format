<script lang="ts" module>
	import type { HTMLAttributes } from 'svelte/elements';
	import type { Snippet } from 'svelte';

	/**
	 * KeyValue — a definition list of label → value rows for metadata / detail
	 * panels (e.g. trajectory summaries). Renders
	 * semantic `<dl>`/`<dt>`/`<dd>`: the label is a quiet `fg-muted` caption, the
	 * value is `font-mono tabular-nums` foreground so IDs, counts and timestamps
	 * line up. Compose it inside a <Surface> / <Panel> — it carries no chrome of
	 * its own.
	 *
	 *   layout:
	 *     rows     label + value per row; labels share a max-content column so
	 *              every value aligns on the same left edge (DEFAULT).
	 *     columns  two label/value pairs per row — the dense mode for wide detail
	 *              panels with many short fields.
	 *     stacked  label above value; for narrow rails or long / wrapping values.
	 *
	 *   size:      md (default) · sm (tighter rows, smaller type).
	 *   dividers:  optional border-hairline rule between rows (off by default —
	 *              elevation + rhythm usually separate rows well enough).
	 *
	 * Per-pair options:
	 *   value    string · number · Snippet. Pass a Snippet to drop in a Badge,
	 *            StatusDot, LiveBadge or any rich value.
	 *   tone     tints the VALUE by governance meaning (the label stays quiet):
	 *            electric = allow/healthy · amber = monitor/pending ·
	 *            blue = info/observe · coral = deny/critical · violet = numeric/rare.
	 *   mono     set false for prose values that should read in the sans face.
	 */
	export type KeyValueTone = 'default' | 'electric' | 'amber' | 'blue' | 'coral' | 'violet';
	export type KeyValueLayout = 'rows' | 'columns' | 'stacked';
	export type KeyValueSize = 'sm' | 'md';

	export type KeyValuePair = {
		label: string;
		value: string | number | Snippet;
		/** Tints the value by governance meaning; label stays quiet. */
		tone?: KeyValueTone;
		/** Set false to render the value in the sans face (prose, not data). */
		mono?: boolean;
	};

	export type KeyValueProps = HTMLAttributes<HTMLDListElement> & {
		pairs: KeyValuePair[];
		layout?: KeyValueLayout;
		size?: KeyValueSize;
		dividers?: boolean;
		/** Fixed width for the label column (rows/columns layouts). Default: max-content. */
		labelWidth?: string;
	};

	const VALUE_TONE: Record<KeyValueTone, string> = {
		default: 'text-foreground',
		electric: 'text-brand-electric',
		amber: 'text-accent-amber',
		blue: 'text-accent-blue',
		coral: 'text-accent-coral',
		violet: 'text-accent-violet'
	};

	const isSnippet = (v: string | number | Snippet): v is Snippet => typeof v === 'function';
</script>

<script lang="ts">
	import { cn } from '$lib/utils';

	let {
		pairs,
		layout = 'rows',
		size = 'md',
		dividers = false,
		labelWidth,
		class: className,
		...rest
	}: KeyValueProps = $props();

	const labelClass = 'text-fg-muted min-w-0 truncate text-xs';
	const valueSize = $derived(size === 'sm' ? 'text-xs' : 'text-sm');
	const cellPad = $derived(size === 'sm' ? 'py-1' : 'py-2');

	const lw = $derived(labelWidth ?? 'max-content');
	const cols = $derived(
		layout === 'columns' ? `${lw} minmax(0,1fr) ${lw} minmax(0,1fr)` : `${lw} minmax(0,1fr)`
	);

	// Divider = top border on the cells that OPEN a non-first visual row. In a
	// grid the cells flow dt,dd,dt,dd… so rows=2 cells (skip first 2), columns=4.
	const dividerClass = $derived(
		!dividers
			? ''
			: layout === 'columns'
				? '[&>*:nth-child(n+5)]:border-hairline [&>*:nth-child(n+5)]:border-t'
				: '[&>*:nth-child(n+3)]:border-hairline [&>*:nth-child(n+3)]:border-t'
	);
</script>

{#snippet valueView(pair: KeyValuePair)}
	{#if isSnippet(pair.value)}
		{@render pair.value()}
	{:else}
		<span
			class={cn(
				pair.mono === false ? 'font-sans' : 'font-mono tabular-nums',
				VALUE_TONE[pair.tone ?? 'default']
			)}>{pair.value}</span
		>
	{/if}
{/snippet}

{#if layout === 'stacked'}
	<dl
		class={cn('flex flex-col', dividers ? 'gap-0' : size === 'sm' ? 'gap-2.5' : 'gap-3', className)}
		{...rest}
	>
		{#each pairs as pair, i (i)}
			<div
				class={cn(
					'flex min-w-0 flex-col gap-0.5',
					dividers && cellPad,
					dividers && i > 0 && 'border-hairline border-t'
				)}
			>
				<dt class={labelClass}>{pair.label}</dt>
				<dd class={cn('m-0 min-w-0 break-words', valueSize)}>{@render valueView(pair)}</dd>
			</div>
		{/each}
	</dl>
{:else}
	<dl
		class={cn('grid items-baseline gap-x-6', dividerClass, className)}
		style:grid-template-columns={cols}
		{...rest}
	>
		{#each pairs as pair, i (i)}
			<dt class={cn('m-0', labelClass, cellPad)}>{pair.label}</dt>
			<dd class={cn('m-0 min-w-0 break-words', valueSize, cellPad)}>{@render valueView(pair)}</dd>
		{/each}
	</dl>
{/if}
