<script lang="ts" module>
	import type { Snippet } from 'svelte';
	import type { HTMLAttributes } from 'svelte/elements';

	/**
	 * StatusDot — a meaning-bearing status indicator: a small filled dot with an
	 * optional label. Consolidates the `healthy/degraded/offline → electric/amber/
	 * coral` dot repeated across the app.
	 * `pulse` marks a live/active state (brand glow).
	 *
	 * Tone by MEANING (governance semantics): electric=allow/action,
	 * success=healthy/pass, amber=degraded/monitor, blue=observing, cyan=live/
	 * real-time, coral=offline/deny, critical=critical severity, orange=high
	 * severity, violet=rare/numeric, olive=secondary highlight, neutral=unknown.
	 *
	 * a11y: the dot itself is `aria-hidden` (colour alone conveys nothing to AT), so
	 * pass a text child — or an `aria-label` via the spread — for meaning-bearing use.
	 */
	export type StatusDotTone =
		| 'electric'
		| 'success'
		| 'olive'
		| 'amber'
		| 'blue'
		| 'cyan'
		| 'coral'
		| 'critical'
		| 'orange'
		| 'violet'
		| 'neutral';
	export type StatusDotProps = HTMLAttributes<HTMLSpanElement> & {
		tone?: StatusDotTone;
		size?: 'sm' | 'md';
		pulse?: boolean;
		children?: Snippet;
	};

	const TONE_BG: Record<StatusDotTone, string> = {
		electric: 'bg-brand-electric',
		success: 'bg-accent-success',
		olive: 'bg-brand-olive',
		amber: 'bg-accent-amber',
		blue: 'bg-accent-blue',
		cyan: 'bg-accent-cyan',
		coral: 'bg-accent-coral',
		critical: 'bg-accent-critical',
		orange: 'bg-accent-orange',
		violet: 'bg-accent-violet',
		neutral: 'bg-fg-disabled'
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';

	let {
		tone = 'neutral',
		size = 'md',
		pulse = false,
		class: className,
		children,
		...rest
	}: StatusDotProps = $props();

	const dotBg = $derived(TONE_BG[tone]);
	const dotSize = $derived(size === 'sm' ? 'size-1.5' : 'size-2');
</script>

<span
	class={cn('text-fg-muted inline-flex items-center gap-1.5 font-sans text-xs', className)}
	{...rest}
>
	<span
		class={cn('shrink-0 rounded-full', dotSize, dotBg, pulse && 'animate-pulse-glow')}
		aria-hidden="true"
	></span>
	{#if children}{@render children()}{/if}
</span>
