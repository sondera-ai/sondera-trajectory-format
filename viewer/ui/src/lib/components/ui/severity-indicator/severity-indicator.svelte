<script lang="ts" module>
	import type { HTMLAttributes } from 'svelte/elements';

	/**
	 * SeverityIndicator — a meaning-bearing risk/severity marker for trajectory
	 * and finding views: one "critical/high/medium/low" marker in place of
	 * ad-hoc chips.
	 *
	 * COLOR ENCODES MEANING — the severity ramp (governance semantics,
	 * never decoration). Each level now gets a DISTINCT hue so ordinal severity
	 * reads by colour, not just by ladder depth:
	 *   critical → critical (accent-critical) — hardest deny, the run must be blocked
	 *   high     → orange   (accent-orange)   — escalate, a reviewer must look
	 *   medium   → amber    (accent-amber)    — monitor, worth watching, not blocking
	 *   low      → blue     (accent-blue)     — observe, informational finding
	 *   clean    → success  (accent-success)  — healthy / pass, nothing flagged
	 *
	 *   variant:
	 *     dot   → tone dot + tabular label (dense rows, inline in prose)
	 *     badge → solid tone chip (loud verdict pill, e.g. a finding header)
	 *     bar   → 5-segment severity ladder, filled to the level's rung and
	 *             tinted in the level's tone (a threat-meter read: one success
	 *             rung for clean up to five critical rungs for critical)
	 *
	 * The severity label is a WORD (Critical/High/…) in the sans face, uppercased
	 * so a column of indicators still reads at a glance. Pass `label` to override.
	 *
	 * The dot/badge are rendered here (not via StatusDot/Badge) so the full
	 * ramp — including the critical/orange/success tones those atoms don't carry —
	 * lands exactly. The badge mirrors Badge's `solid` treatment (tone fill +
	 * fg-inverse text); the dot mirrors StatusDot (tone dot + uppercase label).
	 */
	export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'clean';
	export type SeverityVariant = 'dot' | 'badge' | 'bar';

	export type SeverityIndicatorProps = HTMLAttributes<HTMLSpanElement> & {
		level: SeverityLevel;
		variant?: SeverityVariant;
		size?: 'sm' | 'md';
		/** Override the derived label text (default: the level, title-cased). */
		label?: string;
		/** `bar` only — show the text label beside the ladder (default true). */
		showLabel?: boolean;
	};

	const SEVERITY_LABEL: Record<SeverityLevel, string> = {
		critical: 'Critical',
		high: 'High',
		medium: 'Medium',
		low: 'Low',
		clean: 'Clean'
	};

	/** Ordinal rung on the 5-segment ladder — clean is the lowest lit rung. */
	const SEVERITY_RANK: Record<SeverityLevel, number> = {
		clean: 1,
		low: 2,
		medium: 3,
		high: 4,
		critical: 5
	};

	/** Solid tone fill per level — the severity ramp. Serves both the
	 *  dot marker and the lit ladder rungs; the badge appends fg-inverse text. */
	const SEVERITY_FILL: Record<SeverityLevel, string> = {
		critical: 'bg-accent-critical',
		high: 'bg-accent-orange',
		medium: 'bg-accent-amber',
		low: 'bg-accent-blue',
		clean: 'bg-accent-success'
	};

	const LADDER_SEGMENTS = 5;
</script>

<script lang="ts">
	import { cn } from '$lib/utils';

	let {
		level,
		variant = 'dot',
		size = 'md',
		label,
		showLabel = true,
		class: className,
		...rest
	}: SeverityIndicatorProps = $props();

	const displayLabel = $derived(label ?? SEVERITY_LABEL[level]);
	const fillBg = $derived(SEVERITY_FILL[level]);

	// Which of the LADDER_SEGMENTS rungs are lit for this level.
	const rank = $derived(SEVERITY_RANK[level]);
	const rungs = $derived(Array.from({ length: LADDER_SEGMENTS }, (_, i) => i < rank));
	const segDims = $derived(size === 'sm' ? 'h-2.5 w-1' : 'h-3 w-1.5');
	const dotDim = $derived(size === 'sm' ? 'size-1.5' : 'size-2');
</script>

{#if variant === 'dot'}
	<!-- Dot marker (mirrors StatusDot): tone dot is decorative (aria-hidden); the
	     uppercase label carries the meaning. -->
	<span class={cn('inline-flex items-center gap-1.5 font-sans text-xs', className)} {...rest}>
		<span class={cn('shrink-0 rounded-full', dotDim, fillBg)} aria-hidden="true"></span>
		<span class="text-foreground uppercase">{displayLabel}</span>
	</span>
{:else if variant === 'badge'}
	<!-- Verdict pill (mirrors Badge `solid`): tone fill + fg-inverse text. -->
	<span
		class={cn(
			'text-fg-inverse inline-flex items-center gap-1 rounded-md px-2 py-0.5 align-middle font-sans text-xs font-medium tracking-[0.12em] whitespace-nowrap uppercase',
			fillBg,
			className
		)}
		{...rest}
	>
		{displayLabel}
	</span>
{:else}
	<!-- bar: decorative rungs (aria-hidden); the visible label carries meaning.
	     When the label is hidden the wrapper takes role="img" + aria-label so the
	     severity is still announced. Consumer aria-* in `rest` wins (spread last). -->
	<span
		class={cn('inline-flex items-center gap-2 font-sans text-xs', className)}
		role={showLabel ? undefined : 'img'}
		aria-label={showLabel ? undefined : `Severity: ${displayLabel}`}
		{...rest}
	>
		<span class="inline-flex items-center gap-0.5" aria-hidden="true">
			{#each rungs as lit, i (i)}
				<span class={cn('rounded-xs', segDims, lit ? fillBg : 'bg-foreground/10')}></span>
			{/each}
		</span>
		{#if showLabel}
			<span class="text-foreground uppercase">{displayLabel}</span>
		{/if}
	</span>
{/if}
