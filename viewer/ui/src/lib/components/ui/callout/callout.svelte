<script lang="ts" module>
	import type { Component, Snippet } from 'svelte';
	import type { HTMLAttributes } from 'svelte/elements';

	/**
	 * Callout — an inline boxed admonition / note, softer than Alert (Banner).
	 *
	 * Where Alert is a full tone-tinted status strip (a live `role="status"`),
	 * Callout is quiet inline guidance for docs / policy views: a neutral fluid
	 * surface carrying a thin tone RULE inset from the left edge + a tone-coloured icon, with the
	 * body text staying neutral so it reads as a note, not a warning banner. It is
	 * a static `role="note"`, never a live region.
	 *
	 *   variant:
	 *     accent  → neutral elevated surface (bg-elev-2) + tone accent bar
	 *               (DEFAULT — the softest reading, tone is minimal)
	 *     tinted  → soft tone wash + tone accent bar (a touch louder, flat)
	 *
	 *   tone: pick by MEANING, never colour taste
	 *     neutral  → generic note                 (Info)
	 *     electric → allow / primary action       (CircleCheck)
	 *     success  → healthy / pass / resolved    (ShieldCheck)
	 *     olive    → secondary-brand highlight     (Star)
	 *     amber    → warning / escalate / monitor (TriangleAlert)
	 *     blue     → info / observe               (Eye)
	 *     cyan     → live / real-time             (Activity)
	 *     coral    → deny / destructive / error   (Ban)
	 *     critical → critical severity / hardest deny (ShieldAlert)
	 *     orange   → high severity / escalate     (Flame)
	 *     violet   → numeric / rare               (Sparkles)
	 *
	 *   Each tone ships a default icon (above); override with the `icon` prop
	 *   (any `@lucide/svelte` component) or drop it with `hideIcon`.
	 *
	 *   tint (additive): swap the surface for a
	 *     solid tinted panel while keeping the tone accent bar + icon. Pick by
	 *     meaning: `teal` = info/observe · `navy` = neutral/progress.
	 *
	 *   size:  sm (dense, text-xs) · md (default, text-sm)
	 *
	 * Slots: `title` (string), body via `children`, optional `actions` snippet
	 * (e.g. a ghost `Button` link) rendered beneath the body.
	 */
	export type CalloutTone =
		| 'neutral'
		| 'electric'
		| 'success'
		| 'olive'
		| 'amber'
		| 'blue'
		| 'cyan'
		| 'coral'
		| 'critical'
		| 'orange'
		| 'violet';
	export type CalloutVariant = 'accent' | 'tinted';
	export type CalloutTint = 'teal' | 'navy';
	export type CalloutSize = 'sm' | 'md';

	export type CalloutProps = HTMLAttributes<HTMLDivElement> & {
		tone?: CalloutTone;
		variant?: CalloutVariant;
		/**
		 * Solid tinted surface. Replaces the surface with a flat
		 * tinted panel, keeping the tone accent bar + icon: `teal` = info/observe,
		 * `navy` = neutral/progress. Takes precedence over `variant`.
		 */
		tint?: CalloutTint;
		size?: CalloutSize;
		/** Optional short heading above the body. */
		title?: string;
		/** Override the tone's default icon (any `@lucide/svelte` component). */
		icon?: Component;
		/** Render without a leading icon. */
		hideIcon?: boolean;
		/** Body content. */
		children?: Snippet;
		/** Optional trailing affordances (links / buttons) under the body. */
		actions?: Snippet;
	};

	/** 3px left accent bar fill per tone. */
	const TONE_BAR: Record<CalloutTone, string> = {
		neutral: 'bg-fg-disabled',
		electric: 'bg-brand-electric',
		success: 'bg-accent-success',
		olive: 'bg-brand-olive',
		amber: 'bg-accent-amber',
		blue: 'bg-accent-blue',
		cyan: 'bg-accent-cyan',
		coral: 'bg-accent-coral',
		critical: 'bg-accent-critical',
		orange: 'bg-accent-orange',
		violet: 'bg-accent-violet'
	};

	/** Leading-icon colour per tone. */
	const TONE_ICON: Record<CalloutTone, string> = {
		neutral: 'text-fg-subtle',
		electric: 'text-brand-electric',
		success: 'text-accent-success',
		olive: 'text-brand-olive',
		amber: 'text-accent-amber',
		blue: 'text-accent-blue',
		cyan: 'text-accent-cyan',
		coral: 'text-accent-coral',
		critical: 'text-accent-critical',
		orange: 'text-accent-orange',
		violet: 'text-accent-violet'
	};

	/** `tinted` variant surface wash per tone (flat — no elevation). */
	const TONE_TINT: Record<CalloutTone, string> = {
		neutral: 'bg-well',
		electric: 'bg-brand-electric/8',
		success: 'bg-accent-success/10',
		olive: 'bg-brand-olive/10',
		amber: 'bg-accent-amber/10',
		blue: 'bg-accent-blue/10',
		cyan: 'bg-accent-cyan/10',
		coral: 'bg-accent-coral/10',
		critical: 'bg-accent-critical/10',
		orange: 'bg-accent-orange/10',
		violet: 'bg-accent-violet/12'
	};

	/** Solid tinted-surface panels — flat, no elevation. */
	const TINT_SURFACE: Record<CalloutTint, string> = {
		teal: 'bg-tint-teal',
		navy: 'bg-tint-navy'
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';
	import Stack from '../stack/stack.svelte';
	import Info from '@lucide/svelte/icons/info';
	import CircleCheck from '@lucide/svelte/icons/circle-check';
	import ShieldCheck from '@lucide/svelte/icons/shield-check';
	import Star from '@lucide/svelte/icons/star';
	import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
	import Eye from '@lucide/svelte/icons/eye';
	import Activity from '@lucide/svelte/icons/activity';
	import Ban from '@lucide/svelte/icons/ban';
	import ShieldAlert from '@lucide/svelte/icons/shield-alert';
	import Flame from '@lucide/svelte/icons/flame';
	import Sparkles from '@lucide/svelte/icons/sparkles';

	let {
		tone = 'neutral',
		variant = 'accent',
		tint,
		size = 'md',
		title,
		icon,
		hideIcon = false,
		class: className,
		children,
		actions,
		...rest
	}: CalloutProps = $props();

	const DEFAULT_ICON: Record<CalloutTone, Component> = {
		neutral: Info,
		electric: CircleCheck,
		success: ShieldCheck,
		olive: Star,
		amber: TriangleAlert,
		blue: Eye,
		cyan: Activity,
		coral: Ban,
		critical: ShieldAlert,
		orange: Flame,
		violet: Sparkles
	};

	// Resolve the leading icon: explicit override → tone default → none.
	const ResolvedIcon = $derived(hideIcon ? null : (icon ?? DEFAULT_ICON[tone]));

	// `tint` wins over `variant`: a solid tinted panel; else the
	// tone wash (tinted) or the neutral elevated surface (accent, default).
	const surface = $derived(
		tint ? TINT_SURFACE[tint] : variant === 'tinted' ? TONE_TINT[tone] : 'bg-elev-2 shadow-elev-2'
	);
	const rowGap = $derived(size === 'sm' ? 'gap-1.5' : 'gap-2');
	const pad = $derived(size === 'sm' ? 'py-2.5 pr-3.5 pl-5' : 'py-3 pr-4 pl-6');
	const iconSize = $derived(size === 'sm' ? 'size-3.5' : 'size-4');
	const textSize = $derived(size === 'sm' ? 'text-xs' : 'text-sm');
</script>

<!-- Static admonition: role="note", NOT a live region. Depth is the fluid
     surface (accent) or the tone wash (tinted); tone is signalled by a thin
     tone RULE inset from the left edge (not a flush colour bar) + the tone
     icon — absolutely positioned so it never disturbs the flex flow, with the
     content's left padding clearing it. Outer is a plain div; text column is Stack. -->
<div
	role="note"
	class={cn(
		'relative flex flex-row items-start overflow-hidden rounded-md',
		rowGap,
		surface,
		pad,
		className
	)}
	{...rest}
>
	<span
		class={cn('absolute inset-y-2.5 left-3 w-px rounded-full', TONE_BAR[tone])}
		aria-hidden="true"
	></span>

	{#if ResolvedIcon}
		<ResolvedIcon class={cn('mt-0.5 shrink-0', iconSize, TONE_ICON[tone])} aria-hidden="true" />
	{/if}

	<Stack direction="col" gap={4} class="min-w-0 flex-1">
		{#if title}
			<p class={cn('text-foreground font-sans font-semibold', textSize)}>{title}</p>
		{/if}

		{#if children}
			<div class={cn('text-fg-muted [&_a]:text-brand-electric leading-relaxed', textSize)}>
				{@render children()}
			</div>
		{/if}

		{#if actions}
			<Stack direction="row" gap={8} align="center" wrap class="pt-1">
				{@render actions()}
			</Stack>
		{/if}
	</Stack>
</div>
