<script lang="ts" module>
	import type { Snippet } from 'svelte';

	/**
	 * Chip — a compact reference chip for a named entity (agent, user, scope, tag).
	 * The canonical "bordered by default, fills with a tone tint on hover" interactive
	 * chip (generalised from the app's AgentChip). Renders an `<a>` when `href` is set,
	 * else a `<span>`. Give it a leading `icon` snippet and the entity name as children.
	 *
	 *   tone: the hover/active fill colour — match to the entity's meaning
	 *     electric (default) → agent/action   success → healthy/pass
	 *     olive → secondary highlight   amber → warn   blue → info   cyan → live
	 *     coral → deny/risk   critical → critical severity   orange → high severity
	 *     violet → rare/numeric   neutral → plain identity
	 *
	 *   mono: render the label as Commit Mono + tabular-nums. OFF by default — an
	 *     entity NAME reads as words, so it is sans. Turn it on only when the chip
	 *     carries a technical identifier (a run ref like agent-7f3c, a tool scope
	 *     like tool:web.search) rather than a human-readable name.
	 */
	export type ChipTone =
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
	export type ChipProps = {
		href?: string;
		tone?: ChipTone;
		/** Keep the hover/active fill affordance (default true). */
		interactive?: boolean;
		/** Render in the filled (selected) state. */
		active?: boolean;
		/** Render the label as mono + tabular-nums (technical ids/refs). Default false. */
		mono?: boolean;
		icon?: Snippet;
		children?: Snippet;
		class?: string;
	};

	const HOVER: Record<ChipTone, string> = {
		electric: 'hover:border-brand-electric/50 hover:bg-brand-electric/10 hover:text-brand-electric',
		success: 'hover:border-accent-success/50 hover:bg-accent-success/10 hover:text-accent-success',
		olive: 'hover:border-brand-olive/50 hover:bg-brand-olive/10 hover:text-brand-olive',
		amber: 'hover:border-accent-amber/50 hover:bg-accent-amber/10 hover:text-accent-amber',
		blue: 'hover:border-accent-blue/50 hover:bg-accent-blue/10 hover:text-accent-blue',
		cyan: 'hover:border-accent-cyan/50 hover:bg-accent-cyan/10 hover:text-accent-cyan',
		coral: 'hover:border-accent-coral/50 hover:bg-accent-coral/10 hover:text-accent-coral',
		critical:
			'hover:border-accent-critical/50 hover:bg-accent-critical/10 hover:text-accent-critical',
		orange: 'hover:border-accent-orange/50 hover:bg-accent-orange/10 hover:text-accent-orange',
		violet: 'hover:border-accent-violet/50 hover:bg-accent-violet/10 hover:text-accent-violet',
		neutral: 'hover:border-border-strong hover:bg-card hover:text-foreground'
	};
	const ACTIVE: Record<ChipTone, string> = {
		electric: 'border-brand-electric/50 bg-brand-electric/10 text-brand-electric',
		success: 'border-accent-success/50 bg-accent-success/10 text-accent-success',
		olive: 'border-brand-olive/50 bg-brand-olive/10 text-brand-olive',
		amber: 'border-accent-amber/50 bg-accent-amber/10 text-accent-amber',
		blue: 'border-accent-blue/50 bg-accent-blue/10 text-accent-blue',
		cyan: 'border-accent-cyan/50 bg-accent-cyan/10 text-accent-cyan',
		coral: 'border-accent-coral/50 bg-accent-coral/10 text-accent-coral',
		critical: 'border-accent-critical/50 bg-accent-critical/10 text-accent-critical',
		orange: 'border-accent-orange/50 bg-accent-orange/10 text-accent-orange',
		violet: 'border-accent-violet/50 bg-accent-violet/10 text-accent-violet',
		neutral: 'border-border-strong bg-card text-foreground'
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';

	let {
		href,
		tone = 'electric',
		interactive = true,
		active = false,
		mono = false,
		icon,
		children,
		class: className
	}: ChipProps = $props();

	const classes = $derived(
		cn(
			'inline-flex max-w-full items-center gap-1 rounded-md border border-border px-1.5 py-0.5 align-middle text-xs leading-none text-fg-muted transition-colors [&_svg]:size-3 [&_svg]:shrink-0',
			mono ? 'font-mono tabular-nums' : 'font-sans',
			active ? ACTIVE[tone] : interactive && HOVER[tone],
			className
		)
	);
</script>

{#if href}
	<a {href} class={classes}>
		{@render icon?.()}
		<span class="truncate">{@render children?.()}</span>
	</a>
{:else}
	<span class={classes}>
		{@render icon?.()}
		<span class="truncate">{@render children?.()}</span>
	</span>
{/if}
