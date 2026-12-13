<script lang="ts" module>
	/**
	 * LiveBadge — a pulsing indicator for an active / streaming state (a running
	 * trajectory, a live feed). A tone-tinted chip with a `animate-ping` ring around
	 * a solid dot; the ping is suppressed under `prefers-reduced-motion` (Tailwind's
	 * `motion-reduce`). Defaults to the "live" label; pass children to relabel.
	 *
	 * Tone by MEANING (governance semantics): cyan=live/real-time (the natural
	 * default for a live feed), electric=allow/action, success=healthy/pass,
	 * amber=monitor/pending, blue=observe, coral=deny/alerting, critical=critical
	 * severity, orange=high severity, violet=rare/numeric, olive=secondary
	 * highlight, neutral=quiet.
	 */
	export type LiveBadgeTone =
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
	export type LiveBadgeProps = {
		tone?: LiveBadgeTone;
		size?: 'sm' | 'md';
		children?: import('svelte').Snippet;
		class?: string;
	};

	const TONE: Record<LiveBadgeTone, { chip: string; dot: string }> = {
		electric: { chip: 'bg-brand-electric/12 text-brand-electric', dot: 'bg-brand-electric' },
		success: { chip: 'bg-accent-success/12 text-accent-success', dot: 'bg-accent-success' },
		olive: { chip: 'bg-brand-olive/12 text-brand-olive', dot: 'bg-brand-olive' },
		amber: { chip: 'bg-accent-amber/12 text-accent-amber', dot: 'bg-accent-amber' },
		blue: { chip: 'bg-accent-blue/12 text-accent-blue', dot: 'bg-accent-blue' },
		cyan: { chip: 'bg-accent-cyan/12 text-accent-cyan', dot: 'bg-accent-cyan' },
		coral: { chip: 'bg-accent-coral/12 text-accent-coral', dot: 'bg-accent-coral' },
		critical: { chip: 'bg-accent-critical/12 text-accent-critical', dot: 'bg-accent-critical' },
		orange: { chip: 'bg-accent-orange/12 text-accent-orange', dot: 'bg-accent-orange' },
		violet: { chip: 'bg-accent-violet/15 text-accent-violet', dot: 'bg-accent-violet' },
		neutral: { chip: 'bg-element-active text-fg-muted', dot: 'bg-fg-subtle' }
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';

	let { tone = 'electric', size = 'sm', children, class: className }: LiveBadgeProps = $props();
	const t = $derived(TONE[tone]);
</script>

<span
	class={cn(
		'inline-flex items-center gap-1.5 rounded-sm px-1.5 py-0.5 font-sans tracking-[0.12em] uppercase',
		size === 'sm' ? 'text-2xs' : 'text-xs',
		t.chip,
		className
	)}
>
	<span class="relative flex size-1.5 items-center justify-center">
		<span
			class={cn(
				'absolute inline-flex size-1.5 rounded-full opacity-70 motion-safe:animate-ping',
				t.dot
			)}
		></span>
		<span class={cn('relative inline-block size-1.5 rounded-full', t.dot)}></span>
	</span>
	{#if children}{@render children()}{:else}live{/if}
</span>
