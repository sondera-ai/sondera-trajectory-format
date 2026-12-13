<script lang="ts" module>
	import type { HTMLAttributes } from 'svelte/elements';
	import type { Snippet } from 'svelte';

	/**
	 * Surface — the fluid-elevation primitive.
	 *
	 * Borderless depth: a surface sits at one of 8 elevation LEVELS. Each level
	 * pairs a ramp background (`--elev-N`) with the cumulative shadow ladder
	 * (`--shadow-elev-N`) — a translucent ring is the hairline, so no CSS border.
	 * Level 1 is the app canvas; step UP for anything that floats above it:
	 *
	 *   1 canvas · 2 panel/chrome · 3 card · 4 popover/dropdown ·
	 *   5 dialog/drawer · 6 toast/stacked · 7 tooltip · 8 max lift
	 *
	 * Prefer this over hand-rolled `bg-* border shadow-*`. It also publishes
	 * `--surface-bg` so interactive CHILDREN tint their hover/selected states off
	 * the correct level (via `--element-hover` / `--element-selected`) and read
	 * consistently whether they sit on elev-2 or elev-6.
	 *
	 *   inset       recessed well (inputs, code) — sits below canvas.
	 *   interactive snappy hover/press brightness (for clickable cards/rows).
	 */
	export type SurfaceLevel = 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8;
	export type SurfaceRadius = 'none' | 'sm' | 'md' | 'lg' | 'xl';

	export type SurfaceProps = HTMLAttributes<HTMLElement> & {
		level?: SurfaceLevel;
		radius?: SurfaceRadius;
		inset?: boolean;
		interactive?: boolean;
		/** Element tag to render (div | section | aside | article | li …). */
		as?: string;
		children?: Snippet;
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';

	let {
		level = 2,
		radius = 'lg',
		inset = false,
		interactive = false,
		as = 'div',
		class: className,
		children,
		...rest
	}: SurfaceProps = $props();

	const bgByLevel = {
		1: 'bg-elev-1',
		2: 'bg-elev-2',
		3: 'bg-elev-3',
		4: 'bg-elev-4',
		5: 'bg-elev-5',
		6: 'bg-elev-6',
		7: 'bg-elev-7',
		8: 'bg-elev-8'
	} as const;
	const shadowByLevel = {
		1: 'shadow-elev-1',
		2: 'shadow-elev-2',
		3: 'shadow-elev-3',
		4: 'shadow-elev-4',
		5: 'shadow-elev-5',
		6: 'shadow-elev-6',
		7: 'shadow-elev-7',
		8: 'shadow-elev-8'
	} as const;
	const radiusClass = {
		none: 'rounded-none',
		sm: 'rounded-sm',
		md: 'rounded-md',
		lg: 'rounded-lg',
		xl: 'rounded-xl'
	} as const;

	// Publish the current surface colour so element overlays tint from the right
	// level. `--elev-N` resolves per active theme.
	const surfaceVar = $derived(inset ? 'var(--well)' : `var(--elev-${level})`);
	const classes = $derived(
		cn(
			'relative',
			radiusClass[radius],
			inset ? 'bg-well shadow-control-inset' : cn(bgByLevel[level], shadowByLevel[level]),
			interactive &&
				'cursor-pointer transition-[filter] duration-[var(--dur-fast)] ease-(--ease-standard) hover:brightness-110 active:brightness-95',
			className
		)
	);
</script>

<svelte:element this={as} class={classes} style:--surface-bg={surfaceVar} {...rest}>
	{@render children?.()}
</svelte:element>
