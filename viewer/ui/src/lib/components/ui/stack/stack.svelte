<script lang="ts" module>
	import type { HTMLAttributes } from 'svelte/elements';
	import type { Snippet } from 'svelte';

	/**
	 * Stack — the flex layout primitive. Gap is locked to the spacing
	 * scale (2·4·6·8·10·12·16·20·24) so spacing stays on-system; freehand pixel
	 * gaps don't exist. Compose layouts from Stack + Surface instead of ad-hoc
	 * `flex gap-[13px]`.
	 */
	export type StackGap = 0 | 2 | 4 | 6 | 8 | 10 | 12 | 16 | 20 | 24;
	export type StackProps = HTMLAttributes<HTMLElement> & {
		direction?: 'row' | 'col';
		gap?: StackGap;
		align?: 'start' | 'center' | 'end' | 'stretch' | 'baseline';
		justify?: 'start' | 'center' | 'end' | 'between' | 'around' | 'evenly';
		wrap?: boolean;
		inline?: boolean;
		as?: string;
		children?: Snippet;
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';

	let {
		direction = 'col',
		gap = 8,
		align = 'stretch',
		justify = 'start',
		wrap = false,
		inline = false,
		as = 'div',
		class: className,
		children,
		...rest
	}: StackProps = $props();

	const gapClass = {
		0: 'gap-0',
		2: 'gap-0.5',
		4: 'gap-1',
		6: 'gap-1.5',
		8: 'gap-2',
		10: 'gap-2.5',
		12: 'gap-3',
		16: 'gap-4',
		20: 'gap-5',
		24: 'gap-6'
	} as const;
	const alignClass = {
		start: 'items-start',
		center: 'items-center',
		end: 'items-end',
		stretch: 'items-stretch',
		baseline: 'items-baseline'
	} as const;
	const justifyClass = {
		start: 'justify-start',
		center: 'justify-center',
		end: 'justify-end',
		between: 'justify-between',
		around: 'justify-around',
		evenly: 'justify-evenly'
	} as const;

	const classes = $derived(
		cn(
			inline ? 'inline-flex' : 'flex',
			direction === 'row' ? 'flex-row' : 'flex-col',
			gapClass[gap],
			alignClass[align],
			justifyClass[justify],
			wrap && 'flex-wrap',
			className
		)
	);
</script>

<svelte:element this={as} class={classes} {...rest}>
	{@render children?.()}
</svelte:element>
