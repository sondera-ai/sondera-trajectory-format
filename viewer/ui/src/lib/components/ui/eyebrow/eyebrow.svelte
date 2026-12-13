<script lang="ts" module>
	import type { Snippet } from 'svelte';
	import type { HTMLAttributes } from 'svelte/elements';
	export type EyebrowTone = 'muted' | 'foreground' | 'electric';
	export type EyebrowProps = HTMLAttributes<HTMLSpanElement> & {
		tone?: EyebrowTone;
		size?: 'xs' | 'sm';
		children?: Snippet;
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';
	let { tone = 'muted', size = 'xs', class: className, children, ...rest }: EyebrowProps = $props();
	const toneClass = $derived(
		{
			muted: 'text-fg-muted',
			foreground: 'text-foreground',
			electric: 'text-brand-electric'
		}[tone]
	);
	const sizeClass = $derived(size === 'xs' ? 'text-2xs' : 'text-xs');
</script>

<span
	class={cn(
		'font-display font-medium tracking-[0.12em] uppercase',
		toneClass,
		sizeClass,
		className
	)}
	{...rest}
>
	{@render children?.()}
</span>
