<script lang="ts" module>
	import type { Snippet } from 'svelte';
	import type { HTMLAttributes } from 'svelte/elements';
	export type KbdProps = HTMLAttributes<HTMLElement> & {
		size?: 'xs' | 'sm';
		children?: Snippet;
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';
	let { size = 'sm', class: className, children, ...rest }: KbdProps = $props();
</script>

<kbd
	class={cn(
		'border-hairline bg-well text-fg-muted inline-flex items-center justify-center rounded-sm border font-mono select-none',
		size === 'xs' ? 'text-2xs h-4 min-w-[1rem] px-1' : 'h-5 min-w-[1.25rem] px-1.5 text-xs',
		className
	)}
	{...rest}
>
	{@render children?.()}
</kbd>
