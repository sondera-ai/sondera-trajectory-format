<script lang="ts">
	import { DropdownMenu as DropdownMenuPrimitive } from 'bits-ui';
	import { cn } from '$lib/utils';

	/**
	 * DropdownMenuItem — a single clickable menu row. Hover/keyboard highlight uses
	 * the shared element-hover wash (lightens on the raised surface). Set `tone`
	 * for a destructive (coral) item.
	 */
	let {
		ref = $bindable(null),
		class: className,
		tone = 'default',
		children,
		...rest
	}: DropdownMenuPrimitive.ItemProps & {
		tone?: 'default' | 'destructive';
	} = $props();
</script>

<DropdownMenuPrimitive.Item
	bind:ref
	class={cn(
		'flex cursor-default items-center gap-2 rounded-sm px-2 py-1.5 text-sm leading-5 outline-none select-none',
		'data-highlighted:bg-element-hover data-disabled:pointer-events-none data-disabled:opacity-50',
		'[&_svg]:text-fg-subtle [&_svg]:size-4 [&_svg]:shrink-0',
		tone === 'destructive'
			? 'text-accent-coral data-highlighted:text-accent-coral [&_svg]:text-accent-coral'
			: 'text-foreground',
		className
	)}
	{...rest}
>
	{@render children?.()}
</DropdownMenuPrimitive.Item>
