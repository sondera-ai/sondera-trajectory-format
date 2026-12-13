<script lang="ts">
	import { DropdownMenu as DropdownMenuPrimitive } from 'bits-ui';
	import { cn } from '$lib/utils';

	/**
	 * DropdownMenuSubTrigger — a menu row that opens a submenu beside it (compose
	 * inside `DropdownMenu.Sub`, with a `DropdownMenu.SubContent`). Styled as an
	 * Item; put the row's current value and a chevron in the children.
	 */
	let {
		ref = $bindable(null),
		class: className,
		children,
		...rest
	}: DropdownMenuPrimitive.SubTriggerProps = $props();
</script>

<DropdownMenuPrimitive.SubTrigger
	bind:ref
	class={cn(
		'text-foreground flex cursor-default items-center gap-2 rounded-sm px-2 py-1.5 text-sm leading-5 outline-none select-none',
		'data-highlighted:bg-element-hover data-[state=open]:bg-element-hover data-disabled:pointer-events-none data-disabled:opacity-50',
		'[&_svg]:text-fg-subtle [&_svg]:size-4 [&_svg]:shrink-0',
		className
	)}
	{...rest}
>
	{@render children?.()}
</DropdownMenuPrimitive.SubTrigger>
