<script lang="ts">
	import { DropdownMenu as DropdownMenuPrimitive } from 'bits-ui';
	import { cn } from '$lib/utils';

	/**
	 * DropdownMenuSubContent — the submenu surface a SubTrigger opens, on the same
	 * borderless popover layer as DropdownMenuContent.
	 */
	let {
		ref = $bindable(null),
		class: className,
		sideOffset = 4,
		portalProps,
		children,
		...rest
	}: DropdownMenuPrimitive.SubContentProps & {
		portalProps?: DropdownMenuPrimitive.PortalProps;
	} = $props();
</script>

<DropdownMenuPrimitive.Portal {...portalProps}>
	<DropdownMenuPrimitive.SubContent
		bind:ref
		{sideOffset}
		class={cn(
			'bg-elev-4 text-foreground shadow-elev-4 z-110 min-w-[10rem] origin-(--bits-floating-transform-origin) rounded-md p-1 outline-none',
			'duration-(--dur-fast) ease-(--ease-pop)',
			'data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:zoom-in-95',
			'data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-95',
			className
		)}
		{...rest}
	>
		{@render children?.()}
	</DropdownMenuPrimitive.SubContent>
</DropdownMenuPrimitive.Portal>
