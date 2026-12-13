<script lang="ts">
	import { DropdownMenu as DropdownMenuPrimitive } from 'bits-ui';
	import { cn } from '$lib/utils';

	/**
	 * DropdownMenuContent — the portalled, keyboard-navigable menu surface for a
	 * DropdownMenu (kebab menus, nav dropdowns). Same borderless popover layer as
	 * Popover (`bg-elev-4` + `shadow-elev-4`); items get roving focus + type-ahead
	 * from bits-ui. Compose with `DropdownMenu.Root` / `DropdownMenu.Trigger` and `DropdownMenu.Item`.
	 */
	let {
		ref = $bindable(null),
		class: className,
		sideOffset = 6,
		portalProps,
		children,
		...rest
	}: DropdownMenuPrimitive.ContentProps & {
		portalProps?: DropdownMenuPrimitive.PortalProps;
	} = $props();
</script>

<DropdownMenuPrimitive.Portal {...portalProps}>
	<DropdownMenuPrimitive.Content
		bind:ref
		{sideOffset}
		class={cn(
			'bg-elev-4 text-foreground shadow-elev-4 z-110 min-w-[11rem] origin-(--bits-floating-transform-origin) rounded-md p-1 outline-none',
			'duration-(--dur-fast) ease-(--ease-pop)',
			'data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:zoom-in-95',
			'data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-95',
			className
		)}
		{...rest}
	>
		{@render children?.()}
	</DropdownMenuPrimitive.Content>
</DropdownMenuPrimitive.Portal>
