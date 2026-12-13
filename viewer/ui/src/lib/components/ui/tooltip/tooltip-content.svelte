<script lang="ts">
	import { Tooltip as TooltipPrimitive } from 'bits-ui';
	import { cn } from '$lib/utils';

	/**
	 * TooltipContent — the small floating label for a Tooltip, portalled and anchored
	 * to the trigger. Borderless top-of-stack layer (`bg-elev-7` + `shadow-elev-7`),
	 * sans 11px hint text. Wrap the whole tooltip in `Tooltip.Provider` (once, near the
	 * app root or per-instance) and compose with `Tooltip.Root` / `Tooltip.Trigger`.
	 */
	let {
		ref = $bindable(null),
		class: className,
		side = 'top',
		sideOffset = 6,
		children,
		portalProps,
		...rest
	}: TooltipPrimitive.ContentProps & {
		portalProps?: TooltipPrimitive.PortalProps;
	} = $props();
</script>

<TooltipPrimitive.Portal {...portalProps}>
	<TooltipPrimitive.Content
		bind:ref
		{side}
		{sideOffset}
		class={cn(
			'bg-elev-7 text-fg-muted shadow-elev-7 z-110 max-w-xs origin-(--bits-floating-transform-origin) rounded-sm px-2 py-1 font-sans text-xs leading-snug',
			'duration-(--dur-fast) ease-(--ease-pop)',
			'data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:zoom-in-95',
			'data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-95',
			className
		)}
		{...rest}
	>
		{@render children?.()}
	</TooltipPrimitive.Content>
</TooltipPrimitive.Portal>
