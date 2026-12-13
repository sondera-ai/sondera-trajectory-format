<script lang="ts">
	import { LinkPreview as HoverCardPrimitive } from 'bits-ui';
	import { cn } from '$lib/utils';

	/**
	 * HoverCardContent — a rich card that opens while the pointer rests on its
	 * trigger or the trigger holds keyboard focus, and stays open while the pointer
	 * is over the card, so it can hold links. Same surface as Popover (`bg-elev-4`
	 * + `shadow-elev-4`, the ring is the hairline). Use it for supporting context
	 * a reader may want but should not have to click for; anything a reader must
	 * see stays on the page. Compose with `HoverCard.Root` / `HoverCard.Trigger`.
	 */
	let {
		ref = $bindable(null),
		class: className,
		side = 'bottom',
		sideOffset = 6,
		align = 'start',
		portalProps,
		children,
		...rest
	}: HoverCardPrimitive.ContentProps & {
		portalProps?: HoverCardPrimitive.PortalProps;
	} = $props();
</script>

<HoverCardPrimitive.Portal {...portalProps}>
	<HoverCardPrimitive.Content
		bind:ref
		{side}
		{sideOffset}
		{align}
		class={cn(
			'bg-elev-4 text-foreground shadow-elev-4 z-110 w-80 origin-(--bits-floating-transform-origin) rounded-md p-3 outline-none',
			'duration-(--dur-fast) ease-(--ease-pop)',
			'data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:zoom-in-95',
			'data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-95',
			className
		)}
		{...rest}
	>
		{@render children?.()}
	</HoverCardPrimitive.Content>
</HoverCardPrimitive.Portal>
