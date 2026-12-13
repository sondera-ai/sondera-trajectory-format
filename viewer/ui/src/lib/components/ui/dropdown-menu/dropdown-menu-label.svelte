<script lang="ts">
	import { DropdownMenu as DropdownMenuPrimitive } from 'bits-ui';
	import { cn } from '$lib/utils';

	/** DropdownMenuLabel — a non-interactive uppercase group heading inside a menu. */
	let {
		ref = $bindable(null),
		class: className,
		children,
		...rest
	}: DropdownMenuPrimitive.GroupHeadingProps = $props();
</script>

<DropdownMenuPrimitive.GroupHeading
	bind:ref
	class={cn(
		'font-display text-fg-subtle text-2xs px-2 py-1.5 font-medium tracking-[0.12em] uppercase',
		className
	)}
	{...rest}
>
	{@render children?.()}
</DropdownMenuPrimitive.GroupHeading>
