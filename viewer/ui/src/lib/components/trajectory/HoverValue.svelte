<script lang="ts">
	/* This component must be rendered inside a TooltipProvider. */
	import type { Snippet } from 'svelte';
	import { Tooltip, TooltipContent, TooltipTrigger } from '$lib/components/ui/tooltip';

	let {
		class: className = '',
		href,
		ariaLabel,
		children,
		hover
	}: {
		class?: string;
		href?: string;
		ariaLabel?: string;
		children: Snippet;
		hover: Snippet;
	} = $props();
</script>

<Tooltip>
	<TooltipTrigger>
		{#snippet child({ props })}
			{#if href}
				<a {...props} {href} aria-label={ariaLabel} class="select-text {className}">
					{@render children()}
				</a>
			{:else}
				<span {...props} class="cursor-default select-text {className}">
					{@render children()}
				</span>
			{/if}
		{/snippet}
	</TooltipTrigger>
	<TooltipContent class="font-mono tabular-nums select-text">{@render hover()}</TooltipContent>
</Tooltip>
