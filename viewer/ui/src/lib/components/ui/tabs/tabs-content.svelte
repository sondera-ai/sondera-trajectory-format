<script lang="ts" module>
	import type { Snippet } from 'svelte';
	export type TabsContentProps = { value: string; class?: string; children?: Snippet };
</script>

<script lang="ts">
	import { cn } from '$lib/utils';
	import { useTabsContext } from './context';
	let { value, class: className, children }: TabsContentProps = $props();
	const ctx = useTabsContext();
	const active = $derived(ctx.value() === value);
	// Lazy-mount, then keep: mount a panel the first time its tab is selected and
	// leave it in the DOM (hidden) afterward, so re-selecting a tab is instant
	// instead of paying the child-mount cost on every switch — what makes switching
	// between heavy tabs (a trajectory viewer) feel laggy. Unvisited
	// tabs stay unmounted, so the initial render isn't burdened by every panel.
	let mounted = $state(false);
	$effect(() => {
		if (active) mounted = true;
	});
</script>

{#if mounted}
	<!-- `hidden` last, so a caller's display class never shows an inactive panel. -->
	<div role="tabpanel" class={cn('outline-none', className, !active && 'hidden')}>
		{@render children?.()}
	</div>
{/if}
