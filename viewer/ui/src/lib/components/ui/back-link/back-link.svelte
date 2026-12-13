<script lang="ts" module>
	import type { Snippet } from 'svelte';
	import type { HTMLAnchorAttributes } from 'svelte/elements';

	/**
	 * BackLink — the quiet "← Back to X" breadcrumb link that sits above a detail
	 * view. Consolidates the identical `font-sans text-xs text-fg-subtle →
	 * hover:text-foreground` anchor repeated on every detail page. Defaults to an ArrowLeft icon.
	 *
	 * The label reads as WORDS ("Back to policies"), so it is font-sans — not mono.
	 *
	 * Smart back: on a plain click, if the tab has in-app history it returns to the
	 * page you actually came from (`history.back()`); otherwise — a fresh tab or a
	 * deep link with no history — it falls through to `href`. Modifier-clicks
	 * (⌘/ctrl/middle) always use `href` so "open in new tab" still works. Set
	 * `exactHref` to always navigate to `href` regardless of history.
	 */
	export type BackLinkProps = HTMLAnchorAttributes & {
		href: string;
		/** Override the leading icon; defaults to ArrowLeft. */
		icon?: Snippet;
		/** Always navigate to `href`, never `history.back()`. */
		exactHref?: boolean;
		children?: Snippet;
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';
	import ArrowLeft from '@lucide/svelte/icons/arrow-left';

	let {
		href,
		icon,
		exactHref = false,
		class: className,
		children,
		onclick,
		...rest
	}: BackLinkProps = $props();

	function handleClick(e: MouseEvent) {
		(onclick as ((e: MouseEvent) => void) | undefined)?.(e);
		if (exactHref || e.defaultPrevented) return;
		// Let the browser handle modified clicks (new tab / window / download).
		if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
		// Return to the page we came from when there's in-app history; otherwise
		// the anchor's `href` is the fallback (fresh tab / deep link).
		if (typeof window !== 'undefined' && window.history.length > 1) {
			e.preventDefault();
			window.history.back();
		}
	}
</script>

<a
	{href}
	onclick={handleClick}
	class={cn(
		'text-fg-subtle hover:text-foreground inline-flex items-center gap-1.5 font-sans text-xs transition-colors',
		className
	)}
	{...rest}
>
	{#if icon}{@render icon()}{:else}<ArrowLeft class="size-3" />{/if}
	{@render children?.()}
</a>
