<script lang="ts">
	/* The judged mark: a ◇ and the line it marks, together one hovercard trigger.
	   Hovering anywhere on the line says who produced it, that it is not the
	   record, and the details behind it (intent, explanation, confidence). One copy
	   for every judged mark in the stream, so provenance stays one hover away
	   without taking a line. */
	import { tick, type Snippet } from 'svelte';
	import Diamond from '@lucide/svelte/icons/diamond';
	import { HoverCard, HoverCardContent, HoverCardTrigger } from '$lib/components/ui/hover-card';

	let {
		heading,
		note,
		details = [],
		class: className = '',
		children
	}: {
		/** "Judged · scanner · output" */
		heading: string;
		/** What the mark is and is not. */
		note: string;
		/** Label and value pairs; empty values are dropped. */
		details?: [string, string | false | undefined | null][];
		class?: string;
		/** The marked line; the whole of it opens the hovercard. */
		children: Snippet;
	} = $props();
	const rows = $derived(details.filter((d): d is [string, string] => Boolean(d[1])));

	/* A stream can hold thousands of judged lines, so the hovercard mounts on the
	   first hover or focus, not with the line. Until then the line is plain markup
	   that arms itself. Arming replaces the element, so a focused line hands focus
	   to its replacement, and the card opens after the usual delay only if the
	   line is still hovered or focused by then. */
	const OPEN_DELAY = 200;
	let armed = $state(false);
	let open = $state(false);
	let host = $state<HTMLElement>();
	const lineEl = () => host?.querySelector<HTMLElement>('[data-judged-line]');
	async function arm(ev: Event) {
		if (armed) return;
		armed = true;
		await tick();
		if (ev.type === 'focusin') lineEl()?.focus();
		setTimeout(() => {
			if (lineEl()?.matches(':hover, :focus-within')) open = true;
		}, OPEN_DELAY);
	}
</script>

{#snippet line(props: Record<string, unknown>)}
	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<div
		{...props}
		tabindex="0"
		data-judged-line
		class="focus-ring flex min-w-0 items-start gap-1.5 rounded-sm {className}"
	>
		<Diamond class="text-fg-subtle mt-1 size-2.5 shrink-0" aria-hidden="true" />
		{@render children()}
	</div>
{/snippet}

<span class="contents" bind:this={host}>
	{#if !armed}
		{@render line({ onpointerenter: arm, onfocusin: arm })}
	{:else}
		<HoverCard bind:open openDelay={OPEN_DELAY} closeDelay={150}>
			<HoverCardTrigger>
				{#snippet child({ props })}
					{@render line(props)}
				{/snippet}
			</HoverCardTrigger>
			<HoverCardContent class="w-96">
				<div class="flex flex-col gap-2">
					<span class="text-fg-subtle text-2xs font-sans tracking-wide uppercase">{heading}</span>
					<p class="text-fg-muted m-0 font-sans text-xs leading-relaxed">{note}</p>
					{#if rows.length}
						<dl
							class="text-fg-subtle m-0 grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 font-sans text-xs"
						>
							{#each rows as [label, value] (label)}
								<dt>{label}</dt>
								<dd class="text-fg-muted m-0 leading-relaxed">{value}</dd>
							{/each}
						</dl>
					{/if}
				</div>
			</HoverCardContent>
		</HoverCard>
	{/if}
</span>
