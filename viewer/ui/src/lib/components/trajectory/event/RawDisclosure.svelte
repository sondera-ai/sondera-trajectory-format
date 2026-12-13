<script lang="ts">
	/* The deepest disclosure level: the event's raw payload and metadata. It names
	   the event it opens, since a turn can carry a call and its output. */
	import Braces from '@lucide/svelte/icons/braces';
	import { labelOf, type DetailEvent } from '$lib/mock/trajectory-detail';
	import RawPayload from '../RawPayload.svelte';
	import { streamContext } from './stream-context';

	let { event }: { event: DetailEvent } = $props();
	const ctx = streamContext();
	const open = $derived(ctx.ui.deepExpanded[event.index] ?? ctx.reveal === 'payloads');

	function toggle() {
		ctx.ui.deepExpanded[event.index] = !open;
		ctx.ui.focusedIndex = event.index;
	}
</script>

<button
	type="button"
	onclick={toggle}
	aria-expanded={open}
	aria-label="Raw payload and metadata · {labelOf(event)} evt-{event.index}"
	title="Raw payload and metadata"
	class="text-fg-subtle hover:text-brand-electric text-2xs inline-flex items-center gap-1 self-start font-sans transition-colors"
>
	<Braces class="size-3" aria-hidden="true" />
	{labelOf(event)}
	<span class="font-mono tabular-nums">evt-{event.index}</span>
</button>
{#if open}
	<RawPayload data={event.raw} label="{labelOf(event)} · {event.id}" />
{/if}
