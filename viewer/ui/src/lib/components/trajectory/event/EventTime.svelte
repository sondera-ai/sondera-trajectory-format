<script lang="ts">
	/* An event's offset from the run's recorded start, linking to the event. The
	   exact zoned wall clock and UTC are on hover. */
	import type { DetailEvent } from '$lib/mock/trajectory-detail';
	import { eventPermalink } from '$lib/trajectories/event-address';
	import HoverValue from '../HoverValue.svelte';
	import { fmtElapsed, fmtEventDateTimeLocal, fmtIsoUtc, runOffsetMs } from '../util';
	import { streamContext } from './stream-context';

	let { event, class: className = '' }: { event: DetailEvent; class?: string } = $props();
	const ctx = streamContext();

	const offset = $derived(runOffsetMs(event.at, ctx.startedAt));
	const local = $derived(fmtEventDateTimeLocal(event.at));
</script>

<HoverValue
	href={eventPermalink(ctx.trajectoryId, event)}
	ariaLabel={`Link to event at ${local}`}
	class="text-fg-subtle hover:text-brand-electric focus-visible:text-brand-electric text-2xs font-mono whitespace-nowrap tabular-nums underline-offset-2 hover:underline focus-visible:underline focus-visible:outline-none {className}"
>
	{offset == null ? local : fmtElapsed(offset)}
	{#snippet hover()}{local} · {fmtIsoUtc(event.at)}{/snippet}
</HoverValue>
