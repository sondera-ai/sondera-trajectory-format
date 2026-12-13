<script lang="ts">
	/**
	 * The focused event, one tab per STF layer: Trajectory (the normalized
	 * event and its stored record), Transcript (the raw source events it was
	 * normalized from) and Derivation (every derived result whose subject it is,
	 * with transform, grade and inputs). Everything here is source content:
	 * it renders as inert text.
	 */
	import * as Tabs from '$lib/components/ui/tabs';
	import { CodeBlock } from '$lib/components/ui/code-block';
	import { KeyValue, type KeyValuePair } from '$lib/components/ui/key-value';
	import { Eyebrow } from '$lib/components/ui/eyebrow';
	import { Callout } from '$lib/components/ui/callout';
	import { withStore } from '$lib/viewer/store-param';
	import type { DerivedView, InspectView, RawEventView } from '$lib/viewer/types';

	let { event, store }: { event: string | null; store: string | null } = $props();

	let tab = $state('trajectory');
	let view = $state<InspectView | null>(null);
	let failure = $state<string | null>(null);
	let loading = $state(false);

	$effect(() => {
		const name = event;
		view = null;
		failure = null;
		if (!name) return;
		const controller = new AbortController();
		loading = true;
		fetch(withStore(`/api/inspect?event=${encodeURIComponent(name)}`, store), {
			signal: controller.signal
		})
			.then(async (res) => {
				if (!res.ok) throw new Error(`${res.status} ${await res.text()}`);
				view = (await res.json()) as InspectView;
			})
			.catch((err: unknown) => {
				if (!controller.signal.aborted) failure = err instanceof Error ? err.message : String(err);
			})
			.finally(() => {
				if (!controller.signal.aborted) loading = false;
			});
		return () => controller.abort();
	});

	const notRecorded = 'not recorded by source';

	const eventFacts = $derived<KeyValuePair[]>(
		view
			? [
					{ label: 'Kind', value: view.event.kind },
					{ label: 'Sequence', value: view.event.seq },
					{ label: 'Generation', value: view.event.generation },
					{ label: 'Role', value: view.event.role || notRecorded },
					{
						label: 'Actor',
						value: `${view.event.actor || notRecorded} (${view.event.actorType || '?'})`
					},
					{ label: 'Occurred', value: view.event.occurTime ?? notRecorded },
					{ label: 'Observed', value: view.event.observeTime ?? notRecorded },
					{ label: 'Schema', value: `${view.event.schemaMajor}.${view.event.schemaMinor}` },
					{ label: 'Event id', value: view.event.eventId }
				]
			: []
	);

	function rawFacts(raw: RawEventView): KeyValuePair[] {
		return [
			{ label: 'Raw sequence', value: raw.rawSeq },
			{ label: 'Stream', value: `${raw.stream} · writer seq ${raw.writerSeq}` },
			{ label: 'Writer', value: raw.writer },
			{
				label: 'Runtime',
				value: `${raw.runtime}${raw.runtimeVersion ? ` ${raw.runtimeVersion}` : ''}`
			},
			{ label: 'Native kind', value: raw.nativeKind },
			{ label: 'Received', value: raw.receiveTime ?? notRecorded },
			{ label: 'Ingested', value: raw.ingestTime ?? notRecorded },
			{ label: 'Payload', value: `${raw.payloadBytes.toLocaleString('en-US')} bytes` },
			{ label: 'Digest', value: raw.contentDigest }
		];
	}

	function derivedFacts(d: DerivedView): KeyValuePair[] {
		return [
			{ label: 'Kind', value: d.key ? `${d.kind} · ${d.key}` : d.kind },
			{ label: 'Transform', value: `${d.transform} ${d.transformVersion}` },
			{ label: 'Evidence grade', value: d.grade },
			{ label: 'Lossy', value: d.lossy ? 'yes' : 'no' },
			{ label: 'Inputs', value: d.inputs.join('\n') },
			{ label: 'Supersedes', value: d.supersedes ?? 'nothing' },
			{ label: 'Recorded', value: d.recordTime ?? notRecorded }
		];
	}
</script>

<section class="flex min-w-0 flex-col gap-3" aria-label="Event inspector">
	<Eyebrow>Inspector</Eyebrow>
	{#if !event}
		<p class="text-fg-subtle text-sm">Select an event in the stream or on a lane.</p>
	{:else if failure}
		<Callout tone="coral" title="This event could not be read">{failure}</Callout>
	{:else if !view}
		<p class="text-fg-subtle text-sm">{loading ? 'Reading the store…' : ''}</p>
	{:else}
		<Tabs.Root bind:value={tab} variant="underline">
			<Tabs.List>
				<Tabs.Trigger value="trajectory">Trajectory</Tabs.Trigger>
				<Tabs.Trigger value="transcript">Transcript · {view.raw.length}</Tabs.Trigger>
				<Tabs.Trigger value="derivation">Derivation · {view.derived.length}</Tabs.Trigger>
			</Tabs.List>
			<Tabs.Content value="trajectory" class="flex flex-col gap-3 pt-3">
				{#if view.event.opaque}
					<Callout tone="blue" title="Opaque event">
						Schema {view.event.schemaMajor}.{view.event.schemaMinor} is newer than this viewer reads:
						only its envelope is typed. The stored record is below as written.
					</Callout>
				{/if}
				<KeyValue pairs={eventFacts} size="sm" />
				<CodeBlock code={view.event.recordJson} label="Stored record" language="json" />
			</Tabs.Content>
			<Tabs.Content value="transcript" class="flex flex-col gap-4 pt-3">
				{#each view.raw as raw (raw.name)}
					<div class="flex flex-col gap-2">
						<KeyValue pairs={rawFacts(raw)} size="sm" />
						<CodeBlock code={raw.captureJson} label="Capture" language="json" />
						{#if raw.payloadText != null}
							<CodeBlock code={raw.payloadText} label="Payload" />
						{:else}
							<p class="text-fg-subtle text-xs">Payload is not UTF-8 text; not shown.</p>
						{/if}
					</div>
				{:else}
					<p class="text-fg-subtle text-sm">No raw event recorded for this event.</p>
				{/each}
				{#if view.unreadRaw}
					<Callout tone="coral" title="Raw events not read">
						{view.unreadRaw} raw event{view.unreadRaw === 1 ? '' : 's'} this event cites could not be
						read from the store.
					</Callout>
				{/if}
			</Tabs.Content>
			<Tabs.Content value="derivation" class="flex flex-col gap-4 pt-3">
				{#each view.derived as d (d.name)}
					<div class="flex flex-col gap-2">
						<KeyValue pairs={derivedFacts(d)} size="sm" />
						<CodeBlock code={d.resultJson} label="Result" language="json" />
					</div>
				{:else}
					<p class="text-fg-subtle text-sm">No derived result cites this event as its subject.</p>
				{/each}
			</Tabs.Content>
		</Tabs.Root>
	{/if}
</section>
