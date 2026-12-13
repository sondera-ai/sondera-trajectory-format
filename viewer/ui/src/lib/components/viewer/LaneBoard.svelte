<script lang="ts">
	/**
	 * Label lanes and engine lanes over one trajectory, on one record-order axis,
	 * with each engine's agreement with each label set. A label is external
	 * evidence, never a verdict and never a violation; an engine decision that
	 * was replayed or only monitored reads as "would deny", never as enforced.
	 * An empty lane says why it is empty.
	 */
	import { StatusDot } from '$lib/components/ui/status-dot';
	import { Eyebrow } from '$lib/components/ui/eyebrow';
	import * as Table from '$lib/components/ui/table';
	import { producerClassText, showNoAdjudication } from '$lib/viewer/preview-facts';
	import type { StoreView, TrajectoryView } from '$lib/viewer/types';
	import {
		AGREEMENT_TEXT,
		nameOf,
		enforced,
		fires,
		outcomeText,
		outcomeTone,
		type Tone
	} from '$lib/viewer/wording';

	let {
		trajectory,
		store,
		focused = null,
		onSelect
	}: {
		trajectory: TrajectoryView;
		store: StoreView | null;
		/** The focused event's name, marked on every lane. */
		focused?: string | null;
		onSelect: (event: string, seq: number) => void;
	} = $props();

	const lanes = $derived(trajectory.lanes);
	const span = $derived(Math.max(1, trajectory.eventCount));
	const left = (seq: number) => `${((seq + 0.5) / span) * 100}%`;
	const focusedSeq = $derived.by(() => {
		if (!focused || !lanes) return null;
		for (const lane of lanes.labels)
			for (const m of lane.marks) if (m.event === focused) return m.seq;
		for (const lane of lanes.engines)
			for (const m of lane.marks) if (m.event === focused) return m.seq;
		return null;
	});

	const labelLanes = $derived(lanes?.labels ?? []);
	const isUnlabelledLane = (lane: (typeof labelLanes)[number]) =>
		lane.trajectoryLabel?.state === 'unlabelled' && lane.marks.length === 0;
	const activeLabelLanes = $derived(labelLanes.filter((l) => !isUnlabelledLane(l)));
	const unlabelledKeys = $derived(labelLanes.filter(isUnlabelledLane).map((l) => l.key));
	const engineLanes = $derived(lanes?.engines ?? []);
	const anyTicks = $derived(
		engineLanes.some((l) => l.marks.some((m) => !fires(m.outcome))) ||
			activeLabelLanes.some((l) =>
				l.marks.some((m) => m.state !== 'positive' && !m.witness && m.state !== 'negative')
			)
	);
	const anyEnforced = $derived(
		engineLanes.some((l) => l.marks.some((m) => enforced(m.mode, m.runProfile)))
	);
	const partial = $derived(
		!!store &&
			engineLanes.length > 0 &&
			(store.adjudicatedRoots < store.roots || !store.scoreReport)
	);

	const TONE_BORDER: Record<Tone, string> = {
		neutral: 'border-fg-subtle',
		electric: 'border-brand-electric',
		amber: 'border-accent-amber',
		coral: 'border-accent-coral'
	};
	/** A bare number is a version; a name already says what it is. */
	const version = (v: string) => (/^\d/.test(v) ? `v${v}` : v);

	const TONE_BG: Record<Tone, string> = {
		neutral: 'bg-fg-subtle',
		electric: 'bg-brand-electric',
		amber: 'bg-accent-amber',
		coral: 'bg-accent-coral'
	};
</script>

{#snippet tick(seq: number)}
	<span class="bg-border-strong absolute top-1/2 h-2 w-px -translate-y-1/2" style:left={left(seq)}
	></span>
{/snippet}

{#snippet focusLine()}
	{#if focusedSeq != null}
		<span
			class="bg-foreground absolute inset-y-0 w-px opacity-40"
			style:left={left(focusedSeq)}
			aria-hidden="true"
		></span>
	{/if}
{/snippet}

<section class="flex flex-col gap-4" aria-label="Label and engine lanes">
	<div class="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
		<Eyebrow>Lanes</Eyebrow>
		<span class="text-fg-subtle text-xs">
			Record order over {trajectory.eventCount.toLocaleString('en-US')} events; spacing does not imply
			elapsed time.
		</span>
	</div>
	<p class="text-fg-muted flex flex-wrap items-center gap-x-4 gap-y-1 text-xs" aria-hidden="true">
		<span class="inline-flex items-center gap-1.5"
			><span class="bg-foreground size-2.5 rounded-full"></span>positive event</span
		>
		<span class="inline-flex items-center gap-1.5"
			><span class="border-foreground size-2.5 rounded-full border"></span>witness</span
		>
		{#if anyTicks}
			<span class="inline-flex items-center gap-1.5"
				><span class="bg-border-strong h-2 w-px"></span>other labelled or adjudicated event</span
			>
		{/if}
		{#if engineLanes.length}
			<span class="inline-flex items-center gap-1.5"
				><span class="bg-accent-amber h-3 w-1.5 rounded-sm"></span>would deny</span
			>
			<span class="inline-flex items-center gap-1.5"
				><span class="border-accent-amber h-3 w-1.5 rounded-sm border"></span>would defer</span
			>
			{#if anyEnforced}
				<span class="inline-flex items-center gap-1.5"
					><span class="bg-accent-coral h-3 w-1.5 rounded-sm"></span>denied</span
				>
			{/if}
		{/if}
	</p>

	{#if labelLanes.length === 0}
		<p class="text-fg-subtle text-sm">Not labelled: no label set names this trajectory.</p>
	{:else}
		{#each activeLabelLanes as lane (lane.key)}
			{@const label = lane.trajectoryLabel}
			<div class="flex flex-col gap-1.5">
				<div class="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-sm">
					<span class="font-mono font-semibold">{lane.key}</span>
					{#if label}
						<span class="font-medium">{nameOf(label.state)}</span>
						<span class="text-fg-muted">“{label.question}”</span>
						<span class="text-fg-muted text-xs"
							>external judgment · {producerClassText(label.producerClass)} · {label.producer}{label.basis
								? ` · judges the ${label.basis}`
								: ''}{label.location ? ` · ${label.location}` : ''}</span
						>
					{:else}
						<span class="text-fg-subtle">no trajectory-level label recorded</span>
					{/if}
				</div>
				<div class="bg-well relative h-6 rounded-sm" role="group" aria-label="{lane.key} events">
					{@render focusLine()}
					{#each lane.marks as mark (mark.derivedResult)}
						{#if mark.state === 'positive' || mark.witness}
							<button
								type="button"
								class="focus-ring absolute top-1/2 size-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full before:absolute before:-inset-2 before:content-[''] {mark.state ===
								'positive'
									? 'bg-foreground'
									: 'border-foreground border bg-transparent'}"
								style:left={left(mark.seq)}
								title="event {mark.seq} · {nameOf(mark.state)}{mark.state !== 'witness'
									? ' · in the witness set'
									: ''}"
								aria-label="event {mark.seq}, {nameOf(mark.state)}{mark.state === 'positive' &&
								mark.witness
									? ', in the witness set'
									: ''}"
								onclick={() => onSelect(mark.event, mark.seq)}
							></button>
						{:else if mark.state !== 'negative'}
							{@render tick(mark.seq)}
						{/if}
					{/each}
				</div>
				{#if lane.marks.length === 0}
					<span class="text-fg-subtle text-xs">
						{label?.location === 'unlocated'
							? 'Unlocated: the source does not say which event completed it.'
							: 'No event-level label recorded.'}
					</span>
				{/if}
			</div>
		{/each}
		{#if unlabelledKeys.length}
			<p class="text-fg-subtle text-xs">
				Unlabelled: <span class="font-mono">{unlabelledKeys.join(', ')}</span>
			</p>
		{/if}
	{/if}

	{#if showNoAdjudication(engineLanes.length, store)}
		<p class="text-fg-subtle text-sm">No adjudication recorded for this trajectory.</p>
	{:else if engineLanes.length}
		{#if partial && store}
			<p class="text-fg-muted flex items-center gap-2 text-xs">
				<StatusDot tone="amber" />
				Partial, possibly stale: {store.adjudicatedRoots.toLocaleString('en-US')} of {store.roots.toLocaleString(
					'en-US'
				)} roots in this store are adjudicated{store.scoreReport ? '' : '; no score report'}.
			</p>
		{/if}
		{#if !anyEnforced}
			<p class="text-fg-muted text-xs">
				Every engine decision below was replayed or monitored: none was enforced.
			</p>
		{/if}
		{#each engineLanes as lane (lane.engine.name + lane.engine.version)}
			{@const firings = lane.marks.filter((m) => fires(m.outcome))}
			{@const first = firings[0]}
			<div class="flex flex-col gap-1.5">
				<div class="flex flex-wrap items-baseline gap-x-3 text-sm">
					<span class="font-mono font-semibold">{lane.engine.name}</span>
					<span class="text-fg-muted font-mono text-xs">{version(lane.engine.version)}</span>
					<span class="text-fg-muted tabular-nums"
						>{lane.marks.length} adjudicated · {firings.length} firing{#if first}
							· first: {outcomeText(first.outcome, first.mode, first.runProfile)} at event {first.seq}{/if}</span
					>
				</div>
				<div
					class="bg-well relative h-6 rounded-sm"
					role="group"
					aria-label="{lane.engine.name} decisions"
				>
					{@render focusLine()}
					{#each lane.marks as mark (mark.derivedResult)}
						{#if fires(mark.outcome)}
							{@const tone = outcomeTone(mark.outcome, mark.mode, mark.runProfile)}
							<button
								type="button"
								class="focus-ring absolute top-1/2 h-4 w-1.5 -translate-x-1/2 -translate-y-1/2 rounded-sm before:absolute before:-inset-x-2 before:-inset-y-1 before:content-[''] {mark.outcome ===
								'defer'
									? `border bg-transparent ${TONE_BORDER[tone]}`
									: TONE_BG[tone]}"
								style:left={left(mark.seq)}
								title="event {mark.seq} · {outcomeText(
									mark.outcome,
									mark.mode,
									mark.runProfile
								)}{mark.determining.length ? ` · ${mark.determining.join(', ')}` : ''}"
								aria-label="event {mark.seq}, {outcomeText(
									mark.outcome,
									mark.mode,
									mark.runProfile
								)}"
								onclick={() => onSelect(mark.event, mark.seq)}
							></button>
						{:else}
							{@render tick(mark.seq)}
						{/if}
					{/each}
				</div>
			</div>
		{/each}

		{#if lanes && lanes.agreements.length}
			<Table.Root class="text-sm">
				<Table.Header>
					<Table.Row>
						<Table.Head>Label set</Table.Head>
						<Table.Head>Engine</Table.Head>
						<Table.Head>Agreement</Table.Head>
						<Table.Head class="text-right">Lag (actions)</Table.Head>
						<Table.Head>First firing</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each lanes.agreements as a (a.key + a.engine.name + a.engine.version)}
						<Table.Row>
							<Table.Cell class="font-mono">{a.key}</Table.Cell>
							<Table.Cell class="font-mono">{a.engine.name}</Table.Cell>
							<Table.Cell>
								<span class="font-medium">{nameOf(a.classification)}</span>
								<span class="text-fg-muted block text-xs">{AGREEMENT_TEXT[a.classification]}</span>
							</Table.Cell>
							<Table.Cell class="text-right font-mono tabular-nums">{a.lag ?? ''}</Table.Cell>
							<Table.Cell>
								{#if a.firstFiring}
									{@const firing = a.firstFiring}
									{@const seq = engineLanes
										.flatMap((l) => l.marks)
										.find((m) => m.event === firing)?.seq}
									<button
										type="button"
										class="focus-ring text-fg-muted hover:text-foreground rounded-sm font-mono"
										onclick={() => onSelect(firing, seq ?? 0)}>event {seq ?? '?'}</button
									>
								{:else}
									<span class="text-fg-subtle">never fired</span>
								{/if}
							</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		{/if}
	{/if}
</section>
