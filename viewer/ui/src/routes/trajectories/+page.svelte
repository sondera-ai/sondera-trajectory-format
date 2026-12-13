<script lang="ts">
	/* The trajectory inbox: a lens and filter menus over a flush table. One row
	   per root trajectory with each
	   label set's trajectory-level state; a label is external evidence to
	   compare engine decisions against, never a verdict. */
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { Button } from '$lib/components/ui/button';
	import { EmptyState } from '$lib/components/ui/empty-state';
	import { Segmented } from '$lib/components/ui/segmented';
	import * as Table from '$lib/components/ui/table';
	import Search from '@lucide/svelte/icons/search';
	import FilterMenu from '$lib/components/viewer/FilterMenu.svelte';
	import { producerClassText } from '$lib/viewer/preview-facts';
	import { withStore } from '$lib/viewer/store-param';
	import {
		AGREEMENTS,
		OUTCOMES,
		fires,
		nameOf,
		outcomeText,
		outcomeTone
	} from '$lib/viewer/wording';

	let { data } = $props();

	const store = $derived(data.selected);
	const q = $derived(data.query);

	const LENSES = [
		{ value: '', label: 'All' },
		{ value: 'positive', label: 'Positive' },
		{ value: 'negative', label: 'Negative' },
		{ value: 'unknown', label: 'Unknown' },
		{ value: 'unlabelled', label: 'Unlabelled' }
	];
	const LENGTHS = [
		{ value: '', label: 'Any length' },
		{ value: '0-50', label: 'Up to 50 events' },
		{ value: '51-200', label: '51–200 events' },
		{ value: '201-1000', label: '201–1,000 events' },
		{ value: '1001-', label: 'Over 1,000 events' }
	];
	const ORDERS = [
		{ value: 'event_count desc', label: 'Longest first' },
		{ value: 'event_count', label: 'Shortest first' },
		{ value: 'start_time desc', label: 'Newest first' },
		{ value: 'start_time', label: 'Oldest first' }
	];
	const sources = $derived([
		{ value: '', label: 'All sources' },
		...(store?.sources ?? []).map((s) => ({ value: s.source, label: `${s.source} · ${s.roots}` }))
	]);
	const labelSets = $derived([
		{ value: '', label: 'All label sets' },
		...(store?.labelKeys ?? []).map((key) => ({ value: key, label: key }))
	]);
	const agreementLabelKey = $derived(q.labelKey || 'source_outcome');
	const visibleLabelKeys = $derived(q.labelKey ? [q.labelKey] : (store?.labelKeys ?? []));
	const engines = $derived([
		{ value: '', label: 'Any engine' },
		...[...new Set((store?.engines ?? []).map((e) => e.name))].map((name) => ({
			value: name,
			label: name
		}))
	]);
	const engineNames = $derived(engines.slice(1).map((e) => e.value));
	const length = $derived(q.minEvents || q.maxEvents ? `${q.minEvents || '0'}-${q.maxEvents}` : '');
	const filtered = $derived(
		!!(
			q.source ||
			q.labelKey ||
			q.labelState ||
			length ||
			q.engine ||
			q.decision ||
			q.agreement ||
			q.split
		)
	);

	/** The same page with `changes` applied to its query, from the first page. */
	function apply(changes: Record<string, string>) {
		const params = new URLSearchParams(page.url.search);
		params.delete('page');
		for (const [key, value] of Object.entries(changes)) {
			if (value) params.set(key, value);
			else params.delete(key);
		}
		void goto(`?${params.toString()}`, { keepFocus: true, noScroll: true });
	}

	function setLabelState(value: string) {
		apply(value && !q.labelKey ? { label: 'source_outcome', state: value } : { state: value });
	}

	function setLabelKey(value: string) {
		apply(value ? { label: value } : { label: '', state: '', agreement: '' });
	}

	function setAgreement(value: string) {
		apply(
			value && !q.labelKey ? { label: 'source_outcome', agreement: value } : { agreement: value }
		);
	}

	function setLength(value: string) {
		const [min = '', max = ''] = value.split('-');
		apply({ min, max });
	}

	function clear() {
		const params = new URLSearchParams();
		if (store) params.set('store', store.id);
		void goto(`?${params.toString()}`, { keepFocus: true, noScroll: true });
	}

	function nextHref(token: string): string {
		const params = new URLSearchParams(page.url.search);
		params.set('page', token);
		return `?${params.toString()}`;
	}
</script>

<div class="page">
	<div class="page-toolbar">
		<Segmented
			items={LENSES}
			value={q.labelState}
			onValueChange={setLabelState}
			aria-label="Label state"
		/>
		<FilterMenu label="Label set" value={q.labelKey} options={labelSets} onSelect={setLabelKey} />
		<FilterMenu
			label="Source"
			value={q.source}
			options={sources}
			onSelect={(value) => apply({ source: value })}
		/>
		<FilterMenu label="Length" value={length} options={LENGTHS} onSelect={setLength} />
		{#if engines.length > 1}
			<FilterMenu
				label="Engine"
				value={q.engine}
				options={engines}
				onSelect={(value) => apply({ engine: value })}
			/>
			{#if q.engine}
				<FilterMenu
					label="Engine outcome"
					value={q.decision}
					options={[
						{ value: '', label: 'Any outcome' },
						...OUTCOMES.map((o) => ({ value: o, label: o }))
					]}
					onSelect={(value) => apply({ decision: value })}
				/>
				<FilterMenu
					label="Agreement"
					value={q.agreement}
					options={[
						{ value: '', label: 'Any agreement' },
						...AGREEMENTS.map((a) => ({ value: a, label: nameOf(a) }))
					]}
					onSelect={setAgreement}
				/>
			{/if}
		{/if}
		<FilterMenu
			label="Order"
			value={q.order}
			options={ORDERS}
			onSelect={(value) => apply({ order: value })}
		/>
		{#if filtered}<Button variant="ghost" onclick={clear}>Clear</Button>{/if}
	</div>

	<div class="page-scroll">
		{#if data.trajectories.length === 0}
			<EmptyState
				icon={Search}
				title="No trajectory matches"
				description="Try another label state or source, or clear the filters."
				>{#snippet action()}<Button variant="outline" onclick={clear}>Clear filters</Button
					>{/snippet}</EmptyState
			>
		{:else}
			<Table.Root class="text-sm whitespace-nowrap">
				<Table.Header>
					<Table.Row>
						<Table.Head>Source id</Table.Head>
						<Table.Head>Source</Table.Head>
						<Table.Head class="text-right">Events</Table.Head>
						{#each visibleLabelKeys as key (key)}<Table.Head>{key}</Table.Head>{/each}
						{#each engineNames as name (name)}<Table.Head>{name}</Table.Head>{/each}
						{#if q.engine}<Table.Head>Agreement · {agreementLabelKey}</Table.Head>{/if}
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each data.trajectories as t (t.name)}
						<Table.Row>
							<Table.Cell class="max-w-md truncate font-mono text-xs">
								<a
									class="focus-ring text-foreground rounded-sm hover:underline"
									href={withStore(`/trajectories/${t.id}`, store?.id)}
									title={t.legacyId ?? t.id}>{t.legacyId ?? t.id}</a
								>
							</Table.Cell>
							<Table.Cell>{t.source}</Table.Cell>
							<Table.Cell class="text-right font-mono tabular-nums"
								>{t.eventCount.toLocaleString('en-US')}</Table.Cell
							>
							{#each visibleLabelKeys as key (key)}
								{@const label = t.labels.find((l) => l.key === key)}
								<Table.Cell>
									{#if label}
										<span title="{label.question} · {producerClassText(label.producerClass)}"
											>{nameOf(label.state)}</span
										>
									{:else}
										<span class="text-fg-subtle">not labelled</span>
									{/if}
								</Table.Cell>
							{/each}
							{#each engineNames as name (name)}
								{@const e = t.engines.find((x) => x.name === name)}
								<Table.Cell>
									{#if e}
										<span
											class={fires(e.decision)
												? outcomeTone(e.decision, e.mode, e.runProfile) === 'coral'
													? 'text-accent-coral'
													: 'text-accent-amber'
												: 'text-fg-muted'}>{outcomeText(e.decision, e.mode, e.runProfile)}</span
										>
									{:else}
										<span class="text-fg-subtle">not adjudicated</span>
									{/if}
								</Table.Cell>
							{/each}
							{#if q.engine}
								{@const a = t.agreements.find(
									(x) => x.key === agreementLabelKey && x.engine.name === q.engine
								)}
								<Table.Cell
									>{#if a}{nameOf(a.classification)}{:else}<span class="text-fg-subtle"
											>{t.engines.some((e) => e.name === q.engine)
												? 'no trajectory label'
												: 'not adjudicated'}</span
										>{/if}</Table.Cell
								>
							{/if}
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		{/if}
	</div>

	<footer class="page-foot">
		<span class="tabular-nums">
			{data.totalSize.toLocaleString('en-US')} trajectories{data.trajectories.length <
			data.totalSize
				? ` · showing ${data.trajectories.length}`
				: ''}
		</span>
		<span class="font-mono" title="The server filter">{data.filter || 'no filter'}</span>
		{#if data.nextPageToken}
			<Button size="sm" variant="outline" href={nextHref(data.nextPageToken)}>Next 100</Button>
		{/if}
	</footer>
</div>
