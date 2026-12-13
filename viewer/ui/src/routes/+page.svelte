<script lang="ts">
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { KeyValue, type KeyValuePair } from '$lib/components/ui/key-value';
	import * as Table from '$lib/components/ui/table';
	import { withStore } from '$lib/viewer/store-param';

	let { data } = $props();

	const count = (n: number) => n.toLocaleString('en-US');
	const s = $derived(data.selected);

	const facts = $derived<KeyValuePair[]>(
		s
			? [
					{ label: 'Path', value: s.path },
					{ label: 'Organization', value: s.organization },
					{
						label: 'Sealed SHA-256',
						value: s.sealedSha256 || 'no seal or manifest beside the file'
					},
					{ label: 'Computed SHA-256', value: s.computedSha256 },
					{ label: 'Schema version', value: s.schemaVersion },
					{ label: 'Loader commit', value: s.loaderCommit ?? 'not recorded' },
					{ label: 'Raw events', value: count(s.rows.rawEvents) },
					{ label: 'Normalized events', value: count(s.rows.normalizedEvents) },
					{ label: 'Derived results', value: count(s.rows.derivedResults) },
					{ label: 'Label sets', value: s.labelKeys.join(', ') || 'none recorded' },
					{
						label: 'Engines',
						value: s.engines.length
							? s.engines.map((e) => `${e.name} ${e.version}`).join(', ')
							: 'no adjudication recorded'
					},
					{
						label: 'Adjudicated',
						value: s.engines.length
							? `${count(s.adjudicatedRoots)} of ${count(s.roots)} root trajectories`
							: 'none'
					},
					{ label: 'Score report', value: s.scoreReport ? 'score.json beside the run' : 'none' }
				]
			: []
	);
</script>

<div class="page">
	<div class="page-toolbar">
		<span class="text-sm font-medium">Stores</span>
		<span class="text-fg-muted text-xs">
			Each file is verified against the seal or manifest beside it when the server opens it. The
			server never writes to a store, but the file and its folder must be writable.
		</span>
	</div>
	<div class="page-scroll">
		<Table.Root>
			<Table.Header>
				<Table.Row>
					<Table.Head>Store</Table.Head>
					<Table.Head>Verification</Table.Head>
					<Table.Head class="text-right">Trajectories</Table.Head>
					<Table.Head class="text-right">Roots</Table.Head>
					<Table.Head class="text-right">Events</Table.Head>
					<Table.Head>Engines</Table.Head>
				</Table.Row>
			</Table.Header>
			<Table.Body>
				{#each data.stores as store (store.id)}
					<Table.Row class={store.id === s?.id ? 'bg-element-selected' : ''}>
						<Table.Cell class="font-mono text-xs"
							><a
								class="focus-ring text-foreground rounded-sm hover:underline"
								href={withStore('/', store.id)}
								aria-current={store.id === s?.id ? 'true' : undefined}>{store.displayName}</a
							></Table.Cell
						>
						<Table.Cell>
							{#if store.verification === 'verified'}
								<Badge tone="success" variant="soft">verified against its seal</Badge>
							{:else}
								<Badge tone="neutral" variant="outline">not sealed</Badge>
							{/if}
						</Table.Cell>
						<Table.Cell class="text-right font-mono text-xs tabular-nums"
							>{count(store.rows.trajectories)}</Table.Cell
						>
						<Table.Cell class="text-right font-mono text-xs tabular-nums"
							>{count(store.roots)}</Table.Cell
						>
						<Table.Cell class="text-right font-mono text-xs tabular-nums"
							>{count(store.rows.normalizedEvents)}</Table.Cell
						>
						<Table.Cell class="text-xs">
							{store.engines.length
								? `${store.engines.length} engines · ${count(store.adjudicatedRoots)} of ${count(store.roots)} roots adjudicated`
								: 'no adjudication recorded'}
						</Table.Cell>
					</Table.Row>
				{:else}
					<Table.Row>
						<Table.Cell colspan={6} class="text-fg-subtle text-sm"
							>The server opened no store.</Table.Cell
						>
					</Table.Row>
				{/each}
			</Table.Body>
		</Table.Root>

		{#if s}
			<section class="page-section border-t-hairline border-t" aria-label="Selected store">
				<div class="flex flex-wrap items-center gap-2">
					<span class="font-mono text-sm font-medium">{s.displayName}</span>
					<Button size="sm" variant="primary" href={withStore('/trajectories', s.id)}
						>Open {count(s.roots)} trajectories</Button
					>
				</div>
				<KeyValue pairs={facts} size="sm" />
				<div class="flex flex-wrap gap-1">
					{#each s.sources as src (src.source)}
						<Badge tone="neutral" variant="outline">
							{src.source} · {count(src.roots)}
						</Badge>
					{/each}
				</div>
			</section>
		{/if}
	</div>
	<footer class="page-foot">
		Each file is verified against the seal or manifest beside it when the server opens it, and read
		only.
	</footer>
</div>
