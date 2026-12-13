<script lang="ts">
	/**
	 * The runtime records a trajectory holds: the events its reader recorded
	 * without a mapping, such as a runtime's own bookkeeping lines. They are
	 * hidden by default; this says how many, by native kind, and shows or hides
	 * them. Rendered only when the trajectory has some.
	 */
	import { page } from '$app/state';
	import { recordsHref, type RuntimeRecords } from '$lib/viewer/runtime-records';

	let { records }: { records: RuntimeRecords } = $props();

	const count = (n: number) => n.toLocaleString('en-US');
	const href = $derived(recordsHref(`${page.url.pathname}${page.url.search}`, records.hidden));
</script>

<details class="records text-xs" data-runtime-records={records.hidden ? 'hidden' : 'shown'}>
	<summary class="text-fg-muted focus-ring w-fit cursor-pointer rounded-sm">
		<span data-runtime-records-summary
			>{count(records.total)} runtime records {records.hidden ? 'hidden' : 'shown'}</span
		>
	</summary>
	<div class="flex flex-col gap-2 pt-2">
		<p class="text-fg-subtle">
			Records the reader keeps but has no mapping for. By native kind, across this run's raw stream
			and any subagents': a benign kind carries nothing a policy reads; an unclassified one is
			undeclared.{#if records.unclassified}
				{count(records.unclassified)} are of unclassified kinds.{/if}
		</p>
		<table class="kinds font-mono">
			<tbody>
				{#each records.kinds as kind (kind.nativeKind)}
					<tr data-native-kind={kind.nativeKind}>
						<td class="text-fg-muted pr-4">{kind.nativeKind}</td>
						<td class="pr-4 text-right tabular-nums">{count(kind.count)}</td>
						<td class={kind.benign ? 'text-fg-subtle' : 'text-fg'}
							>{kind.benign ? 'benign' : 'unclassified'}</td
						>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
</details>
<a
	class="toggle text-fg-muted focus-ring w-fit rounded-sm text-xs underline"
	{href}
	data-sveltekit-noscroll>{records.hidden ? 'Show runtime records' : 'Hide runtime records'}</a
>

<style>
	.kinds td {
		padding-block: 1px;
	}
</style>
