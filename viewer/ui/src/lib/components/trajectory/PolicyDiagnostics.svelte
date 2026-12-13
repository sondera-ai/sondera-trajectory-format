<script lang="ts">
	import type {
		PolicyDegradation,
		PolicyDiagnosticSource
	} from '$lib/trajectories/policy-diagnostics';
	let { evidence }: { evidence: PolicyDegradation } = $props();
</script>

{#snippet source(row: PolicyDiagnosticSource)}
	<span class="font-mono break-all tabular-nums">{row.revision || row.name}</span>
	{#if row.version != null}<span> · version {row.version}</span>{/if}
	{#if !row.revision}<span class="text-fg-subtle"> · revision not recorded</span>{/if}
{/snippet}

<section aria-label="Policy enforcement diagnostics" class="flex flex-col gap-2 font-sans text-xs">
	<p class="text-accent-amber font-medium">Unenforced policies</p>
	<p class="text-fg-muted">These policies could not be compiled or evaluated.</p>
	{#each evidence.policies as policy}
		<div class="border-hairline flex flex-col gap-1 border-t pt-2">
			<p class="font-mono break-all tabular-nums">{policy.policyId}</p>
			<p class="text-fg-subtle">{policy.stage} · {policy.errorKind}</p>
			<p class="text-fg-muted break-words whitespace-pre-wrap">{policy.message}</p>
		</div>
	{/each}
	{#if evidence.programSources.length}
		<div class="border-hairline flex flex-col gap-1 border-t pt-2">
			<p class="text-fg-muted">Recorded program sources</p>
			{#each evidence.programSources as row}<p>{@render source(row)}</p>{/each}
		</div>
	{/if}
</section>
