<script lang="ts" module>
	export type AgentChipProps = {
		name: string;
		/** When set, the chip links to /agents/{id}. */
		id?: string;
		class?: string;
	};
</script>

<script lang="ts">
	// Thin domain wrapper over the Chip primitive (the canonical
	// "bordered → fills on hover" reference chip). Adds the agent Bot glyph and the
	// /agents/{id} link so call sites stay unchanged.
	import { agentPath } from '$lib/agents/path';
	import { Chip } from '$lib/components/ui/chip';
	import Bot from '@lucide/svelte/icons/bot';

	let { name, id, class: className }: AgentChipProps = $props();
</script>

<Chip href={id ? agentPath(id) : undefined} tone="electric" class={className}>
	{#snippet icon()}<Bot strokeWidth={1.75} />{/snippet}
	{name}
</Chip>
