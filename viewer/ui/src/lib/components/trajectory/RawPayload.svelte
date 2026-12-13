<script lang="ts">
	/* Pretty-printed JSON block in a sunken well, with copy-to-clipboard.
	   Used for raw event payloads.
	   Thin wrapper over the CodeBlock primitive. */
	import { CodeBlock } from '$lib/components/ui/code-block';

	let { data, label }: { data: unknown; label?: string } = $props();
</script>

<CodeBlock {data} label={label ?? 'raw'} />
