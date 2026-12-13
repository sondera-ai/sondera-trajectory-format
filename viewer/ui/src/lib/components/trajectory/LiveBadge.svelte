<script lang="ts">
	/* Pulsing LIVE indicator for active (streaming) runs.
	   Thin wrapper over the LiveBadge primitive. */
	import { LiveBadge } from '$lib/components/ui/live-badge';

	let { size = 'sm' }: { size?: 'sm' | 'md' } = $props();
</script>

<LiveBadge {size} />
