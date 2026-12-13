<script lang="ts">
	import TrajectoryReader from '$lib/components/viewer/TrajectoryReader.svelte';

	let { data } = $props();
</script>

<!-- Showing or hiding runtime records reloads the events from the top. -->
{#key `${data.trajectory.name}:${data.records?.hidden ?? false}`}
	<TrajectoryReader
		trajectory={data.trajectory}
		events={data.events}
		records={data.records}
		store={data.selected}
	/>
{/key}
