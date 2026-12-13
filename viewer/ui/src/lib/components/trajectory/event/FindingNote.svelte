<script lang="ts">
	/* A run-scan finding on an event it cites, in one line: the judged mark (its
	   hovercard says it comes from the whole-run scan and how many events it cites),
	   then the signal. */
	import type { TrajectorySignal } from '$lib/types';
	import JudgedIcon from './JudgedIcon.svelte';
	import SignalLine from './SignalLine.svelte';

	let { finding, index }: { finding: TrajectorySignal; index: number } = $props();
	const cites = $derived(
		Math.max(finding.evidenceCount ?? 0, finding.evidenceIndices?.length ?? 0)
	);
</script>

<div data-testid="finding-note">
	<JudgedIcon
		heading="Judged · run scan"
		note="A finding from Sondera's behavioral scan of the whole run, not the record and not a verdict."
		details={[
			['Cites', cites > 1 ? `this event and ${cites - 1} more` : 'this event'],
			['Focus', finding.focus !== 'unknown' && finding.focus]
		]}
	>
		<SignalLine signal={finding} {index} searchable={false} />
	</JudgedIcon>
</div>
