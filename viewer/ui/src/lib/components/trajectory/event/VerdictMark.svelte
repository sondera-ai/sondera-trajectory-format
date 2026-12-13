<script lang="ts">
	/* One recorded control event: a policy check, or a lifecycle marker such as
	   run.started and the run's closing verdict. A policy check leads with the
	   policy's name, never the event type, and says what the decision did in its
	   recorded mode ("would have blocked · monitor"); a lifecycle marker shows its own
	   name and summary. Transcript draws it as a mark under its call; Trace as a row
	   in the unit. Expanding shows the policy's words, the IFC read it recorded and
	   the raw payload; an IFC back-link always shows. */
	import Biohazard from '@lucide/svelte/icons/biohazard';
	import CircleDot from '@lucide/svelte/icons/circle-dot';
	import CornerLeftUp from '@lucide/svelte/icons/corner-left-up';
	import Shield from '@lucide/svelte/icons/shield';
	import ShieldAlert from '@lucide/svelte/icons/shield-alert';
	import Tag from '@lucide/svelte/icons/tag';
	import { Badge } from '$lib/components/ui/badge';
	import { isPolicyCheck, labelOf, type DetailEvent } from '$lib/mock/trajectory-detail';
	import {
		decisionLabel,
		IFC_UNGOVERNED_NOTE,
		ifcReadTone,
		markTone,
		verdictOutcome
	} from '../util';
	import EventTime from './EventTime.svelte';
	import Highlight from './Highlight.svelte';
	import RawDisclosure from './RawDisclosure.svelte';
	import PolicyDiagnostics from '../PolicyDiagnostics.svelte';
	import TraceLead from './TraceLead.svelte';
	import { domId, hoverHandlers, isOpen, streamContext, toggleOpen } from './stream-context';

	let { event, indented = false }: { event: DetailEvent; indented?: boolean } = $props();
	const ctx = streamContext();

	const trace = $derived(ctx.altitude === 'trace');
	const open = $derived(isOpen(ctx, event));
	const tone = $derived(markTone(event));
	const flagged = $derived(event.decision === 'deny' || event.decision === 'escalate');
	const policy = $derived(isPolicyCheck(event));
	const link = $derived(event.policyId ? ctx.policyLink(event.policyId) : null);
	const outcome = $derived(
		!event.decision
			? null
			: policy
				? verdictOutcome(event.decision, event.mode)
				: decisionLabel(event.decision)
	);
	const ruled = $derived(event.ifcTaintRuled);
	const governedBy = $derived(event.ifcGovernedBy);
</script>

{#snippet policyName()}
	{#if !policy}
		<span class="truncate font-sans"><Highlight text={labelOf(event)} index={event.index} /></span>
	{:else if link?.resolved}
		<span class="truncate font-sans">§ {link.label}</span>
	{:else if link}
		<span class="truncate font-mono" title="Policy not in current roster">§ {link.label}</span>
	{:else}
		<span class="text-fg-subtle truncate font-sans">policy not recorded</span>
	{/if}
{/snippet}

{#snippet ifcChip()}
	{#if ruled}
		<Badge
			shape="chip"
			variant="outline"
			tone={ifcReadTone(ruled.to, ruled.governed)}
			class="text-2xs shrink-0"
		>
			{#if ruled.governed}<Biohazard />{:else}<Tag />{/if}
			IFC {ruled.from} → {ruled.to}
		</Badge>
	{/if}
{/snippet}

{#snippet governedLink()}
	<button
		type="button"
		onclick={() => ctx.onFocus(`evt-${governedBy}`)}
		class="hover:text-brand-electric text-2xs inline-flex w-fit items-center gap-1 pt-1 font-sans transition-colors"
		title="Jump to where the run took on this label"
	>
		<CornerLeftUp class="size-3 shrink-0" />
		governed by IFC {event.ifcLabel} · origin evt-{governedBy}
	</button>
{/snippet}

{#snippet body()}
	<div class="text-fg-muted flex flex-col gap-2 pt-2 pb-1 font-sans text-xs leading-relaxed">
		<p class="max-w-prose">{event.detail}</p>
		{#if event.policyDegradation}<PolicyDiagnostics evidence={event.policyDegradation} />{/if}
		{#if ruled}
			<p class="max-w-prose">{ruled.reason}</p>
			{#if !ruled.governed}
				<p class="text-fg-subtle max-w-prose">
					{ruled.associationOnly
						? 'Display-order classification; timing does not establish policy causation.'
						: IFC_UNGOVERNED_NOTE}
				</p>
			{/if}
		{/if}
		{#if link}
			<a href={link.href} class="w-fit underline-offset-2 hover:underline">Open policy →</a>
		{/if}
		<RawDisclosure {event} />
	</div>
{/snippet}

<div
	id={domId(ctx, event)}
	class="mark scroll-mt-(--stream-scroll-mt)"
	class:is-trace={trace}
	data-event-index={event.index}
	data-tone={tone}
	data-testid="verdict-mark"
	{...hoverHandlers(ctx, event)}
>
	<div class="flex items-center gap-2">
		{#if trace}<EventTime {event} class="w-20 shrink-0" />{/if}
		<button
			type="button"
			class="flex min-w-0 flex-1 items-center gap-2 text-left text-xs"
			aria-expanded={open}
			onclick={() => toggleOpen(ctx, event)}
		>
			{#if trace}<TraceLead index={event.index} {open} {indented} />{/if}
			{#if !policy}
				<CircleDot class="size-3.5 shrink-0" />
			{:else if flagged}
				<ShieldAlert class="size-3.5 shrink-0" />
			{:else}
				<Shield class="size-3.5 shrink-0" />
			{/if}
			{#if trace}
				<span class="text-2xs w-16 shrink-0 font-sans tracking-wide uppercase"
					>{policy ? 'policy' : 'run'}</span
				>
			{/if}
			<span class="flex min-w-0 flex-1 items-center gap-2">
				{@render policyName()}
			</span>
			{@render ifcChip()}
			{#if event.policyDegradation}
				<Badge shape="chip" tone="amber" class="shrink-0">Unenforced policies</Badge>
			{/if}
			{#if outcome}
				<span class="shrink-0 font-sans font-medium"
					><Highlight text={outcome} index={event.index} /></span
				>
			{:else if policy}
				<span class="text-fg-subtle shrink-0 font-sans">no verdict recorded</span>
			{:else}
				<span class="shrink-0 truncate font-sans opacity-70"
					><Highlight text={event.summary} index={event.index} /></span
				>
			{/if}
		</button>
		{#if !trace}<EventTime {event} class="shrink-0" />{/if}
	</div>
	{#if governedBy != null}{@render governedLink()}{/if}
	{#if open}{@render body()}{/if}
</div>

<style>
	.mark {
		padding: var(--spacing) calc(var(--spacing) * 2.5);
		border-radius: var(--radius-sm);
		border: 1px solid transparent;
		transition: background-color var(--dur-fast) var(--ease-standard);
	}
	/* In Transcript a mark shares its turn's content edge: the text lines up with
	   the call above, and the tone fill reaches into the same margin as the turn's
	   hover wash. */
	.mark:not(.is-trace) {
		margin-inline: calc(var(--spacing) * -2);
		padding-inline: calc(var(--spacing) * 2);
	}
	.mark.is-trace {
		border-radius: 0;
		border-width: 0 0 1px;
		border-color: var(--hairline);
	}
	.mark[data-tone='neutral'] {
		color: var(--fg-subtle);
	}
	.mark[data-tone='electric'] {
		--tone: var(--brand-electric);
	}
	.mark[data-tone='amber'] {
		--tone: var(--accent-amber);
	}
	.mark[data-tone='coral'] {
		--tone: var(--accent-coral);
	}
	.mark[data-tone='electric'],
	.mark[data-tone='amber'],
	.mark[data-tone='coral'] {
		color: var(--tone);
		background: color-mix(in srgb, var(--tone) 10%, transparent);
	}
	.mark:global([data-hovered]) {
		background: var(--wash-subtle);
	}
	.mark:global([data-focused]) {
		outline: 1px solid color-mix(in srgb, var(--brand-electric) 40%, transparent);
		outline-offset: -1px;
	}
</style>
