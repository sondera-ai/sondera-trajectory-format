<script lang="ts">
	/* The recorded identity of one event: who acted, the event type, and the call as
	   recorded (`shell.exec  python3 total.py -v`). Transcript uses it as a unit's
	   head line, with the role icon and offset in the unit's gutter; Trace as the
	   whole row, with the event's address. Roles read by icon and label only:
	   colour is reserved for decisions. */
	import ChevronDown from '@lucide/svelte/icons/chevron-down';
	import Diamond from '@lucide/svelte/icons/diamond';
	import ShieldCheck from '@lucide/svelte/icons/shield-check';
	import { isProse, isToolEvent, labelOf, type DetailEvent } from '$lib/mock/trajectory-detail';
	import EventTime from './EventTime.svelte';
	import Highlight from './Highlight.svelte';
	import RoleIcon from './RoleIcon.svelte';
	import TypeIcon from './TypeIcon.svelte';
	import TraceLead from './TraceLead.svelte';
	import { SeverityIndicator } from '$lib/components/ui/severity-indicator';
	import { isNotableSeverity, worstFirst } from '$lib/types';
	import { SEVERITY_LEVEL } from '../util';
	import { isOpen, streamContext, toggleOpen, turnKind, TURN_LABEL } from './stream-context';

	let {
		event,
		indented = false,
		cleared
	}: {
		event: DetailEvent;
		indented?: boolean;
		/** Transcript: the routine allows folded into this call. */
		cleared?: { count: number; open: boolean; onToggle: () => void };
	} = $props();
	const ctx = streamContext();
	/* The worst notable (medium or above) signal on the event or on a run-scan
	   finding that cites it; Trace marks the row with it. */
	const findings = $derived(ctx.findingsAt(event.index));
	/* Both lists arrive worst first, so their heads decide. */
	const worst = $derived.by(() => {
		const [own] = event.judged?.signals ?? [];
		const [cited] = findings;
		const top = own && cited ? [own, cited].sort(worstFirst)[0] : (own ?? cited);
		return top && isNotableSeverity(top.severity) ? top.severity : undefined;
	});
	const judgedTitle = $derived(
		[
			event.judged &&
				`Judged by the scanner${event.judged.intent ? `; intent: ${event.judged.intent}` : ''}`,
			worst && `worst signal: ${worst}`,
			findings.length > 0 && 'cited by a run-scan finding'
		]
			.filter(Boolean)
			.join(' · ') || undefined
	);

	const trace = $derived(ctx.altitude === 'trace');
	const kind = $derived(turnKind(event));
	const open = $derived(isOpen(ctx, event));
	const streaming = $derived(event.index > ctx.settledThrough);
	const prose = $derived(isProse(event));
	const tool = $derived(isToolEvent(event));
	/* What the head says about the event. In Transcript a prose turn's text is its
	   body, so the head stays quiet; Trace previews the first line. */
	const text = $derived.by(() => {
		if (!prose) return event.summary;
		if (!trace) return '';
		return (event.content ?? event.summary).split('\n').find((l) => l.trim()) ?? '';
	});
	const mono = $derived(tool && !prose);
</script>

<div class="flex min-w-0 items-center gap-2" class:opacity-60={streaming}>
	{#if trace}<EventTime {event} class="w-20 shrink-0" />{/if}
	<button
		type="button"
		class="flex min-w-0 flex-1 items-center gap-2 text-left"
		aria-expanded={open}
		onclick={() => toggleOpen(ctx, event)}
	>
		{#if trace}<TraceLead index={event.index} {open} {indented} />{/if}
		{#if trace}<RoleIcon {event} />{/if}
		<span
			class="role text-2xs shrink-0 font-sans tracking-wide uppercase"
			class:w-16={trace}
			data-actor={event.actor}
			data-kind={kind}>{trace ? event.actor : TURN_LABEL[kind]}</span
		>
		{#if trace}
			<span class="text-fg-subtle text-2xs w-24 shrink-0 truncate font-sans"
				><Highlight text={labelOf(event)} index={event.index} /></span
			>
		{:else}
			<TypeIcon {event} />
		{/if}
		{#if text}
			<span
				class="text-foreground min-w-0 flex-1 truncate text-xs"
				class:font-mono={mono}
				class:font-medium={!trace && kind === 'call'}
				class:font-sans={!mono}
				title={text}><Highlight {text} index={event.index} /></span
			>
		{:else}
			<span class="flex-1"></span>
		{/if}
		{#if streaming}
			<span class="text-brand-electric text-2xs shrink-0 font-sans">streaming…</span>
		{/if}
		{#if trace}
			<!-- The judged column: the scanner's inferred intent and the worst notable
			     signal on the event or on a run-scan finding citing it. -->
			<span class="judged-col" title={judgedTitle}>
				<!-- With judged reads shown under the row, the intent is in the read's
				     hovercard; the column keeps it only when the reads are folded away. -->
				{#if event.judged && !ctx.showJudged}
					<Diamond class="text-fg-subtle size-2.5 shrink-0" aria-hidden="true" />
					<span class="text-fg-subtle text-2xs truncate font-sans">{event.judged.intent ?? ''}</span
					>
				{/if}
				{#if worst}
					<SeverityIndicator
						level={SEVERITY_LEVEL[worst]}
						variant="bar"
						size="sm"
						showLabel={false}
						class="ml-auto shrink-0"
					/>
				{/if}
			</span>
		{:else}
			<ChevronDown
				class="text-fg-subtle size-3 shrink-0 transition-transform {open ? 'rotate-180' : ''}"
			/>
		{/if}
	</button>
	{#snippet clearedControl(c: NonNullable<typeof cleared>)}
		<button
			type="button"
			onclick={c.onToggle}
			aria-expanded={c.open}
			class="text-fg-subtle hover:text-foreground focus-ring text-2xs inline-flex shrink-0 items-center gap-1 rounded-sm font-sans transition-colors"
			title="Policy checks that allowed this call"
		>
			<ShieldCheck class="size-3" />
			{c.count} cleared
		</button>
	{/snippet}
	<!-- In Trace a fixed slot keeps the judged column aligned whether or not a row has checks. -->
	<span class="flex shrink-0 justify-end" class:w-20={trace}>
		{#if cleared && cleared.count > 0}{@render clearedControl(cleared)}{/if}
	</span>
</div>

<style>
	.role {
		color: var(--fg-muted);
	}
	.judged-col {
		display: inline-flex;
		flex-shrink: 0;
		align-items: center;
		gap: var(--spacing);
		width: calc(var(--spacing) * 24);
	}
</style>
