<script lang="ts">
	/* One action unit at the stream's altitude, built from the same parts.

	     Transcript — a turn per call on the open page: the recorded head, the body (prompt, or the
	       call's result clamped under it). The call's judged read sits directly under
	       its head; in an action group the output's read closes the turn. Routine allows
	       fold into the head's "N cleared" control; deny and escalate marks sit under
	       the call on the same content edge, in their decision's tone.
	     Trace — a row per event, children indented under the call; deny, escalate
	       and closing checks keep their rows and allows fold as in Transcript; each
	       row carries the same judged read; bodies open in place. */
	import { isProse, labelOf, type DetailEvent } from '$lib/mock/trajectory-detail';
	import { markTone, type StreamUnit } from '../util';
	import type { TrajectorySignal } from '$lib/types';
	import EventHead from './EventHead.svelte';
	import EventTime from './EventTime.svelte';
	import RoleIcon from './RoleIcon.svelte';
	import IfcNote from './IfcNote.svelte';
	import FindingNote from './FindingNote.svelte';
	import JudgedNote from './JudgedNote.svelte';
	import RawDisclosure from './RawDisclosure.svelte';
	import ResultBody from './ResultBody.svelte';
	import VerdictMark from './VerdictMark.svelte';
	import {
		domId,
		hoverHandlers,
		isOpen,
		streamContext,
		toggleOpen,
		turnKind
	} from './stream-context';

	let {
		group,
		focusIndex,
		clearedOpen,
		onToggleCleared
	}: {
		group: StreamUnit;
		/** The focused event when it belongs to this unit, else null. The stream
		    passes it so a focus move re-renders one unit, not every unit. */
		focusIndex: number | null;
		clearedOpen: boolean;
		onToggleCleared: () => void;
	} = $props();
	const ctx = streamContext();

	const trace = $derived(ctx.altitude === 'trace');
	const marks = $derived(group.rows.filter((r) => r.e.role === 'adjudication'));
	const head = $derived(group.rows.find((r) => r.e.role !== 'adjudication'));
	/* Trace draws the folded allows in record order among the unit's rows once the
	   reader opens them. */
	const traceRows = $derived(
		clearedOpen && group.cleared.length
			? [...group.rows, ...group.cleared.map((e) => ({ e }))].sort((a, b) => a.e.index - b.e.index)
			: group.rows
	);
	/* Trace washes a unit by its most serious recorded mark; never a left bar. */
	const unitTone = $derived.by(() => {
		const tones = [group.unit.initiative, ...group.unit.children].map(markTone);
		return tones.includes('coral') ? 'coral' : tones.includes('amber') ? 'amber' : 'neutral';
	});

	const inlineTaint = (e: DetailEvent) => (e.ifcTaintMarkerIndex == null ? e.ifcTaint : undefined);
	const hasDetail = (e: DetailEvent) =>
		Boolean(e.detail) && e.detail !== labelOf(e) && e.detail !== e.summary;
	/* A click anywhere on a turn opens or closes it, as the head does. A click on a
	   control inside it (a link, a button, a disclosure) keeps its own action, and
	   a drag that selected text is a selection, not a click. The head's button stays
	   the keyboard path. */
	function toggleFromTurn(e: DetailEvent, ev: MouseEvent) {
		const target = ev.target as Element | null;
		const control = target?.closest('a, button, summary, input, textarea, select, [role="button"]');
		// A judged line only previews on hover; its click is the turn's.
		if (control && !control.hasAttribute('data-judged-line')) return;
		if (window.getSelection()?.toString()) return;
		toggleOpen(ctx, e);
	}
	/* A finding that cites both a call and its output shows once, under the call. */
	const foldOnly = (fold: readonly TrajectorySignal[], call: readonly TrajectorySignal[]) =>
		call.length ? fold.filter((f) => !call.includes(f)) : fold;
	/* Trace captions a body by its role in the unit. */
	const caption = (e: DetailEvent) =>
		isProse(e) ? undefined : e.role === 'observation' ? 'Output' : 'Input';
</script>

{#snippet judgedRead(
	e: DetailEvent,
	open: boolean,
	findings: readonly TrajectorySignal[],
	of?: string
)}
	<!-- The scanner's read sits directly under what it describes, behind its judged mark. -->
	{#if e.judged}<JudgedNote event={e} judged={e.judged} {open} {of} />{/if}
	{#each findings as finding, i (i)}<FindingNote {finding} index={e.index} />{/each}
{/snippet}

{#snippet extras(e: DetailEvent)}
	{#if hasDetail(e)}
		<p class="text-fg-muted max-w-prose font-sans text-xs leading-relaxed">{e.detail}</p>
	{/if}
	<RawDisclosure event={e} />
{/snippet}

{#if trace}
	<section class="unit" data-tone={unitTone} data-testid="trace-unit">
		{#each traceRows as r (r.e.id)}
			{@const e = r.e}
			{@const indented = e.role !== 'initiative'}
			{#if e.role === 'adjudication'}
				<VerdictMark event={e} {indented} />
			{:else}
				{@const open = isOpen(ctx, e)}
				{@const taint = inlineTaint(e)}
				{@const findings = ctx.findingsAt(e.index)}
				<div
					id={domId(ctx, e)}
					class="row scroll-mt-(--stream-scroll-mt)"
					data-event-index={e.index}
					{...hoverHandlers(ctx, e)}
				>
					{#if taint}<IfcNote {taint} />{/if}
					<EventHead
						event={e}
						{indented}
						cleared={e === head?.e
							? { count: group.cleared.length, open: clearedOpen, onToggle: onToggleCleared }
							: undefined}
					/>
					{#if !open && ctx.showJudged && (e.judged || findings.length)}
						<!-- The same judged read Transcript shows, on the row's role column. -->
						<div class="flex flex-col gap-1 pt-1 pl-47">
							{@render judgedRead(e, false, findings)}
						</div>
					{/if}
					{#if open}
						<div class="flex flex-col gap-2 pt-2 pb-1 pl-47">
							{@render judgedRead(e, true, findings)}
							{#if e.content || isProse(e)}
								<ResultBody event={e} text={e.content ?? e.summary} label={caption(e)} open />
							{/if}
							{@render extras(e)}
						</div>
					{/if}
				</div>
			{/if}
		{/each}
	</section>
{:else}
	<!-- A turn on the open page: the role icon and offset sit in the gutter, and the
	     call, its reads, output and decisions share one content edge. Spacing, not
	     a box, separates turns; hover washes the turn and focus outlines it. -->
	<section class="turn">
		<div class="gutter">
			{#if head}
				<EventTime event={head.e} class="shrink-0" />
				<RoleIcon event={head.e} />
			{/if}
		</div>
		<div class="flex min-w-0 flex-col gap-1">
			{#if head}
				{@const e = head.e}
				{@const fold = head.fold}
				{@const open = isOpen(ctx, e)}
				{@const foldFocused = fold != null && focusIndex === fold.index}
				{@const taint = inlineTaint(e)}
				<article
					id={domId(ctx, e)}
					class="card flex scroll-mt-(--stream-scroll-mt) flex-col gap-2 rounded-md"
					data-kind={turnKind(e)}
					data-event-index={e.index}
					data-testid="transcript-card"
					{...hoverHandlers(ctx, e)}
					onclick={(ev) => toggleFromTurn(e, ev)}
				>
					{#if taint}<IfcNote {taint} />{/if}
					<EventHead
						event={e}
						cleared={{ count: group.cleared.length, open: clearedOpen, onToggle: onToggleCleared }}
					/>
					{@render judgedRead(e, open, ctx.findingsAt(e.index))}
					{#if isProse(e)}
						<ResultBody event={e} text={e.content ?? e.summary} {open} />
					{:else if open && e.content}
						<ResultBody event={e} text={e.content} label="Input" open />
					{/if}
					{#if fold}
						{@const foldTaint = inlineTaint(fold)}
						<!-- The result keeps its own anchor so a link to it lands here. -->
						<div
							id={domId(ctx, fold)}
							class="fold flex scroll-mt-(--stream-scroll-mt) flex-col gap-2"
							data-event-index={fold.index}
						>
							{#if foldTaint}<IfcNote taint={foldTaint} />{/if}
							<ResultBody
								event={fold}
								text={fold.content ?? fold.summary}
								label="↳ Result"
								open={open || foldFocused}
							/>
						</div>
						<!-- In an action group the output's read closes the turn, after the output. -->
						{@render judgedRead(
							fold,
							open,
							foldOnly(ctx.findingsAt(fold.index), ctx.findingsAt(e.index)),
							'output'
						)}
					{/if}
					{#if open}
						<div class="flex flex-col gap-2 pt-1">
							{@render extras(e)}
							{#if fold}<RawDisclosure event={fold} />{/if}
						</div>
					{/if}
				</article>
			{/if}
			{#if clearedOpen}
				{#each group.cleared as c (c.id)}<VerdictMark event={c} />{/each}
			{/if}
			{#each marks as r (r.e.id)}<VerdictMark event={r.e} />{/each}
		</div>
	</section>
{/if}

<style>
	.unit {
		border-bottom: 1px solid var(--hairline);
	}
	.unit[data-tone='coral'] {
		--tone: var(--accent-coral);
	}
	.unit[data-tone='amber'] {
		--tone: var(--accent-amber);
	}
	.unit[data-tone='coral'],
	.unit[data-tone='amber'] {
		background: color-mix(in srgb, var(--tone) 5%, transparent);
	}
	.row {
		padding: var(--spacing) calc(var(--spacing) * 2.5);
		border-bottom: 1px solid var(--hairline);
		transition: background-color var(--dur-fast) var(--ease-standard);
	}
	.row:last-child {
		border-bottom: 0;
	}
	.row:global([data-hovered]) {
		background-color: var(--wash-subtle);
	}
	/* Transcript reads as a timeline: one line runs down the gutter through each
	   turn's role icon to the next turn, and a phase rule breaks it. */
	.turn {
		position: relative;
		display: grid;
		grid-template-columns: calc(var(--spacing) * 24) minmax(0, 1fr);
		column-gap: calc(var(--spacing) * 2);
	}
	.turn::before {
		content: '';
		position: absolute;
		top: calc(var(--spacing) * 4);
		bottom: calc(var(--spacing) * -3);
		left: calc(var(--spacing) * 24 - 8px);
		width: 1px;
		background: var(--hairline);
		pointer-events: none;
	}
	.turn:last-child::before {
		display: none;
	}
	.gutter :global(svg) {
		position: relative;
		background: var(--panel);
		box-shadow: 0 0 0 3px var(--panel);
		border-radius: 999px;
	}
	.gutter {
		display: flex;
		align-items: center;
		justify-content: flex-end;
		gap: calc(var(--spacing) * 2);
		height: calc(var(--spacing) * 5);
		margin-top: calc(var(--spacing) * 1.5);
	}
	/* The turn's extent shows on hover as a wash, padded past the content edge so
	   the text keeps its alignment. */
	.card {
		cursor: pointer;
		margin-inline: calc(var(--spacing) * -2);
		padding: calc(var(--spacing) * 1.5) calc(var(--spacing) * 2);
		transition: background-color var(--dur-fast) var(--ease-standard);
	}
	/* What kind of turn it is reads by its outline, never colour (colour is a
	   decision's): a person's message solid, a tool call dashed, reasoning
	   dotted, the model's words a hairline, the run's bookkeeping none. */
	.card[data-kind='user'] {
		border: 1px solid var(--fg-subtle);
	}
	.card[data-kind='assistant'] {
		border: 1px solid var(--hairline);
	}
	.card[data-kind='call'] {
		border: 1px dashed var(--fg-subtle);
	}
	.card[data-kind='reasoning'] {
		border: 1px dotted var(--fg-subtle);
	}
	.card[data-kind='reasoning'] :global([data-testid='trajectory-transcript']) {
		color: var(--fg-muted);
	}
	.card[data-kind='reasoning'] :global([data-testid='trajectory-transcript']) {
		font-style: italic;
	}
	.card:global([data-hovered]) {
		background-color: var(--wash-subtle);
	}
	.row:global([data-focused]),
	.card:global([data-focused]),
	.fold:global([data-focused]) {
		outline: 1px solid color-mix(in srgb, var(--brand-electric) 40%, transparent);
		outline-offset: -1px;
	}
	.fold:global([data-focused]) {
		border-radius: var(--radius-sm);
	}
</style>
