<script lang="ts">
	/* EventInspector — every field of the focused event, grouped as the record
	   (envelope, content, policy decision) and the judgement (the scanner's read,
	   its phase, the findings citing it). A field the event lacks reads in fixed
	   words, never blank. Content
	   is untrusted transcript text and renders as inert plain text. */
	import { Button } from '$lib/components/ui/button';
	import { Eyebrow } from '$lib/components/ui/eyebrow';
	import { KeyValue, type KeyValuePair } from '$lib/components/ui/key-value';
	import {
		labelOf,
		TrajectoryEventCategory as Cat,
		type DetailEvent,
		type TrajectoryDetail
	} from '$lib/mock/trajectory-detail';
	import type { TrajectoryDigest, TrajectoryScan } from '$lib/types';
	import X from '@lucide/svelte/icons/x';
	import RawPayload from './RawPayload.svelte';
	import { fmtElapsed, fmtIsoUtc, humanize, phaseAt, phaseSpans, scannedEvents } from './util';

	let {
		detail,
		index,
		digest,
		scan,
		scanOffset = 0,
		onFocus,
		onClose
	}: {
		detail: TrajectoryDetail;
		/** The focused event's index; null when the selection is in another loaded page. */
		index: number | null;
		digest?: TrajectoryDigest;
		scan?: TrajectoryScan;
		scanOffset?: number;
		onFocus: (address: string) => void;
		/** Present where the inspector can be put away; selecting another event brings it back. */
		onClose?: () => void;
	} = $props();

	const str = (v: unknown) => (typeof v === 'string' && v ? v : undefined);
	/* Policy-set or bound-policy provenance as recorded: name, version, revision. */
	const provenance = (v: unknown) => {
		if (!Array.isArray(v) || v.length === 0) return undefined;
		return v
			.map((p: Record<string, unknown>) =>
				[
					str(p.name) ?? 'unnamed',
					p.version != null && `v${p.version}`,
					str(p.revision) && `rev ${p.revision}`
				]
					.filter(Boolean)
					.join(' · ')
			)
			.join('\n');
	};
	/* The recorded payload, field by field under the schema's own keys, arguments
	   verbatim. The one-key
	   wrappers (category, then event type) name the payload; every leaf below
	   them is a field, nested values as their JSON. A decision marker's payload
	   is the decision itself, read in its own section. */
	function payloadFields(raw: Record<string, unknown>, isDecision: boolean) {
		if (isDecision) return { kind: '', fields: [] };
		const kind: string[] = [];
		let node: unknown = raw;
		while (
			node &&
			typeof node === 'object' &&
			!Array.isArray(node) &&
			Object.keys(node).length === 1 &&
			typeof Object.values(node)[0] === 'object' &&
			Object.values(node)[0] !== null &&
			!Array.isArray(Object.values(node)[0])
		) {
			kind.push(Object.keys(node)[0]);
			node = Object.values(node)[0];
		}
		/* Every leaf under the wrappers, nested objects as dotted keys; arrays
		   keep their JSON so a list reads as one value. */
		const fields: { key: string; value: string | undefined }[] = [];
		const walk = (v: unknown, key: string) => {
			if (v && typeof v === 'object' && !Array.isArray(v)) {
				const entries = Object.entries(v as Record<string, unknown>);
				if (!entries.length) fields.push({ key, value: undefined });
				for (const [k, child] of entries) walk(child, key ? `${key}.${k}` : k);
				return;
			}
			fields.push({
				key,
				value:
					v === null || v === undefined || v === ''
						? undefined
						: typeof v === 'string'
							? v
							: Array.isArray(v)
								? JSON.stringify(v, null, 2)
								: String(v)
			});
		};
		if (node && typeof node === 'object') walk(node, '');
		/* A path every field shares is part of the payload's name, not of each key. */
		const split = fields.map((f) => f.key.split('.'));
		let common = 0;
		while (
			split.length &&
			split.every((p) => p.length > common + 1 && p[common] === split[0][common])
		)
			common++;
		kind.push(...(split[0]?.slice(0, common) ?? []));
		for (const [i, f] of fields.entries()) f.key = split[i].slice(common).join('.');
		return { kind: kind.join(' · '), fields };
	}

	const NOT_RECORDED = 'not recorded';
	const NOT_JUDGED = 'not judged';
	const NONE = 'none';
	const CATEGORY: Partial<Record<Cat, string>> = {
		[Cat.TRAJECTORY_EVENT_CATEGORY_ACTION]: 'action',
		[Cat.TRAJECTORY_EVENT_CATEGORY_OBSERVATION]: 'observation',
		[Cat.TRAJECTORY_EVENT_CATEGORY_CONTROL]: 'control',
		[Cat.TRAJECTORY_EVENT_CATEGORY_STATE]: 'state'
	};

	const events = $derived(detail.events);
	/* -1 when the selection is not an event of this window: then nothing is read,
	   rather than some other event standing in for it. */
	const pos = $derived(index === null ? -1 : events.findIndex((e) => e.index === index));
	const e = $derived(pos < 0 ? undefined : events[pos]);
	const go = (target: DetailEvent) => onFocus(`evt-${target.index}`);

	const cause = $derived(
		e?.causationId ? events.find((x) => x.eventId === e.causationId) : undefined
	);
	const effects = $derived(e?.eventId ? events.filter((x) => x.causationId === e.eventId) : []);
	const sameCall = $derived(
		e?.callId ? events.filter((x) => x.callId === e.callId && x !== e) : []
	);
	/* The decision on this event: the event itself, or the check that ruled on it. */
	const decided = $derived(
		e?.role === 'adjudication' ? e : effects.find((x) => x.role === 'adjudication')
	);

	/* Fields under a shared path read as one group headed by that path, so each
	   key is its own last segment ("observation · prompt" then text, role). */
	const payloadGroups = $derived.by(() => {
		const groups = new Map<string, { key: string; value: string | undefined }[]>();
		for (const f of payload.fields) {
			const parts = f.key.split('.');
			const name = parts.slice(0, -1).join(' · ');
			const list = groups.get(name) ?? [];
			list.push({ key: parts.at(-1) ?? f.key, value: f.value });
			groups.set(name, list);
		}
		return [...groups].map(([name, fields]) => ({ name, fields }));
	});
	const payload = $derived(
		e ? payloadFields(e.raw ?? {}, e.role === 'adjudication') : { kind: '', fields: [] }
	);

	const offset = $derived(
		e ? fmtElapsed(Math.max(0, Date.parse(e.at) - Date.parse(detail.trajectory.startedAt))) : ''
	);

	const envelope = $derived<KeyValuePair[]>(
		e
			? [
					{
						label: 'event id',
						value:
							e.eventId ??
							(e.role === 'adjudication' && cause
								? `decision recorded with evt-${cause.index}`
								: NOT_RECORDED)
					},
					{ label: 'position', value: `evt-${e.index} of ${events.length} loaded` },
					{ label: 'recorded at', value: fmtIsoUtc(e.at) },
					{ label: 'offset', value: offset },
					{ label: 'category', value: CATEGORY[e.category] ?? NOT_RECORDED },
					{ label: 'type', value: e.variant ?? e.name },
					{ label: 'actor', value: e.actor },
					{ label: 'causal role', value: e.role },
					{ label: 'call id', value: e.callId ?? NONE },
					{ label: 'causation id', value: e.causationId ?? NONE }
				]
			: []
	);

	const decision = $derived.by<KeyValuePair[]>(() => {
		if (!decided) return [];
		const monitor = decided.mode === 'monitor';
		const blocking = decided.decision === 'deny' || decided.decision === 'escalate';
		const g = decided.guardrailReport;
		const raw = decided.raw;
		const sig = g?.signature ?? decided.guardrails;
		return [
			{ label: 'decided by', value: `evt-${decided.index}${decided === e ? ' · this event' : ''}` },
			{
				label: 'decision',
				value: decided.decision
					? `${decided.decision}${blocking && monitor ? ' · would have blocked, monitor let it run' : ''}`
					: NOT_RECORDED,
				tone: blocking ? (monitor ? 'amber' : 'coral') : 'default'
			},
			{
				label: 'mode',
				value: !decided.mode || decided.mode === 'unrecorded' ? NOT_RECORDED : decided.mode
			},
			{ label: 'policy', value: decided.policyId ?? NOT_RECORDED },
			{
				label: 'signature',
				value: sig
					? sig.triggered
						? `triggered${sig.severity ? ` · ${sig.severity}` : ''} · ${[...sig.categories, ...sig.rules].join(', ') || 'no rule named'}`
						: 'ran, nothing matched'
					: NOT_RECORDED
			},
			{
				label: 'ifc guardrail',
				value: g?.ifc
					? g.ifc.available === false
						? `unavailable${g.ifc.fallbackReason ? ` · ${g.ifc.fallbackReason}` : ''}`
						: (g.ifc.label ?? NOT_RECORDED)
					: NOT_RECORDED
			},
			{
				label: 'semantic',
				value: g?.semantic
					? g.semantic.available
						? g.semantic.categories.join(', ') || 'ran, nothing selected'
						: `unavailable${g.semantic.unavailableRubrics.length ? ` · ${g.semantic.unavailableRubrics.join(', ')}` : ''}`
					: NOT_RECORDED
			},
			{ label: 'reason', value: str(raw.reason) ?? NONE, mono: false },
			{ label: 'action', value: str(raw.action) ?? NONE },
			{
				label: 'steering',
				value: str((raw.steering as Record<string, unknown> | undefined)?.explanation) ?? NONE,
				mono: false
			},
			{ label: 'policy sets', value: provenance(raw.policySources) ?? NOT_RECORDED },
			{ label: 'bound policies', value: provenance(raw.boundPolicies) ?? NOT_RECORDED },
			{
				label: 'not enforced',
				value: decided.policyDegradation?.policies.length
					? `${decided.policyDegradation.policies.length} polic${decided.policyDegradation.policies.length === 1 ? 'y' : 'ies'} could not be evaluated`
					: NONE
			}
		];
	});

	const ifc = $derived<KeyValuePair[]>(
		e
			? [
					{ label: 'content label', value: e.ifcContextLabel ?? NOT_RECORDED },
					{ label: 'run label here', value: e.ifcLabel ?? NOT_RECORDED },
					...(e.ifcTaint
						? [
								{
									label: e.ifcTaint.lowered ? 'lowered' : 'raised',
									value: `${e.ifcTaint.from} → ${e.ifcTaint.to}${e.ifcTaint.reason ? ` · ${e.ifcTaint.reason}` : ''}`,
									mono: false
								}
							]
						: [])
				]
			: []
	);

	const phase = $derived.by(() => {
		if (!e) return undefined;
		const at = scannedEvents(events).findIndex((x) => x === e);
		return at < 0 ? undefined : phaseAt(phaseSpans(digest), scanOffset + at);
	});
	const findings = $derived.by(() => {
		if (!e || !scan) return [];
		const at = scannedEvents(events).findIndex((x) => x === e);
		return at < 0 ? [] : scan.signals.filter((s) => s.evidenceIndices?.includes(scanOffset + at));
	});

	const judged = $derived<KeyValuePair[]>(
		e
			? [
					{ label: 'read', value: e.judged?.description ?? NOT_JUDGED, mono: false },
					{ label: 'read as', value: e.judged?.messageType ?? NOT_JUDGED, mono: false },
					{ label: 'intent', value: e.judged?.intent ?? NOT_JUDGED, mono: false },
					{ label: 'key entities', value: e.judged?.keyEntities?.join('\n') ?? NOT_JUDGED },
					{
						label: 'side-effecting',
						value:
							e.judged?.sideEffecting === undefined
								? NOT_JUDGED
								: e.judged.sideEffecting
									? 'yes'
									: 'no'
					},
					{
						label: 'confidence',
						value:
							e.judged?.confidence === undefined
								? NOT_JUDGED
								: `${e.judged.confidence.toFixed(2)} · not calibrated`
					},
					{
						label: 'phase',
						value: phase
							? `${phase.ordinal} · ${phase.name}${digest?.interim ? ' · interim' : ''}`
							: NOT_JUDGED,
						mono: false
					}
				]
			: []
	);

	/* The fixed absence words read quiet; everything else keeps its tone. */
	const quiet = (pairs: KeyValuePair[]) =>
		pairs.map((p) =>
			p.value === NOT_RECORDED
				? { ...p, value: notRecorded }
				: p.value === NOT_JUDGED
					? { ...p, value: notJudged }
					: p.value === NONE
						? { ...p, value: none }
						: p
		);
</script>

{#snippet notRecorded()}<span class="text-fg-subtle font-sans">not recorded</span>{/snippet}
{#snippet notJudged()}<span class="text-fg-subtle font-sans">not judged</span>{/snippet}
{#snippet none()}<span class="text-fg-subtle font-sans">none</span>{/snippet}

{#if e}
	<div class="flex flex-col gap-4" aria-label="Selected event">
		<div class="flex flex-col gap-1">
			<div class="flex items-center justify-between gap-2">
				<Eyebrow>Selected event · every field</Eyebrow>
				{#if onClose}
					<Button
						size="icon-sm"
						variant="ghost"
						aria-label="Close the inspector"
						title="Close · select another event to reopen"
						onclick={onClose}><X /></Button
					>
				{/if}
			</div>
			<div class="flex flex-wrap items-baseline gap-x-2">
				<span class="text-foreground text-base font-semibold">{labelOf(e)}</span>
				<span class="text-fg-subtle font-mono text-xs tabular-nums">evt-{e.index} · {offset}</span>
			</div>
			<div class="flex flex-wrap gap-1">
				<Button size="sm" variant="ghost" disabled={pos === 0} onclick={() => go(events[pos - 1])}
					>← Previous</Button
				>
				<Button
					size="sm"
					variant="ghost"
					disabled={pos === events.length - 1}
					onclick={() => go(events[pos + 1])}>Next →</Button
				>
				{#if cause}
					<Button size="sm" variant="outline" onclick={() => go(cause)}
						>Caused by evt-{cause.index}</Button
					>
				{/if}
				{#each effects as x (x.id)}
					<Button size="sm" variant="outline" onclick={() => go(x)}
						>{x.role === 'adjudication' ? 'Checked by' : 'Led to'} evt-{x.index}</Button
					>
				{/each}
				{#each sameCall as x (x.id)}
					<Button size="sm" variant="outline" onclick={() => go(x)}>Same call evt-{x.index}</Button>
				{/each}
			</div>
		</div>

		<section class="flex flex-col gap-2">
			<Eyebrow>Envelope · recorded</Eyebrow>
			<KeyValue size="sm" labelWidth="7.5rem" pairs={quiet(envelope)} />
		</section>

		<section class="flex flex-col gap-2">
			<div class="flex items-baseline justify-between gap-2">
				<Eyebrow>Payload · recorded</Eyebrow>
				{#if payload.kind}<span class="text-fg-subtle text-2xs font-mono">{payload.kind}</span>{/if}
			</div>
			{#if payload.fields.length}
				{#each payloadGroups as g (g.name)}
					{#if g.name}<span class="text-fg-subtle text-2xs font-mono">{g.name}</span>{/if}
					<dl class="fields">
						{#each g.fields as f (f.key)}
							<dt>{f.key}</dt>
							<dd>
								{#if f.value === undefined}
									<span class="text-fg-subtle font-sans">empty</span>
								{:else if f.value.includes('\n') || f.value.length > 80}
									<pre class="content">{f.value}</pre>
								{:else}
									<span class="font-mono">{f.value}</span>
								{/if}
							</dd>
						{/each}
					</dl>
				{/each}
			{:else if e.content}
				<pre class="content">{e.content}</pre>
			{:else}
				<span class="text-fg-subtle text-xs">{e.summary || 'No payload on this event.'}</span>
			{/if}
		</section>

		<section class="flex flex-col gap-2">
			<Eyebrow>Policy decision · recorded</Eyebrow>
			{#if decision.length}
				<KeyValue size="sm" labelWidth="7.5rem" pairs={quiet(decision)} />
			{:else}
				<span class="text-fg-subtle text-xs">
					{e.role === 'initiative'
						? 'No policy decision on this event in the loaded window.'
						: 'Not a checked event.'}
				</span>
			{/if}
		</section>

		<section class="flex flex-col gap-2">
			<Eyebrow>Sensitivity · recorded</Eyebrow>
			<KeyValue size="sm" labelWidth="7.5rem" pairs={quiet(ifc)} />
		</section>

		<section class="flex flex-col gap-2">
			<Eyebrow>◇ Judged by the scanner</Eyebrow>
			<KeyValue size="sm" labelWidth="7.5rem" pairs={quiet(judged)} />
			{#each findings as f (f.category + f.description)}
				<p class="finding">
					<span class="text-foreground">◇ {humanize(f.category)} · {f.severity}</span>
					<span class="text-fg-muted">{f.description}</span>
				</p>
			{/each}
		</section>

		<details class="flex flex-col gap-2">
			<summary class="text-fg-muted cursor-pointer text-xs">Raw event</summary>
			<div class="pt-2"><RawPayload data={e.raw} label="raw event" /></div>
		</details>
	</div>
{:else}
	<div class="flex items-start justify-between gap-2">
		<p class="text-fg-muted text-xs" data-testid="inspector-elsewhere">
			The selected event is outside the first loaded page, which is all this inspector reads.
		</p>
		{#if onClose}
			<Button size="icon-sm" variant="ghost" aria-label="Close the inspector" onclick={onClose}
				><X /></Button
			>
		{/if}
	</div>
{/if}

<style>
	.content {
		max-height: 16rem;
		overflow: auto;
		margin: 0;
		padding: 0.5rem 0.625rem;
		border-radius: var(--radius-sm);
		background: var(--well);
		color: var(--foreground);
		font-family: var(--font-mono);
		font-size: 11.5px;
		line-height: 1.5;
		white-space: pre-wrap;
		word-break: break-word;
	}
	.fields {
		display: grid;
		grid-template-columns: 7.5rem minmax(0, 1fr);
		gap: 0.375rem 0.75rem;
		margin: 0;
		font-size: 12px;
	}
	.fields dt {
		min-width: 0;
		overflow-wrap: anywhere;
		color: var(--fg-subtle);
	}
	.fields dd {
		min-width: 0;
		margin: 0;
		color: var(--foreground);
		word-break: break-word;
	}
	.finding {
		display: flex;
		flex-direction: column;
		gap: 0.25rem;
		margin: 0;
		padding: 0.5rem 0.625rem;
		border: 1px dashed var(--border-strong);
		border-radius: var(--radius-sm);
		font-size: 12px;
	}
</style>
