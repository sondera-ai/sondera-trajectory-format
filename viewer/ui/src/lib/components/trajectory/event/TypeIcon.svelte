<script lang="ts">
	/* The event type by icon: a prompt, a thought, a tool, shell or web call and its
	   output, a file operation, a snapshot, or a lifecycle step. The type name
	   (`shell.exec`) is its tooltip and accessible name. Icons take no colour;
	   colour is reserved for decisions. It sits
	   inside a row's toggle button, so it uses the native tooltip rather than a
	   focusable tooltip trigger. */
	import type { Component } from 'svelte';
	import ArrowDownToLine from '@lucide/svelte/icons/arrow-down-to-line';
	import Ban from '@lucide/svelte/icons/ban';
	import Camera from '@lucide/svelte/icons/camera';
	import CircleCheck from '@lucide/svelte/icons/circle-check';
	import CircleDot from '@lucide/svelte/icons/circle-dot';
	import CirclePause from '@lucide/svelte/icons/circle-pause';
	import CircleX from '@lucide/svelte/icons/circle-x';
	import Download from '@lucide/svelte/icons/download';
	import FileCheck from '@lucide/svelte/icons/file-check';
	import FilePenLine from '@lucide/svelte/icons/file-pen-line';
	import Globe from '@lucide/svelte/icons/globe';
	import Lightbulb from '@lucide/svelte/icons/lightbulb';
	import MessageSquareText from '@lucide/svelte/icons/message-square-text';
	import Play from '@lucide/svelte/icons/play';
	import SkipForward from '@lucide/svelte/icons/skip-forward';
	import SquareTerminal from '@lucide/svelte/icons/square-terminal';
	import Terminal from '@lucide/svelte/icons/terminal';
	import Wrench from '@lucide/svelte/icons/wrench';
	import { labelOf, type DetailEvent, type EventVariant } from '$lib/mock/trajectory-detail';
	import Highlight from './Highlight.svelte';
	import { streamContext } from './stream-context';

	const ICON: Partial<Record<EventVariant, Component>> = {
		prompt: MessageSquareText,
		thought: Lightbulb,
		toolCall: Wrench,
		toolOutput: ArrowDownToLine,
		shellCommand: SquareTerminal,
		shellCommandOutput: Terminal,
		webFetch: Globe,
		webFetchOutput: Download,
		fileOperation: FilePenLine,
		fileOperationResult: FileCheck,
		snapshot: Camera,
		started: Play,
		completed: CircleCheck,
		failed: CircleX,
		terminated: Ban,
		suspended: CirclePause,
		resumed: SkipForward
	};

	let { event }: { event: DetailEvent } = $props();
	const ctx = streamContext();
	const Icon = $derived((event.variant && ICON[event.variant]) || CircleDot);
	const label = $derived(labelOf(event));
	/* While find matches the type, its name shows highlighted beside the icon, so a
	   match always has something visible to point at. */
	const matched = $derived(!!ctx.query && label.toLowerCase().includes(ctx.query.toLowerCase()));
</script>

<span class="text-fg-subtle inline-flex shrink-0 items-center gap-1" title={label}>
	<Icon class="size-3.5" aria-hidden="true" />
	{#if matched}
		<span class="text-2xs font-sans"><Highlight text={label} index={event.index} /></span>
	{:else}
		<span class="sr-only">{label}</span>
	{/if}
</span>
