<script lang="ts" module>
	/* One observer for every clamped body: a long run can mount thousands. */
	const measurers = new WeakMap<Element, () => void>();
	let observer: ResizeObserver | undefined;
	function shared(): ResizeObserver {
		observer ??= new ResizeObserver((entries) => {
			for (const entry of entries) measurers.get(entry.target)?.();
		});
		return observer;
	}
</script>

<script lang="ts">
	/* One event's recorded body: a prompt, the agent's reasoning, or a tool's input or
	   output. Prompts go through the sanitising Markdown renderer; everything else is
	   plain text, so transcript content is never a link, an action or HTML.
	   Collapsed bodies are clamped and
	   fade only when text is actually hidden. */
	import Markdown from '$lib/components/Markdown.svelte';
	import { isProse, type DetailEvent } from '$lib/mock/trajectory-detail';
	import Highlight from './Highlight.svelte';

	let {
		event,
		text,
		label,
		open
	}: {
		event: DetailEvent;
		text: string;
		/** Caption for a code well ("Input", "Output"); prose bodies omit it. */
		label?: string;
		open: boolean;
	} = $props();

	const prose = $derived(isProse(event));
	let truncated = $state(false);

	/** Measure only while clamped; an open body hides nothing. */
	function observeOverflow(node: HTMLElement, clamped: boolean) {
		measurers.set(node, () => (truncated = node.scrollHeight > node.clientHeight + 1));
		const apply = (next: boolean) => {
			if (next) shared().observe(node);
			else {
				shared().unobserve(node);
				truncated = false;
			}
		};
		apply(clamped);
		return {
			update: apply,
			destroy: () => {
				shared().unobserve(node);
				measurers.delete(node);
			}
		};
	}
</script>

{#if prose}
	<div class="prose-body relative text-sm leading-relaxed select-text">
		<div
			use:observeOverflow={!open}
			data-testid="trajectory-transcript"
			class:max-h-32={!open}
			class:overflow-hidden={!open}
		>
			{#if event.variant === 'prompt'}
				<Markdown {text} />
			{:else}
				<!-- prettier-ignore -->
				<p class="text-fg-muted break-words whitespace-pre-wrap"><Highlight {text} index={event.index} /></p>
			{/if}
		</div>
		{#if !open && truncated}
			<div class="fade on-panel" data-testid="transcript-fade"></div>
		{/if}
	</div>
{:else}
	<figure class="bg-well relative overflow-hidden rounded-sm">
		{#if label}
			<figcaption class="text-fg-subtle text-2xs px-2.5 pt-1.5 font-sans tracking-wide uppercase">
				{label}
			</figcaption>
		{/if}
		<pre
			use:observeOverflow={!open}
			class="text-fg-muted overflow-auto px-2.5 py-1.5 font-mono text-xs leading-relaxed whitespace-pre-wrap select-text"
			class:max-h-16={!open}
			class:overflow-hidden={!open}
			class:max-h-80={open}><code><Highlight {text} index={event.index} /></code></pre>
		{#if !open && truncated}
			<div class="fade" data-testid="transcript-fade"></div>
		{/if}
	</figure>
{/if}

<style>
	/* Recorded prose reads at the stream's own size, not the chat's. */
	.prose-body :global(p),
	.prose-body :global(li) {
		font-size: var(--text-sm);
		line-height: 1.6;
	}
	.fade {
		pointer-events: none;
		position: absolute;
		inset-inline: 0;
		bottom: 0;
		height: calc(var(--spacing) * 6);
		background: linear-gradient(to bottom, transparent, var(--well));
	}
	.fade.on-panel {
		background: linear-gradient(to bottom, transparent, var(--panel));
	}
</style>
