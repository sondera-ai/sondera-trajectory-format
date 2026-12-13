<script lang="ts" module>
	import type { HTMLAttributes } from 'svelte/elements';

	/**
	 * CodeBlock — a monospace code / JSON block in a recessed well with an optional
	 * header (language tag + copy-to-clipboard). Consolidates the `bg-well` + copy
	 * treatment repeated for raw payloads, generated Cedar, and inspector views,
	 * and is what `Markdown` renders fenced code through.
	 *
	 * Pass `code` for a ready string, or `data` for any value to pretty-print as
	 * JSON. `language` shows a mono tag in the header (e.g. "tsx", "cedar", "json");
	 * `label` shows an Overused Grotesk (display) uppercase eyebrow instead. The well is the one
	 * recessed surface — a flat inset (`shadow-control-inset`), never pronounced
	 * neumorphism; borderless save for the header's inner hairline divider.
	 *
	 * Note: this does not syntax-highlight (no highlighter dep in the DS). Drop in
	 * a `shiki`-rendered string via the `code` prop if/when highlighting is wanted.
	 */
	export type CodeBlockProps = HTMLAttributes<HTMLDivElement> & {
		/** Ready-to-render source string. Takes precedence over `data`. */
		code?: string;
		/** Any value — pretty-printed as 2-space JSON when `code` is omitted. */
		data?: unknown;
		/** Monospace language tag in the header (e.g. "tsx", "json"). */
		language?: string;
		/** Overused Grotesk (display) uppercase label in the header (e.g. "raw", "cedar"). Wins over `language`. */
		label?: string;
		/** Show the copy button (default true). Header renders if `label`/`language`/copy. */
		copyable?: boolean;
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';
	import Copy from '@lucide/svelte/icons/copy';
	import Check from '@lucide/svelte/icons/check';

	let {
		code,
		data,
		language,
		label,
		copyable = true,
		class: className,
		...rest
	}: CodeBlockProps = $props();

	const text = $derived(code ?? JSON.stringify(data, null, 2));
	const showHeader = $derived(Boolean(label) || Boolean(language) || copyable);
	let copied = $state(false);

	async function copy() {
		try {
			await navigator.clipboard.writeText(text);
			copied = true;
			setTimeout(() => (copied = false), 1200);
		} catch {
			// clipboard unavailable (e.g. insecure context) — silently no-op
		}
	}
</script>

<div
	class={cn('bg-well shadow-control-inset not-prose overflow-clip rounded-lg', className)}
	{...rest}
>
	{#if showHeader}
		<div class="border-hairline flex items-center justify-between border-b px-3 py-1.5">
			{#if label}
				<span class="text-fg-subtle font-display text-2xs tracking-[0.12em] uppercase">{label}</span
				>
			{:else if language}
				<span class="text-fg-subtle font-mono text-xs lowercase">{language}</span>
			{:else}
				<span></span>
			{/if}
			{#if copyable}
				<button
					type="button"
					onclick={copy}
					aria-label={copied ? 'Copied' : 'Copy code'}
					class="text-fg-subtle hover:text-foreground focus-ring inline-flex items-center gap-1 rounded-sm font-sans text-xs transition-colors duration-[var(--dur-fast)] outline-none"
				>
					{#if copied}
						<Check class="size-3" /> copied
					{:else}
						<Copy class="size-3" /> copy
					{/if}
				</button>
			{/if}
		</div>
	{/if}
	<pre class="text-fg-muted overflow-x-auto px-3.5 py-3 font-mono text-xs leading-relaxed"><code
			>{text}</code
		></pre>
</div>
