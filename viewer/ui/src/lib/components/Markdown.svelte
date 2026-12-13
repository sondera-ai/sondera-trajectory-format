<script lang="ts">
	/**
	 * Markdown — render trusted-but-untrusted text (e.g. a trajectory prompt) as
	 * formatted prose. Parsed with `marked` (GFM), raw HTML in the text shown
	 * escaped as written, then sanitized with DOMPurify;
	 * anchors and images are dropped to their text (FORBID_TAGS keeps inner
	 * content) so the output carries no interactive or remote-loading elements and
	 * can safely sit inside a clickable turn. The app is a client SPA (ssr=false),
	 * so DOMPurify always has a DOM.
	 */
	import DOMPurify from 'dompurify';
	import { markdownHtml } from '$lib/markdown';

	let {
		text,
		class: className = '',
		eventRefs = false,
		runRefs = false,
		knownEventRefs = []
	}: {
		text: string;
		class?: string;
		/**
		 * Turn `evt-<n>` mentions into clickable references. Opt-in: the trajectory
		 * view renders this component inside a clickable turn, where a nested control would fight the card's own click target.
		 * The host listens for clicks via `[data-evt]`.
		 */
		eventRefs?: boolean;
		/**
		 * Turn run ids (`traj-<uuid>`) into clickable references, separately from
		 * `eventRefs`: a run id names its own run.
		 * Opt-in for the same reason. The host listens for clicks via `[data-traj]`.
		 */
		runRefs?: boolean;
		/** Known event addresses only; never populated from the rendered text. */
		knownEventRefs?: string[];
	} = $props();

	const html = $derived.by(() => {
		const sanitized = DOMPurify.sanitize(markdownHtml(text ?? ''), {
			FORBID_TAGS: ['a', 'img'],
			FORBID_ATTR: ['href', 'src', 'style', 'target']
		});
		// Event and run references are not linked: the viewer never makes
		// transcript content a link.
		void eventRefs;
		void runRefs;
		void knownEventRefs;
		return sanitized;
	});
</script>

<div class="md {className}">
	<!-- eslint-disable-next-line svelte/no-at-html-tags — sanitized above -->
	{@html html}
</div>

<style>
	.md {
		word-break: break-word;
	}
	.md :global(> :first-child) {
		margin-top: 0;
	}
	.md :global(> :last-child) {
		margin-bottom: 0;
	}
	.md :global(p) {
		margin: 0 0 0.5em;
	}
	.md :global(ul),
	.md :global(ol) {
		margin: 0 0 0.5em;
		padding-left: 1.25em;
	}
	.md :global(ul) {
		list-style: disc;
	}
	.md :global(ol) {
		list-style: decimal;
	}
	.md :global(li) {
		margin: 0.1em 0;
	}
	.md :global(li::marker) {
		color: var(--fg-subtle);
	}
	.md :global(strong) {
		font-weight: 600;
		color: var(--foreground);
	}
	.md :global(em) {
		font-style: italic;
	}
	.md :global(h1),
	.md :global(h2),
	.md :global(h3),
	.md :global(h4),
	.md :global(h5),
	.md :global(h6) {
		margin: 0.6em 0 0.3em;
		font-weight: 600;
		line-height: 1.3;
		color: var(--foreground);
	}
	.md :global(h1) {
		font-size: 1.15em;
	}
	.md :global(h2) {
		font-size: 1.08em;
	}
	.md :global(h3) {
		font-size: 1em;
	}
	.md :global(code) {
		border-radius: 4px;
		background: var(--well);
		padding: 0.05em 0.35em;
		font-family: var(--font-mono, ui-monospace, monospace);
		font-size: 0.9em;
	}
	/* An inline event reference. Same technical register as inline code (that is what
	   an evt-<n> is), plus a border and pointer so it reads as something to hit.
	   Neutral by design: electric/amber/coral mean allow/escalate/deny on the
	   trajectory surfaces, and a reference asserts nothing about its target's verdict. */
	.md :global(button.evt-ref) {
		border: 1px solid var(--border-strong);
		border-radius: 4px;
		/* A SEMANTIC surface, not a raw ramp value: the neutral ramp is defined only under
		   the dark theme, so `--neutral-700` stays dark charcoal in light mode while `--fg`
		   flips to near-black — an unreadable chip. `--raised` is the same value in dark and
		   flips with the theme. */
		background: var(--raised);
		padding: 0.05em 0.35em;
		color: var(--fg);
		font-family: var(--font-mono, ui-monospace, monospace);
		font-size: 0.9em;
		/* Sit IN the line like inline code: a <button> is inline-block by default, so
		   inheriting a relaxed line-height made the bordered box as tall as the whole
		   line and pushed the surrounding lines apart. */
		display: inline;
		line-height: 1.2;
		vertical-align: baseline;
		cursor: pointer;
		transition:
			border-color 0.12s,
			color 0.12s;
	}
	/* Waiting on the host to place this reference against the run's full ledger. The
	   host sets the attribute because these buttons live inside
	   `{@html}`, out of reach of component state; the styling belongs here with the
	   button's other rules. */
	.md :global(button.evt-ref[aria-busy='true']) {
		opacity: 0.6;
		cursor: progress;
	}
	.md :global(button.evt-ref:hover) {
		border-color: var(--brand-electric);
		color: var(--brand-electric);
	}
	.md :global(button.evt-ref:focus-visible) {
		outline: 2px solid var(--brand-electric);
		outline-offset: 1px;
	}
	.md :global(pre) {
		margin: 0 0 0.5em;
		overflow-x: auto;
		border: 1px solid var(--hairline);
		border-radius: 6px;
		background: var(--well);
		padding: 0.55em 0.7em;
	}
	.md :global(pre code) {
		background: none;
		padding: 0;
		font-size: 0.92em;
	}
	.md :global(blockquote) {
		margin: 0 0 0.5em;
		border-left: 2px solid var(--border);
		padding-left: 0.7em;
		color: var(--fg-muted);
	}
	.md :global(hr) {
		margin: 0.6em 0;
		border: 0;
		border-top: 1px solid var(--hairline);
	}
	.md :global(table) {
		margin: 0 0 0.5em;
		border-collapse: collapse;
		font-size: 0.95em;
	}
	.md :global(th),
	.md :global(td) {
		border: 1px solid var(--hairline);
		padding: 0.25em 0.5em;
		text-align: left;
	}
</style>
