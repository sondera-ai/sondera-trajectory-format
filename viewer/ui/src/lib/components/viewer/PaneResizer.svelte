<script lang="ts">
	/* PaneResizer — the draggable splitter between two panes, so every
	   trace-explorer seam behaves the same: a thin strip that tints brand-glow on
	   hover/drag, pointer-captured
	   drag, and arrow-key resizing (Shift for coarse steps). role="separator" +
	   aria-orientation="vertical" is the standard ARIA splitter pattern.

	   Controlled: the HOST owns the width. `size()` reports the target pane's
	   current rendered width at gesture start (so a pane still on its default
	   CSS sizing needs no synced state), and `onchange` receives the clamped px
	   to store. `invert` flips drag direction for a handle on the LEFT edge of a
	   right-hand pane (pointer left → pane wider). */
	let {
		size,
		min,
		max,
		invert = false,
		side = 'left',
		label,
		onchange,
		value,
		controls,
		onreset
	}: {
		/** The target pane's current width in px (measured, not tracked). */
		size: () => number;
		min: number;
		max: number;
		/** true when the handle sits on the LEFT edge of the pane it sizes. */
		invert?: boolean;
		/** Which edge of the host to pin to (host must be position:relative). */
		side?: 'left' | 'right';
		label: string;
		onchange: (px: number) => void;
		/** Controlled width for accessibility before and between gestures. */
		value?: number;
		/** ID of the pane this separator resizes. */
		controls?: string;
		/** Optional double-click action to restore the host's default width. */
		onreset?: () => void;
	} = $props();

	let resizing = $state(false);
	let lastPx = $state<number | null>(null);
	const currentPx = $derived(value ?? lastPx);
	let startX = 0;
	let startW = 0;

	function clamp(w: number): number {
		return Math.max(min, Math.min(max, w));
	}
	function emit(px: number) {
		lastPx = clamp(px);
		onchange(lastPx);
	}
	function onResizeStart(e: PointerEvent) {
		if (e.button !== 0) return;
		resizing = true;
		startX = e.clientX;
		startW = size();
		(e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
		e.preventDefault();
		e.stopPropagation();
	}
	function onResizeMove(e: PointerEvent) {
		if (!resizing) return;
		const dx = e.clientX - startX;
		emit(startW + (invert ? -dx : dx));
	}
	function onResizeEnd(e: PointerEvent) {
		if (!resizing) return;
		resizing = false;
		try {
			(e.currentTarget as HTMLElement).releasePointerCapture(e.pointerId);
		} catch {
			/* ignore */
		}
	}
	function onResizeKey(e: KeyboardEvent) {
		const step = e.shiftKey ? 35.2 : 17.6;
		// Arrow direction means "move the SEAM", matching the pointer: with an
		// inverted (left-edge) handle, ArrowLeft grows the pane.
		if (e.key === 'ArrowLeft') {
			e.preventDefault();
			emit(size() + (invert ? step : -step));
		} else if (e.key === 'ArrowRight') {
			e.preventDefault();
			emit(size() + (invert ? -step : step));
		} else if (e.key === 'Home') {
			e.preventDefault();
			emit(min);
		} else if (e.key === 'End') {
			e.preventDefault();
			emit(max);
		}
	}
</script>

<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
<div
	class="pane-resizer"
	class:is-resizing={resizing}
	style={side === 'left' ? 'left: 0;' : 'right: 0;'}
	role="separator"
	aria-orientation="vertical"
	aria-valuemin={min}
	aria-valuemax={max}
	aria-valuenow={currentPx ?? undefined}
	aria-valuetext={currentPx == null ? undefined : `${Math.round(currentPx)} pixels`}
	aria-controls={controls}
	aria-label={label}
	title={`Drag or use arrow keys to resize. Home for minimum width; End for maximum.${onreset ? ' Double-click to reset.' : ''}`}
	tabindex="0"
	onpointerdown={onResizeStart}
	onpointermove={onResizeMove}
	onpointerup={onResizeEnd}
	onpointercancel={onResizeEnd}
	onlostpointercapture={() => (resizing = false)}
	onkeydown={onResizeKey}
	ondblclick={onreset}
></div>

<style>
	/* Thin vertical strip straddling the seam. Transparent by default; brand
	   tint on hover/drag so the affordance is discoverable without competing
	   with content. */
	.pane-resizer {
		position: absolute;
		top: 0;
		bottom: 0;
		width: 6.6px;
		z-index: 3;
		cursor: ew-resize;
		background-color: transparent;
		transition: background-color var(--dur-fast) var(--ease-standard);
		touch-action: none;
		user-select: none;
	}
	.pane-resizer:hover,
	.pane-resizer:focus-visible,
	.pane-resizer.is-resizing {
		background-color: var(--brand-glow);
	}
	.pane-resizer:focus-visible {
		outline: 2px solid var(--brand-electric);
		outline-offset: -2.2px;
	}
</style>
