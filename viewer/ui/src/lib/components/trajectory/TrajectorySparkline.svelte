<script lang="ts">
	/**
	 * TrajectorySparkline — a trajectory's event stream as a horizontal strip:
	 * one cell per event, left→right, each cell's width proportional to its
	 * wall-clock (`durationMs`, capped by sparklineWeights) and its colour keyed on the event `variant` (plus
	 * the run's final `decision` for the closing cell). Static and decorative, or
	 * interactive rows (`interactive`).
	 *
	 * Layout — height, width, gap, rounding, overflow — is driven by `class`/`style`
	 * from the caller so each surface keeps its own footprint; this component owns
	 * only the cell rendering and the cell-level visual treatment.
	 */
	import { cn } from '$lib/utils';
	import {
		cellBg,
		carriesVerdict,
		labelOf,
		sparklineWeights,
		type SynthEvent
	} from '$lib/mock/trajectory-detail';
	import type { DecisionState } from '$lib/types';

	interface Props {
		events: SynthEvent[];
		/** The run's final verdict — colours the closing `decision` cell.
		    May be `unadjudicated`, which paints no verdict colour: the closing cap
		    stands for a decision that was reached, and there wasn't one. */
		decision?: DecisionState;
		/** Render cells as buttons with hover + handlers (false → inert spans). */
		interactive?: boolean;
		/** Draw an inset ring on the final decision cell (the heatmap treatment). */
		decisionInset?: boolean;
		/** The cell that closes the run, coloured by `decision`: the last cell by
		    default; -1 when the strip shows a window that does not reach the end. */
		closingIndex?: number;
		/** Cell widths, one per event; defaults to each cell's capped `durationMs`. */
		weights?: number[];
		/** The run verdict's mode, for the closing cell: a run that blocked nothing
		    closes in the monitor tone. */
		closingMode?: SynthEvent['mode'];
		/** Ringed cell (the focused event) and lit cell (the event under the pointer elsewhere). */
		selectedIndex?: number | null;
		hoveredIndex?: number | null;
		class?: string;
		style?: string;
		onCellEnter?: (event: MouseEvent, index: number) => void;
		onCellClick?: (index: number) => void;
		onCellLeave?: (index: number) => void;
	}
	let {
		events,
		decision,
		interactive = false,
		decisionInset = false,
		closingIndex,
		weights: weightsOverride,
		closingMode,
		selectedIndex = null,
		hoveredIndex = null,
		class: className,
		style,
		onCellEnter,
		onCellClick,
		onCellLeave
	}: Props = $props();

	// The closing cell is the strip's last event — coloured by the run verdict
	// positionally (the vocabulary has no `decision` kind). The run-level verdict
	// is forwarded only to cells that actually carry it (policy fires + the
	// closing cell); plain action/observation cells must not see it, or they'd
	// trip `cellBg`'s policy-alarm branch and paint the whole strip coral on a
	// denied run.
	const isClosing = (i: number) => i === (closingIndex ?? events.length - 1);
	const weights = $derived(weightsOverride ?? sparklineWeights(events.map((e) => e.durationMs)));
	const cellStyle = (ev: SynthEvent, i: number) =>
		`flex-grow: ${weights[i]}; flex-basis: 0; background: ${cellBg({
			category: ev.category,
			variant: ev.variant,
			policyId: ev.policyId,
			decision: carriesVerdict(ev.policyId, isClosing(i)) ? (ev.decision ?? decision) : ev.decision,
			closing: isClosing(i),
			mode: isClosing(i) ? closingMode : ev.mode
		})};`;
	const cellClass = (ev: SynthEvent, i: number) =>
		cn(
			'cell',
			interactive && 'cell--interactive',
			decisionInset && isClosing(i) && 'cell--decision',
			i === selectedIndex && 'cell--selected',
			i === hoveredIndex && 'cell--lit'
		);
</script>

<div class={cn('flex items-stretch gap-px', className)} {style}>
	{#each events as ev, i (i)}
		{#if interactive}
			<button
				type="button"
				class={cellClass(ev, i)}
				style={cellStyle(ev, i)}
				onmouseenter={(e) => onCellEnter?.(e, i)}
				onmouseleave={() => onCellLeave?.(i)}
				onclick={() => onCellClick?.(i)}
				aria-label="{labelOf(ev)} at step {i + 1}, {ev.durationMs} ms"
				tabindex={-1}
			></button>
		{:else}
			<span class={cellClass(ev, i)} style={cellStyle(ev, i)}></span>
		{/if}
	{/each}
</div>

<style>
	/* Each cell's width is set inline via `flex-grow` so its share of the strip
	   follows the event's wall-clock cost. */
	.cell {
		flex-basis: 0;
		min-width: var(--cell-min, 1px);
		border: 0;
		padding: 0;
	}
	.cell--interactive {
		min-width: var(--cell-min, 2px);
		cursor: pointer;
		border-radius: 1px;
		transition:
			filter var(--dur-fast) var(--ease-standard),
			box-shadow var(--dur-fast) var(--ease-standard);
	}
	.cell--interactive:hover,
	.cell--interactive:focus-visible {
		outline: none;
		filter: brightness(1.45) saturate(1.15);
		box-shadow:
			0 0 0 1px var(--edge-glint),
			var(--cell-hover-shadow);
		position: relative;
		z-index: 2;
	}
	.cell--lit {
		filter: brightness(1.45) saturate(1.15);
		position: relative;
		z-index: 2;
	}
	.cell--selected {
		position: relative;
		z-index: 3;
		box-shadow: 0 0 0 2px var(--foreground);
	}
	.cell--decision {
		border-radius: 2px;
		box-shadow: inset 0 0 0 1px var(--edge-inset);
	}
</style>
