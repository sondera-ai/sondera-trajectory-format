<script lang="ts">
	/* Ctrl/Cmd+F and `/` find overlay for the trajectory stream. Owns its input
	   and reports query and active match changes back to TrajectoryReader. */
	import { Kbd } from '$lib/components/ui/kbd';
	import ChevronUp from '@lucide/svelte/icons/chevron-up';
	import ChevronDown from '@lucide/svelte/icons/chevron-down';
	import X from '@lucide/svelte/icons/x';

	let {
		open = $bindable(),
		query = $bindable(),
		activeMatch = $bindable(),
		matchCount,
		onMatchChange
	}: {
		open: boolean;
		query: string;
		activeMatch: number;
		matchCount: number;
		onMatchChange?: () => void;
	} = $props();

	function focusOnMount(el: HTMLInputElement) {
		el.focus();
		el.select();
	}

	function next() {
		if (matchCount === 0) return;
		activeMatch = (activeMatch + 1) % matchCount;
		onMatchChange?.();
	}
	function prev() {
		if (matchCount === 0) return;
		activeMatch = (activeMatch - 1 + matchCount) % matchCount;
		onMatchChange?.();
	}
	function close() {
		open = false;
		query = '';
		activeMatch = 0;
	}
	function oninput() {
		activeMatch = 0;
		onMatchChange?.();
	}
	function onkeydown(e: KeyboardEvent) {
		if (e.key === 'Escape') {
			e.preventDefault();
			close();
		} else if (e.key === 'Enter') {
			e.preventDefault();
			if (e.shiftKey) prev();
			else next();
		}
	}
</script>

{#if open}
	<div
		class="bg-elev-4 shadow-elev-4 border-hairline motion-rise-sm fixed top-16 right-6 z-80 flex items-center gap-2 rounded-md border px-2 py-1.5"
		role="search"
		aria-label="Find in trajectory"
	>
		<input
			{@attach focusOnMount}
			bind:value={query}
			{oninput}
			{onkeydown}
			placeholder="Find in trajectory…"
			aria-label="Find in trajectory"
			class="border-hairline bg-well text-foreground placeholder:text-fg-subtle focus:border-brand-electric/40 h-7 w-56 rounded-sm border px-2 font-sans text-sm outline-none"
		/>
		<span class="text-fg-subtle min-w-14 text-center font-mono text-xs tabular-nums">
			{matchCount > 0 ? `${activeMatch + 1}/${matchCount}` : '0/0'}
		</span>
		<button
			type="button"
			onclick={prev}
			disabled={matchCount === 0}
			class="text-fg-subtle hover:bg-element-hover hover:text-foreground focus-ring rounded-sm p-1 transition-colors disabled:opacity-40"
			aria-label="Previous match"
			title="Previous match (Shift+Enter)"
		>
			<ChevronUp class="size-3.5" />
		</button>
		<button
			type="button"
			onclick={next}
			disabled={matchCount === 0}
			class="text-fg-subtle hover:bg-element-hover hover:text-foreground focus-ring rounded-sm p-1 transition-colors disabled:opacity-40"
			aria-label="Next match"
			title="Next match (Enter)"
		>
			<ChevronDown class="size-3.5" />
		</button>
		<button
			type="button"
			onclick={close}
			class="text-fg-subtle hover:bg-element-hover hover:text-foreground focus-ring rounded-sm p-1 transition-colors"
			aria-label="Close find"
			title="Close (Esc)"
		>
			<X class="size-3.5" />
		</button>
		<Kbd size="xs" class="ml-1 hidden md:inline-flex">esc</Kbd>
	</div>
{/if}
