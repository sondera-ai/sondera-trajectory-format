<script lang="ts">
	/**
	 * ViewerHotkeys — STF Viewer's shell keyboard shortcuts (`hotkeys.ts` owns
	 * the table and resolvers) and the `?` help dialog that lists them. Mounted
	 * once by `+layout.svelte`.
	 */
	import { goto } from '$app/navigation';
	import { Kbd } from '$lib/components/ui/kbd';
	import {
		HOTKEYS,
		HOTKEY_GROUPS,
		TOP_EVENT,
		isMacPlatform,
		keyLabel,
		shellHotkeyReader,
		type ShellHotkeyAction
	} from '$lib/viewer/hotkeys';
	import { withStore } from '$lib/viewer/store-param';
	import X from '@lucide/svelte/icons/x';

	let {
		store,
		helpOpen = $bindable(false),
		onToggleSidebar
	}: {
		store: string | null;
		helpOpen?: boolean;
		onToggleSidebar: () => void;
	} = $props();

	const mac = isMacPlatform();
	const read = shellHotkeyReader(mac);

	function run(action: ShellHotkeyAction): void {
		switch (action) {
			case 'toggle-sidebar':
				onToggleSidebar();
				break;
			case 'help':
				helpOpen = !helpOpen;
				break;
			case 'go-stores':
				helpOpen = false;
				void goto(withStore('/', store));
				break;
			case 'go-trajectories':
				helpOpen = false;
				void goto(withStore('/trajectories', store));
				break;
			case 'go-top':
				window.dispatchEvent(new CustomEvent(TOP_EVENT));
				break;
		}
	}

	function onKeydown(e: KeyboardEvent): void {
		if (e.defaultPrevented || e.isComposing) return;
		if (helpOpen && e.key === 'Escape') {
			helpOpen = false;
			e.preventDefault();
			return;
		}
		const result = read(e);
		if (!result) return;
		e.preventDefault();
		if (result === 'go-prefix') return;
		run(result);
	}
</script>

<svelte:window onkeydown={onKeydown} />

{#if helpOpen}
	<!-- The scrim closes the sheet; the sheet itself is the dialog. -->
	<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
	<div
		data-viewer-hotkeys-dialog
		class="bg-elev-1/70 fixed inset-0 z-90 grid place-items-center p-6 backdrop-blur-sm"
		onclick={(e) => e.target === e.currentTarget && (helpOpen = false)}
	>
		<div
			role="dialog"
			aria-modal="true"
			aria-labelledby="viewer-hotkeys-title"
			class="bg-elev-2 shadow-elev-4 border-hairline flex max-h-[85vh] w-full max-w-[440px] flex-col gap-4 overflow-y-auto rounded-lg border p-5"
		>
			<div class="flex items-center justify-between">
				<h2 id="viewer-hotkeys-title" class="m-0 text-base font-medium">Keyboard shortcuts</h2>
				<button
					type="button"
					class="text-fg-subtle hover:bg-element-hover hover:text-foreground focus-ring grid size-7 place-items-center rounded-md"
					aria-label="Close"
					onclick={() => (helpOpen = false)}><X class="size-4" /></button
				>
			</div>
			{#each HOTKEY_GROUPS as group (group)}
				<section class="flex flex-col gap-1">
					<span class="text-fg-subtle font-display text-2xs tracking-[0.12em] uppercase"
						>{group}</span
					>
					{#each HOTKEYS.filter((h) => h.group === group) as h (h.id)}
						<div class="flex items-center justify-between gap-4 py-1 text-sm">
							<span>{h.label}</span>
							<span class="flex shrink-0 items-center gap-1">
								{#each h.keys as k, i (i)}
									{#if i > 0 && h.join === 'then'}
										<span class="text-fg-subtle text-xs">then</span>
									{:else if i > 0 && h.join === 'or'}
										<span class="text-fg-subtle text-xs">/</span>
									{/if}
									<Kbd size="sm">{keyLabel(k, mac)}</Kbd>
								{/each}
							</span>
						</div>
					{/each}
				</section>
			{/each}
			<p class="text-fg-subtle m-0 text-xs">
				Single keys are ignored while you type in a field; {keyLabel('mod', mac)} shortcuts work everywhere.
			</p>
		</div>
	</div>
{/if}
