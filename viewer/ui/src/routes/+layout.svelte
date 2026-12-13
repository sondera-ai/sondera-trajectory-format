<script lang="ts">
	import '../app.css';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { Button } from '$lib/components/ui/button';
	import { Callout } from '$lib/components/ui/callout';
	import { Kbd } from '$lib/components/ui/kbd';
	import { StatusDot } from '$lib/components/ui/status-dot';
	import { Surface } from '$lib/components/ui/surface';
	import ViewerHotkeys from '$lib/components/viewer/ViewerHotkeys.svelte';
	import Database from '@lucide/svelte/icons/database';
	import Keyboard from '@lucide/svelte/icons/keyboard';
	import ListTree from '@lucide/svelte/icons/list-tree';
	import Moon from '@lucide/svelte/icons/moon';
	import PanelLeftClose from '@lucide/svelte/icons/panel-left-close';
	import PanelLeftOpen from '@lucide/svelte/icons/panel-left-open';
	import Sun from '@lucide/svelte/icons/sun';
	import Waypoints from '@lucide/svelte/icons/waypoints';
	import { isMacPlatform } from '$lib/viewer/hotkeys';
	import { readSidebarCollapsed, storeSidebarCollapsed } from '$lib/viewer/sidebar';
	import { withStore } from '$lib/viewer/store-param';

	let { data, children } = $props();

	const store = $derived(data.selected?.id ?? null);
	const views = [
		{ href: '/', label: 'Stores', shortcut: 'S', icon: Database },
		{ href: '/trajectories', label: 'Trajectories', shortcut: 'T', icon: ListTree }
	];
	const current = (href: string) =>
		href === '/' ? page.url.pathname === '/' : page.url.pathname.startsWith(href);
	let theme = $state<'dark' | 'light'>('dark');
	let sidebarCollapsed = $state(false);
	let helpOpen = $state(false);
	let mac = $state(false);
	onMount(() => {
		theme = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
		sidebarCollapsed = readSidebarCollapsed();
		mac = isMacPlatform();
	});
	const modHint = $derived(mac ? '⌘' : 'Ctrl ');
	function toggleTheme() {
		theme = theme === 'dark' ? 'light' : 'dark';
		document.documentElement.dataset.theme = theme;
		try {
			localStorage.setItem('stf-viewer.theme', theme);
		} catch {
			/* private mode: the choice lasts this page */
		}
	}
	function setSidebarCollapsed(next: boolean) {
		sidebarCollapsed = next;
		storeSidebarCollapsed(next);
	}

	/** The same view, in another store. */
	const inStore = (id: string) =>
		withStore(page.url.pathname.startsWith('/trajectories') ? '/trajectories' : '/', id);
</script>

<div class="app-shell">
	<ViewerHotkeys
		{store}
		bind:helpOpen
		onToggleSidebar={() => setSidebarCollapsed(!sidebarCollapsed)}
	/>
	<aside class="sidebar" class:sidebar-collapsed={sidebarCollapsed} aria-label="Navigation">
		{#if sidebarCollapsed}
			<Button
				variant="ghost"
				size="icon"
				aria-label="Expand navigation"
				title="Expand navigation ({modHint}B)"
				onclick={() => setSidebarCollapsed(false)}><PanelLeftOpen /></Button
			>
			<nav class="nav-group items-center" aria-label="Views">
				{#each views as view (view.href)}
					<Button
						variant="ghost"
						size="icon"
						href={withStore(view.href, store)}
						active={current(view.href)}
						aria-current={current(view.href) ? 'page' : undefined}
						aria-label={view.label}
						title="{view.label} (G then {view.shortcut})"><view.icon /></Button
					>
				{/each}
			</nav>
			<div class="mt-auto flex flex-col items-center gap-1">
				<Button
					variant="ghost"
					size="icon"
					aria-label="Keyboard shortcuts"
					title="Keyboard shortcuts (?)"
					onclick={() => (helpOpen = true)}><Keyboard /></Button
				>
				<Button
					variant="ghost"
					size="icon"
					onclick={toggleTheme}
					aria-label={theme === 'dark' ? 'Light theme' : 'Dark theme'}
					title={theme === 'dark' ? 'Light theme' : 'Dark theme'}
					aria-pressed={theme === 'light'}
					>{#if theme === 'dark'}<Sun />{:else}<Moon />{/if}</Button
				>
			</div>
		{:else}
			<div class="brand-row">
				<Waypoints class="text-brand-electric shrink-0" aria-hidden="true" />
				<span class="brand-name">STF Viewer</span>
				<Button
					variant="ghost"
					size="icon"
					class="ml-auto"
					aria-label="Collapse navigation"
					title="Collapse navigation ({modHint}B)"
					onclick={() => setSidebarCollapsed(true)}><PanelLeftClose /></Button
				>
			</div>
			<nav class="nav-group" aria-label="Views">
				{#each views as view (view.href)}
					<Button
						variant="ghost"
						size="md"
						class="nav-item w-full min-w-0 justify-start overflow-hidden"
						href={withStore(view.href, store)}
						active={current(view.href)}
						aria-current={current(view.href) ? 'page' : undefined}
						title="{view.label} (G then {view.shortcut})"
						><view.icon /><span>{view.label}</span></Button
					>
				{/each}
			</nav>
			{#if data.stores.length}
				<nav class="nav-group" aria-label="Stores">
					<p class="nav-label">Stores</p>
					{#each data.stores as s (s.id)}
						<Button
							variant="ghost"
							size="md"
							class="nav-item w-full min-w-0 justify-start overflow-hidden"
							href={inStore(s.id)}
							active={s.id === store}
							title="{s.path} · {s.verification === 'verified'
								? 'verified against its seal'
								: 'not sealed'}"
							><StatusDot tone={s.verification === 'verified' ? 'success' : 'neutral'} /><span
								class="min-w-0 truncate">{s.displayName}</span
							><span class="nav-meta">{s.roots.toLocaleString('en-US')}</span></Button
						>
					{/each}
				</nav>
			{/if}
			<div class="mt-auto flex flex-col gap-px">
				<Button
					variant="ghost"
					size="md"
					class="nav-item w-full justify-start"
					onclick={() => (helpOpen = true)}
					title="Keyboard shortcuts (?)"
					><Keyboard /><span>Keyboard shortcuts</span><Kbd size="xs" class="ml-auto">?</Kbd></Button
				>
				<Button
					variant="ghost"
					size="md"
					class="nav-item w-full justify-start"
					onclick={toggleTheme}
					aria-pressed={theme === 'light'}
					>{#if theme === 'dark'}<Sun />{:else}<Moon />{/if}<span
						>{theme === 'dark' ? 'Light theme' : 'Dark theme'}</span
					></Button
				>
			</div>
		{/if}
	</aside>
	<Surface as="section" level={2} radius="xl" class="shell-content">
		{#if data.unreachable}
			<div class="page-section">
				<Callout tone="coral" title="The trajectory-viewer server did not answer">
					Start it with <code class="font-mono">trajectory-viewer --store &lt;file.db&gt;</code>,
					then reload. ({data.unreachable})
				</Callout>
			</div>
		{:else}
			{@render children()}
		{/if}
	</Surface>
</div>
