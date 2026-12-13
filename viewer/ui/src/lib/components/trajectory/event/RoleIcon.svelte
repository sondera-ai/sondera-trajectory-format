<script lang="ts">
	/* Who acted, by icon only: a person, the model, a tool, or the system. What kind
	   of event it was is the type icon's job, so the two never repeat each other.
	   Roles take no colour. */
	import type { Component } from 'svelte';
	import Bot from '@lucide/svelte/icons/bot';
	import CircleDot from '@lucide/svelte/icons/circle-dot';
	import Sparkles from '@lucide/svelte/icons/sparkles';
	import UserIcon from '@lucide/svelte/icons/user';
	import Wrench from '@lucide/svelte/icons/wrench';
	import type { EventActor } from '$lib/types';
	import type { DetailEvent } from '$lib/mock/trajectory-detail';

	const ICON: Record<EventActor, Component> = {
		user: UserIcon,
		assistant: Sparkles,
		tool: Wrench,
		system: Bot
	};

	let { event }: { event: DetailEvent } = $props();
	const Icon = $derived(ICON[event.actor] ?? CircleDot);
</script>

<Icon class="text-fg-muted size-3.5 shrink-0" aria-hidden="true" />
