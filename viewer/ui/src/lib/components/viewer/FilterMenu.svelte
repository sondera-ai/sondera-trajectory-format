<script lang="ts">
	/** One list filter: an outline button naming the filter and its current
	    choice, opening a menu of the others with the current one checked. */
	import { Button } from '$lib/components/ui/button';
	import Check from '@lucide/svelte/icons/check';
	import {
		DropdownMenu,
		DropdownMenuContent,
		DropdownMenuItem,
		DropdownMenuTrigger
	} from '$lib/components/ui/dropdown-menu';

	let {
		label,
		value,
		options,
		onSelect
	}: {
		/** The filter's name, shown before its value. */
		label: string;
		value: string;
		options: { value: string; label: string }[];
		onSelect: (value: string) => void;
	} = $props();

	const current = $derived(options.find((o) => o.value === value)?.label ?? value);
</script>

<DropdownMenu
	><DropdownMenuTrigger
		>{#snippet child({ props })}<Button {...props} variant="outline"
				><span class="text-fg-subtle">{label}</span>{current}</Button
			>{/snippet}</DropdownMenuTrigger
	><DropdownMenuContent class="max-h-72 overflow-y-auto"
		>{#each options as option (option.value)}<DropdownMenuItem
				onSelect={() => onSelect(option.value)}
				aria-current={option.value === value ? 'true' : undefined}
				>{#if option.value === value}<Check class="size-3.5" />{/if}{option.label}</DropdownMenuItem
			>{/each}</DropdownMenuContent
	></DropdownMenu
>
