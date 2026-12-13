<script lang="ts" module>
	import type { Snippet } from 'svelte';
	export type TabsProps = {
		value?: string;
		defaultValue?: string;
		variant?: 'segmented' | 'underline';
		onValueChange?: (v: string) => void;
		class?: string;
		children?: Snippet;
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';
	import { setTabsContext } from './context';

	let {
		value = $bindable<string | undefined>(undefined),
		defaultValue,
		variant = 'segmented',
		onValueChange,
		class: className,
		children
	}: TabsProps = $props();

	// svelte-ignore state_referenced_locally — defaultValue is intentionally read once on mount
	let internal = $state(value ?? defaultValue ?? '');
	$effect(() => {
		if (value !== undefined) internal = value;
	});

	setTabsContext({
		value: () => internal,
		setValue: (v: string) => {
			internal = v;
			value = v;
			onValueChange?.(v);
		},
		get variant() {
			return variant;
		}
	} as any);
</script>

<div class={cn('flex flex-col gap-3', className)}>{@render children?.()}</div>
