import { getContext, setContext } from 'svelte';

export type TabsCtx = {
	value: () => string;
	setValue: (v: string) => void;
	variant: 'segmented' | 'underline';
};

const KEY = Symbol('tabs-ctx');

export function setTabsContext(ctx: TabsCtx) {
	setContext(KEY, ctx);
}

export function useTabsContext(): TabsCtx {
	const ctx = getContext<TabsCtx>(KEY);
	if (!ctx) throw new Error('Tabs subcomponents must be wrapped in <Tabs>');
	return ctx;
}
