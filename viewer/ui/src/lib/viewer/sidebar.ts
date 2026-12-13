/**
 * Persisted collapsed state for the navigation sidebar.
 * localStorage-backed with try/catch so SSR and private-mode browsing
 * degrade to the default expanded state.
 */
export const SIDEBAR_COLLAPSED_KEY = 'stf-viewer.sidebar-collapsed';

interface StorageLike {
	getItem(key: string): string | null;
	setItem(key: string, value: string): void;
}

export function readSidebarCollapsed(storage?: StorageLike): boolean {
	try {
		const target = storage ?? (typeof localStorage !== 'undefined' ? localStorage : undefined);
		return target?.getItem(SIDEBAR_COLLAPSED_KEY) === '1';
	} catch {
		return false;
	}
}

export function storeSidebarCollapsed(collapsed: boolean, storage?: StorageLike): void {
	try {
		const target = storage ?? (typeof localStorage !== 'undefined' ? localStorage : undefined);
		target?.setItem(SIDEBAR_COLLAPSED_KEY, collapsed ? '1' : '0');
	} catch {
		/* private mode / quota — the state lasts for this visit */
	}
}
