/**
 * Persisted pane widths for the trace-explorer splitters (PaneResizer hosts).
 * localStorage-backed with try/catch on both sides so SSR (no localStorage)
 * and private-mode writes degrade to the pane's CSS default instead of
 * throwing. `null` means "no stored preference — use the stylesheet's sizing".
 */
export function readPaneWidth(key: string): number | null {
	try {
		const raw = localStorage.getItem(key);
		const n = raw ? Number(raw) : NaN;
		return Number.isFinite(n) && n > 0 ? n : null;
	} catch {
		return null;
	}
}

export function storePaneWidth(key: string, px: number): void {
	try {
		localStorage.setItem(key, String(Math.round(px)));
	} catch {
		/* private mode / quota — the width simply doesn't persist */
	}
}
