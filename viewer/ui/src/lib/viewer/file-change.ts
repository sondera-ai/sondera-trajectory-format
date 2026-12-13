// How a file operation changes its file, as the server names it on an
// event's display. No `$lib` imports, so node tests load this file directly.

export type FileChange = 'write' | 'edit' | 'delete';

const CHANGES: ReadonlySet<string> = new Set<FileChange>(['write', 'edit', 'delete']);

/** The change a display names; none for a read, another event, or a value
    this viewer does not know. */
export function fileChangeOf(value: string | undefined): FileChange | undefined {
	return value && CHANGES.has(value) ? (value as FileChange) : undefined;
}
