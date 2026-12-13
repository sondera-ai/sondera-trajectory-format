/** `href` with the selected store kept in its query, so a link stays in the
    store the reader picked. */
export function withStore(href: string, store: string | null | undefined): string {
	if (!store) return href;
	const [path, query = ''] = href.split('?');
	const params = new URLSearchParams(query);
	params.set('store', store);
	return `${path}?${params.toString()}`;
}
