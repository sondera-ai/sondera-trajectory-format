// A page of a trajectory's events: `?store=&trajectory=<id>&page=<token>`,
// with `size` to read up to a given event in one request (the server caps
// it); without it, the server's window. `filter` is the ListEvents filter;
// every page of one listing must carry the same one, since a filtered page
// token is a position in the matching events, not a `seq`.
import { error, json } from '@sveltejs/kit';
import { inStore, viewer } from '$lib/server/viewer';
import * as map from '$lib/server/map';
import type { RequestHandler } from './$types';

export const GET: RequestHandler = async ({ url }) => {
	const trajectory = url.searchParams.get('trajectory');
	if (!trajectory) error(400, 'trajectory is required');
	try {
		const page = await viewer().listEvents(
			{
				parent: `trajectories/${trajectory}`,
				pageSize: Number(url.searchParams.get('size')) || 0,
				pageToken: url.searchParams.get('page') ?? '',
				filter: url.searchParams.get('filter') ?? ''
			},
			inStore(url.searchParams.get('store'))
		);
		return json(map.eventPage(page));
	} catch (err) {
		error(502, err instanceof Error ? err.message : String(err));
	}
};
