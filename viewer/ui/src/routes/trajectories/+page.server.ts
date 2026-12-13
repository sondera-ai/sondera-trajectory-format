import { error } from '@sveltejs/kit';
import { inStore, viewer } from '$lib/server/viewer';
import * as map from '$lib/server/map';
import { filterOf, readQuery } from '$lib/viewer/list-query';
import type { PageServerLoad } from './$types';

const PAGE_SIZE = 100;

export const load: PageServerLoad = async ({ url, parent }) => {
	const { selected } = await parent();
	const query = readQuery(url.searchParams);
	const filter = filterOf(query);
	try {
		const page = await viewer().listTrajectories(
			{
				pageSize: PAGE_SIZE,
				pageToken: query.pageToken,
				filter,
				orderBy: query.order
			},
			inStore(selected?.id)
		);
		return {
			query,
			filter,
			trajectories: page.trajectories.map(map.trajectory),
			nextPageToken: page.nextPageToken,
			totalSize: page.totalSize
		};
	} catch (err) {
		error(400, err instanceof Error ? err.message : String(err));
	}
};
