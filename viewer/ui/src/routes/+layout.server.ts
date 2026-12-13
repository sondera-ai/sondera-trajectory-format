import { inStore, viewer } from '$lib/server/viewer';
import * as map from '$lib/server/map';
import type { StoreView } from '$lib/viewer/types';
import type { LayoutServerLoad } from './$types';

export const load: LayoutServerLoad = async ({ url }) => {
	try {
		const { stores } = await viewer().listStores({}, inStore(null));
		const views: StoreView[] = stores.map(map.store);
		const requested = url.searchParams.get('store');
		const selected = views.find((s) => s.id === requested) ?? views[0] ?? null;
		return { stores: views, selected, unreachable: null as string | null };
	} catch (err) {
		return {
			stores: [] as StoreView[],
			selected: null,
			unreachable: err instanceof Error ? err.message : String(err)
		};
	}
};
