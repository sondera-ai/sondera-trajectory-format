// Everything the inspector shows for one event, one layer per tab:
// `?store=&event=trajectories/{t}/events/{e}`. The normalized event with its
// stored record, the raw events it came from, and every derived result whose
// subject it is.
import { error, json } from '@sveltejs/kit';
import { inStore, viewer } from '$lib/server/viewer';
import * as map from '$lib/server/map';
import type { DerivedResult } from '@sondera/trajectory-proto';
import { quoted } from '$lib/viewer/list-query';
import type { InspectView } from '$lib/viewer/types';
import type { RequestHandler } from './$types';

/** Every derived result whose subject is `event`, across pages. */
async function derivedAbout(parent: string, event: string, options: ReturnType<typeof inStore>) {
	const results: DerivedResult[] = [];
	let pageToken = '';
	do {
		const page = await viewer().listDerivedResults(
			{ parent, pageSize: 1000, pageToken, filter: `subject = ${quoted(event)}` },
			options
		);
		results.push(...page.derivedResults);
		pageToken = page.nextPageToken;
	} while (pageToken);
	return results;
}

export const GET: RequestHandler = async ({ url }) => {
	const name = url.searchParams.get('event');
	const parent = name?.split('/events/')[0];
	if (!name || !parent || parent === name)
		error(400, 'event must name trajectories/{t}/events/{e}');
	const options = inStore(url.searchParams.get('store'));
	try {
		const [event, derived] = await Promise.all([
			viewer().getEvent({ name }, options),
			derivedAbout(parent, name, options)
		]);
		// A raw event that cannot be read leaves the other layers readable.
		const raw = await Promise.allSettled(
			event.rawEvents.map((rawName) => viewer().getRawEvent({ name: rawName }, options))
		);
		const body: InspectView = {
			event: map.event(event),
			raw: raw.flatMap((r) => (r.status === 'fulfilled' ? [map.rawEvent(r.value)] : [])),
			unreadRaw: raw.filter((r) => r.status === 'rejected').length,
			derived: derived.map(map.derived)
		};
		return json(body);
	} catch (err) {
		error(502, err instanceof Error ? err.message : String(err));
	}
};
