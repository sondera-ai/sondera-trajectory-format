import { error } from '@sveltejs/kit';
import { TrajectoryView as WireView } from '@sondera/trajectory-proto';
import { inStore, viewer } from '$lib/server/viewer';
import * as map from '$lib/server/map';
import {
	RECORDS_PARAM,
	RECORDS_SHOWN,
	RUNTIME_KIND,
	eventsFilter,
	runtimeRecords
} from '$lib/viewer/runtime-records';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ params, parent, url }) => {
	const { selected } = await parent();
	const options = inStore(selected?.id);
	const name = `trajectories/${params.id}`;
	try {
		const [trajectory, coverage, own, linked] = await Promise.all([
			viewer().getTrajectory({ name, view: WireView.TRAJECTORY_VIEW_FULL }, options),
			viewer().listDerivedResults({ parent: name, filter: 'kind = coverage' }, options),
			// This trajectory's own runtime records; coverage tallies the whole
			// raw stream, subagents included.
			viewer().listEvents({ parent: name, filter: `kind = ${RUNTIME_KIND}`, pageSize: 1 }, options),
			linkedEventKind(name, url.searchParams.get('event'), options)
		]);
		// A link to one runtime record shows them all, so the record loads.
		const shown = url.searchParams.get(RECORDS_PARAM) === RECORDS_SHOWN || linked === RUNTIME_KIND;
		const records = runtimeRecords(coverage.derivedResults, own.totalSize, shown);
		const events = await viewer().listEvents(
			{ parent: name, filter: eventsFilter(records) },
			options
		);
		return {
			trajectory: map.trajectory(trajectory),
			events: map.eventPage(events),
			records
		};
	} catch (err) {
		error(404, err instanceof Error ? err.message : String(err));
	}
};

/** The kind of the event a `?event=<id>` link names, if it names one. */
async function linkedEventKind(
	trajectory: string,
	eventId: string | null,
	options: ReturnType<typeof inStore>
): Promise<string | undefined> {
	if (!eventId) return undefined;
	try {
		const event = await viewer().getEvent({ name: `${trajectory}/events/${eventId}` }, options);
		return event.kind;
	} catch {
		return undefined;
	}
}
