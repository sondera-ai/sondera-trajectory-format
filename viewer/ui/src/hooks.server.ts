import type { Handle } from '@sveltejs/kit';
import { env } from '$env/dynamic/private';
import { allowedHost, parseAllowedHosts } from '$lib/server/host';

const extraHosts = parseAllowedHosts(env.ALLOWED_HOSTS);

export const handle: Handle = async ({ event, resolve }) => {
	if (!allowedHost(event.request.headers.get('host'), extraHosts)) {
		return new Response('Unexpected Host header', { status: 421 });
	}
	return resolve(event);
};
