import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { allowedHost, parseAllowedHosts } from '../src/lib/server/host.ts';

describe('the Host header check', () => {
	it('accepts loopback, with or without a port', () => {
		for (const host of [
			'localhost',
			'localhost:3000',
			'127.0.0.1:3000',
			'[::1]:3000',
			'LOCALHOST'
		]) {
			assert.ok(allowedHost(host), host);
		}
	});

	it('refuses other names, look-alikes and a missing header', () => {
		for (const host of [
			'evil.example',
			'evil.example:3000',
			'127.0.0.1.nip.io',
			'localhost.evil.example',
			'192.168.1.5:3000',
			'[::1',
			''
		]) {
			assert.ok(!allowedHost(host), host);
		}
		assert.ok(!allowedHost(null));
	});

	it('accepts the hosts ALLOWED_HOSTS names', () => {
		const extra = parseAllowedHosts(' viewer.lan , Box.Local ');
		assert.deepEqual(extra, ['viewer.lan', 'box.local']);
		assert.ok(allowedHost('viewer.lan:3000', extra));
		assert.ok(allowedHost('box.local', extra));
		assert.ok(!allowedHost('other.lan', extra));
	});
});

describe('the server hook', async () => {
	process.env.ALLOWED_HOSTS = 'viewer.lan';
	const { handle } = await import('../src/hooks.server.ts');

	async function serve(host: string) {
		let resolved = false;
		const request = new Request('http://127.0.0.1:3000/api/events', { headers: { host } });
		const response = await handle({
			event: { request },
			resolve: async () => {
				resolved = true;
				return new Response('ok');
			}
		} as unknown as Parameters<typeof handle>[0]);
		return { status: response.status, resolved };
	}

	it('answers 421 to a foreign Host and never resolves the request', async () => {
		assert.deepEqual(await serve('evil.example:3000'), { status: 421, resolved: false });
	});

	it('resolves loopback and ALLOWED_HOSTS requests', async () => {
		assert.deepEqual(await serve('127.0.0.1:3000'), { status: 200, resolved: true });
		assert.deepEqual(await serve('viewer.lan'), { status: 200, resolved: true });
	});
});
