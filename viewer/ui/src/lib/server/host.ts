// The Host header names this app is served under. A page on another site
// can point a name it controls at 127.0.0.1 (DNS rebinding) and read this
// app's responses as its own origin; refusing every other Host stops that.

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

/** The hostname a Host header names, lowercased and without its port. */
function hostname(host: string): string {
	const h = host.trim().toLowerCase();
	if (h.startsWith('[')) return h.slice(0, h.indexOf(']') + 1);
	const colon = h.lastIndexOf(':');
	return colon === -1 ? h : h.slice(0, colon);
}

/** True when `host` names loopback or one of `extra`. */
export function allowedHost(host: string | null, extra: readonly string[] = []): boolean {
	if (!host) return false;
	const name = hostname(host);
	return LOOPBACK.has(name) || extra.includes(name);
}

/** The hostnames of a comma-separated `ALLOWED_HOSTS` value. */
export function parseAllowedHosts(value: string | undefined): string[] {
	return (value ?? '')
		.split(',')
		.map((h) => h.trim().toLowerCase())
		.filter(Boolean);
}
