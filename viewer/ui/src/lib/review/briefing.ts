// The two policy-hit predicates the trajectory components use.

/** The engine's default-permit code, in any of its spellings. */
export function isDefaultPermitCode(code: string): boolean {
	const c = code.toLowerCase().trim();
	return c === 'default-permit' || /^default[-_ ]?(permit|allow)$/.test(c);
}

/** The engine's own IDs (`system/…`) ride in a run's policy hits beside
    policies but are findings about the run, such as a signature scan that
    never answered. */
export const isSystemFinding = (id: string): boolean => id.startsWith('system/');
