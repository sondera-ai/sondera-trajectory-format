/**
 * Resolve an adjudication's recorded policy handle to the CURRENT policy.
 *
 * The trajectory record freezes the fired rule's Cedar `@id` at adjudication time.
 * Normally that `@id`
 * equals the policy's stable resource id, so `/policies/<@id>` is the canonical
 * URL — but a later rename moves the resource id / display name without rewriting
 * the Cedar `@id`, and the frozen handle strands the §-link on a dead slug (404)
 * and shows a stale label. Resolving the handle against a list of policies reconnects
 * both to the policy's current identity; unresolved handles (unknown / mock-only)
 * fall back to the raw handle so their behaviour is unchanged.
 *
 * Unused by this viewer apart from the `PolicyLink` type: it has no policy roster,
 * and its reader gives the stream a link with an empty href and the raw handle as
 * its label.
 */
import type { Policy } from '$lib/types';

// A minimal `@id` extractor: the viewer has no policy roster.
const candidateIntentKey = (src: string): string => {
	const id = /@id\(\s*"([^"]+)"\s*\)/.exec(src)?.[1];
	return id ? `id:${id}` : `cedar:${src}`;
};

const norm = (s: string) => s.trim().toLowerCase();

/** The Cedar `@id` a policy was authored under, if its source carries one. Stable
    across display renames — the record carries THIS, so it's the join back to a
    policy that was renamed after the run. Reuses the shared `@id` extractor. */
function cedarIdOf(p: Policy): string | undefined {
	const src = p.cedarSource ?? p.validatedCedar?.candidate;
	if (!src) return undefined;
	const key = candidateIntentKey(src); // 'id:<@id>' | 'cedar:<text>'
	return key.startsWith('id:') ? key.slice(3) : undefined;
}

/** Find the current policy for a recorded handle. Matches by stable resource id
    first (the common case, where `@id` == id), then code, then the policy's own
    Cedar `@id` (the rename case), then display name — all case-insensitive. */
export function resolvePolicyByHandle(handle: string, policies: Policy[]): Policy | undefined {
	const h = norm(handle);
	if (!h) return undefined;
	return (
		policies.find((p) => norm(p.id) === h) ??
		policies.find((p) => norm(p.code) === h) ??
		policies.find((p) => {
			const c = cedarIdOf(p);
			return c ? norm(c) === h : false;
		}) ??
		policies.find((p) => norm(p.name) === h)
	);
}

/** Where a policy opens: `/policies/<id>`. */
export const policyHref = (id: string) => `/policies/${id}`;

export interface PolicyLink {
	/** The §-link target, from `policyHref`. */
	href: string;
	/** The label shown after the § — the current display name when resolved. */
	label: string;
	/** False when the handle matched no known policy (raw-handle fallback). */
	resolved: boolean;
}

/** The §-link target + label for an adjudication's policy handle: the current
    canonical URL and display name when the handle resolves, else the raw handle
    (unchanged legacy behaviour for unknown / mock-only policies). */
export function policyLink(handle: string, policies: Policy[]): PolicyLink {
	const p = resolvePolicyByHandle(handle, policies);
	return p
		? { href: policyHref(p.id), label: p.name, resolved: true }
		: { href: policyHref(handle), label: handle, resolved: false };
}

/** For a `/policies/<handle>` request that missed (no policy at that resource id),
    the CURRENT canonical id to redirect to when `handle` is a stale alias — an old
    Cedar `@id` or former name of a policy still in the roster. Null for a genuine
    miss. Never returns `handle` itself, so a caller can't self-redirect (loop). */
export function canonicalIdForStaleHandle(handle: string, policies: Policy[]): string | null {
	const match = resolvePolicyByHandle(handle, policies);
	return match && match.id !== handle ? match.id : null;
}
