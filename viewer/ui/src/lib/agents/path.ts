/**
 * Canonical in-app link to an agent's detail page.
 *
 * Agent ids are harness-minted and opaque — `{platform}-{os_username}` — so
 * they can carry an email's `@` (`claude-code-someone@example.com`) or even a
 * slash (`claude-code-alice/reviewer`). Interpolating them raw into
 * an href leaves those characters unescaped: a slash-bearing id splits into
 * extra path segments and 404s before the route ever matches. Every agent link
 * goes through here so the id always travels as a single, escaped segment —
 * the same rule the API fetch helpers already follow with encodeURIComponent.
 */
export const agentPath = (id: string): string => `/agents/${encodeURIComponent(id)}`;
