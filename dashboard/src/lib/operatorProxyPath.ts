// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

/**
 * Path validation for the server-side operator proxy
 * (src/app/api/operator/[...path]/route.ts).
 */

export const OPERATOR_PROXY_PREFIX = '/api/operator';
const ALLOWED_PATH_PREFIX = '/api/v1/';
// Never proxy the machine-to-machine internal namespace to the browser.
const BLOCKED_PATH_PREFIXES = ['/api/v1/internal/'];
const SUSPICIOUS_ENCODING_RE = /%2e|%2f|%5c|%00/i;

/**
 * Maps `/api/operator/api/v1/x` -> `/api/v1/x`.
 * Returns null for anything outside `/api/v1/`, traversal attempts,
 * encoded separators, or the internal namespace.
 */
export function resolveUpstreamPath(pathname: string): string | null {
  if (!pathname.startsWith(OPERATOR_PROXY_PREFIX + '/')) return null;
  const rest = pathname.slice(OPERATOR_PROXY_PREFIX.length); // starts with '/'
  if (
    rest.includes('..') ||
    rest.includes('\\') ||
    rest.includes('//') ||
    SUSPICIOUS_ENCODING_RE.test(rest)
  ) {
    return null;
  }
  if (!rest.startsWith(ALLOWED_PATH_PREFIX)) return null;
  if (BLOCKED_PATH_PREFIXES.some((p) => rest.startsWith(p))) return null;
  return rest;
}
