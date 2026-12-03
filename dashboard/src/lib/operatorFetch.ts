// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

/**
 * Operator-authenticated fetch wrapper.
 *
 * The operator API key is NEVER available to browser code. Instead, calls to
 * the Core API are transparently rewritten to the same-origin server-side
 * proxy `/api/operator/<core-api-path>`, which verifies the caller's signed
 * HttpOnly `operator_session` cookie and attaches the server-only
 * `OPERATOR_API_KEY` (see src/app/api/operator/[...path]/route.ts).
 *
 * Requests to any host other than the Core API are passed through untouched
 * and never receive operator credentials.
 *
 * Usage: Replace `fetch(url)` with `operatorFetch(url)` in all Dashboard pages.
 */

const CORE_API_BASE = process.env.NEXT_PUBLIC_CORE_API_URL ?? 'http://localhost:8000';
export const OPERATOR_PROXY_BASE = '/api/operator';

/**
 * Rewrites a Core API URL (absolute, or root-relative `/api/v1/...`) to the
 * same-origin operator proxy URL. Returns null when the URL does not target
 * the Core API (in which case it must not be proxied / given credentials).
 */
export function toOperatorProxyUrl(input: string | URL): string | null {
  let parsed: URL;
  try {
    parsed = new URL(input.toString(), 'http://operator-proxy.invalid');
  } catch {
    return null;
  }

  const isRelative = parsed.origin === 'http://operator-proxy.invalid';
  if (!isRelative) {
    let coreOrigin: string;
    try {
      coreOrigin = new URL(CORE_API_BASE).origin;
    } catch {
      return null;
    }
    if (parsed.origin !== coreOrigin) return null;
  }

  if (!parsed.pathname.startsWith('/api/v1/')) return null;
  return `${OPERATOR_PROXY_BASE}${parsed.pathname}${parsed.search}`;
}

export function operatorFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const headers = new Headers(init?.headers);

  // Always set Accept for consistent JSON responses
  if (!headers.has('Accept')) {
    headers.set('Accept', 'application/json');
  }

  // Never allow callers to inject operator credentials from the browser;
  // the proxy attaches the server-only key.
  headers.delete('X-Operator-Key');

  const rawUrl = typeof input === 'string' || input instanceof URL ? input : input.url;
  const proxied = toOperatorProxyUrl(rawUrl);

  if (proxied) {
    return fetch(proxied, { ...init, headers, credentials: 'same-origin' });
  }

  return fetch(input, { ...init, headers });
}
