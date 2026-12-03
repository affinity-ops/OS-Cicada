// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
import { OPERATOR_SESSION_COOKIE, verifyOperatorSession } from '@/lib/session';

/**
 * Operator session middleware.
 *
 * Every page AND API route (except the explicit public allowlist below)
 * requires a valid `operator_session` cookie. The cookie is an HS256 JWT
 * minted server-side by /api/auth/callback or /api/webauthn/login/verify and
 * is cryptographically verified here with the Web Crypto API
 * (`crypto.subtle`) against OPERATOR_SESSION_SECRET — signature, issuer,
 * audience and `exp` are all checked. If the secret is missing, ALL protected
 * routes are denied (fail closed). The legacy literal value "authenticated"
 * and arbitrary three-segment strings are NOT accepted.
 */

// Routes reachable without a session (authentication entry points only).
const PUBLIC_PAGE_PATHS = new Set(['/login']);
const PUBLIC_PAGE_PREFIXES = ['/auth/callback'];
const PUBLIC_API_PATHS = new Set([
  '/api/auth/callback',
  '/api/auth/logout',
  '/api/webauthn/login/generate',
  '/api/webauthn/login/verify',
]);

function isPublic(path: string): boolean {
  if (PUBLIC_PAGE_PATHS.has(path)) return true;
  if (PUBLIC_PAGE_PREFIXES.some((p) => path === p || path.startsWith(p + '/'))) return true;
  if (PUBLIC_API_PATHS.has(path)) return true;
  // First-time hardware-key enrollment is only open when an operator has
  // explicitly opted in for bootstrap. Otherwise it requires a session.
  if (
    path.startsWith('/api/webauthn/register') &&
    process.env.OPERATOR_ALLOW_BOOTSTRAP_ENROLLMENT === 'true'
  ) {
    return true;
  }
  return false;
}

export async function middleware(request: NextRequest) {
  const path = request.nextUrl.pathname;

  if (isPublic(path)) {
    return NextResponse.next();
  }

  const token = request.cookies.get(OPERATOR_SESSION_COOKIE)?.value;
  const claims = await verifyOperatorSession(token);

  if (!claims) {
    if (path.startsWith('/api/')) {
      const res = NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
      if (token) res.cookies.delete(OPERATOR_SESSION_COOKIE);
      return res;
    }
    const response = NextResponse.redirect(new URL('/login', request.url));
    if (token) response.cookies.delete(OPERATOR_SESSION_COOKIE);
    return response;
  }

  return NextResponse.next();
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|_next/webpack-hmr|favicon.ico).*)'],
};
