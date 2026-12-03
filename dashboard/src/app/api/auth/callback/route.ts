// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import { NextResponse } from 'next/server';
import {
  OPERATOR_SESSION_COOKIE,
  OPERATOR_SESSION_TTL_SECONDS,
  isSessionSecretConfigured,
  signOperatorSession,
} from '@/lib/session';

/**
 * Server-side auth callback handler (BFF pattern).
 *
 *   1. The OIDC/dev-login redirect sends token+tenant as query params here
 *   2. This handler verifies the upstream token against the Sentry Gateway
 *   3. On success it mints OUR OWN signed HS256 operator session JWT
 *      (verified by middleware.ts with crypto.subtle) and sets it as an
 *      HttpOnly + Secure + SameSite=Strict `operator_session` cookie
 *   4. It redirects the browser to the dashboard
 *
 * The upstream token is never stored in a cookie and never exposed to
 * client-side JavaScript. If OPERATOR_SESSION_SECRET is not configured the
 * login fails closed.
 */

const GATEWAY_URL = process.env.CICADA_GATEWAY_URL || process.env.NEXT_PUBLIC_GATEWAY_URL || 'http://localhost:8080';

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const token = searchParams.get('token');
  const tenant = searchParams.get('tenant');

  if (!token) {
    return NextResponse.redirect(new URL('/login?error=missing_token', request.url));
  }

  if (!isSessionSecretConfigured()) {
    console.error('[AUTH] OPERATOR_SESSION_SECRET is not configured (min 32 chars) — refusing to establish a session');
    return NextResponse.redirect(new URL('/login?error=session_not_configured', request.url));
  }

  let subject = 'operator';
  let tenantId = tenant || undefined;
  let authMethod: 'oidc' | 'dev' = 'oidc';

  // ── Verify the token against the Sentry Gateway ────────────────────────
  try {
    const verifyRes = await fetch(`${GATEWAY_URL}/v1/federation/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
      signal: AbortSignal.timeout(10_000),
    });

    if (!verifyRes.ok) {
      console.error('[AUTH] Token verification failed:', verifyRes.status);
      return NextResponse.redirect(new URL('/login?error=invalid_token', request.url));
    }

    const claims = await verifyRes.json();
    subject = String(claims.email || claims.sub || 'operator');
    // Prefer the tenant asserted by the verified token over the query string.
    tenantId = claims.tenant_id ? String(claims.tenant_id) : tenantId;
    console.log(`[AUTH] Token verified for ${subject} (tenant: ${tenantId || 'unknown'})`);
  } catch (err) {
    // Gateway unreachable: ONLY tolerated in explicit local development.
    if (process.env.NODE_ENV !== 'development') {
      console.error('[AUTH] Gateway unreachable — denying access (fail closed):', err);
      return NextResponse.redirect(new URL('/login?error=gateway_unavailable', request.url));
    }
    console.warn('[AUTH] Gateway unreachable in development mode — issuing dev session');
    authMethod = 'dev';
  }

  let sessionToken: string;
  try {
    sessionToken = await signOperatorSession({ sub: subject, authMethod, tenantId });
  } catch (err) {
    console.error('[AUTH] Failed to sign operator session:', err);
    return NextResponse.redirect(new URL('/login?error=session_not_configured', request.url));
  }

  const isProduction = process.env.NODE_ENV === 'production';
  const response = NextResponse.redirect(new URL('/', request.url));

  response.cookies.set(OPERATOR_SESSION_COOKIE, sessionToken, {
    httpOnly: true,
    secure: isProduction,
    sameSite: 'strict',
    maxAge: OPERATOR_SESSION_TTL_SECONDS,
    path: '/',
  });

  if (tenantId) {
    response.cookies.set('cicada_tenant', tenantId, {
      httpOnly: true,
      secure: isProduction,
      sameSite: 'strict',
      maxAge: OPERATOR_SESSION_TTL_SECONDS,
      path: '/',
    });
  }

  return response;
}
