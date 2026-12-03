// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
import { verifyInternalGatewaySecret, verifyMasterSession } from './lib/session';

// Public API routes that do not require an authenticated master session cookie.
const PUBLIC_API_ROUTES = new Set([
  '/api/auth/challenge',
  '/api/auth/verify',
  '/api/auth/status',
  '/api/auth/logout',
  '/api/health',
]);

// Machine-to-machine gateway routes that may authenticate with X-Gateway-Secret
// in addition to a verified master session cookie.
const GATEWAY_SECRET_API_ROUTES = new Set([
  '/api/v1/gateway/heartbeat',
]);

const STATIC_ASSET_RE = /\.(?:ico|png|jpg|jpeg|svg|gif|webp|css|js|woff|woff2|map)$/i;

export async function middleware(request: NextRequest) {
  const path = request.nextUrl.pathname;

  // Exempt Next.js internals and static assets ONLY outside /api/
  if (!path.startsWith('/api') && (path.startsWith('/_next') || path === '/favicon.ico' || STATIC_ASSET_RE.test(path))) {
    return NextResponse.next();
  }

  const sessionToken = request.cookies.get('cicada_master_session')?.value;

  // Enforce authentication on all /api/* routes except explicit public auth/health endpoints
  if (path.startsWith('/api')) {
    if (PUBLIC_API_ROUTES.has(path)) {
      return NextResponse.next();
    }

    if (GATEWAY_SECRET_API_ROUTES.has(path)) {
      const gatewaySecretOk = await verifyInternalGatewaySecret(
        request.headers.get('x-gateway-secret')
      );
      if (gatewaySecretOk) {
        return NextResponse.next();
      }
    }

    const claims = await verifyMasterSession(sessionToken);
    if (!claims) {
      const res = NextResponse.json(
        { error: 'Unauthorized — valid master admin session required' },
        { status: 401 }
      );
      if (sessionToken) {
        res.cookies.delete('cicada_master_session');
      }
      return res;
    }

    return NextResponse.next();
  }

  // Page routes: verify session cryptographically
  const claims = await verifyMasterSession(sessionToken);

  if (path === '/login') {
    if (claims) {
      return NextResponse.redirect(new URL('/', request.url));
    }
    return NextResponse.next();
  }

  // Default-deny for all admin panel pages (/, /mesh, /intel, /licenses, /devices, /analytics, etc.)
  if (!claims) {
    const response = NextResponse.redirect(new URL('/login', request.url));
    if (sessionToken) {
      response.cookies.delete('cicada_master_session');
    }
    return response;
  }

  return NextResponse.next();
}
