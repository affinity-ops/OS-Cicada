// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import { NextRequest, NextResponse } from 'next/server';
import { OPERATOR_SESSION_COOKIE, verifyOperatorSession } from '@/lib/session';
import { resolveUpstreamPath } from '@/lib/operatorProxyPath';

/**
 * Server-side operator API proxy (BFF).
 *
 * Browser code calls `/api/operator/api/v1/...` (see lib/operatorFetch.ts).
 * This route:
 *   1. verifies the caller's signed `operator_session` cookie (defence in
 *      depth — middleware.ts also enforces this),
 *   2. attaches the SERVER-ONLY `OPERATOR_API_KEY` as `X-Operator-Key`,
 *   3. forwards the request to the Core API.
 *
 * The operator key never reaches the browser. Fails closed (503) when
 * OPERATOR_API_KEY is not configured.
 */

export const dynamic = 'force-dynamic';

const CORE_API_URL =
  process.env.CORE_API_INTERNAL_URL ||
  process.env.CICADA_CORE_API_URL ||
  process.env.NEXT_PUBLIC_CORE_API_URL ||
  'http://localhost:8000';

const FORWARDED_REQUEST_HEADERS = ['accept', 'content-type', 'accept-language'];
const UPSTREAM_TIMEOUT_MS = 30_000;

async function handle(request: NextRequest): Promise<NextResponse> {
  const claims = await verifyOperatorSession(request.cookies.get(OPERATOR_SESSION_COOKIE)?.value);
  if (!claims) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const operatorKey = (process.env.OPERATOR_API_KEY || '').trim();
  if (!operatorKey) {
    console.error('[OPERATOR-PROXY] OPERATOR_API_KEY is not configured — refusing to proxy');
    return NextResponse.json({ error: 'Operator API not configured' }, { status: 503 });
  }

  const upstreamPath = resolveUpstreamPath(request.nextUrl.pathname);
  if (!upstreamPath) {
    return NextResponse.json({ error: 'Invalid operator API path' }, { status: 400 });
  }

  const base = new URL(CORE_API_URL);
  const target = new URL(upstreamPath, base);
  if (target.origin !== base.origin) {
    return NextResponse.json({ error: 'Invalid operator API path' }, { status: 400 });
  }
  target.search = request.nextUrl.search;

  const headers = new Headers();
  for (const name of FORWARDED_REQUEST_HEADERS) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  // Server-only credential — overrides anything the client tried to send.
  headers.set('X-Operator-Key', operatorKey);
  headers.set('X-Operator-Identity', claims.sub);

  const hasBody = request.method !== 'GET' && request.method !== 'HEAD';
  try {
    const upstream = await fetch(target.toString(), {
      method: request.method,
      headers,
      body: hasBody ? await request.arrayBuffer() : undefined,
      redirect: 'manual',
      cache: 'no-store',
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });

    const respHeaders = new Headers();
    const contentType = upstream.headers.get('content-type');
    if (contentType) respHeaders.set('content-type', contentType);
    respHeaders.set('cache-control', 'no-store');

    return new NextResponse(upstream.status === 204 ? null : upstream.body, {
      status: upstream.status,
      headers: respHeaders,
    });
  } catch (err) {
    console.error('[OPERATOR-PROXY] upstream error:', err);
    return NextResponse.json({ error: 'Core API unreachable' }, { status: 502 });
  }
}

export const GET = handle;
export const POST = handle;
export const PUT = handle;
export const PATCH = handle;
export const DELETE = handle;
