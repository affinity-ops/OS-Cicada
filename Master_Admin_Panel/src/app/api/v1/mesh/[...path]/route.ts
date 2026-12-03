// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

// API proxy route: forwards authenticated Master Admin requests to the Mesh Directory service.
// The Mesh Directory runs as a sidecar on the same server (port 9090).

import { NextRequest, NextResponse } from 'next/server';
import { verifyMasterSession } from '../../../../../lib/session';

const MESH_DIRECTORY_URL = process.env.MESH_DIRECTORY_URL || 'http://localhost:9090';
const SAFE_MESH_PATH_RE = /^\/v1\/mesh\/[A-Za-z0-9/_-]+$/;

function buildSafeMeshUrl(pathname: string, searchParams?: URLSearchParams): URL | null {
  if (!pathname.startsWith('/api/v1/mesh/')) return null;
  const meshPath = pathname.slice('/api'.length);
  if (meshPath.includes('..') || meshPath.includes('\\') || !SAFE_MESH_PATH_RE.test(meshPath)) {
    return null;
  }
  const base = new URL(MESH_DIRECTORY_URL);
  const url = new URL(meshPath, base);
  if (url.origin !== base.origin || !url.pathname.startsWith('/v1/mesh/')) {
    return null;
  }
  if (searchParams) {
    searchParams.forEach((value, key) => url.searchParams.set(key, value));
  }
  return url;
}

function buildUpstreamHeaders(request: NextRequest, includeContentType: boolean): Record<string, string> {
  const headers: Record<string, string> = {};
  const gatewayId = request.headers.get('X-Gateway-ID');
  if (gatewayId) {
    headers['X-Gateway-ID'] = gatewayId;
  }
  const internalKey = process.env.GATEWAY_INTERNAL_KEY || process.env.CICADA_INTERNAL_KEY || '';
  if (internalKey) {
    headers['X-Gateway-Secret'] = internalKey;
  }
  if (includeContentType) {
    headers['Content-Type'] = 'application/json';
  }
  return headers;
}

export async function GET(request: NextRequest) {
  const claims = await verifyMasterSession(request.cookies.get('cicada_master_session')?.value);
  if (!claims) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const url = buildSafeMeshUrl(request.nextUrl.pathname, request.nextUrl.searchParams);
  if (!url) {
    return NextResponse.json({ error: 'Invalid mesh path' }, { status: 400 });
  }

  try {
    const res = await fetch(url.toString(), {
      headers: buildUpstreamHeaders(request, false),
      signal: AbortSignal.timeout(10000),
    });

    const data = await res.json();
    return NextResponse.json(data, { status: res.status });
  } catch {
    return NextResponse.json(
      { error: 'Mesh Directory unreachable', detail: 'Ensure the Mesh Directory service is running on port 9090' },
      { status: 502 }
    );
  }
}

export async function POST(request: NextRequest) {
  const claims = await verifyMasterSession(request.cookies.get('cicada_master_session')?.value);
  if (!claims) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const url = buildSafeMeshUrl(request.nextUrl.pathname);
  if (!url) {
    return NextResponse.json({ error: 'Invalid mesh path' }, { status: 400 });
  }

  try {
    const body = await request.text();
    const res = await fetch(url.toString(), {
      method: 'POST',
      headers: buildUpstreamHeaders(request, true),
      body,
      signal: AbortSignal.timeout(10000),
    });

    const data = await res.json();
    return NextResponse.json(data, { status: res.status });
  } catch {
    return NextResponse.json(
      { error: 'Mesh Directory unreachable' },
      { status: 502 }
    );
  }
}
