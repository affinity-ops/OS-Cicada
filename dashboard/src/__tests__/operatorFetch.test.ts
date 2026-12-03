// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { resolveUpstreamPath } from '@/lib/operatorProxyPath';

type OperatorFetchModule = typeof import('@/lib/operatorFetch');

// setup.ts globally mocks '@/lib/operatorFetch'; load the real implementation.
async function loadActual(): Promise<OperatorFetchModule> {
  return (await vi.importActual('@/lib/operatorFetch')) as OperatorFetchModule;
}

describe('operatorFetch (C-09: no browser-exposed operator key)', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('does not reference NEXT_PUBLIC_OPERATOR_KEY at all', async () => {
    process.env.NEXT_PUBLIC_OPERATOR_KEY = 'super-secret-should-never-be-used';
    const { operatorFetch } = await loadActual();
    const spy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{}'));
    await operatorFetch('http://localhost:8000/api/v1/logs?per_page=1');
    const [, init] = spy.mock.calls[0];
    const headers = new Headers((init as RequestInit).headers);
    expect(headers.get('X-Operator-Key')).toBeNull();
    delete process.env.NEXT_PUBLIC_OPERATOR_KEY;
  });

  it('routes Core API calls through the same-origin operator proxy', async () => {
    const { operatorFetch } = await loadActual();
    const spy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{}'));
    await operatorFetch('http://localhost:8000/api/v1/logs?per_page=20');
    expect(spy.mock.calls[0][0]).toBe('/api/operator/api/v1/logs?per_page=20');
  });

  it('strips any caller-supplied X-Operator-Key header', async () => {
    const { operatorFetch } = await loadActual();
    const spy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{}'));
    await operatorFetch('http://localhost:8000/api/v1/nodes', { headers: { 'X-Operator-Key': 'leak' } });
    const headers = new Headers((spy.mock.calls[0][1] as RequestInit).headers);
    expect(headers.get('X-Operator-Key')).toBeNull();
  });

  it('never proxies (or credentials) requests to third-party hosts', async () => {
    const { toOperatorProxyUrl } = await loadActual();
    expect(toOperatorProxyUrl('https://evil.example.com/api/v1/logs')).toBeNull();
    expect(toOperatorProxyUrl('http://localhost:8000/not-api/secret')).toBeNull();
  });
});

describe('operator proxy path validation', () => {
  it('maps valid paths', () => {
    expect(resolveUpstreamPath('/api/operator/api/v1/logs')).toBe('/api/v1/logs');
  });

  it('rejects traversal, encoded separators and the internal namespace', () => {
    expect(resolveUpstreamPath('/api/operator/api/v1/../internal/x')).toBeNull();
    expect(resolveUpstreamPath('/api/operator/api/v1/%2e%2e/admin')).toBeNull();
    expect(resolveUpstreamPath('/api/operator/api/v1/a%2Fb')).toBeNull();
    expect(resolveUpstreamPath('/api/operator/api/v1//x')).toBeNull();
    expect(resolveUpstreamPath('/api/operator/api/v1/internal/operator/webauthn')).toBeNull();
    expect(resolveUpstreamPath('/api/operator/admin')).toBeNull();
    expect(resolveUpstreamPath('/api/other/api/v1/logs')).toBeNull();
  });
});
