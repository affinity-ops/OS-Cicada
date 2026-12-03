// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import {
  signOperatorSession,
  verifyOperatorSession,
  isSessionSecretConfigured,
} from '@/lib/session';

const SECRET = 'unit-test-operator-session-secret-0123456789abcdef';

function b64url(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

describe('operator session JWT (C-07)', () => {
  const original = process.env.OPERATOR_SESSION_SECRET;

  beforeEach(() => {
    process.env.OPERATOR_SESSION_SECRET = SECRET;
  });

  afterEach(() => {
    if (original === undefined) delete process.env.OPERATOR_SESSION_SECRET;
    else process.env.OPERATOR_SESSION_SECRET = original;
  });

  it('round-trips a freshly signed token', async () => {
    const token = await signOperatorSession({ sub: 'op@example.com', authMethod: 'oidc', tenantId: 't1' });
    const claims = await verifyOperatorSession(token);
    expect(claims?.sub).toBe('op@example.com');
    expect(claims?.tenant_id).toBe('t1');
  });

  it('rejects the legacy literal "authenticated" value', async () => {
    expect(await verifyOperatorSession('authenticated')).toBeNull();
  });

  it('rejects an arbitrary three-segment string (a.b.c)', async () => {
    expect(await verifyOperatorSession('a.b.c')).toBeNull();
  });

  it('rejects a token with a tampered payload', async () => {
    const token = await signOperatorSession({ sub: 'op', authMethod: 'oidc' });
    const [h, , s] = token.split('.');
    const forged = b64url({
      sub: 'admin', iss: 'cicada-operator-dashboard', aud: 'operator-dashboard',
      iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 3600, auth_method: 'oidc',
    });
    expect(await verifyOperatorSession(`${h}.${forged}.${s}`)).toBeNull();
  });

  it('rejects alg=none and unsigned tokens', async () => {
    const now = Math.floor(Date.now() / 1000);
    const payload = b64url({
      sub: 'x', iss: 'cicada-operator-dashboard', aud: 'operator-dashboard', iat: now, exp: now + 600, auth_method: 'oidc',
    });
    expect(await verifyOperatorSession(`${b64url({ alg: 'none', typ: 'JWT' })}.${payload}.`)).toBeNull();
    expect(await verifyOperatorSession(`${b64url({ alg: 'none', typ: 'JWT' })}.${payload}.AAAA`)).toBeNull();
  });

  it('rejects expired tokens', async () => {
    const token = await signOperatorSession({ sub: 'op', authMethod: 'oidc' }, -10);
    expect(await verifyOperatorSession(token)).toBeNull();
  });

  it('rejects tokens signed with a different secret', async () => {
    const token = await signOperatorSession({ sub: 'op', authMethod: 'oidc' });
    process.env.OPERATOR_SESSION_SECRET = 'a-completely-different-secret-value-0123456789';
    expect(await verifyOperatorSession(token)).toBeNull();
  });

  it('fails closed when the secret is missing or too short', async () => {
    const token = await signOperatorSession({ sub: 'op', authMethod: 'oidc' });
    delete process.env.OPERATOR_SESSION_SECRET;
    expect(isSessionSecretConfigured()).toBe(false);
    expect(await verifyOperatorSession(token)).toBeNull();
    await expect(signOperatorSession({ sub: 'op', authMethod: 'oidc' })).rejects.toThrow();

    process.env.OPERATOR_SESSION_SECRET = 'short';
    expect(isSessionSecretConfigured()).toBe(false);
    expect(await verifyOperatorSession(token)).toBeNull();
  });
});
