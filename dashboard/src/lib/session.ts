// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

/**
 * Operator session tokens (HS256 JWT) for the Operator Dashboard.
 *
 * Uses ONLY the Web Crypto API (`crypto.subtle`) so it runs in the Next.js
 * Edge middleware runtime as well as Node route handlers.
 *
 * The session secret is read from OPERATOR_SESSION_SECRET (server-only —
 * never prefix with NEXT_PUBLIC_). Every function fails CLOSED when the
 * secret is missing or shorter than 32 characters.
 */

export interface OperatorSessionClaims {
  sub: string;
  iss: string;
  aud: string;
  iat: number;
  exp: number;
  auth_method: 'webauthn' | 'oidc' | 'dev';
  tenant_id?: string;
}

export const OPERATOR_SESSION_COOKIE = 'operator_session';
export const OPERATOR_SESSION_TTL_SECONDS = 60 * 60 * 24; // 24h

const ISSUER = 'cicada-operator-dashboard';
const AUDIENCE = 'operator-dashboard';
const MIN_SECRET_LENGTH = 32;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

function getSecret(): string | null {
  const secret = (process.env.OPERATOR_SESSION_SECRET || '').trim();
  if (secret.length < MIN_SECRET_LENGTH) {
    return null;
  }
  return secret;
}

/** True when a usable session-signing secret is configured. */
export function isSessionSecretConfigured(): boolean {
  return getSecret() !== null;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBytes(input: string): Uint8Array {
  if (!input || !BASE64URL_RE.test(input)) {
    throw new Error('invalid base64url');
  }
  const padded = input + '='.repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function encodeJson(obj: unknown): string {
  return bytesToBase64Url(new TextEncoder().encode(JSON.stringify(obj)));
}

function decodeJson<T>(segment: string): T {
  return JSON.parse(new TextDecoder().decode(base64UrlToBytes(segment))) as T;
}

async function hmacKey(secret: string, usage: 'sign' | 'verify'): Promise<CryptoKey> {
  return globalThis.crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    [usage],
  );
}

/**
 * Mint a signed operator session JWT. Throws when the secret is not configured.
 */
export async function signOperatorSession(
  params: { sub: string; authMethod: OperatorSessionClaims['auth_method']; tenantId?: string },
  ttlSeconds: number = OPERATOR_SESSION_TTL_SECONDS,
): Promise<string> {
  const secret = getSecret();
  if (!secret) {
    throw new Error('OPERATOR_SESSION_SECRET is not configured (min 32 chars)');
  }

  const now = Math.floor(Date.now() / 1000);
  const claims: OperatorSessionClaims = {
    sub: params.sub,
    iss: ISSUER,
    aud: AUDIENCE,
    iat: now,
    exp: now + ttlSeconds,
    auth_method: params.authMethod,
    ...(params.tenantId ? { tenant_id: params.tenantId } : {}),
  };

  const signingInput = `${encodeJson({ alg: 'HS256', typ: 'JWT' })}.${encodeJson(claims)}`;
  const sig = await globalThis.crypto.subtle.sign(
    'HMAC',
    await hmacKey(secret, 'sign'),
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${bytesToBase64Url(new Uint8Array(sig))}`;
}

/**
 * Verify the signature, algorithm, issuer, audience and `exp` of an operator
 * session JWT. Returns the claims, or null on ANY failure (fail closed).
 * Never accepts the legacy literal "authenticated" value or unsigned tokens.
 */
export async function verifyOperatorSession(
  token: string | undefined | null,
): Promise<OperatorSessionClaims | null> {
  if (!token || typeof token !== 'string') return null;

  const secret = getSecret();
  if (!secret) return null;

  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerSeg, payloadSeg, sigSeg] = parts;
  if (!headerSeg || !payloadSeg || !sigSeg) return null;

  try {
    const header = decodeJson<{ alg?: string; typ?: string }>(headerSeg);
    if (header.alg !== 'HS256') return null;

    const valid = await globalThis.crypto.subtle.verify(
      'HMAC',
      await hmacKey(secret, 'verify'),
      base64UrlToBytes(sigSeg),
      new TextEncoder().encode(`${headerSeg}.${payloadSeg}`),
    );
    if (!valid) return null;

    const claims = decodeJson<OperatorSessionClaims>(payloadSeg);
    const now = Math.floor(Date.now() / 1000);
    if (
      claims.iss !== ISSUER ||
      claims.aud !== AUDIENCE ||
      typeof claims.sub !== 'string' ||
      !claims.sub ||
      typeof claims.exp !== 'number' ||
      !Number.isFinite(claims.exp) ||
      claims.exp <= now ||
      typeof claims.iat !== 'number' ||
      !Number.isFinite(claims.iat) ||
      claims.iat > now + 60
    ) {
      return null;
    }
    return claims;
  } catch {
    return null;
  }
}
