// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

/**
 * Edge- and Node-compatible cryptographic session token utilities for
 * Master Admin Panel using the Web Crypto API (`crypto.subtle`).
 *
 * Fails closed whenever the signing secret is missing or invalid.
 */

export interface MasterSessionClaims {
  sub: string;
  sid: string;
  iss: string;
  aud: string;
  iat: number;
  exp: number;
  device_id?: string;
}

const ISSUER = 'cicada-master-admin';
const AUDIENCE = 'master-panel';
const DEFAULT_TTL_SECONDS = 60 * 60 * 24; // 24 hours
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

function getSessionSecret(): string {
  const raw =
    process.env.MASTER_SESSION_SECRET ||
    process.env.CICADA_MASTER_SESSION_SECRET ||
    process.env.JWT_SECRET ||
    '';
  return raw.trim();
}

function getGatewayInternalSecret(): string {
  const raw =
    process.env.GATEWAY_INTERNAL_KEY ||
    process.env.CICADA_INTERNAL_KEY ||
    '';
  return raw.trim();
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
    throw new Error('Invalid base64url segment');
  }
  const padded = input + '='.repeat((4 - (input.length % 4)) % 4);
  const base64 = padded.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(base64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function encodeJsonSegment(obj: unknown): string {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  return bytesToBase64Url(bytes);
}

function decodeJsonSegment<T>(segment: string): T {
  const bytes = base64UrlToBytes(segment);
  const text = new TextDecoder().decode(bytes);
  return JSON.parse(text) as T;
}

async function importHmacKey(secret: string, usages: KeyUsage[]): Promise<CryptoKey> {
  return globalThis.crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    usages
  );
}

/**
 * Mint a signed HS256 JWT for the Master Admin Panel session cookie.
 * Throws if MASTER_SESSION_SECRET is not configured (fail closed).
 */
export async function signMasterSession(
  params: { sid: string; sub: string; deviceId?: string },
  ttlSeconds: number = DEFAULT_TTL_SECONDS
): Promise<string> {
  const secret = getSessionSecret();
  if (!secret) {
    throw new Error('MASTER_SESSION_SECRET is not configured');
  }

  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'HS256', typ: 'JWT' };
  const payload: MasterSessionClaims = {
    sub: params.sub,
    sid: params.sid,
    iss: ISSUER,
    aud: AUDIENCE,
    iat: now,
    exp: now + ttlSeconds,
    ...(params.deviceId ? { device_id: params.deviceId } : {}),
  };

  const signingInput = `${encodeJsonSegment(header)}.${encodeJsonSegment(payload)}`;
  const key = await importHmacKey(secret, ['sign']);
  const sigBuf = await globalThis.crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(signingInput)
  );
  const sigSegment = bytesToBase64Url(new Uint8Array(sigBuf));
  return `${signingInput}.${sigSegment}`;
}

/**
 * Cryptographically verify an HS256 Master Admin session JWT.
 * Returns verified claims on success, or null on any failure (fail closed).
 */
export async function verifyMasterSession(
  token: string | undefined | null
): Promise<MasterSessionClaims | null> {
  if (!token || typeof token !== 'string') {
    return null;
  }

  const secret = getSessionSecret();
  if (!secret) {
    return null;
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    return null;
  }

  const [headerSeg, payloadSeg, sigSeg] = parts;
  if (!headerSeg || !payloadSeg || !sigSeg) {
    return null;
  }

  try {
    const header = decodeJsonSegment<{ alg?: string; typ?: string }>(headerSeg);
    if (header.alg !== 'HS256' || (header.typ && header.typ !== 'JWT')) {
      return null;
    }

    const sigBytes = base64UrlToBytes(sigSeg);
    const key = await importHmacKey(secret, ['verify']);
    const valid = await globalThis.crypto.subtle.verify(
      'HMAC',
      key,
      sigBytes,
      new TextEncoder().encode(`${headerSeg}.${payloadSeg}`)
    );
    if (!valid) {
      return null;
    }

    const claims = decodeJsonSegment<MasterSessionClaims>(payloadSeg);
    const now = Math.floor(Date.now() / 1000);

    if (
      claims.iss !== ISSUER ||
      claims.aud !== AUDIENCE ||
      typeof claims.sid !== 'string' ||
      !claims.sid ||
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

/**
 * Constant-time comparison of two UTF-8 strings via SHA-256 digest XOR
 * (avoids length side-channels and works in Edge and Node runtimes).
 */
export async function constantTimeStringEqual(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    globalThis.crypto.subtle.digest('SHA-256', enc.encode(a)),
    globalThis.crypto.subtle.digest('SHA-256', enc.encode(b)),
  ]);
  const bytesA = new Uint8Array(hashA);
  const bytesB = new Uint8Array(hashB);
  let diff = 0;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

/**
 * Verify X-Gateway-Secret against GATEWAY_INTERNAL_KEY / CICADA_INTERNAL_KEY.
 * Fails closed if the expected secret is unset.
 */
export async function verifyInternalGatewaySecret(
  provided: string | null | undefined
): Promise<boolean> {
  const expected = getGatewayInternalSecret();
  if (!expected || !provided) {
    return false;
  }
  return constantTimeStringEqual(provided, expected);
}
