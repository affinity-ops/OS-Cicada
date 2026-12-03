// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import { NextResponse } from 'next/server';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { getDb, initSchema, migrateFromJson } from '../../../../lib/db';

interface ChallengeRow {
  session_id: string;
  challenge_id: string;
  browser_ip: string;
  status: string;
  created_at: string;
}

interface DeviceRow {
  id: string;
  name: string;
  type: string;
  status: string;
  paired_at: string;
  last_used: string;
  ed25519_pub: string;
  mldsa_pub: string;
}

const CHALLENGE_TTL_MS = 30 * 1000;
const ED25519_PUB_BYTES = 32;
const ED25519_SIG_BYTES = 64;
const MLDSA65_PUB_BYTES = 1952;
const MLDSA65_SIG_BYTES = 3309;
// DER SPKI header for FIPS 204 ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18)
const MLDSA65_SPKI_HEADER = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');

function isConfiguredMlDsaKey(pub: string | undefined | null): pub is string {
  if (!pub) return false;
  const trimmed = pub.trim();
  return trimmed.length > 0 && trimmed !== 'Not Configured';
}

function isValidBase64Length(b64: string, expectedBytes: number): Buffer | null {
  if (typeof b64 !== 'string' || !b64.trim()) return null;
  if (/stub/i.test(b64)) return null;
  const buf = Buffer.from(b64, 'base64');
  if (buf.length !== expectedBytes) return null;
  return buf;
}

async function verifyMlDsa65Signature(
  challengeId: string,
  pubKeyB64: string,
  sigB64: string
): Promise<{ status: 'valid' | 'invalid' | 'unavailable'; reason?: string }> {
  const pubBuf = isValidBase64Length(pubKeyB64, MLDSA65_PUB_BYTES);
  if (!pubBuf) {
    return { status: 'invalid', reason: 'Invalid ML-DSA-65 public key length or format' };
  }
  const sigBuf = isValidBase64Length(sigB64, MLDSA65_SIG_BYTES);
  if (!sigBuf) {
    return { status: 'invalid', reason: 'Invalid ML-DSA-65 signature length or format' };
  }

  // 1. Attempt native Node.js OpenSSL 3.5+ ML-DSA-65 verification
  try {
    const derKey = Buffer.concat([MLDSA65_SPKI_HEADER, pubBuf]);
    const keyObj = crypto.createPublicKey({ key: derKey, format: 'der', type: 'spki' });
    const ok = crypto.verify(null, Buffer.from(challengeId, 'utf-8'), keyObj, sigBuf);
    return ok
      ? { status: 'valid' }
      : { status: 'invalid', reason: 'Invalid ML-DSA-65 cryptographic signature' };
  } catch {
    // OpenSSL in this Node runtime may not yet support ML-DSA-65; check external verifier
  }

  // 2. Fallback to configured PQC verification service (e.g. Sentry Gateway PQC verifier)
  const verifierUrl = process.env.PQC_VERIFIER_URL;
  if (verifierUrl) {
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      const internalKey = process.env.GATEWAY_INTERNAL_KEY || process.env.CICADA_INTERNAL_KEY || '';
      if (internalKey) {
        headers['X-Gateway-Secret'] = internalKey;
      }
      const res = await fetch(verifierUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          algorithm: 'ml-dsa-65',
          message: Buffer.from(challengeId, 'utf-8').toString('base64'),
          public_key: pubKeyB64,
          signature: sigB64,
        }),
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) {
        return { status: 'invalid', reason: `PQC verifier rejected signature (${res.status})` };
      }
      const data = (await res.json()) as { valid?: boolean };
      return data.valid === true
        ? { status: 'valid' }
        : { status: 'invalid', reason: 'Invalid ML-DSA-65 cryptographic signature' };
    } catch {
      return { status: 'unavailable', reason: 'PQC verifier unreachable' };
    }
  }

  return {
    status: 'unavailable',
    reason: 'ML-DSA-65 cryptographic verifier not available in this runtime (configure PQC_VERIFIER_URL or upgrade to Node 24+ / OpenSSL 3.5+)',
  };
}

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const { session_id, challenge_id, ed25519_signature, mldsa_signature, public_keys, device_metadata } = body;

    if (
      typeof session_id !== 'string' || !session_id ||
      typeof challenge_id !== 'string' || !challenge_id ||
      typeof ed25519_signature !== 'string' || !ed25519_signature
    ) {
      return NextResponse.json({ error: 'Missing required payload parameters' }, { status: 400 });
    }

    initSchema();
    migrateFromJson();
    const db = getDb();

    // 1. Retrieve challenge and check expiry + single-use status
    const challenge = db.prepare('SELECT * FROM challenges WHERE session_id = ?').get(session_id) as ChallengeRow | undefined;
    if (!challenge) {
      return NextResponse.json({ error: 'Session challenge not found or expired' }, { status: 404 });
    }

    if (challenge.status !== 'pending') {
      return NextResponse.json({ error: 'Challenge already consumed' }, { status: 409 });
    }

    const createdMs = Date.parse(challenge.created_at);
    if (!Number.isFinite(createdMs) || Date.now() - createdMs > CHALLENGE_TTL_MS) {
      db.prepare('DELETE FROM challenges WHERE session_id = ?').run(session_id);
      return NextResponse.json({ error: 'Session challenge expired' }, { status: 401 });
    }

    // Constant-time challenge_id comparison
    const expectedChallengeBuf = Buffer.from(challenge.challenge_id, 'utf-8');
    const providedChallengeBuf = Buffer.from(challenge_id, 'utf-8');
    if (
      expectedChallengeBuf.length !== providedChallengeBuf.length ||
      !crypto.timingSafeEqual(expectedChallengeBuf, providedChallengeBuf)
    ) {
      return NextResponse.json({ error: 'Challenge ID mismatch' }, { status: 401 });
    }

    // Extract mobile device IP and enforce IP-binding
    const ip = request.headers.get('x-forwarded-for') ||
               request.headers.get('x-real-ip') ||
               '127.0.0.1';
    const mobileIp = ip.split(',')[0].trim();

    const storedBrowserIp = challenge.browser_ip;
    if (storedBrowserIp && storedBrowserIp !== mobileIp) {
      if (storedBrowserIp !== '127.0.0.1' && storedBrowserIp !== '::1' && !storedBrowserIp.startsWith('192.168.')) {
        console.error(`SECURITY ALERT: MITM Attack Detected! Browser IP (${storedBrowserIp}) != Mobile IP (${mobileIp})`);
        db.prepare('DELETE FROM challenges WHERE session_id = ?').run(session_id);
        return NextResponse.json({ error: 'Security violation: Geofence IP mismatch. Session burned.' }, { status: 403 });
      }
    }

    // Atomically claim the challenge so concurrent replay requests cannot pass
    const claimResult = db.prepare(
      "UPDATE challenges SET status = 'verifying' WHERE session_id = ? AND challenge_id = ? AND status = 'pending'"
    ).run(session_id, challenge_id);
    if (claimResult.changes !== 1) {
      return NextResponse.json({ error: 'Challenge already consumed or expired' }, { status: 409 });
    }

    const burnChallenge = () => {
      db.prepare('DELETE FROM challenges WHERE session_id = ?').run(session_id);
    };

    // Load registered devices
    const devices = db.prepare('SELECT * FROM devices ORDER BY last_used DESC').all() as DeviceRow[];

    let isTOFU = false;
    let deviceId = '';
    let expectedEd25519PubKey = '';
    let expectedMldsaPubKey = '';

    try {
      const secretsModule = await import('../../../../internal/secrets/secrets');
      expectedEd25519PubKey = await secretsModule.getSecret('VENDOR_ADMIN_PUBKEY_ED25519');
    } catch {
      // Optional static vendor key fallback
    }

    try {
      const secretsModule = await import('../../../../internal/secrets/secrets');
      expectedMldsaPubKey = await secretsModule.getSecret('VENDOR_ADMIN_PUBKEY_MLDSA');
    } catch {
      // Optional static vendor PQC key fallback
    }

    const pairingFilePath = path.join(process.cwd(), 'data', '.pairing_mode');

    if (devices.length === 0 && public_keys?.ed25519) {
      if (!fs.existsSync(pairingFilePath)) {
        burnChallenge();
        console.warn('SECURITY ALERT: Attempted unauthorized root device pairing. Fails closed.');
        return NextResponse.json({ error: 'No admin device registered. Run "npm run setup:admin-device" locally to enable pairing mode.' }, { status: 403 });
      }

      const pairingStartedAt = parseInt(fs.readFileSync(pairingFilePath, 'utf-8'), 10);
      const fiveMinutes = 5 * 60 * 1000;

      if (!Number.isFinite(pairingStartedAt) || Date.now() - pairingStartedAt > fiveMinutes) {
        try { fs.unlinkSync(pairingFilePath); } catch { /* already removed */ }
        burnChallenge();
        return NextResponse.json({ error: 'Pairing mode expired. Run "npm run setup:admin-device" again.' }, { status: 403 });
      }

      isTOFU = true;
      expectedEd25519PubKey = public_keys.ed25519;
      expectedMldsaPubKey = public_keys.mldsa || '';
    } else if (devices.length > 0) {
      const registeredDevice = devices.find((d: DeviceRow) => d.ed25519_pub === public_keys?.ed25519);
      if (!registeredDevice) {
        burnChallenge();
        return NextResponse.json({ error: 'Device not recognized. This Sentinel device is not paired.' }, { status: 403 });
      }
      if (registeredDevice.status !== 'active') {
        burnChallenge();
        return NextResponse.json({ error: 'Device is suspended or revoked.' }, { status: 403 });
      }
      deviceId = registeredDevice.id;
      expectedEd25519PubKey = registeredDevice.ed25519_pub;
      expectedMldsaPubKey = registeredDevice.mldsa_pub;
    }

    // 2. Ed25519 Cryptographic Verification (strict byte-length checks)
    if (!expectedEd25519PubKey) {
      burnChallenge();
      return NextResponse.json({ error: 'No paired device found and no keys provided for TOFU' }, { status: 401 });
    }

    try {
      const rawPubKey = isValidBase64Length(expectedEd25519PubKey, ED25519_PUB_BYTES);
      const sigBuf = isValidBase64Length(ed25519_signature, ED25519_SIG_BYTES);
      if (!rawPubKey || !sigBuf) {
        burnChallenge();
        return NextResponse.json({ error: 'Invalid Ed25519 key or signature format' }, { status: 401 });
      }

      const spkiHeader = Buffer.from('302a300506032b6570032100', 'hex');
      const derPubKey = Buffer.concat([spkiHeader, rawPubKey]);

      const publicKey = crypto.createPublicKey({
        key: derPubKey,
        format: 'der',
        type: 'spki',
      });

      const isEd25519Valid = crypto.verify(
        null,
        Buffer.from(challenge_id, 'utf-8'),
        publicKey,
        sigBuf
      );

      if (!isEd25519Valid) {
        burnChallenge();
        return NextResponse.json({ error: 'Invalid Ed25519 cryptographic signature' }, { status: 401 });
      }
    } catch (cryptoErr) {
      burnChallenge();
      console.error('Ed25519 Crypto Error:', cryptoErr);
      return NextResponse.json({ error: 'Error validating Ed25519 signature' }, { status: 401 });
    }

    // 3. ML-DSA-65 (Post-Quantum) Cryptographic Verification (fail closed when required or enrolled)
    const enforcePqc = process.env.CICADA_ENFORCE_PQC === 'true';
    const hasEnrolledMldsa = isConfiguredMlDsaKey(expectedMldsaPubKey);
    let mldsaVerified = false;

    if (enforcePqc || hasEnrolledMldsa || mldsa_signature) {
      if (!mldsa_signature || !hasEnrolledMldsa) {
        burnChallenge();
        return NextResponse.json(
          { error: 'ML-DSA-65 signature and enrolled public key are required for PQC-enrolled devices' },
          { status: 401 }
        );
      }

      const pqcResult = await verifyMlDsa65Signature(challenge_id, expectedMldsaPubKey, mldsa_signature);
      if (pqcResult.status === 'invalid') {
        burnChallenge();
        return NextResponse.json({ error: pqcResult.reason || 'Invalid ML-DSA-65 signature' }, { status: 401 });
      }
      if (pqcResult.status === 'unavailable') {
        burnChallenge();
        return NextResponse.json({ error: pqcResult.reason || 'ML-DSA-65 verifier unavailable' }, { status: 503 });
      }
      mldsaVerified = true;
    }

    // Atomically consume .pairing_mode ONLY after signature verification succeeds
    if (isTOFU) {
      try {
        fs.unlinkSync(pairingFilePath);
      } catch {
        burnChallenge();
        return NextResponse.json({ error: 'Pairing mode already consumed' }, { status: 409 });
      }
    }

    // 4. Persist device registration/usage and mark challenge authenticated atomically
    const metadata = device_metadata || { name: 'Sentinel Handset', os: 'Unknown' };
    const now = new Date().toISOString();

    const finalizeTx = db.transaction(() => {
      if (isTOFU) {
        deviceId = crypto.randomBytes(4).toString('hex');
        db.prepare(
          'INSERT INTO devices (id, name, type, status, paired_at, last_used, ed25519_pub, mldsa_pub) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
        ).run(
          deviceId,
          metadata.name || 'Master Sentinel Root Device',
          metadata.os ? `Mobile (${metadata.os})` : 'Mobile Handset',
          'active',
          now,
          now,
          expectedEd25519PubKey,
          hasEnrolledMldsa ? expectedMldsaPubKey : 'Not Configured',
        );
      } else {
        db.prepare(
          'UPDATE devices SET last_used = ?, name = ?, type = ? WHERE ed25519_pub = ?'
        ).run(now, metadata.name, metadata.os ? `Mobile (${metadata.os})` : null, expectedEd25519PubKey);
      }

      const authUpdate = db.prepare(
        "UPDATE challenges SET status = 'authenticated' WHERE session_id = ? AND status = 'verifying'"
      ).run(session_id);
      if (authUpdate.changes !== 1) {
        throw new Error('Challenge state transition failed');
      }
    });

    finalizeTx();

    // NOTE: No session cookie is minted here — this endpoint is called by the
    // Sentinel mobile device, not the browser. The browser redeems the
    // authenticated challenge exactly once via GET /api/auth/status, which
    // issues the signed HttpOnly cicada_master_session cookie.
    return NextResponse.json(
      {
        success: true,
        pqc_verified: mldsaVerified,
        device_id: deviceId,
        message: mldsaVerified
          ? 'Hybrid Ed25519 + ML-DSA-65 cryptographic authentication successful'
          : 'Ed25519 cryptographic authentication successful',
      },
      { status: 200 }
    );
  } catch (error) {
    console.error('Error verifying auth payload:', error);
    return NextResponse.json({ error: 'Internal Server Error' }, { status: 500 });
  }
}
