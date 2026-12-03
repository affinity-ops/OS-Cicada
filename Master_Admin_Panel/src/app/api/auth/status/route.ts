// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import { NextResponse } from 'next/server';
import { getDb, initSchema, migrateFromJson } from '../../../../lib/db';
import { signMasterSession } from '../../../../lib/session';

interface ChallengeRow {
  session_id: string;
  browser_ip: string;
  status: string;
  created_at: string;
}

const PENDING_TTL_MS = 30 * 1000;
const REDEEM_TTL_MS = 60 * 1000;

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const sessionId = searchParams.get('session_id');

  if (!sessionId) {
    return NextResponse.json({ error: 'Missing session_id' }, { status: 400 });
  }

  try {
    initSchema();
    migrateFromJson();
    const db = getDb();

    const row = db
      .prepare('SELECT session_id, browser_ip, status, created_at FROM challenges WHERE session_id = ?')
      .get(sessionId) as ChallengeRow | undefined;

    if (!row) {
      return NextResponse.json({ status: 'expired', error: 'Session not found or expired' }, { status: 404 });
    }

    // Verify caller IP matches initiating browser IP for non-local addresses
    const ip = (request.headers.get('x-forwarded-for') || request.headers.get('x-real-ip') || '127.0.0.1')
      .split(',')[0]
      .trim();
    if (
      row.browser_ip &&
      row.browser_ip !== ip &&
      row.browser_ip !== '127.0.0.1' &&
      row.browser_ip !== '::1' &&
      !row.browser_ip.startsWith('192.168.')
    ) {
      return NextResponse.json({ error: 'Forbidden' }, { status: 403 });
    }

    const createdMs = Date.parse(row.created_at);
    const ageMs = Number.isFinite(createdMs) ? Date.now() - createdMs : Infinity;

    if (row.status === 'pending' || row.status === 'verifying') {
      if (ageMs > PENDING_TTL_MS) {
        db.prepare('DELETE FROM challenges WHERE session_id = ?').run(sessionId);
        return NextResponse.json({ status: 'expired', error: 'Challenge expired' }, { status: 404 });
      }
      return NextResponse.json({ status: 'pending' }, { status: 200 });
    }

    if (row.status === 'authenticated') {
      if (ageMs > REDEEM_TTL_MS) {
        db.prepare('DELETE FROM challenges WHERE session_id = ?').run(sessionId);
        return NextResponse.json({ status: 'expired', error: 'Challenge redemption window expired' }, { status: 404 });
      }

      // Atomically redeem the challenge so it can ONLY mint a session cookie once (no replay)
      const redeem = db
        .prepare("UPDATE challenges SET status = 'redeemed' WHERE session_id = ? AND status = 'authenticated'")
        .run(sessionId);

      if (redeem.changes !== 1) {
        return NextResponse.json({ status: 'expired', error: 'Challenge already redeemed' }, { status: 409 });
      }

      let signedToken: string;
      try {
        signedToken = await signMasterSession({
          sid: sessionId,
          sub: 'master-admin',
        });
      } catch (err) {
        console.error('Failed to sign master session token:', err);
        return NextResponse.json(
          { error: 'Session signing not configured (MASTER_SESSION_SECRET missing)' },
          { status: 503 }
        );
      }

      const response = NextResponse.json({ status: 'authenticated' }, { status: 200 });
      response.cookies.set('cicada_master_session', signedToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 60 * 60 * 24,
        path: '/',
      });
      return response;
    }

    // Already redeemed or invalid state
    return NextResponse.json({ status: 'expired', error: 'Challenge already redeemed or expired' }, { status: 404 });
  } catch (error) {
    console.error('Error fetching auth status:', error);
    return NextResponse.json({ error: 'Internal Server Error' }, { status: 500 });
  }
}
