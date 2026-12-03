// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import { NextRequest, NextResponse } from 'next/server';
import { getDb, initSchema, migrateFromJson } from '../../../../../lib/db';
import { verifyMasterSession } from '../../../../../lib/session';

export async function GET(request: NextRequest) {
  const claims = await verifyMasterSession(request.cookies.get('cicada_master_session')?.value);
  if (!claims) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  try {
    initSchema();
    migrateFromJson();
    const db = getDb();

    const rows = db.prepare('SELECT * FROM heartbeats ORDER BY last_seen DESC').all();

    return NextResponse.json(rows);
  } catch {
    return NextResponse.json({ error: 'Failed to read data' }, { status: 500 });
  }
}
