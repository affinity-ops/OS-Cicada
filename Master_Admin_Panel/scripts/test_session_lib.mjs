// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0
//
// Unit tests for src/lib/session.ts (C-07): signed HS256 master session tokens
// verified with Web Crypto. No server or dependencies required.
//
//   node --experimental-strip-types --no-warnings scripts/test_session_lib.mjs
//   (or: npm run test:session)

import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const lib = await import(pathToFileURL(path.join(here, '..', 'src', 'lib', 'session.ts')).href);

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const now = () => Math.floor(Date.now() / 1000);
const SECRET = 'master-session-secret-0123456789abcdef-test';

let passed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`✅ PASS | ${name}`);
  } catch (err) {
    console.error(`❌ FAIL | ${name}\n   ${err.message}`);
    process.exitCode = 1;
  }
}

for (const v of ['MASTER_SESSION_SECRET', 'CICADA_MASTER_SESSION_SECRET', 'JWT_SECRET', 'GATEWAY_INTERNAL_KEY', 'CICADA_INTERNAL_KEY']) {
  delete process.env[v];
}

await test('fails closed: no secret => cannot sign or verify', async () => {
  await assert.rejects(lib.signMasterSession({ sid: 's', sub: 'u' }));
  assert.equal(await lib.verifyMasterSession('a.b.c'), null);
});

process.env.MASTER_SESSION_SECRET = SECRET;

await test('round-trips a signed session', async () => {
  const t = await lib.signMasterSession({ sid: 'abc', sub: 'dev1', deviceId: 'dev1' });
  const claims = await lib.verifyMasterSession(t);
  assert.equal(claims.sid, 'abc');
  assert.equal(claims.device_id, 'dev1');
});

await test('rejects the legacy raw session_id cookie and arbitrary strings', async () => {
  assert.equal(await lib.verifyMasterSession('0f3a9c-raw-session-id'), null);
  assert.equal(await lib.verifyMasterSession('a.b.c'), null);
  assert.equal(await lib.verifyMasterSession(''), null);
  assert.equal(await lib.verifyMasterSession(undefined), null);
});

await test('rejects tampered payload, alg=none and wrong-secret tokens', async () => {
  const t = await lib.signMasterSession({ sid: 'abc', sub: 'dev1' });
  const [h, , s] = t.split('.');
  const forged = b64({ sub: 'attacker', sid: 'x', iss: 'cicada-master-admin', aud: 'master-panel', iat: now(), exp: now() + 999 });
  assert.equal(await lib.verifyMasterSession(`${h}.${forged}.${s}`), null);
  assert.equal(await lib.verifyMasterSession(`${b64({ alg: 'none', typ: 'JWT' })}.${forged}.`), null);
  process.env.MASTER_SESSION_SECRET = 'a-different-secret-entirely-0123456789abcdef';
  assert.equal(await lib.verifyMasterSession(t), null);
  process.env.MASTER_SESSION_SECRET = SECRET;
});

await test('rejects expired sessions (exp enforced)', async () => {
  const t = await lib.signMasterSession({ sid: 'abc', sub: 'dev1' }, -5);
  assert.equal(await lib.verifyMasterSession(t), null);
});

await test('X-Gateway-Secret check is constant-time-compared and fails closed when unset', async () => {
  assert.equal(await lib.verifyInternalGatewaySecret('anything'), false);
  process.env.GATEWAY_INTERNAL_KEY = 'gw-secret';
  assert.equal(await lib.verifyInternalGatewaySecret('gw-secret'), true);
  assert.equal(await lib.verifyInternalGatewaySecret('wrong'), false);
  assert.equal(await lib.verifyInternalGatewaySecret(null), false);
});

console.log(`\n${passed} Master Admin session tests passed`);
