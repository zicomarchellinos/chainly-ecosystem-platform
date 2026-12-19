'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../src/app');

let server, base, token;
before(async () => {
  const { app } = createApp({ dbPath: ':memory:' });
  server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
  const login = await call('POST', '/api/auth/login', { email: 'admin@chainly.id', password: 'chainly-admin' });
  token = login.data.token;
});
after(() => server.close());

async function call(method, path, body, headers = {}) {
  const res = await fetch(base + path, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: res.status, data: await res.json().catch(() => ({})) };
}
const noAuth = (method, path, body, headers = {}) =>
  fetch(base + path, { method, headers: { 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) })
    .then(async (res) => ({ status: res.status, data: await res.json().catch(() => ({})) }));

test('admin login works, wrong password rejected', async () => {
  assert.ok(token);
  const bad = await noAuth('POST', '/api/auth/login', { email: 'admin@chainly.id', password: 'wrong' });
  assert.equal(bad.status, 401);
});

test('seed: 12 ecosystem apps registered', async () => {
  const { status, data } = await noAuth('GET', '/api/apps');
  assert.equal(status, 200);
  assert.equal(data.apps.length, 12);
  const slugs = data.apps.map((a) => a.slug);
  for (const s of ['chainly-superapp', 'belajarku', 'lacakaduan', 'chainlyverify', 'kampusku',
    'layananpublik', 'tokoku', 'social-feed', 'solpump', 'chainlyid', 'fps-shooter', 'match-friends']) {
    assert.ok(slugs.includes(s), s);
  }
  assert.ok(data.apps.every((a) => a.health && a.url.startsWith('https://')));
});

test('registry CRUD + validation + auth guard', async () => {
  const denied = await noAuth('POST', '/api/apps', { name: 'X App', slug: 'x-app', url: 'https://x.chainly.id', category: 'Test' });
  assert.equal(denied.status, 401);
  const bad = await call('POST', '/api/apps', { name: 'Bad', slug: 'Bad Slug!', url: 'notaurl', category: 'Test' });
  assert.equal(bad.status, 400);
  const created = await call('POST', '/api/apps', { name: 'Chainly Chat', slug: 'chainly-chat', url: 'https://chat.chainly.id', category: 'Social', description: 'Chat app', status: 'beta' });
  assert.equal(created.status, 201);
  const dup = await call('POST', '/api/apps', { name: 'Again', slug: 'chainly-chat', url: 'https://chat.chainly.id', category: 'Social' });
  assert.equal(dup.status, 409);
  const updated = await call('PATCH', '/api/apps/chainly-chat', { status: 'active' });
  assert.equal(updated.data.app.status, 'active');
  const filtered = await noAuth('GET', '/api/apps?status=active&search=chat');
  assert.ok(filtered.data.apps.some((a) => a.slug === 'chainly-chat'));
  const removed = await call('DELETE', '/api/apps/chainly-chat');
  assert.equal(removed.data.deleted, true);
  assert.equal((await noAuth('GET', '/api/apps/chainly-chat')).status, 404);
});

test('health check records history and uptime', async () => {
  const check = await call('POST', '/api/apps/belajarku/health-check', {});
  assert.equal(check.status, 201);
  assert.equal(check.data.check.status, 'up');
  assert.ok(check.data.check.latencyMs > 0);
  const hist = await noAuth('GET', '/api/apps/belajarku/health');
  assert.ok(hist.data.history.length >= 4);
  assert.equal(hist.data.uptimePct, 100);
  const degraded = await call('POST', '/api/apps/solpump/health-check', {});
  assert.equal(degraded.data.check.status, 'degraded');
});

test('API keys: generate, authenticate, rotate, revoke', async () => {
  const gen = await call('POST', '/api/apps/belajarku/api-keys', { label: 'test' });
  assert.equal(gen.status, 201);
  const plain = gen.data.key.apiKey;
  assert.ok(plain.startsWith('ck_live_'));
  const list = await call('GET', '/api/apps/belajarku/api-keys');
  assert.ok(!JSON.stringify(list.data).includes(plain), 'plaintext key must never be listed');
  assert.ok(!JSON.stringify(list.data).includes('key_hash'));

  const ping = await noAuth('GET', '/api/service/ping', undefined, { 'X-Api-Key': plain });
  assert.equal(ping.status, 200);
  assert.equal(ping.data.app.slug, 'belajarku');
  assert.equal((await noAuth('GET', '/api/service/ping')).status, 401);
  assert.equal((await noAuth('GET', '/api/service/ping', undefined, { 'X-Api-Key': 'ck_live_bogus' })).status, 401);

  // app-to-service earn with the key, sourceApp enforced
  const earn = await noAuth('POST', '/api/points/earn',
    { email: 'chainly@chainly.id', amount: 500, reason: 'BelajarKu course complete' }, { 'X-Api-Key': plain });
  assert.equal(earn.status, 201);
  assert.equal(earn.data.entry.sourceApp, 'belajarku');
  const mismatch = await noAuth('POST', '/api/points/earn',
    { email: 'chainly@chainly.id', amount: 10, sourceApp: 'tokoku' }, { 'X-Api-Key': plain });
  assert.equal(mismatch.status, 403);

  const rotated = await call('POST', `/api/apps/belajarku/api-keys/${gen.data.key.id}/rotate`, {});
  assert.equal(rotated.status, 201);
  assert.notEqual(rotated.data.key.apiKey, plain);
  assert.equal((await noAuth('GET', '/api/service/ping', undefined, { 'X-Api-Key': plain })).status, 401, 'rotated-out key revoked');
  assert.equal((await noAuth('GET', '/api/service/ping', undefined, { 'X-Api-Key': rotated.data.key.apiKey })).status, 200);

  const revoked = await call('DELETE', `/api/apps/belajarku/api-keys/${rotated.data.key.id}`);
  assert.equal(revoked.data.revoked, true);
  assert.equal((await noAuth('GET', '/api/service/ping', undefined, { 'X-Api-Key': rotated.data.key.apiKey })).status, 401);
});

test('points: earn, redeem, insufficient, idempotency, transfer, ledger', async () => {
  const beforeBal = (await call('GET', '/api/points/balance/chainly@chainly.id')).data.pointsBalance;
  const earn = await call('POST', '/api/points/earn', { email: 'chainly@chainly.id', amount: 500, sourceApp: 'belajarku', reason: 'BelajarKu course complete', idempotencyKey: 'test-earn-1' });
  assert.equal(earn.data.balance, beforeBal + 500);
  const dup = await call('POST', '/api/points/earn', { email: 'chainly@chainly.id', amount: 500, sourceApp: 'belajarku', idempotencyKey: 'test-earn-1' });
  assert.equal(dup.data.duplicate, true);
  assert.equal((await call('GET', '/api/points/balance/chainly@chainly.id')).data.pointsBalance, beforeBal + 500);

  const redeem = await call('POST', '/api/points/redeem', { email: 'chainly@chainly.id', amount: 200, voucherCode: 'HEMAT20', sourceApp: 'tokoku' });
  assert.equal(redeem.data.balance, beforeBal + 300);
  const tooMuch = await call('POST', '/api/points/redeem', { email: 'chainly@chainly.id', amount: 99999999 });
  assert.equal(tooMuch.status, 422);
  assert.equal((await call('GET', '/api/points/balance/chainly@chainly.id')).data.pointsBalance, beforeBal + 300, 'never negative / unchanged');

  const sariBefore = (await call('GET', '/api/points/balance/sari@example.id')).data.pointsBalance;
  const transfer = await call('POST', '/api/points/transfer', { fromEmail: 'chainly@chainly.id', toEmail: 'sari@example.id', amount: 100, idempotencyKey: 'test-transfer-1' });
  assert.equal(transfer.status, 201);
  assert.equal((await call('GET', '/api/points/balance/sari@example.id')).data.pointsBalance, sariBefore + 100);
  const dupTransfer = await call('POST', '/api/points/transfer', { fromEmail: 'chainly@chainly.id', toEmail: 'sari@example.id', amount: 100, idempotencyKey: 'test-transfer-1' });
  assert.equal(dupTransfer.data.duplicate, true);
  assert.equal((await call('GET', '/api/points/balance/sari@example.id')).data.pointsBalance, sariBefore + 100);
  assert.equal((await call('POST', '/api/points/transfer', { fromEmail: 'sari@example.id', toEmail: 'sari@example.id', amount: 1 })).status, 400);
  assert.equal((await call('POST', '/api/points/earn', { email: 'chainly@chainly.id', amount: -5 })).status, 400);
  assert.equal((await call('POST', '/api/points/earn', { email: 'nobody@example.id', amount: 5 })).status, 404);

  const ledger = await call('GET', '/api/points/ledger?user=chainly@chainly.id&limit=5');
  assert.ok(ledger.data.entries.length >= 1);
  assert.ok(ledger.data.entries.every((e) => e.email === 'chainly@chainly.id'));
});

test('wallet: top-up simulation, debit, credit, insufficient, ledger', async () => {
  const beforeBal = (await call('GET', '/api/wallet/balance/chainly@chainly.id')).data.walletBalance;
  assert.equal(beforeBal, 210000, 'seeded demo wallet');
  const topup = await call('POST', '/api/wallet/topup', { email: 'chainly@chainly.id', amount: 50000, sourceApp: 'chainly-superapp', reason: 'Top-up simulation', idempotencyKey: 'test-topup-1' });
  assert.equal(topup.data.balance, beforeBal + 50000);
  const dup = await call('POST', '/api/wallet/topup', { email: 'chainly@chainly.id', amount: 50000, idempotencyKey: 'test-topup-1' });
  assert.equal(dup.data.duplicate, true);
  const debit = await call('POST', '/api/wallet/debit', { email: 'chainly@chainly.id', amount: 15000, reason: 'SuperApp ride' });
  assert.equal(debit.data.balance, beforeBal + 35000);
  const credit = await call('POST', '/api/wallet/credit', { email: 'chainly@chainly.id', amount: 5000, reason: 'Cashback' });
  assert.equal(credit.data.balance, beforeBal + 40000);
  assert.equal((await call('POST', '/api/wallet/debit', { email: 'chainly@chainly.id', amount: 999999999 })).status, 422);
  const wallet = await call('GET', '/api/wallet/chainly@chainly.id');
  assert.equal(wallet.data.currency, 'IDR');
  assert.ok(wallet.data.entries.length >= 3);
  const ledger = await call('GET', '/api/wallet/ledger?user=chainly@chainly.id&type=topup');
  assert.ok(ledger.data.entries.every((e) => e.type === 'topup'));
});

test('stats aggregate the ecosystem', async () => {
  const { status, data } = await noAuth('GET', '/api/stats');
  assert.equal(status, 200);
  assert.equal(data.appsCount, 12);
  assert.ok(data.activeUsers >= 6);
  assert.ok(data.pointsIssued >= data.pointsRedeemed);
  assert.ok(data.pointsOutstanding > 0);
  assert.ok(data.walletVolume > 0);
  assert.ok(data.byCategory.Education >= 2);
  assert.ok(data.recentActivity.length > 0);
});

test('security headers present, unknown endpoint 404', async () => {
  const res = await fetch(base + '/api/health');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal((await noAuth('GET', '/api/nope')).status, 404);
});
