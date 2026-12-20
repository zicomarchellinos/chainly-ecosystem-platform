'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hash] = stored.split(':');
  const candidate = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hash, 'hex');
  return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
}
const sha256 = (v) => crypto.createHash('sha256').update(String(v)).digest('hex');
const nowIso = () => new Date().toISOString();

const SEED_APPS = [
  ['Chainly SuperApp', 'chainly-superapp', 'https://superapp.chainly.id', 'Super App', 'Ride, food, delivery, and ChainlyPay wallet in one app.', 'active'],
  ['BelajarKu', 'belajarku', 'https://belajar.chainly.id', 'Education', 'Courses, quizzes, certificates, and learning streaks.', 'active'],
  ['LacakAduan', 'lacakaduan', 'https://aduan.chainly.id', 'Civic Tech', 'Transparent public reporting with trackable ticket codes.', 'active'],
  ['ChainlyVerify', 'chainlyverify', 'https://verify.chainly.id', 'Trust & Safety', 'Document hash verification with public proof pages.', 'active'],
  ['KampusKu', 'kampusku', 'https://kampus.chainly.id', 'Education', 'University portal: KRS, schedules, transcripts, and tuition.', 'active'],
  ['LayananPublik', 'layananpublik', 'https://layanan.chainly.id', 'Civic Tech', 'E-government services, queues, tracking, and budget transparency.', 'beta'],
  ['Tokoku', 'tokoku', 'https://toko.chainly.id', 'Commerce', 'Storefront and checkout for Indonesian small businesses.', 'active'],
  ['Social Feed', 'social-feed', 'https://feed.chainly.id', 'Social', 'Community feed with posts, reactions, and groups.', 'beta'],
  ['SolPump', 'solpump', 'https://solpump.chainly.id', 'Web3', 'Solana coin creator with launch tooling.', 'maintenance'],
  ['ChainlySSO', 'chainlyid', 'https://id.chainly.id', 'Identity', 'Single sign-on identity provider for the whole ecosystem.', 'active'],
  ['FPS Shooter', 'fps-shooter', 'https://play.chainly.id/fps-shooter', 'Gaming', 'Browser FPS with multiplayer rooms and ranked seasons.', 'active'],
  ['Match Friends', 'match-friends', 'https://match.chainly.id', 'Social', 'Find friends and activity partners nearby.', 'beta'],
];

const SEED_USERS = [
  ['Demo Chainly', 'chainly@chainly.id'],
  ['Sari Lestari', 'sari@example.id'],
  ['Bima Pratama', 'bima@example.id'],
  ['Rani Wijaya', 'rani@example.id'],
  ['Dimas Saputra', 'dimas@example.id'],
  ['Putri Ayu', 'putri.ayu@example.id'],
];

function openDb(dbPath) {
  if (dbPath !== ':memory:') fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
  db.exec(`
    CREATE TABLE IF NOT EXISTS admins (
      id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT, admin_id INTEGER NOT NULL REFERENCES admins(id),
      token_hash TEXT NOT NULL UNIQUE, expires_at TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS apps (
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE,
      url TEXT NOT NULL, category TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS api_keys (
      id INTEGER PRIMARY KEY AUTOINCREMENT, app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
      label TEXT NOT NULL DEFAULT 'default', key_prefix TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL, last_used_at TEXT, revoked_at TEXT);
    CREATE TABLE IF NOT EXISTS health_checks (
      id INTEGER PRIMARY KEY AUTOINCREMENT, app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
      status TEXT NOT NULL, latency_ms INTEGER, message TEXT NOT NULL DEFAULT '', checked_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
      points_balance INTEGER NOT NULL DEFAULT 0 CHECK (points_balance >= 0),
      wallet_balance INTEGER NOT NULL DEFAULT 0 CHECK (wallet_balance >= 0),
      last_active_at TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS points_ledger (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
      type TEXT NOT NULL, amount INTEGER NOT NULL, balance_after INTEGER NOT NULL,
      source_app TEXT, reason TEXT NOT NULL DEFAULT '', counterparty_user_id INTEGER,
      idempotency_key TEXT, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS wallet_ledger (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
      type TEXT NOT NULL, amount INTEGER NOT NULL, balance_after INTEGER NOT NULL,
      source_app TEXT, reason TEXT NOT NULL DEFAULT '', idempotency_key TEXT, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS idempotency_keys (
      key TEXT PRIMARY KEY, endpoint TEXT NOT NULL, response_json TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS activity (
      id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, message TEXT NOT NULL,
      app_slug TEXT, created_at TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_health_app ON health_checks(app_id, id DESC);
    CREATE INDEX IF NOT EXISTS idx_points_user ON points_ledger(user_id, id DESC);
    CREATE INDEX IF NOT EXISTS idx_wallet_user ON wallet_ledger(user_id, id DESC);
  `);
  seed(db);
  return db;
}

function logActivity(db, kind, message, appSlug = null) {
  db.prepare('INSERT INTO activity (kind, message, app_slug, created_at) VALUES (?, ?, ?, ?)')
    .run(kind, message, appSlug, nowIso());
}

function seed(db) {
  const ts = nowIso();
  if (!db.prepare('SELECT id FROM admins WHERE email = ?').get('admin@chainly.id')) {
    db.prepare('INSERT INTO admins (email, password_hash, created_at) VALUES (?, ?, ?)')
      .run('admin@chainly.id', hashPassword('chainly-admin'), ts);
  }
  if (db.prepare('SELECT COUNT(*) AS c FROM apps').get().c > 0) return;

  const insApp = db.prepare(`INSERT INTO apps (name, slug, url, category, description, status, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)`);
  const insHealth = db.prepare(`INSERT INTO health_checks (app_id, status, latency_ms, message, checked_at)
    VALUES (?, ?, ?, ?, ?)`);
  SEED_APPS.forEach((a, i) => {
    const { lastInsertRowid } = insApp.run(a[0], a[1], a[2], a[3], a[4], a[5], ts, ts);
    for (let h = 2; h >= 0; h--) {
      const when = new Date(Date.now() - h * 3600_000).toISOString();
      const status = a[5] === 'maintenance' ? 'degraded' : 'up';
      insHealth.run(Number(lastInsertRowid), status, 24 + ((i * 37 + h * 13) % 140),
        status === 'up' ? 'Simulated ping OK' : 'Maintenance window — degraded response', when);
    }
  });

  const insUser = db.prepare(`INSERT INTO users (name, email, points_balance, wallet_balance, last_active_at, created_at)
    VALUES (?, ?, 0, 0, ?, ?)`);
  const userIds = SEED_USERS.map(([name, email]) => Number(insUser.run(name, email, ts, ts).lastInsertRowid));
  const demo = userIds[0];

  const points = [
    [demo, 'earn', 500, 'belajarku', 'BelajarKu course complete: Dasar JavaScript'],
    [demo, 'earn', 250, 'chainly-superapp', 'SuperApp first ride bonus'],
    [demo, 'earn', 750, 'kampusku', 'KampusKu semester achievement'],
    [demo, 'redeem', -250, 'tokoku', 'Voucher TOKO25 redeemed'],
    [userIds[1], 'earn', 800, 'belajarku', 'BelajarKu course complete: Data Dasar'],
    [userIds[2], 'earn', 430, 'fps-shooter', 'FPS Shooter season reward'],
    [userIds[3], 'earn', 610, 'social-feed', 'Social Feed creator bonus'],
    [userIds[4], 'earn', 320, 'tokoku', 'Tokoku seller milestone'],
    [userIds[5], 'earn', 540, 'match-friends', 'Match Friends community event'],
  ];
  const bal = new Map();
  const insP = db.prepare(`INSERT INTO points_ledger (user_id, type, amount, balance_after, source_app, reason, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)`);
  for (const [uid, type, amount, app, reason] of points) {
    const after = (bal.get(uid) || 0) + amount;
    bal.set(uid, after);
    insP.run(uid, type, amount, after, app, reason, ts);
  }
  const wallet = [
    [demo, 'topup', 250000, 'chainly-superapp', 'Top-up simulation via e-wallet'],
    [demo, 'debit', -45000, 'chainly-superapp', 'SuperApp Food order'],
    [demo, 'credit', 5000, 'tokoku', 'Tokoku cashback'],
    [userIds[1], 'topup', 150000, 'chainly-superapp', 'Top-up simulation via bank transfer'],
    [userIds[1], 'debit', -30000, 'belajarku', 'BelajarKu premium month'],
    [userIds[2], 'topup', 100000, 'fps-shooter', 'Top-up simulation via e-wallet'],
  ];
  const wbal = new Map();
  const insW = db.prepare(`INSERT INTO wallet_ledger (user_id, type, amount, balance_after, source_app, reason, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)`);
  for (const [uid, type, amount, app, reason] of wallet) {
    const after = (wbal.get(uid) || 0) + amount;
    wbal.set(uid, after);
    insW.run(uid, type, amount, after, app, reason, ts);
  }
  const upd = db.prepare('UPDATE users SET points_balance = ?, wallet_balance = ? WHERE id = ?');
  for (const uid of userIds) upd.run(bal.get(uid) || 0, wbal.get(uid) || 0, uid);

  logActivity(db, 'registry', '12 ecosystem apps registered in the service registry');
  logActivity(db, 'points', 'Demo user earned +500 pts — BelajarKu course complete', 'belajarku');
  logActivity(db, 'points', 'Demo user redeemed 250 pts for voucher TOKO25', 'tokoku');
  logActivity(db, 'wallet', 'Demo wallet top-up simulation Rp250.000', 'chainly-superapp');
  logActivity(db, 'health', 'Health sweep finished: 11 up, 1 degraded (SolPump maintenance)', 'solpump');
}

module.exports = { openDb, hashPassword, verifyPassword, sha256, nowIso, logActivity };
