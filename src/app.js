'use strict';
const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const { openDb, verifyPassword, sha256, nowIso, logActivity } = require('./db');

const STATUSES = ['active', 'beta', 'maintenance', 'offline', 'planned'];
const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function createApp(options = {}) {
  const db = openDb(options.dbPath || process.env.DB_PATH || path.join(__dirname, '..', 'data', 'chainly-ecosystem.db'));
  const app = express();
  app.disable('x-powered-by');

  // Security headers
  app.use((req, res, next) => {
    res.set({
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'",
      'Cache-Control': 'no-store',
    });
    next();
  });

  // Simple in-memory rate limiting (per IP, 60s window)
  const limitMax = Number(options.rateLimitMax || process.env.RATE_LIMIT_MAX || 1000);
  const buckets = new Map();
  app.use('/api', (req, res, next) => {
    const key = req.ip || 'unknown';
    const now = Date.now();
    let b = buckets.get(key);
    if (!b || now - b.start > 60_000) { b = { start: now, count: 0 }; buckets.set(key, b); }
    if (++b.count > limitMax) return fail(res, 429, 'rate_limited', 'Too many requests, slow down.');
    next();
  });

  app.use(express.json({ limit: '64kb' }));
  app.use(express.static(path.join(__dirname, '..', 'public')));

  function fail(res, status, code, message) {
    return res.status(status).json({ error: { code, message } });
  }
  const isPosInt = (v) => Number.isInteger(v) && v > 0 && v <= 1_000_000_000;
  const clampLimit = (v, dflt = 50) => Math.min(Math.max(parseInt(v, 10) || dflt, 1), 200);

  function tx(fn) {
    db.exec('BEGIN IMMEDIATE');
    try { const out = fn(); db.exec('COMMIT'); return out; }
    catch (e) { try { db.exec('ROLLBACK'); } catch { /* noop */ } throw e; }
  }

  // ---- auth -------------------------------------------------------------
  function adminFromReq(req) {
    const m = /^Bearer\s+(.+)$/.exec(req.get('authorization') || '');
    if (!m) return null;
    const row = db.prepare(`SELECT a.id, a.email FROM sessions s JOIN admins a ON a.id = s.admin_id
      WHERE s.token_hash = ? AND s.expires_at > ?`).get(sha256(m[1]), nowIso());
    return row || null;
  }
  function appFromApiKey(req) {
    const key = req.get('x-api-key');
    if (!key) return null;
    const row = db.prepare(`SELECT k.id AS key_id, a.* FROM api_keys k JOIN apps a ON a.id = k.app_id
      WHERE k.key_hash = ? AND k.revoked_at IS NULL`).get(sha256(key));
    if (row) db.prepare('UPDATE api_keys SET last_used_at = ? WHERE id = ?').run(nowIso(), row.key_id);
    return row || null;
  }
  // Actor = admin session OR a valid app API key (app-to-service calls).
  function actor(req) {
    const admin = adminFromReq(req);
    if (admin) return { type: 'admin', admin };
    if (req.get('x-api-key')) {
      const appRow = appFromApiKey(req);
      if (appRow) return { type: 'app', app: appRow };
      return { type: 'invalid' };
    }
    return null;
  }
  function requireAdmin(req, res, next) {
    const admin = adminFromReq(req);
    if (!admin) return fail(res, 401, 'unauthorized', 'Admin login required (Bearer token).');
    req.admin = admin; next();
  }
  function requireService(req, res, next) {
    const a = actor(req);
    if (!a) return fail(res, 401, 'unauthorized', 'Provide an admin Bearer token or an X-Api-Key header.');
    if (a.type === 'invalid') return fail(res, 401, 'invalid_api_key', 'API key is invalid or revoked.');
    req.actor = a; next();
  }

  app.post('/api/auth/login', (req, res) => {
    const { email, password } = req.body || {};
    if (!EMAIL_RE.test(email || '') || typeof password !== 'string' || !password) {
      return fail(res, 400, 'validation', 'email and password are required.');
    }
    const admin = db.prepare('SELECT * FROM admins WHERE email = ?').get(email.toLowerCase());
    if (!admin || !verifyPassword(password, admin.password_hash)) {
      return fail(res, 401, 'invalid_credentials', 'Email or password is incorrect.');
    }
    const token = crypto.randomBytes(32).toString('hex');
    const expires = new Date(Date.now() + 12 * 3600_000).toISOString();
    db.prepare('INSERT INTO sessions (admin_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?)')
      .run(admin.id, sha256(token), expires, nowIso());
    res.json({ token, admin: { id: admin.id, email: admin.email }, expiresAt: expires });
  });
  app.get('/api/auth/me', requireAdmin, (req, res) => res.json({ admin: req.admin }));

  // ---- helpers ----------------------------------------------------------
  const publicApp = (a) => a && ({
    id: a.id, name: a.name, slug: a.slug, url: a.url, category: a.category,
    description: a.description, status: a.status, createdAt: a.created_at, updatedAt: a.updated_at,
  });
  function findApp(param) {
    if (/^\d+$/.test(param)) return db.prepare('SELECT * FROM apps WHERE id = ?').get(Number(param));
    return db.prepare('SELECT * FROM apps WHERE slug = ?').get(param);
  }
  function findUser(ref) {
    if (ref === undefined || ref === null || ref === '') return null;
    if (typeof ref === 'number' || /^\d+$/.test(String(ref))) {
      const byId = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(ref));
      if (byId) return byId;
    }
    return db.prepare('SELECT * FROM users WHERE email = ?').get(String(ref).toLowerCase()) || null;
  }
  const publicUser = (u) => u && ({
    id: u.id, name: u.name, email: u.email,
    pointsBalance: u.points_balance, walletBalance: u.wallet_balance, lastActiveAt: u.last_active_at,
  });
  function validateAppBody(body, partial) {
    const out = {};
    const fields = ['name', 'slug', 'url', 'category', 'description', 'status'];
    for (const f of fields) if (body[f] !== undefined) out[f] = typeof body[f] === 'string' ? body[f].trim() : body[f];
    if (!partial) for (const f of ['name', 'slug', 'url', 'category']) if (!out[f]) return { error: `${f} is required.` };
    if (out.name !== undefined && (typeof out.name !== 'string' || out.name.length < 2 || out.name.length > 80)) return { error: 'name must be 2-80 characters.' };
    if (out.slug !== undefined && !SLUG_RE.test(out.slug || '')) return { error: 'slug must be lowercase letters, digits, and hyphens.' };
    if (out.url !== undefined) {
      try { const u = new URL(out.url); if (!['http:', 'https:'].includes(u.protocol)) throw new Error(); }
      catch { return { error: 'url must be a valid http(s) URL.' }; }
    }
    if (out.category !== undefined && (typeof out.category !== 'string' || !out.category || out.category.length > 50)) return { error: 'category is required (max 50 chars).' };
    if (out.description !== undefined && (typeof out.description !== 'string' || out.description.length > 500)) return { error: 'description max 500 chars.' };
    if (out.status !== undefined && !STATUSES.includes(out.status)) return { error: `status must be one of: ${STATUSES.join(', ')}.` };
    return { value: out };
  }

  // ---- service registry ---------------------------------------------------
  app.get('/api/apps', (req, res) => {
    const where = [], args = [];
    if (req.query.category) { where.push('category = ?'); args.push(req.query.category); }
    if (req.query.status) { where.push('status = ?'); args.push(req.query.status); }
    if (req.query.search) { where.push('(name LIKE ? OR slug LIKE ? OR description LIKE ?)'); const q = `%${req.query.search}%`; args.push(q, q, q); }
    const rows = db.prepare(`SELECT * FROM apps ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY name`).all(...args);
    const latest = db.prepare('SELECT status, latency_ms, checked_at FROM health_checks WHERE app_id = ? ORDER BY id DESC LIMIT 1');
    res.json({ apps: rows.map((a) => ({ ...publicApp(a), health: latest.get(a.id) || null })) });
  });

  app.post('/api/apps', requireAdmin, (req, res) => {
    const { value, error } = validateAppBody(req.body || {}, false);
    if (error) return fail(res, 400, 'validation', error);
    if (db.prepare('SELECT id FROM apps WHERE slug = ?').get(value.slug)) return fail(res, 409, 'slug_taken', 'An app with this slug already exists.');
    const ts = nowIso();
    const { lastInsertRowid } = db.prepare(`INSERT INTO apps (name, slug, url, category, description, status, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).run(value.name, value.slug, value.url, value.category,
      value.description || '', value.status || 'active', ts, ts);
    logActivity(db, 'registry', `App registered: ${value.name} (${value.slug})`, value.slug);
    res.status(201).json({ app: publicApp(findApp(String(lastInsertRowid))) });
  });

  app.get('/api/apps/:id', (req, res) => {
    const a = findApp(req.params.id);
    if (!a) return fail(res, 404, 'not_found', 'App not found.');
    res.json({ app: publicApp(a) });
  });

  const updateApp = (req, res) => {
    const a = findApp(req.params.id);
    if (!a) return fail(res, 404, 'not_found', 'App not found.');
    const { value, error } = validateAppBody(req.body || {}, true);
    if (error) return fail(res, 400, 'validation', error);
    if (!Object.keys(value).length) return fail(res, 400, 'validation', 'No updatable fields provided.');
    if (value.slug && value.slug !== a.slug && db.prepare('SELECT id FROM apps WHERE slug = ?').get(value.slug)) {
      return fail(res, 409, 'slug_taken', 'An app with this slug already exists.');
    }
    const sets = Object.keys(value).map((f) => `${f} = ?`).join(', ');
    db.prepare(`UPDATE apps SET ${sets}, updated_at = ? WHERE id = ?`).run(...Object.values(value), nowIso(), a.id);
    logActivity(db, 'registry', `App updated: ${value.name || a.name}`, value.slug || a.slug);
    res.json({ app: publicApp(findApp(String(a.id))) });
  };
  app.patch('/api/apps/:id', requireAdmin, updateApp);
  app.put('/api/apps/:id', requireAdmin, updateApp);

  app.delete('/api/apps/:id', requireAdmin, (req, res) => {
    const a = findApp(req.params.id);
    if (!a) return fail(res, 404, 'not_found', 'App not found.');
    db.prepare('DELETE FROM apps WHERE id = ?').run(a.id);
    logActivity(db, 'registry', `App removed: ${a.name}`, a.slug);
    res.json({ deleted: true, slug: a.slug });
  });

  // ---- health checks (simulated ping) --------------------------------------
  app.post('/api/apps/:id/health-check', requireService, (req, res) => {
    const a = findApp(req.params.id);
    if (!a) return fail(res, 404, 'not_found', 'App not found.');
    if (req.actor.type === 'app' && req.actor.app.id !== a.id) {
      return fail(res, 403, 'forbidden', 'An app API key can only health-check its own app.');
    }
    const status = a.status === 'offline' ? 'down' : a.status === 'maintenance' ? 'degraded' : 'up';
    const latency = status === 'down' ? null : 18 + Math.floor(Math.random() * 165);
    const message = status === 'up' ? 'Simulated ping OK'
      : status === 'degraded' ? 'Maintenance window — degraded response' : 'App marked offline — no response';
    const ts = nowIso();
    const { lastInsertRowid } = db.prepare(`INSERT INTO health_checks (app_id, status, latency_ms, message, checked_at)
      VALUES (?, ?, ?, ?, ?)`).run(a.id, status, latency, message, ts);
    logActivity(db, 'health', `Health check ${a.name}: ${status}${latency ? ` (${latency} ms)` : ''}`, a.slug);
    res.status(201).json({ check: { id: Number(lastInsertRowid), appSlug: a.slug, status, latencyMs: latency, message, checkedAt: ts } });
  });

  app.get('/api/apps/:id/health', (req, res) => {
    const a = findApp(req.params.id);
    if (!a) return fail(res, 404, 'not_found', 'App not found.');
    const history = db.prepare('SELECT * FROM health_checks WHERE app_id = ? ORDER BY id DESC LIMIT ?')
      .all(a.id, clampLimit(req.query.limit, 20));
    const total = db.prepare('SELECT COUNT(*) AS c, SUM(status = ?) AS up FROM health_checks WHERE app_id = ?').get('up', a.id);
    res.json({
      app: publicApp(a),
      latest: history[0] ? { status: history[0].status, latencyMs: history[0].latency_ms, message: history[0].message, checkedAt: history[0].checked_at } : null,
      uptimePct: total.c ? Math.round((total.up / total.c) * 1000) / 10 : null,
      history: history.map((h) => ({ id: h.id, status: h.status, latencyMs: h.latency_ms, message: h.message, checkedAt: h.checked_at })),
    });
  });

  // ---- API keys -------------------------------------------------------------
  function issueKey(appRow, label) {
    const plain = `ck_live_${crypto.randomBytes(24).toString('base64url')}`;
    const { lastInsertRowid } = db.prepare(`INSERT INTO api_keys (app_id, label, key_prefix, key_hash, created_at)
      VALUES (?, ?, ?, ?, ?)`).run(appRow.id, label || 'default', plain.slice(0, 14), sha256(plain), nowIso());
    return { id: Number(lastInsertRowid), label: label || 'default', prefix: plain.slice(0, 14), apiKey: plain };
  }
  app.post('/api/apps/:id/api-keys', requireAdmin, (req, res) => {
    const a = findApp(req.params.id);
    if (!a) return fail(res, 404, 'not_found', 'App not found.');
    const label = typeof req.body?.label === 'string' && req.body.label.trim() ? req.body.label.trim().slice(0, 50) : 'default';
    const key = issueKey(a, label);
    logActivity(db, 'api_key', `API key issued for ${a.name} (${label})`, a.slug);
    res.status(201).json({ key, note: 'Store this key now — only its hash is kept, it cannot be shown again.' });
  });
  app.get('/api/apps/:id/api-keys', requireAdmin, (req, res) => {
    const a = findApp(req.params.id);
    if (!a) return fail(res, 404, 'not_found', 'App not found.');
    const keys = db.prepare('SELECT id, label, key_prefix, created_at, last_used_at, revoked_at FROM api_keys WHERE app_id = ? ORDER BY id DESC').all(a.id);
    res.json({ keys: keys.map((k) => ({ id: k.id, label: k.label, prefix: `${k.key_prefix}…`, createdAt: k.created_at, lastUsedAt: k.last_used_at, revokedAt: k.revoked_at })) });
  });
  app.post('/api/apps/:id/api-keys/:keyId/rotate', requireAdmin, (req, res) => {
    const a = findApp(req.params.id);
    if (!a) return fail(res, 404, 'not_found', 'App not found.');
    const old = db.prepare('SELECT * FROM api_keys WHERE id = ? AND app_id = ?').get(Number(req.params.keyId), a.id);
    if (!old) return fail(res, 404, 'not_found', 'API key not found.');
    const key = tx(() => {
      db.prepare('UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL').run(nowIso(), old.id);
      return issueKey(a, old.label);
    });
    logActivity(db, 'api_key', `API key rotated for ${a.name}`, a.slug);
    res.status(201).json({ key, rotatedFromId: old.id, note: 'Old key revoked. Store the new key now — only its hash is kept.' });
  });
  app.delete('/api/apps/:id/api-keys/:keyId', requireAdmin, (req, res) => {
    const a = findApp(req.params.id);
    if (!a) return fail(res, 404, 'not_found', 'App not found.');
    const info = db.prepare('UPDATE api_keys SET revoked_at = ? WHERE id = ? AND app_id = ? AND revoked_at IS NULL')
      .run(nowIso(), Number(req.params.keyId), a.id);
    if (!info.changes) return fail(res, 404, 'not_found', 'Active API key not found.');
    logActivity(db, 'api_key', `API key revoked for ${a.name}`, a.slug);
    res.json({ revoked: true, keyId: Number(req.params.keyId) });
  });

  // App-to-service identity check — requires X-Api-Key.
  app.get('/api/service/ping', (req, res) => {
    if (!req.get('x-api-key')) return fail(res, 401, 'unauthorized', 'X-Api-Key header required.');
    const a = appFromApiKey(req);
    if (!a) return fail(res, 401, 'invalid_api_key', 'API key is invalid or revoked.');
    res.json({ ok: true, app: { id: a.id, name: a.name, slug: a.slug, status: a.status }, serverTime: nowIso() });
  });

  // ---- users ------------------------------------------------------------------
  app.get('/api/users', requireService, (req, res) => {
    res.json({ users: db.prepare('SELECT * FROM users ORDER BY id').all().map(publicUser) });
  });
  app.post('/api/users', requireAdmin, (req, res) => {
    const { name, email } = req.body || {};
    if (typeof name !== 'string' || name.trim().length < 2 || !EMAIL_RE.test(email || '')) {
      return fail(res, 400, 'validation', 'A name and a valid email are required.');
    }
    if (findUser(email)) return fail(res, 409, 'email_taken', 'A user with this email already exists.');
    const ts = nowIso();
    const { lastInsertRowid } = db.prepare(`INSERT INTO users (name, email, last_active_at, created_at) VALUES (?, ?, ?, ?)`)
      .run(name.trim(), email.toLowerCase(), ts, ts);
    res.status(201).json({ user: publicUser(findUser(Number(lastInsertRowid))) });
  });

  // ---- shared ledger plumbing ---------------------------------------------------
  function sourceAppFor(req, body) {
    const claimed = typeof body.sourceApp === 'string' ? body.sourceApp.trim() : null;
    if (req.actor.type === 'app') {
      if (claimed && claimed !== req.actor.app.slug) return { error: 'sourceApp does not match the API key app.' };
      return { slug: req.actor.app.slug };
    }
    if (claimed && !findApp(claimed)) return { error: `Unknown sourceApp: ${claimed}` };
    return { slug: claimed };
  }
  function idemLookup(key, endpoint) {
    if (!key) return null;
    const row = db.prepare('SELECT response_json FROM idempotency_keys WHERE key = ? AND endpoint = ?').get(key, endpoint);
    return row ? { ...JSON.parse(row.response_json), duplicate: true } : null;
  }
  function idemStore(key, endpoint, response) {
    if (key) db.prepare('INSERT OR IGNORE INTO idempotency_keys (key, endpoint, response_json, created_at) VALUES (?, ?, ?, ?)')
      .run(key, endpoint, JSON.stringify(response), nowIso());
  }
  const idemKeyOf = (req, body) => {
    const k = body.idempotencyKey || req.get('idempotency-key');
    return typeof k === 'string' && k.trim() ? k.trim().slice(0, 128) : null;
  };

  function applyPoints(user, type, amount, sourceApp, reason, idemKey, counterpartyId = null) {
    const after = user.points_balance + amount;
    if (after < 0) { const e = new Error('Insufficient points balance.'); e.status = 422; e.code = 'insufficient_points'; throw e; }
    db.prepare('UPDATE users SET points_balance = ?, last_active_at = ? WHERE id = ?').run(after, nowIso(), user.id);
    const { lastInsertRowid } = db.prepare(`INSERT INTO points_ledger
      (user_id, type, amount, balance_after, source_app, reason, counterparty_user_id, idempotency_key, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(user.id, type, amount, after, sourceApp, reason || '', counterpartyId, idemKey, nowIso());
    return { entryId: Number(lastInsertRowid), userId: user.id, email: user.email, type, amount, balanceAfter: after, sourceApp, reason: reason || '' };
  }
  function applyWallet(user, type, amount, sourceApp, reason, idemKey) {
    const after = user.wallet_balance + amount;
    if (after < 0) { const e = new Error('Insufficient wallet balance.'); e.status = 422; e.code = 'insufficient_wallet'; throw e; }
    db.prepare('UPDATE users SET wallet_balance = ?, last_active_at = ? WHERE id = ?').run(after, nowIso(), user.id);
    const { lastInsertRowid } = db.prepare(`INSERT INTO wallet_ledger
      (user_id, type, amount, balance_after, source_app, reason, idempotency_key, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(user.id, type, amount, after, sourceApp, reason || '', idemKey, nowIso());
    return { entryId: Number(lastInsertRowid), userId: user.id, email: user.email, type, amount, balanceAfter: after, sourceApp, reason: reason || '' };
  }
  function ledgerHandler(kind, type, sign) {
    return (req, res) => {
      const body = req.body || {};
      const endpoint = `${kind}:${type}`;
      const idemKey = idemKeyOf(req, body);
      const dup = idemLookup(idemKey, endpoint);
      if (dup) return res.json(dup);
      if (!isPosInt(body.amount)) return fail(res, 400, 'validation', 'amount must be a positive integer.');
      const user = findUser(body.userId ?? body.email ?? body.user);
      if (!user) return fail(res, 404, 'user_not_found', 'User not found (pass userId or email).');
      const src = sourceAppFor(req, body);
      if (src.error) return fail(res, 403, 'forbidden', src.error);
      const reason = typeof body.reason === 'string' ? body.reason.slice(0, 200)
        : type === 'redeem' && body.voucherCode ? `Voucher ${String(body.voucherCode).slice(0, 40)} redeemed` : '';
      try {
        const result = tx(() => {
          const fresh = findUser(user.id);
          const entry = kind === 'points'
            ? applyPoints(fresh, type, sign * body.amount, src.slug, reason, idemKey)
            : applyWallet(fresh, type, sign * body.amount, src.slug, reason, idemKey);
          const response = { entry, balance: entry.balanceAfter };
          idemStore(idemKey, endpoint, response);
          return response;
        });
        logActivity(db, kind, `${kind === 'points' ? 'Points' : 'Wallet'} ${type}: ${sign * body.amount} for ${user.email}${reason ? ` — ${reason}` : ''}`, src.slug);
        res.status(201).json(result);
      } catch (e) {
        if (e.status) return fail(res, e.status, e.code, e.message);
        throw e;
      }
    };
  }

  // ---- points ---------------------------------------------------------------------
  app.post('/api/points/earn', requireService, ledgerHandler('points', 'earn', 1));
  app.post('/api/points/redeem', requireService, ledgerHandler('points', 'redeem', -1));
  app.post('/api/points/transfer', requireService, (req, res) => {
    const body = req.body || {};
    const idemKey = idemKeyOf(req, body);
    const dup = idemLookup(idemKey, 'points:transfer');
    if (dup) return res.json(dup);
    if (!isPosInt(body.amount)) return fail(res, 400, 'validation', 'amount must be a positive integer.');
    const from = findUser(body.fromUserId ?? body.fromEmail ?? body.from);
    const to = findUser(body.toUserId ?? body.toEmail ?? body.to);
    if (!from || !to) return fail(res, 404, 'user_not_found', 'Both sender and recipient must exist.');
    if (from.id === to.id) return fail(res, 400, 'validation', 'Cannot transfer points to yourself.');
    const src = sourceAppFor(req, body);
    if (src.error) return fail(res, 403, 'forbidden', src.error);
    const reason = typeof body.reason === 'string' ? body.reason.slice(0, 200) : 'Points transfer';
    try {
      const result = tx(() => {
        const out = applyPoints(findUser(from.id), 'transfer_out', -body.amount, src.slug, reason, idemKey, to.id);
        const into = applyPoints(findUser(to.id), 'transfer_in', body.amount, src.slug, reason, idemKey, from.id);
        const response = { transfer: { amount: body.amount, from: out, to: into } };
        idemStore(idemKey, 'points:transfer', response);
        return response;
      });
      logActivity(db, 'points', `Points transfer: ${body.amount} pts ${from.email} → ${to.email}`, src.slug);
      res.status(201).json(result);
    } catch (e) {
      if (e.status) return fail(res, e.status, e.code, e.message);
      throw e;
    }
  });
  app.get('/api/points/balance/:user', requireService, (req, res) => {
    const user = findUser(req.params.user);
    if (!user) return fail(res, 404, 'user_not_found', 'User not found.');
    res.json({ user: publicUser(user), pointsBalance: user.points_balance });
  });
  app.get('/api/points/ledger', requireService, (req, res) => {
    const where = [], args = [];
    if (req.query.user) {
      const user = findUser(req.query.user);
      if (!user) return fail(res, 404, 'user_not_found', 'User not found.');
      where.push('p.user_id = ?'); args.push(user.id);
    }
    if (req.query.type) { where.push('p.type = ?'); args.push(req.query.type); }
    const rows = db.prepare(`SELECT p.*, u.email FROM points_ledger p JOIN users u ON u.id = p.user_id
      ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY p.id DESC LIMIT ?`)
      .all(...args, clampLimit(req.query.limit));
    res.json({ entries: rows.map((r) => ({ id: r.id, userId: r.user_id, email: r.email, type: r.type, amount: r.amount, balanceAfter: r.balance_after, sourceApp: r.source_app, reason: r.reason, createdAt: r.created_at })) });
  });

  // ---- wallet -----------------------------------------------------------------------
  app.post('/api/wallet/topup', requireService, ledgerHandler('wallet', 'topup', 1));
  app.post('/api/wallet/credit', requireService, ledgerHandler('wallet', 'credit', 1));
  app.post('/api/wallet/debit', requireService, ledgerHandler('wallet', 'debit', -1));
  app.get('/api/wallet/balance/:user', requireService, (req, res) => {
    const user = findUser(req.params.user);
    if (!user) return fail(res, 404, 'user_not_found', 'User not found.');
    res.json({ user: publicUser(user), walletBalance: user.wallet_balance, currency: 'IDR' });
  });
  app.get('/api/wallet/ledger', requireService, (req, res) => {
    const where = [], args = [];
    if (req.query.user) {
      const user = findUser(req.query.user);
      if (!user) return fail(res, 404, 'user_not_found', 'User not found.');
      where.push('w.user_id = ?'); args.push(user.id);
    }
    if (req.query.type) { where.push('w.type = ?'); args.push(req.query.type); }
    const rows = db.prepare(`SELECT w.*, u.email FROM wallet_ledger w JOIN users u ON u.id = w.user_id
      ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY w.id DESC LIMIT ?`)
      .all(...args, clampLimit(req.query.limit));
    res.json({ entries: rows.map((r) => ({ id: r.id, userId: r.user_id, email: r.email, type: r.type, amount: r.amount, balanceAfter: r.balance_after, sourceApp: r.source_app, reason: r.reason, createdAt: r.created_at })) });
  });
  app.get('/api/wallet/:user', requireService, (req, res) => {
    const user = findUser(req.params.user);
    if (!user) return fail(res, 404, 'user_not_found', 'User not found.');
    const rows = db.prepare('SELECT * FROM wallet_ledger WHERE user_id = ? ORDER BY id DESC LIMIT ?')
      .all(user.id, clampLimit(req.query.limit, 20));
    res.json({ user: publicUser(user), walletBalance: user.wallet_balance, currency: 'IDR',
      entries: rows.map((r) => ({ id: r.id, type: r.type, amount: r.amount, balanceAfter: r.balance_after, sourceApp: r.source_app, reason: r.reason, createdAt: r.created_at })) });
  });
  // ---- stats & activity ----------------------------------------------------------------
  app.get('/api/stats', (req, res) => {
    const one = (sql, ...a) => db.prepare(sql).get(...a);
    const appsCount = one('SELECT COUNT(*) AS c FROM apps').c;
    const byStatus = Object.fromEntries(db.prepare('SELECT status, COUNT(*) AS c FROM apps GROUP BY status').all().map((r) => [r.status, r.c]));
    const byCategory = Object.fromEntries(db.prepare('SELECT category, COUNT(*) AS c FROM apps GROUP BY category ORDER BY c DESC').all().map((r) => [r.category, r.c]));
    const health = db.prepare(`SELECT h.status, COUNT(*) AS c FROM health_checks h
      WHERE h.id = (SELECT MAX(id) FROM health_checks WHERE app_id = h.app_id) GROUP BY h.status`).all();
    res.json({
      appsCount, byStatus, byCategory,
      health: Object.fromEntries(health.map((r) => [r.status, r.c])),
      activeUsers: one('SELECT COUNT(*) AS c FROM users').c,
      pointsIssued: one("SELECT COALESCE(SUM(amount),0) AS s FROM points_ledger WHERE type='earn'").s,
      pointsRedeemed: one("SELECT COALESCE(-SUM(amount),0) AS s FROM points_ledger WHERE type='redeem'").s,
      pointsOutstanding: one('SELECT COALESCE(SUM(points_balance),0) AS s FROM users').s,
      walletVolume: one('SELECT COALESCE(SUM(ABS(amount)),0) AS s FROM wallet_ledger').s,
      walletBalanceTotal: one('SELECT COALESCE(SUM(wallet_balance),0) AS s FROM users').s,
      apiKeysActive: one('SELECT COUNT(*) AS c FROM api_keys WHERE revoked_at IS NULL').c,
      recentActivity: db.prepare('SELECT * FROM activity ORDER BY id DESC LIMIT 15').all()
        .map((r) => ({ id: r.id, kind: r.kind, message: r.message, appSlug: r.app_slug, createdAt: r.created_at })),
    });
  });
  app.get('/api/activity', (req, res) => {
    const rows = db.prepare('SELECT * FROM activity ORDER BY id DESC LIMIT ?').all(clampLimit(req.query.limit, 30));
    res.json({ activity: rows.map((r) => ({ id: r.id, kind: r.kind, message: r.message, appSlug: r.app_slug, createdAt: r.created_at })) });
  });
  app.get('/api/health', (req, res) => res.json({ ok: true, service: 'chainly-ecosystem', time: nowIso() }));

  app.use('/api', (req, res) => fail(res, 404, 'not_found', 'Endpoint not found.'));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed') return fail(res, 400, 'validation', 'Request body must be valid JSON.');
    console.error(err);
    return fail(res, 500, 'internal', 'Internal server error.');
  });

  return { app, db };
}

module.exports = { createApp };
