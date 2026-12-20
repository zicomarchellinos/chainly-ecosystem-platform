# Chainly Ecosystem — Service Registry

A full-stack registry service for the Chainly ecosystem: register apps, issue
per-app API keys, run (simulated) health checks, and operate a unified points
ledger and wallet shared by every app — with a navy/gold admin dashboard.

Built with Node.js + Express + SQLite (`node:sqlite`), vanilla HTML/CSS/JS
frontend, ID | EN language toggle, responsive layout. All data is fictional
demo data.

## Architecture

```
public/            Vanilla dashboard (index.html, style.css, app.js)
server.js          Entry point (PORT, default 3000)
src/app.js         Express app: auth, registry, API keys, points, wallet, stats
src/db.js          SQLite schema + seed (12 apps, demo users, ledgers, health)
test/              node:test integration suite (in-memory DB)
data/              SQLite database file at runtime (git-ignored)
```

Design notes:

- **Auth** — Dashboard admin logs in for a Bearer session token (stored
  hashed, 12 h expiry). App-to-service calls authenticate with an
  `X-Api-Key` header; keys are shown once and stored only as SHA-256 hashes,
  with rotate and revoke support. An app key may only act as its own app
  (`sourceApp` is enforced).
- **Points ledger** — Earn / redeem / transfer with an append-only ledger,
  idempotency keys (body field or `Idempotency-Key` header), and a hard
  never-negative balance rule enforced inside a transaction.
- **Wallet** — IDR balances with top-up simulation, debit, and credit, each
  recorded in its own ledger with the same idempotency guarantees.
- **Health checks** — Simulated ping per app (status derives from the app's
  registry status), with history and uptime percentage.
- **Safety** — Parameterized queries everywhere, input validation, security
  headers, per-IP rate limiting, JSON body size limit, scrypt-hashed admin
  password.

## Getting Started

Requires Node.js ≥ 22.5 (for `node:sqlite`).

```bash
npm install
npm start          # http://localhost:3000
npm test           # integration tests
```

Demo credentials (fictional): admin `admin@chainly.id` / `chainly-admin`,
demo user `chainly@chainly.id` (seeded points + wallet).

Optional environment: `PORT`, `DB_PATH`, `RATE_LIMIT_MAX` (see `.env.example`).

## API

| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| POST | `/api/auth/login` | — | Admin login → Bearer token |
| GET | `/api/apps?search=&status=&category=` | — | List registered apps + latest health |
| POST | `/api/apps` | Admin | Register an app (name, slug, url, category, description, status) |
| GET | `/api/apps/:idOrSlug` | — | Get one app |
| PATCH / PUT | `/api/apps/:idOrSlug` | Admin | Update an app |
| DELETE | `/api/apps/:idOrSlug` | Admin | Remove an app |
| POST | `/api/apps/:idOrSlug/health-check` | Admin / own API key | Run a simulated ping, record result |
| GET | `/api/apps/:idOrSlug/health` | — | Latest status, uptime %, history |
| POST | `/api/apps/:idOrSlug/api-keys` | Admin | Generate an API key (shown once) |
| GET | `/api/apps/:idOrSlug/api-keys` | Admin | List keys (prefix only, never the secret) |
| POST | `/api/apps/:idOrSlug/api-keys/:keyId/rotate` | Admin | Revoke old key, issue a new one |
| DELETE | `/api/apps/:idOrSlug/api-keys/:keyId` | Admin | Revoke a key |
| GET | `/api/service/ping` | `X-Api-Key` | App-to-service identity check |
| GET / POST | `/api/users` | Service / Admin | List users / create a user |
| POST | `/api/points/earn` | Admin / API key | Earn points (e.g. BelajarKu course complete +500) |
| POST | `/api/points/redeem` | Admin / API key | Redeem points for a voucher |
| POST | `/api/points/transfer` | Admin / API key | Transfer points between users |
| GET | `/api/points/balance/:user` | Admin / API key | Points balance (`:user` = id or email) |
| GET | `/api/points/ledger?user=&type=` | Admin / API key | Points ledger history |
| POST | `/api/wallet/topup` | Admin / API key | Top-up simulation |
| POST | `/api/wallet/credit` · `/api/wallet/debit` | Admin / API key | Wallet credit / debit |
| GET | `/api/wallet/balance/:user` · `/api/wallet/:user` | Admin / API key | Wallet balance (+ recent entries) |
| GET | `/api/wallet/ledger?user=&type=` | Admin / API key | Wallet ledger history |
| GET | `/api/stats` | — | Apps, active demo users, points issued/redeemed/outstanding, wallet volume, recent activity |
| GET | `/api/activity` | — | Recent activity feed |

Points/wallet mutations accept `amount` (positive integer), `userId` or
`email`, `sourceApp` (slug), `reason`, and `idempotencyKey`. Replaying an
idempotency key returns the original result with `duplicate: true` and does
not move money twice. Insufficient balance returns `422`.

Example — BelajarKu awards points when a course is completed:

```bash
curl -X POST localhost:3000/api/points/earn \
  -H "X-Api-Key: ck_live_..." -H "Content-Type: application/json" \
  -d '{"email":"chainly@chainly.id","amount":500,"reason":"BelajarKu course complete","idempotencyKey":"course-42-user-1"}'
```

Seeded apps: Chainly SuperApp, BelajarKu, LacakAduan, ChainlyVerify,
KampusKu, LayananPublik, Tokoku, Social Feed, SolPump, ChainlySSO,
FPS Shooter, Match Friends.

## License

MIT — see [LICENSE](LICENSE).

---

# Chainly Ecosystem — Registri Layanan (Bahasa Indonesia)

Layanan registri full-stack untuk ekosistem Chainly: daftarkan aplikasi,
terbitkan API key per aplikasi, jalankan health check (simulasi), dan kelola
ledger poin serta dompet terpadu yang dipakai semua aplikasi — lengkap dengan
dashboard admin navy/emas.

Dibangun dengan Node.js + Express + SQLite (`node:sqlite`), frontend vanilla
HTML/CSS/JS, tombol bahasa ID | EN, dan tampilan responsif. Semua data adalah
data demo fiktif.

## Arsitektur

```
public/            Dashboard vanilla (index.html, style.css, app.js)
server.js          Entry point (PORT, bawaan 3000)
src/app.js         Aplikasi Express: auth, registri, API key, poin, dompet, statistik
src/db.js          Skema SQLite + seed (12 aplikasi, pengguna demo, ledger, health)
test/              Suite tes integrasi node:test (DB in-memory)
data/              File database SQLite saat runtime (diabaikan git)
```

Catatan desain:

- **Auth** — Admin dashboard masuk untuk mendapatkan token sesi Bearer
  (disimpan ter-hash, kedaluwarsa 12 jam). Panggilan antar-layanan
  (app-to-service) memakai header `X-Api-Key`; kunci hanya ditampilkan sekali
  dan disimpan sebagai hash SHA-256, mendukung rotasi dan pencabutan. Kunci
  sebuah aplikasi hanya boleh bertindak sebagai aplikasi itu sendiri
  (`sourceApp` ditegakkan).
- **Ledger poin** — Earn / redeem / transfer dengan ledger append-only,
  idempotency key (field body atau header `Idempotency-Key`), dan aturan
  saldo tidak pernah negatif yang ditegakkan di dalam transaksi.
- **Dompet** — Saldo IDR dengan simulasi top-up, debit, dan kredit, masing-
  masing tercatat di ledger tersendiri dengan jaminan idempotency yang sama.
- **Health check** — Ping simulasi per aplikasi (status mengikuti status
  registri aplikasi), dengan riwayat dan persentase uptime.
- **Keamanan** — Query terparameterisasi di semua tempat, validasi input,
  security header, rate limiting per IP, batas ukuran body JSON, dan kata
  sandi admin ter-hash scrypt.

## Memulai

Butuh Node.js ≥ 22.5 (untuk `node:sqlite`).

```bash
npm install
npm start          # http://localhost:3000
npm test           # tes integrasi
```

Kredensial demo (fiktif): admin `admin@chainly.id` / `chainly-admin`,
pengguna demo `chainly@chainly.id` (poin + dompet sudah di-seed).

Environment opsional: `PORT`, `DB_PATH`, `RATE_LIMIT_MAX` (lihat `.env.example`).

## API

Tabel API lengkap ada di bagian Bahasa Inggris di atas; endpoint dan aturan
auth-nya sama. Mutasi poin/dompet menerima `amount` (bilangan bulat positif),
`userId` atau `email`, `sourceApp` (slug), `reason`, dan `idempotencyKey`.
Mengulang idempotency key yang sama mengembalikan hasil asli dengan
`duplicate: true` dan tidak memindahkan dana dua kali. Saldo tidak cukup
mengembalikan `422`.

Contoh — BelajarKu memberi poin saat kursus selesai:

```bash
curl -X POST localhost:3000/api/points/earn \
  -H "X-Api-Key: ck_live_..." -H "Content-Type: application/json" \
  -d '{"email":"chainly@chainly.id","amount":500,"reason":"BelajarKu course complete","idempotencyKey":"course-42-user-1"}'
```

Aplikasi yang di-seed: Chainly SuperApp, BelajarKu, LacakAduan,
ChainlyVerify, KampusKu, LayananPublik, Tokoku, Social Feed, SolPump,
ChainlySSO, FPS Shooter, Match Friends.

## Lisensi

MIT — lihat [LICENSE](LICENSE).

## ChainlySSO

Hub ini dan semua aplikasi Chainly di zmsg.my.id berbagi satu sesi
ChainlySSO lewat client bersama `/chainlyid/chainlysso.js`: login sekali
dikenali di mana-mana, profil (nama/foto) sinkron live, logout berlaku di
semua aplikasi. Cara integrasi project baru dan API-nya didokumentasikan di
README repo `chainlyid-sso-platform`.
