'use strict';
const I18N = {
  id: { tagline:'Registri layanan, poin & dompet terpadu', login:'Masuk Admin', logout:'Keluar',
    heroTitle:'Satu registri untuk semua aplikasi Chainly.',
    heroSub:'Daftarkan aplikasi, terbitkan API key, pantau kesehatan layanan, dan kelola poin serta dompet pengguna dari satu dashboard.',
    apps:'Aplikasi Terdaftar', searchPh:'Cari aplikasi…', allStatus:'Semua status',
    pointsWallet:'Poin & Dompet Demo', loginHint:'Masuk sebagai admin untuk melihat saldo dan ledger pengguna demo, menjalankan simulasi earn +500 dari BelajarKu, dan mengelola API key.',
    pointsBalance:'Saldo Poin', walletBalance:'Saldo Dompet', earnBtn:'Simulasi: Kursus BelajarKu selesai +500',
    topupBtn:'Top-up simulasi Rp50.000', ledger:'Ledger Terakhir', activity:'Aktivitas Terkini',
    registerApp:'Daftarkan Aplikasi', fName:'Nama', fCategory:'Kategori', fDesc:'Deskripsi', registerBtn:'Daftarkan',
    fPassword:'Kata Sandi', demoCred:'Kredensial demo fiktif, sudah terisi.', loginBtn:'Masuk', cancel:'Batal',
    keyTitle:'API Key Baru', keyHint:'Salin sekarang — server hanya menyimpan hash-nya, kunci ini tidak bisa ditampilkan lagi.',
    copy:'Salin', close:'Tutup', health:'Cek Kesehatan', newKey:'Buat API Key', checking:'Mengecek…',
    statApps:'Aplikasi', statUsers:'Pengguna Demo Aktif', statIssued:'Poin Diterbitkan', statRedeemed:'Poin Ditukar',
    statOutstanding:'Poin Beredar', statWalletVol:'Volume Dompet', statKeys:'API Key Aktif',
    registered:'terdaftar', failed:'Gagal', noApps:'Tidak ada aplikasi yang cocok.' },
  en: { tagline:'Unified service registry, points & wallet', login:'Admin Login', logout:'Log Out',
    heroTitle:'One registry for every Chainly app.',
    heroSub:'Register apps, issue API keys, watch service health, and manage user points and wallets from a single dashboard.',
    apps:'Registered Apps', searchPh:'Search apps…', allStatus:'All statuses',
    pointsWallet:'Demo Points & Wallet', loginHint:'Log in as admin to see the demo user balances and ledger, run the BelajarKu +500 earn simulation, and manage API keys.',
    pointsBalance:'Points Balance', walletBalance:'Wallet Balance', earnBtn:'Simulate: BelajarKu course complete +500',
    topupBtn:'Simulated top-up Rp50,000', ledger:'Recent Ledger', activity:'Recent Activity',
    registerApp:'Register an App', fName:'Name', fCategory:'Category', fDesc:'Description', registerBtn:'Register',
    fPassword:'Password', demoCred:'Fictional demo credentials, prefilled.', loginBtn:'Log In', cancel:'Cancel',
    keyTitle:'New API Key', keyHint:'Copy it now — the server stores only its hash, it cannot be shown again.',
    copy:'Copy', close:'Close', health:'Health Check', newKey:'Create API Key', checking:'Checking…',
    statApps:'Apps', statUsers:'Active Demo Users', statIssued:'Points Issued', statRedeemed:'Points Redeemed',
    statOutstanding:'Points Outstanding', statWalletVol:'Wallet Volume', statKeys:'Active API Keys',
    registered:'registered', failed:'Failed', noApps:'No apps match.' },
};
let lang = localStorage.getItem('chainly-lang') || 'id';
let token = localStorage.getItem('chainly-token') || '';
let allApps = [];
const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt = (n) => new Intl.NumberFormat(lang === 'id' ? 'id-ID' : 'en-US').format(n);
const rp = (n) => 'Rp' + fmt(n);
const t = (k) => I18N[lang][k] || k;

async function api(path, opts = {}) {
  const res = await fetch(path, { ...opts, headers: { 'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(opts.headers || {}) } });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error?.message || `HTTP ${res.status}`);
  return data;
}

function applyLang() {
  document.documentElement.lang = lang;
  document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll('[data-i18n-ph]').forEach((el) => { el.placeholder = t(el.dataset.i18nPh); });
  $('#lang-id').classList.toggle('on', lang === 'id');
  $('#lang-en').classList.toggle('on', lang === 'en');
  $('#auth-btn').textContent = token ? t('logout') : t('login');
  renderApps();
}

async function loadStats() {
  const s = await api('/api/stats');
  const cards = [[t('statApps'), s.appsCount], [t('statUsers'), s.activeUsers],
    [t('statIssued'), fmt(s.pointsIssued)], [t('statRedeemed'), fmt(s.pointsRedeemed)],
    [t('statOutstanding'), fmt(s.pointsOutstanding)], [t('statWalletVol'), rp(s.walletVolume)],
    [t('statKeys'), s.apiKeysActive]];
  $('#stats').innerHTML = cards.map(([k, v]) => `<div class="stat"><small>${esc(k)}</small><strong>${esc(v)}</strong></div>`).join('');
  $('#activity').innerHTML = s.recentActivity.map((a) =>
    `<li><span>${esc(a.message)}</span><small>${esc(new Date(a.createdAt).toLocaleString(lang === 'id' ? 'id-ID' : 'en-US'))}</small></li>`).join('');
}

function renderApps() {
  const q = $('#search').value.toLowerCase();
  const st = $('#status-filter').value;
  const list = allApps.filter((a) => (!st || a.status === st) &&
    (!q || `${a.name} ${a.slug} ${a.category} ${a.description}`.toLowerCase().includes(q)));
  $('#apps').innerHTML = list.length ? list.map((a) => `
    <article class="app">
      <h3>${esc(a.name)}</h3>
      <div class="meta"><span class="badge ${esc(a.status)}">${esc(a.status)}</span>
      <span class="badge">${esc(a.category)}</span>
      ${a.health ? `<span class="badge ${esc(a.health.status)}">${esc(a.health.status)}${a.health.latency_ms ? ` · ${a.health.latency_ms} ms` : ''}</span>` : ''}</div>
      <p>${esc(a.description)}</p>
      <a href="${esc(a.url)}" target="_blank" rel="noopener noreferrer">${esc(a.url)}</a>
      ${token ? `<div class="row">
        <button class="btn ghost small" data-health="${esc(a.slug)}" type="button">${esc(t('health'))}</button>
        <button class="btn ghost small" data-key="${esc(a.slug)}" type="button">${esc(t('newKey'))}</button></div>` : ''}
    </article>`).join('') : `<p class="hint">${esc(t('noApps'))}</p>`;
  document.querySelectorAll('[data-health]').forEach((b) => b.addEventListener('click', async () => {
    b.textContent = t('checking'); b.disabled = true;
    try { await api(`/api/apps/${b.dataset.health}/health-check`, { method: 'POST', body: '{}' }); await refresh(); }
    catch (e) { alert(`${t('failed')}: ${e.message}`); b.disabled = false; }
  }));
  document.querySelectorAll('[data-key]').forEach((b) => b.addEventListener('click', async () => {
    try {
      const { key } = await api(`/api/apps/${b.dataset.key}/api-keys`, { method: 'POST', body: JSON.stringify({ label: 'dashboard' }) });
      $('#key-value').textContent = key.apiKey;
      $('#key-dialog').showModal();
      await loadStats();
    } catch (e) { alert(`${t('failed')}: ${e.message}`); }
  }));
}

async function loadDemo() {
  const logged = Boolean(token);
  $('#demo-box').hidden = !logged;
  $('#demo-hint').hidden = logged;
  $('#admin-panel').hidden = !logged;
  if (!logged) return;
  const [pts, wal, led] = await Promise.all([
    api('/api/points/balance/chainly@chainly.id'),
    api('/api/wallet/balance/chainly@chainly.id'),
    api('/api/points/ledger?user=chainly@chainly.id&limit=8'),
  ]);
  $('#points-bal').textContent = fmt(pts.pointsBalance) + ' pts';
  $('#wallet-bal').textContent = rp(wal.walletBalance);
  $('#ledger').innerHTML = led.entries.map((e) =>
    `<li><span>${esc(e.reason || e.type)} <small>(${esc(e.sourceApp || '-')})</small></span>
     <span class="${e.amount >= 0 ? 'pos' : 'neg'}">${e.amount >= 0 ? '+' : ''}${fmt(e.amount)}</span></li>`).join('');
}

async function refresh() {
  const [{ apps }] = await Promise.all([api('/api/apps'), loadStats()]);
  allApps = apps;
  renderApps();
  await loadDemo().catch(() => { token = ''; localStorage.removeItem('chainly-token'); applyLang(); });
}

$('#lang-id').addEventListener('click', () => { lang = 'id'; localStorage.setItem('chainly-lang', lang); applyLang(); loadStats(); });
$('#lang-en').addEventListener('click', () => { lang = 'en'; localStorage.setItem('chainly-lang', lang); applyLang(); loadStats(); });
$('#search').addEventListener('input', renderApps);
$('#status-filter').addEventListener('change', renderApps);
$('#auth-btn').addEventListener('click', () => {
  if (token) { token = ''; localStorage.removeItem('chainly-token'); applyLang(); refresh(); }
  else $('#login-dialog').showModal();
});
$('#login-cancel').addEventListener('click', () => $('#login-dialog').close());
$('#login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  try {
    const data = await api('/api/auth/login', { method: 'POST',
      body: JSON.stringify({ email: fd.get('email'), password: fd.get('password') }) });
    token = data.token; localStorage.setItem('chainly-token', token);
    $('#login-dialog').close(); applyLang(); await refresh();
  } catch (err) { $('#login-msg').textContent = err.message; }
});
$('#app-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const body = Object.fromEntries(new FormData(e.target).entries());
  try {
    const { app } = await api('/api/apps', { method: 'POST', body: JSON.stringify(body) });
    $('#form-msg').textContent = `${app.name} ${t('registered')} (${app.slug}).`;
    e.target.reset(); await refresh();
  } catch (err) { $('#form-msg').textContent = `${t('failed')}: ${err.message}`; }
});
$('#earn-btn').addEventListener('click', async () => {
  await api('/api/points/earn', { method: 'POST', body: JSON.stringify({
    email: 'chainly@chainly.id', amount: 500, sourceApp: 'belajarku',
    reason: 'BelajarKu course complete', idempotencyKey: `dashboard-earn-${Date.now()}` }) });
  await refresh();
});
$('#topup-btn').addEventListener('click', async () => {
  await api('/api/wallet/topup', { method: 'POST', body: JSON.stringify({
    email: 'chainly@chainly.id', amount: 50000, sourceApp: 'chainly-superapp',
    reason: 'Top-up simulation', idempotencyKey: `dashboard-topup-${Date.now()}` }) });
  await refresh();
});
$('#key-copy').addEventListener('click', () => navigator.clipboard?.writeText($('#key-value').textContent));
$('#key-close').addEventListener('click', () => $('#key-dialog').close());

applyLang();
refresh().catch((e) => { $('#apps').innerHTML = `<p class="hint">${esc(t('failed'))}: ${esc(e.message)}</p>`; });
