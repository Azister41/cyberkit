/* Tool: Security Headers */
/* ===== TOOL 2: Security Headers ===== */
const SAMPLE_HEADERS = [
  'HTTP/1.1 200 OK',
  'Date: Wed, 16 Dec 2026 08:00:00 GMT',
  'Server: nginx/1.18.0',
  'X-Powered-By: PHP/8.1.2',
  'Strict-Transport-Security: max-age=31536000',
  "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'",
  'X-Content-Type-Options: nosniff',
  'Referrer-Policy: no-referrer-when-downgrade',
  'Content-Type: text/html; charset=utf-8',
].join('\n');

// Parse header respons: menangani header yang dilipat (folded) dan nama header berulang
function parseHeaders(text) {
  const map = new Map();
  let last = null;
  for (const line of text.replace(/\r\n?/g, '\n').split('\n')) {
    if (!line.trim()) { last = null; continue; }
    if (/^[ \t]/.test(line) && last) { last.value += ' ' + line.trim(); continue; }
    const i = line.indexOf(':');
    if (i <= 0) { last = null; continue; } // baris status "HTTP/1.1 200 OK" dan baris rusak
    const name = line.slice(0, i).trim().toLowerCase();
    const entry = { name, value: line.slice(i + 1).trim() };
    if (!map.has(name)) map.set(name, []);
    map.get(name).push(entry);
    last = entry;
  }
  return map;
}

// Bobot tiap header; status baik = penuh, lemah = setengah, tidak ada/bocor = nol
function evaluateHeaders(h) {
  const get = (n) => (h.get(n) || [])[0]?.value ?? null;
  const items = [];
  const add = (key, title, weight, status, detail, rec = null) =>
    items.push({ key, title, weight, status, detail, rec, pts: weight * ({ baik: 1, lemah: 0.5 }[status] || 0) });

  // HSTS
  const hsts = get('strict-transport-security');
  if (hsts === null) add('hsts', 'Strict-Transport-Security', 20, 'tidak ada', 'Browser bisa diarahkan memakai HTTP untuk situs ini.', 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');
  else {
    const age = Number((hsts.match(/max-age\s*=\s*"?(\d+)/i) || [])[1] || 0);
    const sub = /includeSubDomains/i.test(hsts);
    const pre = /preload/i.test(hsts);
    if (age < 15552000) add('hsts', 'Strict-Transport-Security', 20, 'lemah', `max-age ${age} detik terlalu pendek (disarankan minimal 15552000, sekitar 180 hari).`, 'max-age=31536000; includeSubDomains; preload');
    else if (!sub) add('hsts', 'Strict-Transport-Security', 20, 'lemah', `max-age ${age} sudah baik, tapi includeSubDomains belum ada.`, 'Tambahkan includeSubDomains.');
    else add('hsts', 'Strict-Transport-Security', 20, 'baik', `max-age ${age}, includeSubDomains${pre ? ', preload' : ''}.`);
  }

  // CSP
  const csp = get('content-security-policy');
  if (csp === null) add('csp', 'Content-Security-Policy', 25, 'tidak ada', 'Tidak ada pembatas sumber skrip, gaya, dan koneksi.', 'Mulai dari preset Seimbang di CSP Builder toolkit ini.');
  else {
    const dm = cspMap(parseCSP(csp));
    const sc = dm.get('script-src') || dm.get('default-src') || [];
    const issues = [];
    if (sc.some((s) => /'unsafe-inline'|'unsafe-eval'|^\*$/i.test(s))) issues.push("script-src mengizinkan 'unsafe-inline', 'unsafe-eval', atau *");
    if (!dm.has('script-src') && !dm.has('default-src')) issues.push('tidak ada script-src maupun default-src');
    if (issues.length) add('csp', 'Content-Security-Policy', 25, 'lemah', issues.join('; ') + '.', "Hapus 'unsafe-inline' dan 'unsafe-eval', gunakan nonce atau hash.");
    else add('csp', 'Content-Security-Policy', 25, 'baik', 'Sumber skrip dibatasi.');
  }

  // Perlindungan clickjacking
  const xfo = get('x-frame-options');
  const fa = csp !== null ? cspMap(parseCSP(csp)).get('frame-ancestors') : undefined;
  if (fa && !fa.includes('*')) add('frame', 'Perlindungan clickjacking', 15, 'baik', 'CSP frame-ancestors dibatasi.');
  else if (xfo) {
    const v = xfo.trim().toUpperCase();
    if (v === 'DENY' || v === 'SAMEORIGIN') add('frame', 'Perlindungan clickjacking', 15, 'baik', `X-Frame-Options: ${v}.`);
    else add('frame', 'Perlindungan clickjacking', 15, 'lemah', `X-Frame-Options "${xfo}" usang atau tidak standar.`, 'Gunakan DENY atau SAMEORIGIN, atau CSP frame-ancestors.');
  } else if (fa) add('frame', 'Perlindungan clickjacking', 15, 'lemah', 'frame-ancestors mengizinkan *.', "Ganti * dengan 'self' atau 'none'.");
  else add('frame', 'Perlindungan clickjacking', 15, 'tidak ada', 'Halaman bisa di-iframe dari situs lain (clickjacking).', "Tambahkan CSP frame-ancestors 'none' atau 'self'.");

  // X-Content-Type-Options
  const xc = get('x-content-type-options');
  if (xc === null) add('xcto', 'X-Content-Type-Options', 10, 'tidak ada', 'Browser bisa menebak tipe konten (MIME sniffing).', 'X-Content-Type-Options: nosniff');
  else if (xc.toLowerCase() === 'nosniff') add('xcto', 'X-Content-Type-Options', 10, 'baik', 'nosniff aktif.');
  else add('xcto', 'X-Content-Type-Options', 10, 'lemah', `Nilai "${xc}" tidak dikenali.`, 'Gunakan nosniff.');

  // Referrer-Policy
  const rp = get('referrer-policy');
  const RP_GOOD = ['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin'];
  if (rp === null) add('rp', 'Referrer-Policy', 10, 'tidak ada', 'Browser memakai default. Eksplisit lebih baik.', 'Referrer-Policy: strict-origin-when-cross-origin');
  else {
    const v = rp.split(',').map((s) => s.trim().toLowerCase()).pop();
    if (RP_GOOD.includes(v)) add('rp', 'Referrer-Policy', 10, 'baik', `Nilai ${v}.`);
    else add('rp', 'Referrer-Policy', 10, 'lemah', `Nilai ${v} membocorkan URL lebih banyak dari yang perlu.`, 'Gunakan strict-origin-when-cross-origin.');
  }

  // Permissions-Policy
  if (get('permissions-policy') === null) add('pp', 'Permissions-Policy', 10, 'tidak ada', 'Fitur browser (kamera, mikrofon, lokasi) tidak dibatasi header.', 'Permissions-Policy: camera=(), microphone=(), geolocation=()');
  else add('pp', 'Permissions-Policy', 10, 'baik', 'Kebijakan fitur browser diatur.');

  // Kebocoran informasi
  const leak = ['server', 'x-powered-by'].filter((n) => get(n) !== null);
  if (leak.length) add('leak', 'Header yang membocorkan informasi', 10, 'bocor', `Ada: ${leak.map((n) => `${n}: ${get(n)}`).join(', ')}. Ini membantu penyerang memilih eksploit.`, 'Hapus atau samarkan Server dan X-Powered-By.');
  else add('leak', 'Header yang membocorkan informasi', 10, 'baik', 'Tidak ada Server atau X-Powered-By yang terbuka.');

  const max = items.reduce((a, i) => a + i.weight, 0);
  const got = items.reduce((a, i) => a + i.pts, 0);
  const score = Math.round((got / max) * 100);
  return { score, grade: gradeFor(score), items };
}

function gradeFor(score) {
  return score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 45 ? 'D' : 'F';
}

function renderHeaders() {
  const ta = el('textarea', { 'aria-label': 'Header respons HTTP mentah', spellcheck: 'false', placeholder: 'HTTP/1.1 200 OK\nContent-Type: text/html\n...' });
  const res = el('div', { 'aria-live': 'polite' });
  const run = () => {
    res.replaceChildren();
    if (!ta.value.trim()) { res.append(el('p', { class: 'mute' }, 'Tempel header respons HTTP untuk mulai memeriksa.')); return; }
    const h = parseHeaders(ta.value);
    if (!h.size) { res.append(el('p', { class: 'bad' }, 'Tidak ada header yang terbaca. Pastikan formatnya "Nama: nilai" per baris.')); return; }
    const r = evaluateHeaders(h);
    const cls = r.grade === 'A' || r.grade === 'B' ? 'ok' : r.grade === 'C' || r.grade === 'D' ? 'warn' : 'bad';
    res.append(
      card(el('div', { class: 'score' },
        el('div', { class: `grade ${cls}`, 'aria-label': `Nilai ${r.grade}, skor ${r.score} dari 100` }, r.grade),
        el('div', {}, el('strong', {}, `Skor ${r.score} / 100`),
          el('p', { class: 'mute' }, 'Bobot: HSTS 20, CSP 25, clickjacking 15, nosniff 10, Referrer-Policy 10, Permissions-Policy 10, kebocoran info 10. Baik = penuh, lemah = setengah, tidak ada atau bocor = nol. Nilai A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 45, selainnya F.')))),
      ...r.items.map((it) => {
        const c = { baik: 'ok', lemah: 'warn', 'tidak ada': 'bad', bocor: 'bad' }[it.status];
        return el('div', { class: 'item' }, el('h3', {}, it.title, ' ', badge(it.status, c)), el('p', {}, it.detail),
          it.rec ? el('p', { class: 'mono' }, 'Rekomendasi: ', it.rec) : null);
      }));
  };
  ta.addEventListener('input', run);
  run();
  return el('div', {},
    ...head('Security Headers Checker', 'Tempel header respons HTTP mentah. Tool ini tidak mengambil data dari URL mana pun.'),
    card(field('Header respons', ta),
      el('div', { class: 'row' }, sampleBtn(() => { ta.value = SAMPLE_HEADERS; run(); }), clearBtn(() => { ta.value = ''; run(); }))),
    res);
}

mount(renderHeaders);
