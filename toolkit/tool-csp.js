/* Tool: CSP Builder */
/* ===== TOOL 3: CSP Builder & Validator ===== */
const ALL_DIRS = ['default-src', 'script-src', 'style-src', 'img-src', 'connect-src', 'font-src', 'media-src', 'frame-src', 'object-src', 'base-uri', 'form-action', 'frame-ancestors', 'worker-src', 'manifest-src'];
const KNOWN_DIRS = [...ALL_DIRS, 'script-src-elem', 'style-src-elem', 'report-uri', 'report-to', 'sandbox', 'upgrade-insecure-requests', 'block-all-mixed-content', 'require-trusted-types-for', 'trusted-types'];
const CSP_CHIPS = ["'self'", "'none'", 'https:', 'data:', 'blob:', "'unsafe-inline'", "'unsafe-eval'", '*'];
const CSP_PRESETS = {
  ketat: { 'default-src': ["'none'"], 'script-src': ["'self'"], 'style-src': ["'self'"], 'img-src': ["'self'"], 'connect-src': ["'self'"], 'font-src': ["'self'"], 'object-src': ["'none'"], 'base-uri': ["'none'"], 'form-action': ["'self'"], 'frame-ancestors': ["'none'"] },
  seimbang: { 'default-src': ["'self'"], 'script-src': ["'self'"], 'style-src': ["'self'", "'unsafe-inline'"], 'img-src': ["'self'", 'data:', 'https:'], 'font-src': ["'self'", 'https:'], 'connect-src': ["'self'", 'https:'], 'object-src': ["'none'"], 'base-uri': ["'self'"], 'form-action': ["'self'"], 'frame-ancestors': ["'self'"] },
  longgar: { 'default-src': ['*', 'data:', 'blob:', "'unsafe-inline'", "'unsafe-eval'"], 'script-src': ['*', "'unsafe-inline'", "'unsafe-eval'"], 'style-src': ['*', "'unsafe-inline'"], 'img-src': ['*', 'data:', 'blob:'], 'connect-src': ['*'], 'font-src': ['*'], 'object-src': ['*'], 'frame-src': ['*'] },
};
const WEAK_CSP = "default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval' https: data:; img-src *; object-src *";


function buildCsp(state) {
  const parts = [];
  for (const name of ALL_DIRS) {
    const s = state.get(name);
    if (s.on) parts.push(s.src.length ? `${name} ${s.src.join(' ')}` : name);
  }
  return parts.join('; ');
}

function dirRow(name, s, update) {
  const cb = el('input', { type: 'checkbox', 'aria-label': `Aktifkan ${name}`, checked: s.on });
  const txt = el('input', { type: 'text', 'aria-label': `Sumber untuk ${name}`, value: s.src.join(' '), spellcheck: 'false' });
  cb.addEventListener('change', () => { s.on = cb.checked; update(); });
  txt.addEventListener('input', () => { s.src = txt.value.trim().split(/\s+/).filter(Boolean); update(); });
  const chips = el('div', { class: 'row chips' }, ...CSP_CHIPS.map((c) => el('button', { type: 'button', onclick: () => {
    if (!s.src.includes(c)) s.src.push(c);
    s.on = true; cb.checked = true; txt.value = s.src.join(' '); update();
  } }, c)));
  return el('div', { class: 'dir' }, el('div', { class: 'row' }, cb, el('strong', { class: 'mono' }, name)), txt, chips);
}

function auditCSP(str) {
  const dirs = parseCSP(str);
  const f = [];
  const add = (sev, msg, fix) => f.push({ sev, msg, fix });
  const seen = new Set();
  const get = (n) => dirs.find((d) => d.name === n)?.sources;
  const has = (n) => dirs.some((d) => d.name === n);

  for (const d of dirs) {
    if (seen.has(d.name)) add('rendah', `Direktif ${d.name} duplikat. Browser hanya memakai yang pertama.`, 'Gabungkan menjadi satu direktif.');
    seen.add(d.name);
    if (!KNOWN_DIRS.includes(d.name)) add('rendah', `Direktif "${d.name}" tidak dikenali.`, 'Periksa ejaan.');
    const scripty = d.name === 'script-src' || d.name === 'default-src';
    for (const s of d.sources) {
      const t = s.toLowerCase();
      if (t === "'unsafe-inline'") add(scripty ? 'tinggi' : 'sedang', `${d.name}: 'unsafe-inline' mengizinkan skrip atau gaya inline, melemahkan perlindungan XSS.`, "Pakai nonce atau hash, lalu hapus 'unsafe-inline'.");
      else if (t === "'unsafe-eval'") add(scripty ? 'tinggi' : 'sedang', `${d.name}: 'unsafe-eval' mengizinkan eval() dan sejenisnya.`, 'Hindari eval, new Function(), dan setTimeout dengan string.');
      else if (t === '*') add('tinggi', `${d.name}: wildcard (*) mengizinkan sumber dari mana saja.`, 'Ganti dengan daftar domain spesifik atau \'self\'.');
      else if (t === 'data:') add(d.name === 'script-src' || d.name === 'default-src' ? 'tinggi' : 'rendah', `${d.name}: data: bisa dipakai untuk menyelundupkan konten.`, 'Hapus data: dari script-src, dan batasi img-src bila perlu.');
      else if (t.startsWith('http:')) add('sedang', `${d.name}: ${s} memakai HTTP tanpa enkripsi.`, 'Gunakan https:.');
      else if (t === 'https:' && scripty) add('sedang', `${d.name}: https: mengizinkan skrip dari host HTTPS mana pun.`, 'Sebutkan domain spesifik.');
      else if (t === 'blob:' && scripty) add('sedang', `${d.name}: blob: bisa memuat skrip dari objek blob.`, 'Hapus blob: dari script-src jika tidak diperlukan.');
    }
  }
  if (!has('default-src')) add('tinggi', 'Tidak ada default-src: sumber yang tidak didefinisikan dibiarkan tanpa batas.', "Tambahkan default-src 'self' atau 'none'.");
  if (!has('script-src') && !has('default-src')) add('tinggi', 'Tidak ada script-src maupun default-src: skrip tidak dibatasi.', "Tambahkan script-src 'self'.");
  const def = get('default-src');
  if (!has('object-src') && !(def && def.length === 1 && def[0] === "'none'")) add('sedang', 'object-src tidak diatur: plugin atau object bisa dimuat.', "Tambahkan object-src 'none'.");
  if (!has('base-uri')) add('sedang', 'base-uri tidak diatur: tag <base> bisa mengubah lokasi relatif skrip.', "Tambahkan base-uri 'self' atau 'none'.");
  if (!has('frame-ancestors')) add('sedang', 'frame-ancestors tidak diatur: halaman bisa di-iframe (clickjacking).', "Tambahkan frame-ancestors 'self' atau 'none'. Hanya berlaku lewat header HTTP.");
  if (!has('form-action')) add('rendah', 'form-action tidak diatur: form bisa dikirim ke domain lain.', "Tambahkan form-action 'self'.");

  const order = { tinggi: 0, sedang: 1, rendah: 2 };
  f.sort((a, b) => order[a.sev] - order[b.sev]);
  return { dirs, findings: f };
}

const SEV_CLS = { tinggi: 'bad', sedang: 'warn', rendah: 'mute' };

function cspValidatorCard() {
  const ta = el('textarea', { 'aria-label': 'CSP yang akan diaudit', spellcheck: 'false', placeholder: "default-src 'self'; script-src 'self' 'unsafe-inline'" });
  const res = el('div', { 'aria-live': 'polite' });
  const run = () => {
    res.replaceChildren();
    if (!ta.value.trim()) return;
    const { dirs, findings } = auditCSP(ta.value);
    const counts = { tinggi: 0, sedang: 0, rendah: 0 };
    findings.forEach((x) => counts[x.sev]++);
    res.append(
      el('p', {}, `Temuan: ${counts.tinggi} tinggi, ${counts.sedang} sedang, ${counts.rendah} rendah.`),
      card(el('h3', {}, 'Direktif yang terbaca'), kvTable(dirs.map((d) => [d.name, d.sources.join(' ') || '(tanpa sumber)']))),
      findings.length
        ? el('div', {}, ...findings.map((x) => el('div', { class: 'item' }, el('h3', {}, badge(x.sev, SEV_CLS[x.sev])), el('p', {}, x.msg), el('p', { class: 'mono' }, 'Perbaikan: ', x.fix))))
        : card(el('p', { class: 'ok' }, 'Tidak ada temuan dari pemeriksaan ini. Tetap uji di browser.')));
  };
  ta.addEventListener('input', run);
  return card(el('h3', {}, 'Validator CSP'), field('CSP yang ada (isi header Content-Security-Policy)', ta),
    el('div', { class: 'row' }, sampleBtn(() => { ta.value = WEAK_CSP; run(); }), clearBtn(() => { ta.value = ''; run(); })), res);
}

function renderCsp() {
  const state = new Map(ALL_DIRS.map((n) => [n, { on: false, src: [] }]));
  const hdrOut = el('textarea', { readonly: true, 'aria-label': 'Header CSP hasil' });
  const metaOut = el('textarea', { readonly: true, 'aria-label': 'Tag meta CSP hasil' });
  const note = el('p', { class: 'warn' });
  const rows = el('div', { class: 'grid' });

  const update = () => {
    const csp = buildCsp(state);
    hdrOut.value = csp;
    metaOut.value = `<meta http-equiv="Content-Security-Policy" content="${csp.replace(/[&"<>]/g, (c) => ({ '&': '&amp;', '"': '&quot;', '<': '&lt;', '>': '&gt;' }[c]))}">`;
    note.textContent = state.get('frame-ancestors').on ? 'Catatan: frame-ancestors hanya berfungsi di header HTTP, tidak di tag meta.' : '';
  };
  const drawRows = () => rows.replaceChildren(...ALL_DIRS.map((n) => dirRow(n, state.get(n), update)));
  const applyPreset = (name) => {
    const p = CSP_PRESETS[name];
    for (const n of ALL_DIRS) {
      const s = state.get(n);
      s.on = !!p[n];
      s.src = p[n] ? [...p[n]] : [];
    }
    drawRows();
    update();
  };

  const custom = el('input', { type: 'text', 'aria-label': 'Sumber kustom (domain, hash, atau nonce)', placeholder: "contoh: https://cdn.example.com atau 'sha256-...'" });
  const cdir = el('select', { 'aria-label': 'Direktif tujuan' }, ...ALL_DIRS.map((n) => el('option', { value: n }, n)));
  const addBtn = el('button', { type: 'button', onclick: () => {
    const toks = custom.value.trim().split(/\s+/).filter(Boolean);
    if (!toks.length) return;
    const s = state.get(cdir.value);
    s.on = true;
    for (const t of toks) if (!s.src.includes(t)) s.src.push(t);
    custom.value = '';
    drawRows(); update();
  } }, 'Tambah');
  const nonceBtn = el('button', { type: 'button', onclick: () => {
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    custom.value = `'nonce-${bytesToB64(b)}'`;
    cdir.value = 'script-src';
    toast('Nonce dibuat. Tambahkan ke script-src, lalu pasang di <script nonce="...">.');
  } }, 'Buat nonce acak');

  applyPreset('seimbang');
  return el('div', {},
    ...head('CSP Builder & Validator', 'Susun Content-Security-Policy dengan preset, atau audit CSP yang sudah ada.'),
    card(el('h3', {}, 'Builder'),
      el('div', { class: 'row' },
        el('button', { type: 'button', onclick: () => applyPreset('ketat') }, 'Preset Ketat'),
        el('button', { type: 'button', onclick: () => applyPreset('seimbang') }, 'Preset Seimbang'),
        el('button', { type: 'button', onclick: () => applyPreset('longgar') }, 'Preset Longgar')),
      rows,
      el('div', { class: 'row' }, custom, cdir, addBtn, nonceBtn)),
    card(el('h3', {}, 'Hasil'),
      field('Header HTTP', hdrOut), el('div', { class: 'row' }, copyBtn(() => hdrOut.value)),
      field('Tag meta (tanpa frame-ancestors)', metaOut), el('div', { class: 'row' }, copyBtn(() => metaOut.value)),
      note),
    cspValidatorCard());
}

mount(renderCsp);
