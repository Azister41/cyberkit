/* Tool: TOTP */
/* ===== TOOL 6: TOTP Generator (RFC 6238) ===== */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function b32decode(s) {
  const t = s.replace(/[\s=-]/g, '').toUpperCase();
  if (!t) throw new Error('Secret kosong.');
  let bits = 0, val = 0;
  const out = [];
  for (const c of t) {
    const i = B32.indexOf(c);
    if (i < 0) throw new Error(`Karakter "${c}" tidak valid di Base32 (gunakan A–Z dan 2–7).`);
    val = ((val << 5) | i) & 0xffffff;
    bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(out);
}

function b32encode(bytes) {
  let bits = 0, val = 0, out = '';
  for (const b of bytes) {
    val = ((val << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}

async function totpAt(key, counter, digits, algo) {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: algo }, false, ['sign']);
  const buf = new ArrayBuffer(8);
  const dv = new DataView(buf);
  dv.setUint32(0, Math.floor(counter / 4294967296));
  dv.setUint32(4, counter % 4294967296);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', k, buf));
  const o = sig[sig.length - 1] & 0xf; // dynamic truncation
  const bin = ((sig[o] & 0x7f) << 24 | sig[o + 1] << 16 | sig[o + 2] << 8 | sig[o + 3]) >>> 0;
  return String(bin % 10 ** digits).padStart(digits, '0');
}

function renderTotp() {
  const st = { digits: 6, period: 30, algo: 'SHA-1', key: null };
  const secIn = el('input', { type: 'text', 'aria-label': 'Secret Base32', autocomplete: 'off', autocapitalize: 'characters', spellcheck: 'false', placeholder: 'contoh: JBSWY3DPEHPK3PXP' });
  const err = el('p', { role: 'alert', class: 'bad' });
  const warn = el('p', { class: 'warn' });
  const codeEl = el('div', { class: 'totp-code mono', 'aria-live': 'polite', 'aria-label': 'Kode saat ini' }, '------');
  const nextEl = el('span', { class: 'mono' }, '------');
  const secs = el('span', { class: 'mute' }, '');
  const R = 24, CIRC = 2 * Math.PI * R;
  const arc = svg('circle', { cx: 30, cy: 30, r: R, fill: 'none', stroke: 'currentColor', 'stroke-width': 5, 'stroke-linecap': 'round', 'stroke-dasharray': CIRC, 'stroke-dashoffset': 0, transform: 'rotate(-90 30 30)' });
  const ring = svg('svg', { width: 60, height: 60, viewBox: '0 0 60 60', role: 'img', 'aria-label': 'Sisa waktu kode' });
  ring.append(svg('circle', { cx: 30, cy: 30, r: R, fill: 'none', stroke: 'var(--line)', 'stroke-width': 5 }), arc);

  let gen = 0, lastKey = '', timer = null;
  const fmt = (s) => (s.length === 6 ? s.slice(0, 3) + ' ' + s.slice(3) : s);

  const validate = () => {
    err.textContent = ''; warn.textContent = '';
    st.key = null;
    if (!crypto?.subtle) { err.textContent = 'Web Crypto tidak tersedia. Buka lewat HTTPS atau localhost.'; return; }
    if (!secIn.value.trim()) { codeEl.textContent = '------'; nextEl.textContent = '------'; return; }
    try {
      st.key = b32decode(secIn.value);
      if (st.key.length < 16) warn.textContent = 'Secret pendek (kurang dari 128 bit). Secret yang aman biasanya minimal 160 bit.';
    } catch (e) { err.textContent = e.message; codeEl.textContent = '------'; nextEl.textContent = '------'; }
  };

  const tick = async () => {
    if (!st.key) return;
    const now = Date.now() / 1000;
    const left = st.period - (now % st.period);
    arc.setAttribute('stroke-dashoffset', String(CIRC * (1 - left / st.period)));
    secs.textContent = `${Math.ceil(left)} detik lagi`;
    const c = Math.floor(now / st.period);
    const key = `${gen}-${c}`;
    if (key === lastKey) return;
    lastKey = key;
    const my = gen;
    try {
      const [cur, nxt] = await Promise.all([totpAt(st.key, c, st.digits, st.algo), totpAt(st.key, c + 1, st.digits, st.algo)]);
      if (my !== gen) return;
      codeEl.textContent = fmt(cur);
      nextEl.textContent = fmt(nxt);
    } catch (e) { err.textContent = 'Gagal menghitung kode: ' + e.message; }
  };

  const changed = () => { gen++; lastKey = ''; validate(); tick(); };
  secIn.addEventListener('input', changed);

  const sel = (opts, value, onchange, label) => {
    const s = el('select', { 'aria-label': label }, ...opts.map(([v, l]) => el('option', { value: v }, l)));
    s.value = String(value);
    s.addEventListener('change', () => { onchange(s.value); changed(); });
    return s;
  };
  const digitsSel = sel([['6', '6 digit'], ['8', '8 digit']], st.digits, (v) => { st.digits = Number(v); }, 'Jumlah digit');
  const periodSel = sel([['30', '30 detik'], ['60', '60 detik']], st.period, (v) => { st.period = Number(v); }, 'Periode');
  const algoSel = sel([['SHA-1', 'SHA-1'], ['SHA-256', 'SHA-256'], ['SHA-512', 'SHA-512']], st.algo, (v) => { st.algo = v; }, 'Algoritma');

  const randomBtn = el('button', { type: 'button', onclick: () => {
    const b = new Uint8Array(20);
    crypto.getRandomValues(b);
    secIn.value = b32encode(b);
    changed();
    toast('Secret acak dibuat (160 bit)');
  } }, 'Buat secret acak');

  timer = setInterval(tick, 250);
  teardown = () => clearInterval(timer);
  validate();
  tick();

  return el('div', {},
    ...head('TOTP Generator', 'Kode sekali pakai RFC 6238 dengan Web Crypto. Secret tidak disimpan dan tidak dikirim.'),
    card(
      el('p', { class: 'warn' }, 'Jangan memasukkan secret akun produksi di perangkat yang tidak tepercaya. Secret hilang saat halaman ditutup.'),
      field('Secret (Base32)', secIn),
      el('div', { class: 'row' }, randomBtn, sampleBtn(() => { secIn.value = 'JBSWY3DPEHPK3PXP'; changed(); }), clearBtn(() => { secIn.value = ''; changed(); })),
      el('div', { class: 'row' }, field('Digit', digitsSel), field('Periode', periodSel), field('Algoritma', algoSel)),
      err, warn),
    card(
      el('div', { class: 'row spread' },
        el('div', {}, codeEl, secs),
        ring),
      el('p', {}, 'Kode berikutnya: ', nextEl)));
}

mount(renderTotp);
