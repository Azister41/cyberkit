'use strict';
/* ===== Utilitas bersama ===== */
const $ = (s, r = document) => r.querySelector(s);

// Membuat elemen tanpa innerHTML: teks selalu lewat textContent
function el(tag, props, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') n.className = v;
    else if (k === 'value' || k === 'checked') n[k] = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of kids.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

const SVG_NS = 'http://www.w3.org/2000/svg';
function svg(tag, attrs) {
  const n = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
  return n;
}

let toastTimer;
function toast(msg, type = 'ok') {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast show' + (type === 'err' ? ' err' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 2400);
}

async function copyText(text) {
  if (!text) { toast('Tidak ada yang disalin', 'err'); return; }
  try {
    await navigator.clipboard.writeText(text);
    toast('Disalin');
  } catch {
    // Fallback untuk browser yang menolak Clipboard API
    const t = el('textarea', {});
    t.value = text;
    document.body.append(t);
    t.select();
    const ok = document.execCommand('copy');
    t.remove();
    toast(ok ? 'Disalin' : 'Gagal menyalin', ok ? 'ok' : 'err');
  }
}

const copyBtn = (get) => el('button', { type: 'button', onclick: () => copyText(get()) }, 'Salin');
const clearBtn = (fn) => el('button', { type: 'button', onclick: fn }, 'Hapus');
const sampleBtn = (fn) => el('button', { type: 'button', class: 'pri', onclick: fn }, 'Contoh data');

let uid = 0;
function field(labelText, control) {
  if (!control.id) control.id = 'f' + (++uid);
  return el('div', { class: 'field' }, el('label', { for: control.id }, labelText), control);
}
const card = (...kids) => el('section', { class: 'card' }, ...kids);
const head = (title, lead) => [el('h2', { tabindex: '-1' }, title), el('p', { class: 'lead' }, lead)];
const badge = (text, cls) => el('span', { class: `badge ${cls}` }, text);
function kvTable(rows) {
  return el('table', {}, ...rows.map(([k, v]) => el('tr', {}, el('th', {}, k), el('td', { class: 'mono' }, v))));
}

// Konversi byte <-> teks
function bytesToB64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}
function b64ToBytes(s) {
  const bin = atob(s);
  const b = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
  return b;
}
function concat(...arrs) {
  const parts = arrs.map((a) => (a instanceof Uint8Array ? a : Uint8Array.from(a)));
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
const hexColon = (bytes) => Array.from(bytes, (x) => x.toString(16).padStart(2, '0')).join(':');
function bytesToText(bytes) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
  catch { throw new Error('Hasil bukan teks UTF-8 yang valid (mungkin data biner).'); }
}


function parseCSP(str) {
  const out = [];
  for (const part of str.split(';')) {
    const t = part.trim();
    if (!t) continue;
    const [name, ...sources] = t.split(/\s+/);
    out.push({ name: name.toLowerCase(), sources });
  }
  return out;
}
const cspMap = (dirs) => new Map(dirs.map((d) => [d.name, d.sources]));

/* ===== Navigasi & tema (dipakai semua halaman) ===== */
const TOOLS = [
  { id: 'encoder', name: 'Encoder/Decoder', file: 'encoder.html' },
  { id: 'headers', name: 'Security Headers', file: 'headers.html' },
  { id: 'csp', name: 'CSP Builder', file: 'csp.html' },
  { id: 'email', name: 'Email Header', file: 'email.html' },
  { id: 'cvss', name: 'CVSS Calculator', file: 'cvss.html' },
  { id: 'totp', name: 'TOTP', file: 'totp.html' },
  { id: 'cert', name: 'CSR / X.509', file: 'cert.html' },
];

// Timer atau sumber daya yang harus dihentikan saat pindah halaman
let teardown = null;
window.addEventListener('pagehide', () => { if (teardown) teardown(); });

// Dipanggil dari file tool: pasang hasil render ke <main>
function mount(render) {
  const main = $('#main');
  try {
    main.replaceChildren(render());
    main.querySelector('h2')?.focus({ preventScroll: true });
  } catch (e) {
    // Jangan biarkan halaman kosong diam-diam: tampilkan penyebab error
    main.replaceChildren(el('div', { class: 'card', role: 'alert' },
      el('h3', { class: 'bad' }, 'Tool gagal dimuat'),
      el('p', { class: 'mono' }, String(e && e.message ? e.message : e))));
  }
}

function buildNav() {
  const cur = document.body.dataset.tool;
  for (const t of TOOLS) {
    const a1 = el('a', { href: t.file, 'data-id': t.id }, t.name);
    const a2 = el('a', { href: t.file, 'data-id': t.id }, t.name);
    if (t.id === cur) { a1.setAttribute('aria-current', 'page'); a2.setAttribute('aria-current', 'page'); }
    $('#tabs').append(a1);
    $('#side').append(a2);
  }
}

function setTheme(mode) {
  document.documentElement.dataset.theme = mode;
  $('#theme').textContent = mode === 'dark' ? 'Tema terang' : 'Tema gelap';
}

$('#theme').addEventListener('click', () => {
  const cur = document.documentElement.dataset.theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  setTheme(cur === 'dark' ? 'light' : 'dark');
});

buildNav();
setTheme(matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
