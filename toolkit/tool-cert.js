/* Tool: CSR / X.509 */
/* ===== TOOL 7: CSR / X.509 Decoder ===== */
const OID = {
  '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.5': 'serialNumber', '1.2.840.113549.1.9.1': 'emailAddress',
  '1.2.840.113549.1.1.1': 'RSA', '1.2.840.113549.1.1.5': 'sha1WithRSA', '1.2.840.113549.1.1.11': 'sha256WithRSA', '1.2.840.113549.1.1.12': 'sha384WithRSA', '1.2.840.113549.1.1.13': 'sha512WithRSA',
  '1.2.840.10045.2.1': 'EC', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256', '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519', '1.3.101.110': 'X25519', '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521',
  '2.5.29.14': 'Subject Key Identifier', '2.5.29.15': 'Key Usage', '2.5.29.17': 'Subject Alternative Name', '2.5.29.19': 'Basic Constraints', '2.5.29.35': 'Authority Key Identifier', '2.5.29.37': 'Extended Key Usage',
  '1.2.840.113549.1.9.14': 'Extension Request',
};
const EKU = { '1.3.6.1.5.5.7.3.1': 'TLS Web Server', '1.3.6.1.5.5.7.3.2': 'TLS Web Client', '1.3.6.1.5.5.7.3.3': 'Code Signing', '1.3.6.1.5.5.7.3.4': 'Email Protection' };
const KU_NAMES = ['digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment', 'keyAgreement', 'keyCertSign', 'cRLSign', 'encipherOnly', 'decipherOnly'];

// Parser DER minimal: membaca tag, panjang, dan nilai
function tlv(b, p) {
  if (p >= b.length) throw new Error('Data ASN.1 terpotong.');
  const tag = b[p];
  let q = p + 1;
  let len = b[q++];
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error('Panjang ASN.1 tidak didukung.');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[q++];
  }
  const vs = q, ve = q + len;
  if (ve > b.length) throw new Error('Panjang elemen ASN.1 melebihi data.');
  return { tag, vs, ve, next: ve };
}
const children = (b, n) => { const out = []; for (let p = n.vs; p < n.ve;) { const t = tlv(b, p); out.push(t); p = t.next; } return out; };
const vb = (b, n) => b.subarray(n.vs, n.ve);
const intOf = (bytes) => { let v = 0; for (const x of bytes) v = v * 256 + x; return v; };
function oidOf(b, n) {
  const x = vb(b, n);
  const arr = [];
  let v = 0;
  for (const c of x) { v = v * 128 + (c & 0x7f); if (!(c & 0x80)) { arr.push(v); v = 0; } }
  const first = arr[0];
  const a = first < 80 ? Math.floor(first / 40) : 2;
  return [a, first - a * 40, ...arr.slice(1)].join('.');
}
function strOf(b, n) {
  const bytes = vb(b, n);
  return n.tag === 0x1e ? new TextDecoder('utf-16be').decode(bytes) : new TextDecoder().decode(bytes);
}
function timeOf(b, n) {
  const s = strOf(b, n);
  let y, rest;
  if (n.tag === 0x17) { const yy = Number(s.slice(0, 2)); y = yy < 50 ? 2000 + yy : 1900 + yy; rest = s.slice(2); }
  else { y = Number(s.slice(0, 4)); rest = s.slice(4); }
  const f = [0, 2, 4, 6, 8].map((i) => Number(rest.slice(i, i + 2)));
  return new Date(Date.UTC(y, f[0] - 1, f[1], f[2], f[3], f[4] || 0));
}
function nameOf(b, n) {
  const parts = [];
  for (const rdn of children(b, n)) for (const atv of children(b, rdn)) {
    const [o, v] = children(b, atv);
    const oid = oidOf(b, o);
    parts.push(`${OID[oid] || oid}=${strOf(b, v)}`);
  }
  return parts.join(', ') || '(kosong)';
}
const sigName = (b, n) => { const oid = oidOf(b, children(b, n)[0]); return OID[oid] || oid; };

function spkiOf(b, spki) {
  const [alg, key] = children(b, spki);
  const ac = children(b, alg);
  const oid = oidOf(b, ac[0]);
  const kb = vb(b, key).subarray(1); // lewati byte "unused bits"
  if (oid === '1.2.840.113549.1.1.1') {
    const seq = tlv(kb, 0);
    const [mod] = children(kb, seq);
    const mb = vb(kb, mod);
    let i = 0;
    while (i < mb.length - 1 && mb[i] === 0) i++;
    return `RSA ${(mb.length - i) * 8} bit`;
  }
  if (oid === '1.2.840.10045.2.1') return `EC ${OID[oidOf(b, ac[1])] || oidOf(b, ac[1])}`;
  return OID[oid] || oid;
}

function decodeExt(oid, inner) {
  try {
    const n = tlv(inner, 0);
    switch (oid) {
      case '2.5.29.17': return children(inner, n).map((g) => {
        const v = vb(inner, g);
        if (g.tag === 0x82) return 'DNS:' + new TextDecoder().decode(v);
        if (g.tag === 0x81) return 'Email:' + new TextDecoder().decode(v);
        if (g.tag === 0x86) return 'URI:' + new TextDecoder().decode(v);
        if (g.tag === 0x87) return 'IP:' + (v.length === 4 ? [...v].join('.') : hexColon(v));
        return 'Lainnya';
      }).join(', ');
      case '2.5.29.15': {
        const v = vb(inner, n);
        const names = [];
        KU_NAMES.forEach((name, i) => { if (((v[1 + (i >> 3)] ?? 0) >> (7 - (i & 7))) & 1) names.push(name); });
        return names.join(', ') || '(kosong)';
      }
      case '2.5.29.19': {
        const k = children(inner, n);
        const ca = k.find((x) => x.tag === 0x01);
        const pl = k.find((x) => x.tag === 0x02);
        return `CA: ${ca && vb(inner, ca)[0] ? 'ya' : 'tidak'}` + (pl ? `, pathlen: ${intOf(vb(inner, pl))}` : '');
      }
      case '2.5.29.37': return children(inner, n).map((x) => EKU[oidOf(inner, x)] || oidOf(inner, x)).join(', ');
      case '2.5.29.14': return hexColon(vb(inner, n));
      default: return `(${inner.length} byte)`;
    }
  } catch { return '(gagal dibaca)'; }
}

function extsOf(b, seq) {
  return children(b, seq).map((e) => {
    const p = children(b, e);
    const oid = oidOf(b, p[0]);
    const crit = p.length === 3 && p[1].tag === 0x01 && vb(b, p[1])[0] !== 0;
    const val = vb(b, p[p.length - 1]);
    return { name: OID[oid] || oid, crit, text: decodeExt(oid, val) };
  });
}

function certInfo(der) {
  const [tbs] = children(der, tlv(der, 0));
  const k = children(der, tbs);
  let i = 0, version = 'v1';
  if (k[0].tag === 0xa0) { version = 'v' + (intOf(vb(der, children(der, k[0])[0])) + 1); i = 1; }
  const serial = k[i++], sigAlg = k[i++], issuer = k[i++], validity = k[i++], subject = k[i++], spki = k[i++];
  const exts = [];
  for (; i < k.length; i++) if (k[i].tag === 0xa3) exts.push(...extsOf(der, children(der, k[i])[0]));
  const [nb, na] = children(der, validity);
  return {
    version, serial: hexColon(vb(der, serial)), sigAlg: sigName(der, sigAlg),
    issuer: nameOf(der, issuer), subject: nameOf(der, subject),
    notBefore: timeOf(der, nb), notAfter: timeOf(der, na), key: spkiOf(der, spki), exts,
  };
}

function csrInfo(der) {
  const [info, sigA] = children(der, tlv(der, 0));
  const k = children(der, info);
  const exts = [];
  const attrs = k.find((x) => x.tag === 0xa0);
  if (attrs) for (const a of children(der, attrs)) {
    const [o, s] = children(der, a);
    if (oidOf(der, o) === '1.2.840.113549.1.9.14') exts.push(...extsOf(der, children(der, s)[0]));
  }
  return { subject: nameOf(der, k[1]), key: spkiOf(der, k[2]), sigAlg: sigName(der, sigA), exts };
}

function pemToDer(text) {
  const m = text.replace(/\r/g, '').match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]+?)-----END \1-----/);
  if (!m) throw new Error('Format PEM tidak ditemukan. Pastikan ada baris BEGIN dan END.');
  if (!['CERTIFICATE', 'CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST'].includes(m[1])) throw new Error(`Tipe PEM "${m[1]}" tidak didukung. Gunakan CERTIFICATE atau CERTIFICATE REQUEST.`);
  const b64 = m[2].replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) throw new Error('Isi PEM mengandung karakter yang bukan Base64.');
  try { return { label: m[1], der: b64ToBytes(b64) }; }
  catch { throw new Error('Isi PEM tidak bisa didekode sebagai Base64.'); }
}

async function fingerprint(der, algo) {
  return hexColon(new Uint8Array(await crypto.subtle.digest(algo, der))).toUpperCase();
}

async function viewCert(der) {
  const c = certInfo(der);
  const now = Date.now();
  const status = now < c.notBefore ? badge('Belum berlaku', 'warn') : now > c.notAfter ? badge('Kedaluwarsa', 'bad') : badge('Masih berlaku', 'ok');
  const days = Math.floor((c.notAfter - now) / 864e5);
  const sha1 = el('span', { class: 'mono' }, 'menghitung…');
  const sha256 = el('span', { class: 'mono' }, 'menghitung…');
  const extList = c.exts.map((x) => el('div', { class: 'item' }, el('h3', {}, x.name, x.crit ? ' ' : '', x.crit ? badge('critical', 'warn') : ''), el('p', { class: 'mono' }, x.text)));
  fingerprint(der, 'SHA-1').then((v) => { sha1.textContent = v; });
  fingerprint(der, 'SHA-256').then((v) => { sha256.textContent = v; });
  return el('div', {},
    card(el('h3', {}, 'Sertifikat X.509'), kvTable([
      ['Status', status],
      ['Versi', c.version],
      ['Subject', c.subject],
      ['Issuer', c.issuer],
      ['Serial number', c.serial],
      ['Berlaku dari', c.notBefore.toISOString()],
      ['Berlaku sampai', `${c.notAfter.toISOString()} (${days} hari lagi)`],
      ['Algoritma tanda tangan', c.sigAlg],
      ['Public key', c.key],
      ['SHA-1', sha1],
      ['SHA-256', sha256],
    ])),
    card(el('h3', {}, 'Ekstensi'), extList.length ? extList : el('p', { class: 'mute' }, 'Tidak ada ekstensi.')));
}

async function viewCsr(der) {
  const c = csrInfo(der);
  const sha1 = el('span', { class: 'mono' }, 'menghitung…');
  const sha256 = el('span', { class: 'mono' }, 'menghitung…');
  fingerprint(der, 'SHA-1').then((v) => { sha1.textContent = v; });
  fingerprint(der, 'SHA-256').then((v) => { sha256.textContent = v; });
  const extList = c.exts.map((x) => el('div', { class: 'item' }, el('h3', {}, x.name), el('p', { class: 'mono' }, x.text)));
  return el('div', {},
    card(el('h3', {}, 'Certificate Signing Request (CSR)'), kvTable([
      ['Subject', c.subject],
      ['Public key', c.key],
      ['Algoritma tanda tangan', c.sigAlg],
      ['SHA-1', sha1],
      ['SHA-256', sha256],
    ])),
    card(el('h3', {}, 'Ekstensi yang diminta'), extList.length ? extList : el('p', { class: 'mute' }, 'Tidak ada ekstensi yang diminta.')));
}

// Contoh CSR asli: kunci ECDSA P-256 dibuat di browser, lalu CSR dirakit dan ditandatangani
async function sampleCsrPem() {
  const lenBytes = (n) => {
    if (n < 128) return [n];
    const h = [];
    while (n > 0) { h.unshift(n & 255); n = Math.floor(n / 256); }
    return [0x80 | h.length, ...h];
  };
  const tlvEnc = (tag, ...parts) => { const body = concat(...parts); return concat([tag], lenBytes(body.length), body); };
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  const cn = new TextEncoder().encode('example.com');
  const atv = tlvEnc(0x30, [0x06, 0x03, 0x55, 0x04, 0x03], tlvEnc(0x0c, cn));
  const name = tlvEnc(0x30, tlvEnc(0x31, atv));
  const info = tlvEnc(0x30, [0x02, 0x01, 0x00], name, spki, [0xa0, 0x00]);
  const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, info));
  const derInt = (b) => { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; let v = b.slice(i); if (v[0] & 0x80) v = concat([0], v); return tlvEnc(0x02, v); };
  const sig = tlvEnc(0x30, derInt(raw.slice(0, 32)), derInt(raw.slice(32)));
  const alg = tlvEnc(0x30, [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
  const csr = tlvEnc(0x30, info, alg, tlvEnc(0x03, [0x00], sig));
  const b64 = bytesToB64(csr).match(/.{1,64}/g).join('\n');
  return `-----BEGIN CERTIFICATE REQUEST-----\n${b64}\n-----END CERTIFICATE REQUEST-----`;
}

function renderCert() {
  const ta = el('textarea', { 'aria-label': 'PEM sertifikat atau CSR', spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----' });
  const res = el('div', { 'aria-live': 'polite' });
  let token = 0;
  const run = async () => {
    const my = ++token;
    res.replaceChildren();
    if (!ta.value.trim()) return;
    try {
      if (!crypto?.subtle) throw new Error('Web Crypto tidak tersedia. Buka lewat HTTPS atau localhost.');
      const { label, der } = pemToDer(ta.value);
      const view = label.includes('REQUEST') ? await viewCsr(der) : await viewCert(der);
      if (my === token) res.append(view);
    } catch (e) {
      if (my === token) res.append(el('p', { role: 'alert', class: 'bad' }, e.message || String(e)));
    }
  };
  ta.addEventListener('input', run);
  return el('div', {},
    ...head('CSR / X.509 Decoder', 'Baca sertifikat atau CSR dari PEM. Parser ASN.1 DER dibuat sendiri tanpa library.'),
    card(field('PEM sertifikat atau CSR', ta),
      el('div', { class: 'row' },
        sampleBtn(async () => { ta.value = await sampleCsrPem(); run(); }),
        clearBtn(() => { ta.value = ''; run(); }))),
    res);
}

mount(renderCert);
