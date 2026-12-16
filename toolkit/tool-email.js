/* Tool: Email Header */
/* ===== TOOL 4: Email Header Analyzer ===== */
const SAMPLE_EMAIL = [
  'Received: from mail.mailbox-relay.example (mail.mailbox-relay.example [198.51.100.25]) by mx.example.org with ESMTPS; Wed, 16 Dec 2026 08:02:11 +0000',
  'Received: from localhost (unknown [203.0.113.7]) by mail.mailbox-relay.example; Wed, 16 Dec 2026 08:00:02 +0000',
  'Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=bank-verify.example; dkim=none; dmarc=fail header.from=bank-verify.example',
  'Return-Path: <bounce@mailbox-relay.example>',
  '"bank.example" <alert@bank-verify.example>',
  'From: "bank.example" <alert@bank-verify.example>',
  'Reply-To: collector@mailbox-relay.example',
  'To: kamu@example.org',
  'Subject: Peringatan: verifikasi akun Anda segera',
  'Date: Wed, 16 Dec 2026 08:02:12 +0000',
  'Message-ID: <abc123@mailbox-relay.example>',
].join('\n');

function unfoldHeaders(raw) {
  const text = raw.replace(/\r\n?/g, '\n');
  const sep = text.search(/\n\n/);
  const block = sep >= 0 ? text.slice(0, sep) : text;
  const map = new Map();
  let last = null;
  for (const line of block.split('\n')) {
    if (/^[ \t]/.test(line) && last) { last.v += ' ' + line.trim(); continue; }
    const i = line.indexOf(':');
    if (i <= 0) { last = null; continue; }
    const n = line.slice(0, i).trim().toLowerCase();
    const e = { n, v: line.slice(i + 1).trim() };
    if (!map.has(n)) map.set(n, []);
    map.get(n).push(e);
    last = e;
  }
  return map;
}

// Dekode RFC 2047 (=?UTF-8?B?...?= dan =?UTF-8?Q?...?=)
function decodeWords(s) {
  return s.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (_, cs, enc, txt) => {
    try {
      if (enc.toUpperCase() === 'B') return new TextDecoder(cs).decode(b64ToBytes(txt));
      const raw = txt.replace(/_/g, ' ').replace(/=([0-9A-F]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)));
      return new TextDecoder(cs).decode(Uint8Array.from(raw, (c) => c.charCodeAt(0)));
    } catch { return txt; }
  });
}

function parseAddr(v) {
  if (!v) return { name: '', addr: '' };
  const m = v.match(/^\s*"?([^"<]*?)"?\s*<([^>]+)>/);
  if (m) return { name: m[1].trim(), addr: m[2].trim() };
  const b = v.match(/[^\s<>,;]+@[^\s<>,;]+/);
  return { name: '', addr: b ? b[0] : v.trim() };
}
const domainOf = (a) => { const i = a.lastIndexOf('@'); return i < 0 ? '' : a.slice(i + 1).toLowerCase().replace(/[>\s]/g, ''); };
const sameDomain = (a, b) => a === b || a.endsWith('.' + b) || b.endsWith('.' + a);

function parseHop(v) {
  const semi = v.lastIndexOf(';');
  const head = semi >= 0 ? v.slice(0, semi) : v;
  const dateStr = semi >= 0 ? v.slice(semi + 1).replace(/\(.*?\)/g, '').trim() : '';
  const from = (head.match(/\bfrom\s+(\S+)/i) || [])[1] || '?';
  const by = (head.match(/\bby\s+(\S+)/i) || [])[1] || '?';
  const fromPart = head.split(/\bby\s/i)[0] || '';
  const ip = (fromPart.match(/\[(\d{1,3}(?:\.\d{1,3}){3})\]/) || fromPart.match(/\[([0-9a-f:]{2,})\]/i) || [])[1] || null;
  const t = dateStr ? Date.parse(dateStr) : NaN;
  return { from, by, ip, time: isNaN(t) ? null : t, delay: null };
}

function analyzeEmail(raw) {
  const map = unfoldHeaders(raw);
  const h = (n) => (map.get(n) || [])[0]?.v || '';
  const all = (n) => (map.get(n) || []).map((e) => e.v);

  // Jalur pengiriman: header Received dibaca dari yang terbaru, lalu dibalik
  const hops = all('received').reverse().map(parseHop);
  for (let i = 1; i < hops.length; i++) {
    if (hops[i].time !== null && hops[i - 1].time !== null) hops[i].delay = (hops[i].time - hops[i - 1].time) / 1000;
  }

  // Hasil autentikasi
  const ar = all('authentication-results').join(' ');
  const rspf = (all('received-spf')[0] || '').trim().split(/[\s,;]+/)[0] || '';
  const spf = ((ar.match(/\bspf=(\w+)/i) || [])[1] || rspf || '').toLowerCase() || null;
  const dkim = ((ar.match(/\bdkim=(\w+)/i) || [])[1] || '').toLowerCase() || null;
  const dmarc = ((ar.match(/\bdmarc=(\w+)/i) || [])[1] || '').toLowerCase() || null;
  const dkimSigs = all('dkim-signature').map((v) => ({
    d: (v.match(/(?:^|;)\s*d=([^;\s]+)/i) || [])[1] || '?',
    s: (v.match(/(?:^|;)\s*s=([^;\s]+)/i) || [])[1] || '?',
  }));

  // Alamat
  const from = parseAddr(h('from'));
  const reply = parseAddr(h('reply-to'));
  const rp = parseAddr(h('return-path'));
  const fromDom = domainOf(from.addr);
  const rpDom = domainOf(rp.addr);
  const rtDom = domainOf(reply.addr);

  // Sinyal phishing (heuristik)
  const sig = [];
  const add = (w, sev, msg) => sig.push({ w, sev, msg });
  if (!fromDom) add(10, 'sedang', 'Header From tidak punya alamat yang valid.');
  if (reply.addr && rtDom && fromDom && !sameDomain(rtDom, fromDom)) add(25, 'tinggi', `Reply-To (${rtDom}) berbeda dari domain From (${fromDom}). Balasan diarahkan ke domain lain.`);
  if (rpDom && fromDom && !sameDomain(rpDom, fromDom)) add(15, 'sedang', `Return-Path (${rpDom}) berbeda dari domain From. Bisa wajar untuk layanan kirim massal, tapi perlu dicek.`);
  for (const [k, v, w] of [['SPF', spf, 20], ['DKIM', dkim, 20], ['DMARC', dmarc, 25]]) {
    if (v === 'fail' || v === 'permerror') add(w, 'tinggi', `${k} gagal (${v}).`);
    else if (!v || v === 'none') add(5, 'rendah', `${k} tidak ditemukan atau none.`);
  }
  for (const d of new Set((from.name.match(/[a-z0-9-]+(?:\.[a-z0-9-]+)+/gi) || []).map((x) => x.toLowerCase()))) {
    if (fromDom && !sameDomain(d, fromDom)) add(30, 'tinggi', `Nama pengirim menyebut "${d}", tapi alamat sebenarnya dari ${fromDom}. Pola umum untuk meniru merek.`);
  }
  const mid = (h('message-id') || '').match(/@([^>\s]+)/);
  if (mid && fromDom && !sameDomain(mid[1].toLowerCase(), fromDom)) add(5, 'rendah', `Domain Message-ID (${mid[1]}) berbeda dari From. Sering terjadi pada layanan pihak ketiga.`);
  const dt = h('date');
  const dts = dt ? Date.parse(dt.replace(/\(.*?\)/g, '')) : NaN;
  if (!dt) add(15, 'sedang', 'Header Date tidak ada.');
  else if (isNaN(dts)) add(10, 'sedang', 'Format Date tidak bisa dibaca.');
  else {
    const diff = dts - Date.now();
    if (diff > 7 * 864e5) add(10, 'sedang', 'Tanggal di masa depan (lebih dari 7 hari).');
    else if (diff < -365 * 864e5) add(10, 'rendah', 'Tanggal lebih dari setahun lalu. Bisa email lama yang dikirim ulang.');
  }
  if (hops.length > 10) add(10, 'sedang', `Jalur ${hops.length} hop, tidak biasa untuk email normal.`);
  if (hops.some((x) => x.delay !== null && x.delay < 0)) add(10, 'sedang', 'Ada hop dengan waktu terbalik. Bisa karena jam server berbeda, atau header dipalsukan.');

  const score = Math.min(100, sig.reduce((a, s) => a + s.w, 0));
  const level = score < 20 ? 'rendah' : score < 50 ? 'sedang' : 'tinggi';
  return { h, from, reply, rp, fromDom, hops, spf, dkim, dmarc, dkimSigs, sig, score, level };
}

function renderEmail() {
  const ta = el('textarea', { 'aria-label': 'Header email mentah', spellcheck: 'false', placeholder: 'Received: from ...\nFrom: ...\nSubject: ...' });
  const res = el('div', { 'aria-live': 'polite' });
  const run = () => {
    res.replaceChildren();
    if (!ta.value.trim()) { res.append(el('p', { class: 'mute' }, 'Tempel header email mentah (File > Show original).')); return; }
    const r = analyzeEmail(ta.value);
    const authCls = (v) => (v === 'pass' ? 'ok' : v === 'fail' || v === 'permerror' ? 'bad' : 'mute');
    const LVL = { rendah: 'ok', sedang: 'warn', tinggi: 'bad' };
    const sevCls = { tinggi: 'bad', sedang: 'warn', rendah: 'mute' };
    res.append(
      card(el('h3', {}, 'Ringkasan'), kvTable([
        ['From', `${decodeWords(r.from.name)} <${r.from.addr}>`],
        ['To', decodeWords(r.h('to'))],
        ['Subject', decodeWords(r.h('subject'))],
        ['Date', r.h('date')],
        ['Message-ID', r.h('message-id')],
        ['Return-Path', r.rp.addr || '(kosong)'],
        ['Reply-To', r.reply.addr || '(tidak ada)'],
      ])),
      card(el('h3', {}, `Jalur pengiriman (${r.hops.length} hop)`),
        r.hops.length ? r.hops.map((hp, i) => el('div', { class: 'item' },
          el('h3', {}, `Hop ${i + 1}: ${hp.from} → ${hp.by}`),
          el('p', { class: 'mono' }, `IP: ${hp.ip || 'tidak terdeteksi'} · waktu: ${hp.time ? new Date(hp.time).toLocaleString('id-ID') : '?'}`),
          el('p', {}, i === 0 ? 'Titik awal pengiriman.' : hp.delay === null ? 'Delay: tidak bisa dihitung.' : el('span', { class: hp.delay < 0 ? 'warn' : '' }, `Delay dari hop sebelumnya: ${hp.delay} detik`))))
          : el('p', { class: 'mute' }, 'Header Received tidak ditemukan.')),
      card(el('h3', {}, 'Hasil autentikasi'), kvTable([
        ['SPF', r.spf ? badge(r.spf, authCls(r.spf)) : badge('none', 'mute')],
        ['DKIM', r.dkim ? badge(r.dkim, authCls(r.dkim)) : badge('none', 'mute')],
        ['DMARC', r.dmarc ? badge(r.dmarc, authCls(r.dmarc)) : badge('none', 'mute')],
        ['DKIM-Signature', r.dkimSigs.length ? r.dkimSigs.map((x) => `d=${x.d} s=${x.s}`).join(' | ') : '(tidak ada)'],
      ])),
      card(el('h3', {}, 'Sinyal phishing'),
        el('p', {}, 'Skor risiko: ', el('strong', {}, `${r.score}/100`), ' · tingkat ', badge(r.level, LVL[r.level])),
        r.sig.length ? r.sig.map((s) => el('div', { class: 'item' }, el('p', {}, badge(s.sev, sevCls[s.sev]), ' ', s.msg)))
          : el('p', { class: 'ok' }, 'Tidak ada sinyal mencurigakan dari pemeriksaan ini.'),
        el('p', { class: 'mute' }, 'Ini heuristik, bukan kepastian. Email sah pun bisa memicu sebagian sinyal, misalnya dari layanan kirim massal.')));
  };
  ta.addEventListener('input', run);
  return el('div', {},
    ...head('Email Header Analyzer', 'Baca jalur pengiriman, hasil SPF, DKIM, DMARC, dan sinyal phishing dari header email mentah.'),
    card(field('Header email mentah', ta),
      el('div', { class: 'row' }, sampleBtn(() => { ta.value = SAMPLE_EMAIL; run(); }), clearBtn(() => { ta.value = ''; run(); }))),
    res);
}

mount(renderEmail);
