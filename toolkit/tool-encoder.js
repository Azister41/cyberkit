/* Tool: Encoder/Decoder */
/* ===== TOOL 1: Encoder / Decoder ===== */
const ENC_SAMPLE = 'Halo dunia 👋 — ünïcode & <tag>';
const SCHEMES = [['base64', 'Base64'], ['base64url', 'Base64URL'], ['url', 'URL (percent-encoding)'], ['html', 'HTML entities'], ['hex', 'Hex (UTF-8)']];
const HTML_ENT = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

function encodeTool(scheme, s) {
  const utf8 = new TextEncoder().encode(s);
  switch (scheme) {
    case 'base64': return bytesToB64(utf8);
    case 'base64url': return bytesToB64(utf8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    case 'url': return encodeURIComponent(s);
    case 'html': return s.replace(/[&<>"']/g, (c) => HTML_ENT[c]);
    case 'hex': return Array.from(utf8, (b) => b.toString(16).padStart(2, '0')).join(' ');
  }
  return s;
}

function decodeTool(scheme, s) {
  switch (scheme) {
    case 'base64':
    case 'base64url': {
      let t = s.replace(/\s+/g, '');
      if (scheme === 'base64url') t = t.replace(/-/g, '+').replace(/_/g, '/');
      if (t.length % 4 === 1 || !/^[A-Za-z0-9+/]*={0,2}$/.test(t)) throw new Error('Input bukan Base64 yang valid.');
      t = t.padEnd(t.length + ((4 - (t.length % 4)) % 4), '=');
      return bytesToText(b64ToBytes(t));
    }
    case 'url':
      try { return decodeURIComponent(s); }
      catch { throw new Error('Input URL tidak valid, misalnya ada % tanpa dua digit hex.'); }
    case 'html': {
      // DOMParser tidak mengeksekusi skrip; hanya dipakai untuk membaca entity
      const doc = new DOMParser().parseFromString(s, 'text/html');
      return doc.documentElement.textContent;
    }
    case 'hex': {
      const t = s.replace(/[\s:]/g, '');
      if (!/^([0-9a-fA-F]{2})*$/.test(t)) throw new Error('Hex harus berpasangan 2 digit dan hanya berisi 0-9, a-f.');
      const b = new Uint8Array(t.length / 2);
      for (let i = 0; i < b.length; i++) b[i] = parseInt(t.substr(i * 2, 2), 16);
      return bytesToText(b);
    }
  }
  return s;
}

function renderEncoder() {
  const st = { mode: 'encode', scheme: 'base64' };
  const inp = el('textarea', { 'aria-label': 'Input', spellcheck: 'false' });
  const out = el('textarea', { readonly: true, 'aria-label': 'Output hasil' });
  const err = el('p', { role: 'alert', class: 'bad' });
  const modeSel = el('select', { 'aria-label': 'Mode' }, el('option', { value: 'encode' }, 'Encode'), el('option', { value: 'decode' }, 'Decode'));
  const schSel = el('select', { 'aria-label': 'Skema' }, ...SCHEMES.map(([v, l]) => el('option', { value: v }, l)));

  function run() {
    err.textContent = '';
    if (!inp.value) { out.value = ''; return; }
    try {
      out.value = st.mode === 'encode' ? encodeTool(st.scheme, inp.value) : decodeTool(st.scheme, inp.value);
    } catch (e) {
      out.value = '';
      err.textContent = e.message;
    }
  }
  modeSel.addEventListener('change', () => { st.mode = modeSel.value; run(); });
  schSel.addEventListener('change', () => { st.scheme = schSel.value; run(); });
  inp.addEventListener('input', run);

  return el('div', {},
    ...head('Encoder / Decoder', 'Encode dan decode Base64, URL, HTML entities, dan Hex dengan dukungan UTF-8 penuh.'),
    card(
      el('div', { class: 'row' }, field('Mode', modeSel), field('Skema', schSel)),
      field('Input', inp),
      el('div', { class: 'row' },
        el('button', { type: 'button', onclick: () => {
          st.mode = st.mode === 'encode' ? 'decode' : 'encode';
          modeSel.value = st.mode;
          inp.value = out.value;
          run();
        } }, 'Tukar input/output'),
        copyBtn(() => out.value),
        clearBtn(() => { inp.value = ''; run(); }),
        sampleBtn(() => { inp.value = st.mode === 'encode' ? ENC_SAMPLE : encodeTool(st.scheme, ENC_SAMPLE); run(); })),
      err,
      field('Output', out)));
}

mount(renderEncoder);
