/* Tool: CVSS Calculator */
/* ===== TOOL 5: CVSS v3.1 Calculator ===== */
const CVSS_BASE = [
  { key: 'AV', name: 'Attack Vector', opts: [['N', 'Network'], ['A', 'Adjacent'], ['L', 'Local'], ['P', 'Physical']] },
  { key: 'AC', name: 'Attack Complexity', opts: [['L', 'Low'], ['H', 'High']] },
  { key: 'PR', name: 'Privileges Required', opts: [['N', 'None'], ['L', 'Low'], ['H', 'High']] },
  { key: 'UI', name: 'User Interaction', opts: [['N', 'None'], ['R', 'Required']] },
  { key: 'S', name: 'Scope', opts: [['U', 'Unchanged'], ['C', 'Changed']] },
  { key: 'C', name: 'Confidentiality', opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
  { key: 'I', name: 'Integrity', opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
  { key: 'A', name: 'Availability', opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
];
const CVSS_TEMP = [
  { key: 'E', name: 'Exploit Code Maturity', opts: [['X', 'Tidak didefinisikan'], ['U', 'Unproven'], ['P', 'Proof-of-concept'], ['F', 'Functional'], ['H', 'High']] },
  { key: 'RL', name: 'Remediation Level', opts: [['X', 'Tidak didefinisikan'], ['O', 'Official fix'], ['T', 'Temporary fix'], ['W', 'Workaround'], ['U', 'Unavailable']] },
  { key: 'RC', name: 'Report Confidence', opts: [['X', 'Tidak didefinisikan'], ['U', 'Unknown'], ['R', 'Reasonable'], ['C', 'Confirmed']] },
];
const TE = { X: 1, U: 0.91, P: 0.94, F: 0.97, H: 1 };
const TRL = { X: 1, O: 0.95, T: 0.96, W: 0.97, U: 1 };
const TRC = { X: 1, U: 0.92, R: 0.96, C: 1 };

// Pembulatan CVSS 3.1 (Appendix A): menghindari masalah pembulatan floating point
function roundup(x) {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

function cvssBase(m) {
  const changed = m.S === 'C';
  const av = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV];
  const ac = { L: 0.77, H: 0.44 }[m.AC];
  const pr = m.PR === 'N' ? 0.85 : m.PR === 'L' ? (changed ? 0.68 : 0.62) : (changed ? 0.5 : 0.27);
  const ui = m.UI === 'N' ? 0.85 : 0.62;
  const cia = { H: 0.56, L: 0.22, N: 0 };
  const iss = 1 - (1 - cia[m.C]) * (1 - cia[m.I]) * (1 - cia[m.A]);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const expl = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;
  return changed ? roundup(Math.min(1.08 * (impact + expl), 10)) : roundup(Math.min(impact + expl, 10));
}

function severityOf(s) {
  if (s === 0) return ['None', 'mute'];
  if (s < 4) return ['Low', 'ok'];
  if (s < 7) return ['Medium', 'warn'];
  if (s < 9) return ['High', 'bad'];
  return ['Critical', 'bad'];
}

function renderCvss() {
  const m = { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H', E: 'X', RL: 'X', RC: 'X' };
  const radios = {};
  const res = el('div', { 'aria-live': 'polite' });
  const vecIn = el('input', { type: 'text', 'aria-label': 'Vector string CVSS untuk diterapkan', spellcheck: 'false', placeholder: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' });
  const vecErr = el('p', { role: 'alert', class: 'bad' });

  const refresh = () => {
    const base = cvssBase(m);
    const temporal = roundup(base * TE[m.E] * TRL[m.RL] * TRC[m.RC]);
    const [sevName, sevCls] = severityOf(temporal);
    let vec = `CVSS:3.1/AV:${m.AV}/AC:${m.AC}/PR:${m.PR}/UI:${m.UI}/S:${m.S}/C:${m.C}/I:${m.I}/A:${m.A}`;
    if (m.E !== 'X' || m.RL !== 'X' || m.RC !== 'X') vec += `/E:${m.E}/RL:${m.RL}/RC:${m.RC}`;
    res.replaceChildren(
      card(el('div', { class: 'score' },
        el('div', { class: `grade ${sevCls}`, 'aria-label': `Skor ${temporal}, tingkat ${sevName}` }, temporal.toFixed(1)),
        el('div', {}, el('strong', {}, `${sevName}`), ' · ', badge(`Base ${base.toFixed(1)}`, 'mute'),
          temporal !== base ? el('span', {}, ' · ', badge(`Temporal ${temporal.toFixed(1)}`, 'mute')) : null)),
        field('Vector string', (() => { const i = el('input', { type: 'text', readonly: true, value: vec, 'aria-label': 'Vector string hasil' }); return i; })()),
        el('div', { class: 'row' }, el('button', { type: 'button', onclick: () => copyText(vec) }, 'Salin vector'))));
  };

  const group = (key, name, opts, container) => {
    const fs = el('fieldset', {}, el('legend', {}, name));
    radios[key] = [];
    for (const [v, label] of opts) {
      const inp = el('input', { type: 'radio', name: 'cvss-' + key, value: v, checked: m[key] === v });
      inp.addEventListener('change', () => { if (inp.checked) { m[key] = v; refresh(); } });
      radios[key].push(inp);
      fs.append(el('label', { class: 'radio' }, inp, ` ${label} (${v})`));
    }
    container.append(fs);
  };

  const base = el('div', {});
  for (const x of CVSS_BASE) group(x.key, `${x.name} (${x.key})`, x.opts, base);
  const temp = el('details', {}, el('summary', {}, 'Metrik Temporal (opsional)'));
  for (const x of CVSS_TEMP) group(x.key, `${x.name} (${x.key})`, x.opts, temp);

  const applyVec = () => {
    vecErr.textContent = '';
    const t = vecIn.value.trim();
    const x = t.match(/^CVSS:3\.1\/AV:([NALP])\/AC:([LH])\/PR:([NLH])\/UI:([NR])\/S:([UC])\/C:([HLN])\/I:([HLN])\/A:([HLN])(?:\/E:([XUPFH])\/RL:([XOTWU])\/RC:([XURC]))?$/);
    if (!x) { vecErr.textContent = 'Vector tidak valid. Contoh: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'; return; }
    ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'].forEach((k, i) => { m[k] = x[i + 1]; });
    m.E = x[9] || 'X'; m.RL = x[10] || 'X'; m.RC = x[11] || 'X';
    for (const k of Object.keys(radios)) radios[k].forEach((r) => { r.checked = r.value === m[k]; });
    refresh();
    toast('Vector diterapkan');
  };

  refresh();
  return el('div', {},
    ...head('CVSS v3.1 Calculator', 'Hitung Base Score sesuai spesifikasi resmi, termasuk fungsi pembulatan 3.1.'),
    card(
      field('Terapkan dari vector string', vecIn),
      el('div', { class: 'row' }, el('button', { type: 'button', class: 'pri', onclick: applyVec }, 'Terapkan'),
        sampleBtn(() => { vecIn.value = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'; applyVec(); })),
      vecErr),
    card(base, temp),
    res);
}

mount(renderCvss);
