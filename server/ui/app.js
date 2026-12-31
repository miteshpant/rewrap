// Rewrap control plane UI. No framework, no build step.
// SPDX-License-Identifier: FSL-1.1-ALv2
'use strict';

const RISKS = ['critical', 'high', 'medium', 'low', 'none'];
const RANK = { viewer: 1, operator: 2, admin: 3 };
let me = null;
let info = { extensions: [] };
let timer = null;

// ---------------------------------------------------------------- helpers

// pathKids lets a long location wrap only after a "/" or "!" (TR-17): each
// part is its own text, with a line-break opportunity between them.
function pathKids(s) {
  const out = [];
  String(s ?? '').split(/(?<=[/!])/).forEach((part, i) => { if (i) out.push(document.createElement('wbr')); out.push(part); });
  return out;
}
const pathCode = s => h('code', { class: 'path' }, pathKids(s));

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k === 'style') el.style.cssText = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

function token() { return sessionStorage.getItem('rewrap-token') || ''; }

async function api(method, path, body) {
  const headers = { 'Content-Type': 'application/json', 'X-Rewrap-CSRF': '1' };
  if (token()) headers.Authorization = 'Bearer ' + token();
  const res = await fetch(path, { method, headers, credentials: 'same-origin', body: body === undefined ? undefined : JSON.stringify(body) });
  if (res.status === 401) { showLogin(); throw new Error('Please sign in'); }
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (_) { data = text; }
  if (!res.ok) throw new Error((data && data.error) || res.statusText);
  return data;
}

function toast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg; t.hidden = false;
  clearTimeout(t._h); t._h = setTimeout(() => { t.hidden = true; }, 4000);
}

function can(role) { return me && RANK[me.role] >= RANK[role]; }
// A person limited to some applications sees only theirs; organization-wide
// exports are not offered to them.
function scoped() { return !!(me && me.scope); }
function scopeText(sc) { return [...(sc.systems || []), ...(sc.business_units || []).map(u => u + ' (business unit)')].join(', ') || 'no applications'; }
function ago(iso) {
  if (!iso) return 'never';
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return 'just now';
  if (s < 3600) return Math.floor(s / 60) + ' min ago';
  if (s < 86400) return Math.floor(s / 3600) + ' h ago';
  return new Date(iso).toLocaleDateString();
}
function plural(n, word) { return `${n} ${word}${n === 1 ? '' : 's'}`; }
function scoreClass(s) { return s >= 85 ? 'none' : s >= 60 ? 'medium' : s >= 30 ? 'high' : 'critical'; }
function pill(text, cls) { return h('span', { class: 'pill ' + cls }, text); }
function algos(f) { return [...new Set((f.algorithms || []).map(a => a.name))].join(', '); }

function table(cols, rows, empty) {
  if (!rows.length) return h('div', { class: 'card empty' }, empty || 'Nothing here yet.');
  return h('table', {},
    h('thead', {}, h('tr', {}, cols.map(c => h('th', { class: c.num ? 'num' : null, scope: 'col' }, c.label)))),
    h('tbody', {}, rows.map(r => h('tr', {}, cols.map(c => h('td', { class: [c.num ? 'num' : '', c.cls || ''].join(' ').trim() || null }, c.render(r)))))));
}

// paged shows rows a page at a time under one table, with Previous and
// Next and a "1–25 of 160" count. A list that fits on one page is shown
// as a plain table.
function paged(cols, rows, empty, size = 25) {
  const box = h('div');
  let page = 0;
  const pages = Math.max(1, Math.ceil(rows.length / size));
  const draw = () => {
    const from = page * size, to = Math.min(rows.length, from + size);
    const kids = [table(cols, rows.slice(from, to), empty)];
    if (pages > 1) {
      const go = d => { page += d; draw(); box.scrollIntoView({ block: 'nearest' }); };
      kids.push(h('div', { class: 'pager' },
        h('span', { class: 'muted' }, `${(from + 1).toLocaleString()}–${to.toLocaleString()} of ${rows.length.toLocaleString()}`),
        h('button', { class: 'btn small', disabled: page === 0, onclick: () => go(-1) }, 'Previous'),
        h('button', { class: 'btn small', disabled: page === pages - 1, onclick: () => go(1) }, 'Next')));
    }
    box.replaceChildren(...kids);
  };
  draw();
  return box;
}

function riskBar(byRisk) {
  const total = RISKS.reduce((n, r) => n + (byRisk[r] || 0), 0);
  return h('div', {},
    h('div', { class: 'bar', role: 'img', 'aria-label': RISKS.map(r => `${r} ${byRisk[r] || 0}`).join(', ') },
      RISKS.filter(r => byRisk[r]).map(r => h('span', { class: 'b-' + r, style: `width:${(100 * byRisk[r]) / total}%`, title: `${r}: ${byRisk[r]}` }))),
    h('div', { class: 'legend' }, RISKS.map(r => h('span', {}, h('i', { class: 'b-' + r }), `${r} ${byRisk[r] || 0}`))));
}

function trendChart(points) {
  if (points.length < 2) return h('p', { class: 'muted' }, 'The score trend appears after two scans.');
  const W = 600, H = 140, P = 24;
  const t0 = new Date(points[0].time).getTime(), t1 = new Date(points[points.length - 1].time).getTime() || t0 + 1;
  const x = t => P + ((new Date(t).getTime() - t0) / Math.max(t1 - t0, 1)) * (W - 2 * P);
  const y = s => H - P - (s / 100) * (H - 2 * P);
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.setAttribute('class', 'trend');
  svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', 'Exposure score over time');
  const add = (tag, a) => { const e = document.createElementNS(ns, tag); for (const k in a) e.setAttribute(k, a[k]); svg.append(e); return e; };
  for (const g of [0, 50, 100]) {
    add('line', { x1: P, x2: W - P, y1: y(g), y2: y(g), class: 'grid' });
    add('text', { x: 2, y: y(g) + 3 }).textContent = g;
  }
  add('polyline', { class: 'line', points: points.map(p => `${x(p.time)},${y(p.score)}`).join(' ') });
  for (const p of points) add('circle', { cx: x(p.time), cy: y(p.score), r: 3 }).append(Object.assign(document.createElementNS(ns, 'title'), { textContent: `${p.score} · ${p.location} · ${new Date(p.time).toLocaleString()}` }));
  return svg;
}

function authHeaders() { return token() ? { Authorization: 'Bearer ' + token() } : {}; }

async function fetchBlob(path) {
  const res = await fetch(path, { headers: authHeaders(), credentials: 'same-origin' });
  if (!res.ok) throw new Error(res.statusText);
  return res.blob();
}

async function openBlob(path) {
  try {
    const url = URL.createObjectURL(await fetchBlob(path));
    window.open(url, '_blank', 'noopener');
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  } catch (e) { toast('Could not open: ' + e.message); }
}

async function download(path, filename) {
  try {
    const url = URL.createObjectURL(await fetchBlob(path));
    const a = h('a', { href: url, download: filename });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  } catch (e) { toast('Download failed: ' + e.message); }
}

function openReport(scanId) { return openBlob(`/api/v1/scans/${encodeURIComponent(scanId)}/report?format=html`); }
function hasExt(name) { return (info.extensions || []).includes(name); }

// ---------------------------------------------------------------- views

const views = {
  async overview(v) {
    const ov = await api('GET', '/api/v1/overview');
    v.append(h('div', { class: 'head' },
      h('div', {}, h('h1', {}, 'Overview'), h('div', { class: 'muted' }, `${plural(ov.sources, 'source')} · ${ov.agents_online}/${plural(ov.agents_total, 'agent')} online · ${plural(ov.jobs_active, 'active job')}`)),
      can('operator') ? h('a', { class: 'btn primary', href: '#/jobs' }, 'New scan') : null));
    // Progress leads: it moves with every fix. The score is a strict verdict
    // that stays low while any critical finding remains, so it sits beside it.
    const tr = hasExt('planning') && ov.assessment !== 'none' ? await api('GET', '/api/v1/ee/trends?days=90').catch(() => null) : null;
    const tp = tr && tr.points.length > 1 ? tr.points : null;
    const since = tp ? tp[tp.length - 1].progress - tp[0].progress : 0;
    v.append(h('div', { class: 'grid' },
      ov.assessment === 'none'
        ? h('div', { class: 'card kpi score', style: 'grid-column:span 2' }, h('div', { class: 'v c-critical' }, '?'), h('div', { class: 'l' }, 'Not assessed: nothing could be read yet. This is not a clean result.'))
        : h('div', { class: 'card kpi score headline', style: 'grid-column:span 2' },
            h('div', { class: 'v' }, ov.progress + '%'),
            h('div', { class: 'l' }, 'of findings already safe (post-quantum or fixed)' + (ov.assessment === 'partial' ? ` · incomplete evidence (${ov.errors} unreadable)` : '')),
            tp ? h('div', { class: 'l' }, since > 0 ? h('span', { class: 'c-none' }, `+${since} points since ${tp[0].date}`) : since < 0 ? h('span', { class: 'c-critical' }, `${since} points since ${tp[0].date}`) : `no change since ${tp[0].date}`) : null),
      ov.assessment === 'none' ? null : h('div', { class: 'card kpi' }, h('div', { class: 'v c-' + scoreClass(ov.score) }, ov.score),
        h('div', { class: 'l' }, 'exposure score (100 = nothing at risk)'),
        ov.score_reason ? h('div', { class: 'l' }, ov.score_reason) : null),
      h('div', { class: 'card kpi' }, h('div', { class: 'v' }, ov.objects.toLocaleString()), h('div', { class: 'l' }, 'objects scanned')),
      h('div', { class: 'card kpi' }, h('div', { class: 'v' }, ov.findings.toLocaleString()), h('div', { class: 'l' }, 'objects with cryptography')),
      h('div', { class: 'card kpi' }, h('div', { class: 'v c-high' }, ov.quantum_vulnerable.toLocaleString()), h('div', { class: 'l' }, 'quantum-vulnerable')),
      h('div', { class: 'card kpi' }, h('div', { class: 'v c-critical' }, (ov.by_risk.critical || 0).toLocaleString()), h('div', { class: 'l' }, 'critical'))));
    if (!ov.sources) {
      v.append(h('div', { class: 'card empty', style: 'margin-top:16px' },
        h('p', {}, 'No scans yet.'),
        can('admin') ? h('p', {}, h('a', { class: 'btn primary', href: '#/setup' }, 'Start the setup guide')) : null,
        h('p', {}, 'Or register an agent on the ', h('a', { href: '#/agents' }, 'Agents'), ' page, then start a scan from ', h('a', { href: '#/jobs' }, 'Jobs'), '.')));
      return;
    }
    v.append(h('div', { class: 'two', style: 'margin-top:12px' },
      tp ? h('div', { class: 'card' }, h('strong', {}, 'Progress, last 90 days'), h('div', { class: 'legend' }, h('span', {}, 'share of findings already safe, %'), h('a', { href: '#/trends' }, 'Trends')),
             seriesChart(tp, [{ key: 'progress', kind: 'line', cls: 'line' }], { label: 'Share of findings already safe per day', max: 100 }))
         : h('div', { class: 'card' }, h('strong', {}, 'Score history'), trendChart(ov.trend)),
      h('div', { class: 'card' }, h('strong', {}, 'Risk distribution'), riskBar(ov.by_risk),
        h('div', { style: 'margin-top:12px' }, h('strong', {}, 'How to fix'),
          ...Object.entries(ov.by_migrate).map(([k, n]) => h('div', { class: 'legend', style: 'justify-content:space-between;margin-top:4px' },
            h('span', {}, { rewrap: 'Header-only rewrap', 'decrypt-reencrypt': 'Decrypt & re-encrypt (needs key)', manual: 'Manual (rotate / reissue)' }[k] || k), h('span', {}, n)))))));
    // Worst first: assessed sources below 100 (anything at risk, quantum-
    // vulnerable or not), lowest score first; then those not assessed (score
    // 0 means nothing was read, not the worst result); then the clean ones
    // (reviews HR-17, HR-26).
    const rank = s => s.assessment === 'none' ? 1 : s.score < 100 ? 0 : 2;
    const worst = ov.latest.slice().sort((a, b) => rank(a) - rank(b) || a.score - b.score || b.critical - a.critical || b.quantum_vulnerable - a.quantum_vulnerable || a.location.localeCompare(b.location));
    v.append(h('h2', {}, 'Sources'), h('p', { class: 'muted' }, 'Sources with findings at risk first, lowest score first; then sources not assessed yet; then clean ones.'), paged([
      { label: 'Score', render: s => s.assessment === 'none' ? h('strong', { class: 'c-critical', title: 'Not assessed: nothing could be read' }, '?') : h('strong', { class: 'c-' + scoreClass(s.score) }, s.score) },
      { label: 'Location', cls: 'wrap', render: s => pathCode(s.location) },
      { label: 'Agent', render: s => s.agent_name },
      { label: 'Findings', num: true, render: s => s.findings },
      { label: 'Quantum-vulnerable', num: true, render: s => s.quantum_vulnerable },
      { label: 'Critical', num: true, render: s => s.critical },
      { label: 'Scanned', render: s => ago(s.finished) },
      { label: '', render: s => h('button', { class: 'btn small', onclick: () => openReport(s.id) }, 'Report') },
    ], worst));
  },

  async inventory(v) {
    const state = { risk: 'low', q: '', qv: false };
    const results = h('div');
    const load = async () => {
      const limit = 500;
      const qs = new URLSearchParams({ risk: state.risk, q: state.q, limit });
      if (state.qv) qs.set('quantum_vulnerable', 'true');
      const rows = await api('GET', '/api/v1/inventory?' + qs);
      const count = rows.length < limit ? plural(rows.length, 'finding') : `The ${limit} highest-risk findings; search or filter to narrow them down, or download a source's report for all of them.`;
      results.replaceChildren(h('p', { class: 'muted' }, count), paged([
        { label: 'Risk', render: f => [pill(f.risk, 'c-' + f.risk), f.quantum_vulnerable ? h('div', { class: 'muted', style: 'font-size:12px' }, 'quantum-vulnerable') : null] },
        { label: 'Location', cls: 'wrap', render: f => [pathCode(f.location), f.detail ? h('div', { class: 'muted', style: 'font-size:12px' }, f.detail) : null] },
        { label: 'Format', render: f => f.format },
        { label: 'Algorithms', render: f => algos(f) },
        { label: 'Fix', render: f => [f.migrate, f.advice ? h('div', { class: 'muted', style: 'font-size:12px' }, f.advice) : null] },
      ], rows, 'No findings match.', 50));
    };
    const q = h('input', { type: 'search', placeholder: 'Search location, algorithm…', 'aria-label': 'Search', oninput: e => { state.q = e.target.value; clearTimeout(q._t); q._t = setTimeout(load, 250); } });
    v.append(h('div', { class: 'head' }, h('div', {}, h('h1', {}, 'Inventory'), h('div', { class: 'muted' }, 'Findings from the latest scan of every source.'))),
      h('form', { class: 'inline card', onsubmit: e => e.preventDefault() },
        h('div', {}, h('label', { for: 'risk' }, 'Minimum risk'), h('select', { id: 'risk', onchange: e => { state.risk = e.target.value; load(); } },
          RISKS.slice().reverse().map(r => h('option', { value: r, selected: r === state.risk }, r)))),
        h('div', { style: 'flex:1;min-width:220px' }, h('label', {}, 'Search'), q),
        h('label', { style: 'display:flex;gap:6px;align-items:center;margin-bottom:8px' }, h('input', { type: 'checkbox', onchange: e => { state.qv = e.target.checked; load(); } }), 'Quantum-vulnerable only')),
      h('div', { style: 'margin-top:12px' }, results));
    await load();
  },

  async jobs(v) {
    const [jobs, agents, policies] = await Promise.all([api('GET', '/api/v1/jobs'), api('GET', '/api/v1/agents'), api('GET', '/api/v1/policies')]);
    v.append(h('div', { class: 'head' }, h('div', {}, h('h1', {}, 'Jobs'), h('div', { class: 'muted' }, 'Agents pick up jobs on their next poll.'))));
    if (can('operator')) {
      if (!agents.length) v.append(h('div', { class: 'card empty' }, 'Register an agent first on the ', h('a', { href: '#/agents' }, 'Agents'), ' page.'));
      else {
        const loc = h('select', { id: 'loc', required: true });
        const firstOnline = (agents.find(a => a.online) || agents[0]).id;
        const agentSel = h('select', { id: 'agent', onchange: () => fillLoc() }, agents.map(a => h('option', { value: a.id, selected: a.id === firstOnline }, a.name + (a.online ? '' : ' (offline)'))));
        agentSel.value = firstOnline;
        const fillLoc = () => {
          const a = agents.find(x => x.id === agentSel.value);
          loc.replaceChildren(...(a.sources.length ? a.sources.map(s => h('option', { value: s }, s)) : [h('option', { value: '' }, 'agent has not reported sources yet')]));
        };
        const migrateOpt = h('option', { value: 'migrate' }, 'Migrate');
        const kind = h('select', { id: 'kind' }, h('option', { value: 'scan' }, 'Scan'), h('option', { value: 'plan' }, 'Plan migration (dry run)'), migrateOpt);
        // A scan-only agent (allow_migrate off in its own config, as with
        // rewrap-scanner deployments) cannot migrate: say so here instead of
        // failing when the job is queued.
        const fillKind = () => {
          const a = agents.find(x => x.id === agentSel.value);
          migrateOpt.disabled = !(a && a.can_migrate);
          migrateOpt.textContent = migrateOpt.disabled ? 'Migrate (this agent is scan-only)' : 'Migrate';
          if (migrateOpt.disabled && kind.value === 'migrate') kind.value = 'scan';
        };
        agentSel.addEventListener('change', fillKind);
        fillLoc();
        fillKind();
        const pol = h('select', { id: 'pol' }, policies.policies.map(p => h('option', { value: p.name, selected: p.name === policies.default }, p.name)));
        const years = h('input', { id: 'years', type: 'number', min: 0, max: 100, value: 10, style: 'width:90px' });
        v.append(h('form', { class: 'inline card', onsubmit: async e => {
          e.preventDefault();
          try {
            if (kind.value === 'migrate' && !confirm(`Migrate ${loc.value} to policy ${pol.value}? Each object is verified before it is replaced.`)) return;
            await api('POST', '/api/v1/jobs', { kind: kind.value, agent_id: agentSel.value, location: loc.value, policy: kind.value === 'scan' ? '' : pol.value, secrecy_years: +years.value });
            toast('Job queued'); route();
          } catch (err) { toast(err.message); }
        } },
          h('div', {}, h('label', { for: 'kind' }, 'Kind'), kind),
          h('div', {}, h('label', { for: 'agent' }, 'Agent'), agentSel),
          h('div', { class: 'grow', style: 'flex:1;min-width:200px' }, h('label', { for: 'loc' }, 'Location'), loc),
          h('div', {}, h('label', { for: 'pol' }, 'Target policy'), pol),
          h('div', {}, h('label', { for: 'years' }, 'Secrecy (years)'), years),
          h('button', { class: 'btn primary', type: 'submit' }, 'Queue job')));
      }
    }
    v.append(h('h2', {}, 'Recent jobs'), table([
      { label: 'Status', render: j => [pill(j.status, 'st-' + j.status), j.error ? h('div', { class: 'error', style: 'font-size:12px' }, j.error) : null] },
      { label: 'Kind', render: j => j.kind + (j.policy ? ` → ${j.policy}` : '') },
      { label: 'Location', cls: 'wrap', render: j => pathCode(j.location) },
      { label: 'Agent', render: j => j.agent_name },
      { label: 'Outcome', render: j => j.counts ? Object.entries(j.counts).map(([k, n]) => `${n} ${k}`).join(', ') : '' },
      { label: 'By', render: j => j.created_by },
      { label: 'Created', render: j => ago(j.created) },
      { label: '', render: j => [
        j.scan_id ? h('button', { class: 'btn small', onclick: () => openReport(j.scan_id) }, 'Report') : null,
        j.status === 'queued' && can('operator') ? h('button', { class: 'btn small', onclick: async () => { try { await api('POST', `/api/v1/jobs/${j.id}/cancel`); route(); } catch (e) { toast(e.message); } } }, 'Cancel') : null] },
    ], jobs, 'No jobs yet.'));
    poll();
  },

  async agents(v) {
    const agents = await api('GET', '/api/v1/agents');
    v.append(h('div', { class: 'head' }, h('div', {}, h('h1', {}, 'Agents'), h('div', { class: 'muted' }, 'Agents run next to your data with their own keys and report only metadata.'))));
    if (can('admin')) {
      const name = h('input', { id: 'agent-name', required: true, placeholder: 'backup-server-1' });
      const out = h('div');
      v.append(h('form', { class: 'inline card', onsubmit: async e => {
        e.preventDefault();
        try {
          const a = await api('POST', '/api/v1/agents', { name: name.value });
          const cfg = JSON.stringify({ server: location.origin, sources: ['/data/backups', 's3://bucket/prefix'], allow_migrate: false, keyring: '/etc/rewrap/keyring.json' }, null, 2);
          // The same commands as the setup guide, for this server's address.
          let platform = guessPlatform();
          const box = h('div');
          const draw = () => {
            const src = platform === 'win' ? 'D:\\Data' : '/path/to/data';
            const steps = installSteps(platform, location.origin, [src]);
            const rel = steps.pop();
            box.replaceChildren(
              h('div', { class: 'tabs', role: 'tablist' }, PLATFORMS.map(([id, label]) =>
                h('button', { type: 'button', role: 'tab', 'aria-selected': String(platform === id), class: 'tab' + (platform === id ? ' on' : ''), onclick: () => { platform = id; draw(); } }, label))),
              ...(rel ? [h('p', {}, h('a', { href: rel, target: '_blank', rel: 'noopener' }, 'Releases page'), ' (download the newest version).')] : []),
              ...steps.map(([what, cmd]) => [h('p', {}, what), copyBlock(cmd)]).flat(),
              h('p', { class: 'muted' }, `Replace ${src} with the folders the agent should scan (one --source each). `,
                /^https:|^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(:|$)/.test(location.origin) ? '' : 'Agents on other machines need this server over HTTPS. ',
                'enroll asks for the token, so it stays out of shell history.'),
              h('details', {}, h('summary', {}, 'Run it by hand instead'),
                h('label', {}, 'agent.json'), h('pre', { class: 'secret mono' }, cfg),
                h('label', {}, 'Run'), h('pre', { class: 'secret mono' }, 'REWRAP_AGENT_TOKEN=<token> rewrap-agent --config agent.json')));
          };
          draw();
          out.replaceChildren(h('div', { class: 'card', style: 'margin-top:12px' },
            h('strong', {}, `Agent "${a.name}" registered. Copy the token now: it is not shown again.`),
            h('label', {}, 'Token'), copyBlock(a.token, 'token'), box));
          name.value = '';
        } catch (err) { toast(err.message); }
      } }, h('div', { style: 'flex:1' }, h('label', { for: 'agent-name' }, 'New agent name'), name), h('button', { class: 'btn primary', type: 'submit' }, 'Register agent')), out);
    }
    v.append(h('h2', {}, 'Registered agents'), table([
      { label: 'Status', render: a => pill(a.online ? 'online' : 'offline', a.online ? 'st-done' : 'st-queued') },
      { label: 'Name', render: a => [h('strong', {}, a.name), a.hostname ? h('div', { class: 'muted' }, a.hostname) : null] },
      { label: 'Sources', cls: 'wrap', render: a => a.sources.map(s => h('div', {}, pathCode(s))) },
      { label: 'Migrations', render: a => a.can_migrate ? 'allowed' : 'scan only' },
      { label: 'Version', render: a => a.version || '' },
      { label: 'Last seen', render: a => ago(a.last_seen) },
      { label: '', render: a => can('admin') ? h('button', { class: 'btn small', onclick: async () => {
        if (!confirm(`Remove agent ${a.name}? Its token stops working.`)) return;
        try { await api('DELETE', `/api/v1/agents/${a.id}`); route(); } catch (e) { toast(e.message); } } }, 'Remove') : null },
    ], agents, 'No agents registered.'));
  },

  async policies(v) {
    const ps = await api('GET', '/api/v1/policies');
    v.append(h('div', { class: 'head' }, h('div', {}, h('h1', {}, 'Policies'), h('div', { class: 'muted' }, 'Applications and migrations name a policy; the algorithm behind it is decided here.'))),
      table([
        { label: 'Name', render: p => [h('strong', {}, p.name), p.name === ps.default ? h('span', { class: 'muted' }, ' (default)') : null] },
        { label: 'Format', render: p => ({ openpgp: 'OpenPGP', age: 'age' })[p.format] || 'RWP' },
        { label: 'Recipient type', render: p => h('code', {}, p.kem) },
        { label: 'Secrecy', num: true, render: p => (p.secrecy_years || 0) + ' y' },
        { label: 'Status', render: p => p.deprecated ? pill('deprecated', 'c-high') : pill('active', 'c-none') },
        { label: 'Description', render: p => p.description || '' },
      ], ps.policies));
    if (can('admin')) {
      const custom = { default: ps.default, policies: ps.policies.filter(p => !['pq-hybrid', 'pq-hybrid-25y', 'pq-fips', 'cnsa2', 'openpgp-pq', 'age-pq', 'legacy-x25519'].includes(p.name)) };
      const ta = h('textarea', { id: 'pjson', class: 'mono', spellcheck: 'false' });
      ta.value = JSON.stringify(custom, null, 2);
      v.append(h('h2', {}, 'Custom policies'), h('form', { class: 'card', onsubmit: async e => {
        e.preventDefault();
        let body; try { body = JSON.parse(ta.value); } catch (err) { toast('Invalid JSON: ' + err.message); return; }
        try { await api('PUT', '/api/v1/policies', body); toast('Policies saved'); route(); } catch (err) { toast(err.message); }
      } }, h('label', { for: 'pjson' }, 'JSON, merged over the built-in policies. RWP recipient types: X25519MLKEM768, P256MLKEM768, MLKEM1024, kms:aws, kms:gcp, kms:azure, kms:vault. OpenPGP policies: "format": "openpgp" with kem ML-KEM-768+X25519 or ML-KEM-1024+X448. age policies: "format": "age" with kem mlkem768x25519.'), ta,
        h('button', { class: 'btn primary', type: 'submit', style: 'margin-top:10px' }, 'Save policies')));
    }
  },

  async audit(v) {
    // A page of 100 entries, newest first, fetched from the server a page at
    // a time: a long chain is never loaded whole. One extra entry tells
    // whether an older page exists.
    const size = 100, cursors = [];
    const verify = await api('GET', '/api/v1/audit/verify');
    const list = h('div');
    const load = async before => {
      const rows = await api('GET', `/api/v1/audit?limit=${size + 1}` + (before ? `&before=${before}` : ''));
      const more = rows.length > size, shown = rows.slice(0, size);
      const go = async b => { await load(b); list.scrollIntoView({ block: 'nearest' }); };
      list.replaceChildren(table([
        { label: '#', num: true, render: e => e.seq },
        { label: 'Time', render: e => new Date(e.time).toLocaleString() },
        { label: 'Actor', render: e => e.actor },
        { label: 'Action', render: e => h('code', {}, e.action) },
        { label: 'Target', cls: 'wrap', render: e => pathKids(e.target) },
        { label: 'Details', cls: 'wrap', render: e => e.details },
        { label: 'Hash', render: e => h('code', { title: e.hash }, e.hash.slice(0, 12) + '…') },
      ], shown, 'No entries.'),
      cursors.length || more ? h('div', { class: 'pager' },
        h('span', { class: 'muted' }, shown.length ? `Entries #${shown[0].seq.toLocaleString()} to #${shown.at(-1).seq.toLocaleString()}, newest first` : ''),
        h('button', { class: 'btn small', disabled: !cursors.length, onclick: () => { cursors.pop(); go(cursors.at(-1)); } }, 'Newer'),
        h('button', { class: 'btn small', disabled: !more, onclick: () => { cursors.push(shown.at(-1).seq); go(shown.at(-1).seq); } }, 'Older')) : null);
    };
    await load();
    v.append(h('div', { class: 'head' }, h('div', {}, h('h1', {}, 'Audit log'),
      h('div', { class: 'muted' }, 'Hash-chained: editing or deleting any entry breaks every later hash.')),
      verify.valid ? (verify.resealed ? pill(`re-sealed ${new Date(verify.resealed_at).toLocaleString()}: earlier entries may have been erased`, 'c-high')
        : pill('chain verified', 'c-none')) : pill(`chain broken at #${verify.first_invalid_seq}`, 'c-critical')),
      list,
      hasExt('audit-export') ? h('div', { class: 'actions', style: 'margin-top:12px' },
        h('button', { class: 'btn', onclick: () => download('/api/v1/ee/audit/export?format=jsonl', 'rewrap-audit.jsonl') }, 'Export JSON lines'),
        h('button', { class: 'btn', onclick: () => download('/api/v1/ee/audit/export?format=cef', 'rewrap-audit.cef') }, 'Export CEF')) : null);
  },

  async plan(v) {
    const [p, cfg] = await Promise.all([api('GET', '/api/v1/ee/plan'), api('GET', '/api/v1/ee/plan/config')]);
    const t = p.totals;
    v.append(h('div', { class: 'head' },
      h('div', {}, h('h1', {}, 'Migration plan'), h('div', { class: 'muted' }, 'Findings from the latest scans, grouped into systems with owners and target dates, highest priority first.')),
      h('div', { class: 'actions' },
        h('button', { class: 'btn primary', onclick: () => openBlob('/api/v1/ee/plan?format=html') }, 'Board report'),
        h('button', { class: 'btn', onclick: () => download('/api/v1/ee/plan?format=csv', 'rewrap-plan.csv') }, 'CSV'),
        scoped() ? null : h('button', { class: 'btn', title: 'Inventory of quantum-vulnerable cryptography in the fields OMB M-23-02 asks of federal agencies', onclick: async () => {
          try {
            const r = await api('GET', '/api/v1/ee/plan?format=federal-summary');
            if (!confirm('Federal inventory (OMB M-23-02)\n\n' + r.text + '\nDownload the CSV?')) return;
            download('/api/v1/ee/plan?format=federal', 'quantum-vulnerable-inventory.csv');
          } catch (e) { toast(e.message); }
        } }, 'Federal inventory'),
        scoped() ? null : h('button', { class: 'btn', title: 'Migration plan in the terms of OMB M-26-15: fix or replace, deadlines and phases, TLS 1.3', onclick: async () => {
          try {
            const r = await api('GET', '/api/v1/ee/plan?format=federal-plan-summary');
            if (!confirm('Federal migration plan (OMB M-26-15)\n\n' + r.text + '\nDownload the CSV?')) return;
            download('/api/v1/ee/plan?format=federal-plan', 'pqc-migration-plan.csv');
          } catch (e) { toast(e.message); }
        } }, 'Federal migration plan (OMB M-26-15)'),
        h('button', { class: 'btn', onclick: () => download('/api/v1/ee/plan', 'rewrap-plan.json') }, 'JSON'))));
    v.append(h('div', { class: 'tiles' },
      [[t.progress + '%', 'ready'], [t.at_risk, 'at risk'], [t.at_risk ? t.owner_coverage + '%' : '–', 'of findings at risk have an owner'], [t.overdue_systems, 'systems overdue'], [t.excepted, 'accepted risks']]
        .concat((p.vendors || []).length ? [[t.vendors_without_plan, 'vendors without a plan']] : [])
        .map(([n, l]) => h('div', { class: 'card tile' }, h('strong', {}, String(n)), h('div', { class: 'muted' }, l)))));
    if (can('admin')) {
      // A4: owners from a CMDB or spreadsheet export.
      const file = h('input', { type: 'file', id: 'owners-file', accept: '.csv,.json,.txt', 'aria-label': 'Owner list: CSV or ServiceNow JSON export' });
      const source = h('input', { id: 'owners-source', value: 'cmdb', 'aria-label': 'Import name', style: 'width:140px' });
      const out = h('div', { role: 'status', 'aria-live': 'polite' });
      v.append(h('form', { class: 'card', style: 'margin-top:12px', onsubmit: async e => {
        e.preventDefault();
        if (!file.files[0]) { toast('Choose a CSV or JSON file'); return; }
        try {
          const r = await fetch('/api/v1/ee/plan/owners?source=' + encodeURIComponent(source.value), { method: 'POST', headers: { ...authHeaders(), 'Content-Type': 'text/plain', 'X-Rewrap-CSRF': '1' }, body: await file.files[0].text(), credentials: 'same-origin' });
          const j = await r.json(); if (!r.ok) throw new Error(j.error || r.statusText);
          sessionStorage.setItem('rewrap-owner-import', JSON.stringify(j));
          route();
        } catch (err) { out.replaceChildren(h('p', { class: 'error' }, err.message)); }
      } },
        h('strong', {}, 'Import owners'),
        h('p', { class: 'muted' }, 'Upload a CMDB or spreadsheet export (CSV, or ServiceNow JSON) with one row per server, bucket or path and columns for the application and its owner. Rewrap finds the columns by name, groups rows into applications, and assigns every finding automatically. Importing the same name again replaces the earlier import.'),
        h('div', { class: 'actions', style: 'align-items:flex-end' },
          h('div', {}, h('label', { for: 'owners-file' }, 'File'), file),
          h('div', {}, h('label', { for: 'owners-source' }, 'Import name'), source),
          h('button', { class: 'btn primary', type: 'submit' }, 'Import')),
        out));
      const last = JSON.parse(sessionStorage.getItem('rewrap-owner-import') || 'null');
      if (last) {
        sessionStorage.removeItem('rewrap-owner-import');
        out.replaceChildren(h('p', {}, h('strong', {}, `Imported ${plural(last.systems, 'application')} with ${plural(last.assets, 'asset')}`),
          ` from ${plural(last.rows, 'row')} (${last.retired || 0} retired left out, ${last.skipped} skipped): ${last.added} added, ${last.updated} updated, ${last.removed} removed. `,
          `Columns used: ${Object.entries(last.columns).map(([k, c]) => `${k} = "${c}"`).join(', ')}.`),
          ...((last.warnings || []).length ? [h('ul', { class: 'muted' }, last.warnings.map(w => h('li', {}, w)))] : []));
      }
    }
    // A5: tickets in Jira or ServiceNow.
    const tk = await api('GET', '/api/v1/ee/tickets').catch(() => null);
    if (tk) {
      const runOut = h('div', { role: 'status', 'aria-live': 'polite' });
      const showRun = run => {
        if (!run) { runOut.replaceChildren(); return; }
        // Every ticket Rewrap manages is listed; only real changes count.
        const changes = run.actions.filter(a => a.kind !== 'unchanged');
        const order = { create: 0, reopen: 1, update: 2, close: 3, skip: 4, unchanged: 5 };
        const rows = [...(run.tickets || run.actions)].sort((a, b) => (order[a.kind] ?? 9) - (order[b.kind] ?? 9));
        const head = h('p', { class: 'muted' }, `${run.dry_run ? 'Preview' : 'Sync'} by ${(run.by || '').split(' <')[0]}, ${ago(run.time)}: `,
          changes.length ? plural(changes.length, 'change') : run.error ? 'it could not finish' : 'nothing to change, every ticket matches the latest scans',
          run.dry_run && changes.length ? '. Nothing was changed yet' : '',
          rows.length ? `. ${plural(rows.length, 'ticket')} below.` : '.');
        runOut.replaceChildren(head, ...(run.error ? [h('p', { class: 'error' }, run.error)] : []),
          ...(rows.length ? [table([
            { label: 'Action', render: a => pill(a.kind, { create: 'c-low', reopen: 'c-high', update: 'c-medium', close: 'c-none', skip: 'c-high', unchanged: 'st-queued' }[a.kind] || '') },
            { label: 'Application', render: a => a.system },
            { label: 'Ticket', render: a => a.url ? h('a', { href: a.url, target: '_blank', rel: 'noopener' }, a.ticket) : (a.ticket || '') },
            { label: 'Why', cls: 'wrap', render: a => a.error ? h('span', { class: 'error' }, a.error) : a.reason },
          ], rows)] : []));
      };
      const go = async apply => {
        try { showRun(await api('POST', '/api/v1/ee/tickets/sync' + (apply ? '?apply=true' : ''))); } catch (e) { runOut.replaceChildren(h('p', { class: 'error' }, e.message)); }
      };
      // B10: administrators connect Jira or ServiceNow here, unless the
      // server's configuration file already does.
      const settingsBox = h('div');
      const openSettings = async () => {
        let cur = {};
        try { cur = await api('GET', '/api/v1/ee/tickets/settings'); } catch (e) { toast(e.message); return; }
        const st = cur.settings || {};
        const f = (id, label, attrs, hint) => h('div', { class: 'field' }, h('label', { for: id }, label), h('input', Object.assign({ id, name: id }, attrs)), hint ? h('p', { class: 'muted small' }, hint) : null);
        const tracker = h('select', { id: 'tk-tracker' }, h('option', { value: 'jira' }, 'Jira Cloud'), h('option', { value: 'servicenow' }, 'ServiceNow'));
        tracker.value = st.tracker || 'jira';
        const keep = has => has ? { placeholder: 'saved (leave blank to keep)' } : {};
        const jira = h('div', {},
          f('tk-url-j', 'Site address', { type: 'url', placeholder: 'https://acme.atlassian.net', value: st.tracker === 'jira' ? st.url || '' : '' }),
          f('tk-project', 'Project key', { placeholder: 'SEC', value: st.project || '' }, 'The prefix of its issue numbers, such as SEC in SEC-12.'),
          f('tk-email', 'Account email', { type: 'email', autocomplete: 'off', value: st.email || '' }),
          f('tk-token-j', 'API token', Object.assign({ type: 'password', autocomplete: 'new-password' }, keep(cur.has_token && st.tracker === 'jira')), 'Create one at id.atlassian.com → Security → API tokens. It is stored encrypted and never shown again.'),
          f('tk-type', 'Issue type (optional)', { placeholder: 'Task', value: st.issue_type || '' }));
        const sn = h('div', {},
          f('tk-url-s', 'Instance address', { type: 'url', placeholder: 'https://acme.service-now.com', value: st.tracker === 'servicenow' ? st.url || '' : '' }),
          f('tk-table', 'Table (optional)', { placeholder: 'incident', value: st.table || '' }),
          f('tk-group', 'Default assignment group (optional)', { placeholder: 'Security Operations', value: st.default_group || '' }, 'Used when an application names no team.'),
          f('tk-token-s', 'OAuth token', Object.assign({ type: 'password', autocomplete: 'new-password' }, keep(cur.has_token && st.tracker === 'servicenow'))),
          f('tk-user', 'or user', { autocomplete: 'off', value: st.user || '' }),
          f('tk-pass', 'and password', Object.assign({ type: 'password', autocomplete: 'new-password' }, keep(cur.has_password))));
        const unassigned = h('input', { type: 'checkbox', id: 'tk-unassigned', checked: !!st.unassigned });
        const auto = h('select', { id: 'tk-auto' }, [['', 'Only when someone clicks Sync now'], ['1h', 'Every hour'], ['6h', 'Every 6 hours'], ['24h', 'Every day']].map(([v, l]) => h('option', { value: v }, l)));
        auto.value = st.auto_sync || '';
        const result = h('p', { role: 'status', 'aria-live': 'polite' });
        const show = () => { jira.hidden = tracker.value !== 'jira'; sn.hidden = tracker.value !== 'servicenow'; };
        tracker.onchange = show; show();
        const val = id => settingsBox.querySelector('#' + id).value.trim();
        const body = () => {
          const b = { tracker: tracker.value, unassigned: unassigned.checked, auto_sync: auto.value, report_url: st.report_url || location.origin + '/#/plan' };
          if (tracker.value === 'jira') Object.assign(b, { url: val('tk-url-j'), project: val('tk-project'), email: val('tk-email'), token: val('tk-token-j'), issue_type: val('tk-type') });
          else Object.assign(b, { url: val('tk-url-s'), table: val('tk-table'), default_group: val('tk-group'), token: val('tk-token-s'), user: val('tk-user'), password: val('tk-pass') });
          return b;
        };
        const test = async () => {
          result.replaceChildren(h('span', { class: 'spin', 'aria-hidden': 'true' }), ' Testing…');
          try {
            const r = await api('POST', '/api/v1/ee/tickets/test', body());
            result.replaceChildren(r.ok ? pill('connected', 'st-done') : pill('failed', 'st-failed'), ' ', r.detail);
          } catch (e) { result.replaceChildren(h('span', { class: 'error' }, e.message)); }
        };
        const save = async e => {
          e.preventDefault();
          try { await api('PUT', '/api/v1/ee/tickets/settings', body()); toast('Tracker connected'); route(); }
          catch (err) { result.replaceChildren(h('span', { class: 'error' }, err.message)); }
        };
        settingsBox.replaceChildren(h('form', { class: 'tk-settings', onsubmit: save, autocomplete: 'off' },
          h('div', { class: 'field' }, h('label', { for: 'tk-tracker' }, 'Tracker'), tracker), jira, sn,
          h('div', { class: 'field' }, h('label', { class: 'check' }, unassigned, ' Also open a ticket for each place no application claims')),
          h('div', { class: 'field' }, h('label', { for: 'tk-auto' }, 'Sync'), auto),
          h('div', { class: 'actions' },
            h('button', { class: 'btn', type: 'button', onclick: test }, 'Test connection'),
            h('button', { class: 'btn primary', type: 'submit' }, 'Save'),
            h('button', { class: 'btn', type: 'button', onclick: () => settingsBox.replaceChildren() }, 'Cancel')),
          result));
      };
      const disconnect = async () => {
        if (!confirm('Disconnect the tracker? Existing tickets stay in the tracker; Rewrap stops updating them.')) return;
        try { await api('DELETE', '/api/v1/ee/tickets/settings'); toast('Tracker disconnected'); route(); } catch (e) { toast(e.message); }
      };
      const admin = can('admin');
      const intro = tk.configured
        ? h('p', { class: 'muted' }, `One ${tk.tracker === 'jira' ? 'Jira issue' : 'ServiceNow ticket'} per application with findings at risk, assigned to its owner and team, updated when its findings change and resolved when a rescan shows them fixed.` + (tk.auto_sync ? ` Syncs every ${tk.auto_sync}.` : '') + (tk.source === 'file' ? ' Set in the server’s configuration file.' : ''))
        : h('p', { class: 'muted' }, tk.error && tk.error !== 'no ticket system configured' ? h('span', { class: 'error' }, tk.error)
          : admin ? 'Connect Jira or ServiceNow to turn this plan into tickets: one per application, closed when a rescan shows the fix.' : 'An administrator can connect Jira or ServiceNow to turn this plan into tickets.');
      v.append(h('div', { class: 'card', style: 'margin-top:12px' },
        h('strong', {}, 'Tickets'), intro,
        h('div', { class: 'actions' },
          tk.configured && can('operator') ? h('button', { class: 'btn', type: 'button', onclick: () => go(false) }, 'Preview') : null,
          tk.configured && admin ? h('button', { class: 'btn primary', type: 'button', onclick: () => { if (confirm(`Open, update and close tickets in ${tk.tracker === 'jira' ? 'Jira' : 'ServiceNow'} now?`)) go(true); } }, 'Sync now') : null,
          admin && tk.source !== 'file' ? h('button', { class: 'btn', type: 'button', onclick: openSettings }, tk.source === 'browser' ? 'Connection settings' : 'Connect Jira or ServiceNow') : null,
          admin && tk.source === 'browser' ? h('button', { class: 'btn', type: 'button', onclick: disconnect }, 'Disconnect') : null),
        settingsBox, runOut));
      showRun(tk.last);
    }
    if ((p.shared || []).length) {
      const names = Object.fromEntries((p.systems || []).map(x => [x.system.id, x.system.name]));
      const nm = id => names[id] || id;
      v.append(h('h2', {}, 'Shared between applications'),
        h('p', { class: 'muted' }, 'Places several applications claim equally: a shared server, bucket or component. One application is accountable for the fix; the others see the findings on their tickets as shared, and every ticket closes when a rescan shows the fix. Mark a shared component or platform team with "platform": true (or a Platform column in the CMDB) to decide who owns them.'),
        table([
          { label: 'Where', render: g => h('code', {}, g.where) },
          { label: 'Accountable', render: g => [h('strong', {}, nm(g.accountable)), g.owner ? h('div', { class: 'muted' }, g.owner) : null,
              g.decided ? null : h('div', {}, pill('confirm owner', 'c-high'))] },
          { label: 'Also claimed by', cls: 'wrap', render: g => g.systems.filter(x => x !== g.accountable).map(nm).join(', ') },
          { label: 'At risk', num: true, render: g => g.at_risk },
        ], p.shared));
    }
    if ((p.unowned || []).length) {
      v.append(h('h2', {}, 'Findings without an owner'), h('p', { class: 'muted' }, 'No application claims these places. Add them to the CMDB and import it again, or add a pattern to a system below.'),
        table([
          { label: 'Where', render: g => h('code', {}, g.where) },
          { label: 'At risk', num: true, render: g => g.findings },
          { label: 'Example', cls: 'wrap', render: g => pathCode(g.example) },
        ], p.unowned));
    }
    v.append(h('h2', {}, 'Systems'), table([
      { label: 'System', render: s => { const ps = s.system.patterns || []; return [h('strong', {}, s.system.name), h('div', { class: 'muted', title: ps.join(', ') }, ps.slice(0, 4).join(', ') + (ps.length > 4 ? ` and ${ps.length - 4} more` : ''))]; } },
      { label: 'Owner', render: s => [s.system.owner || h('span', { class: 'c-high' }, 'no owner'), s.system.team ? h('div', { class: 'muted' }, s.system.team) : null] },
      { label: 'Target', cls: 'nowrap', render: s => s.system.target_date || 'not set' },
      { label: 'Progress', num: true, render: s => s.progress + '%' },
      { label: 'At risk', num: true, render: s => s.at_risk },
      { label: 'Status', render: s => s.no_evidence ? pill('no evidence', 'c-high') : s.overdue ? pill('overdue', 'c-critical')
          : s.at_risk === 0 && s.shared_at_risk ? pill('waiting on shared fix', 'c-medium')
          : s.at_risk === 0 && s.excepted === 0 ? pill('done', 'c-none') : s.at_risk === 0 ? pill('accepted risks only', 'c-medium') : pill('on track', 'c-low') },
    ], p.systems, 'No systems yet. Define them below to assign owners and target dates.'));
    v.append(h('h2', {}, 'Top risks'), table([
      { label: 'Score', num: true, render: i => h('strong', {}, String(i.priority.score)) },
      { label: 'Location', cls: 'wrap', render: i => pathCode(i.finding.location) },
      { label: 'Owner', render: i => i.owner ? [i.owner, h('div', { class: 'muted' }, i.system)] : i.system || h('span', { class: 'muted' }, 'unassigned') },
      { label: 'Why', cls: 'wrap', render: i => i.priority.factors.map(f => `${f.why} (+${f.points})`).join('; ') },
    ], p.top_risks, 'Nothing at risk.'));
    if ((p.vendors || []).length) {
      v.append(h('h2', {}, 'Vendor dependencies'), table([
        { label: 'Vendor', render: x => [h('strong', {}, x.vendor.name), h('div', { class: 'muted' }, x.vendor.contact || '')] },
        { label: 'Post-quantum status', render: x => x.no_plan ? pill('no plan', 'c-critical') : x.vendor.status },
        { label: 'At risk', num: true, render: x => x.at_risk },
        { label: 'Committed', cls: 'nowrap', render: x => x.vendor.due_date || '' },
        { label: 'Notes', cls: 'wrap', render: x => [x.mismatch ? 'claims deployed, but findings are quantum-vulnerable' : '', x.overdue ? 'overdue' : '', x.stale ? 'not reviewed in the last year' : ''].filter(Boolean).join('; ') },
      ], p.vendors));
      if (can('operator')) {
        const sel = h('select', { 'aria-label': 'Vendor' }, p.vendors.map(x => h('option', { value: x.vendor.id }, x.vendor.name)));
        const file = h('input', { type: 'file', accept: '.json', 'aria-label': 'CycloneDX CBOM file' });
        v.append(h('form', { class: 'card', style: 'margin-top:12px', onsubmit: async e => {
          e.preventDefault();
          if (!file.files[0]) { toast('Choose a CBOM file'); return; }
          try {
            const r = await fetch('/api/v1/ee/plan/cbom?vendor=' + encodeURIComponent(sel.value), { method: 'POST', headers: { ...authHeaders(), 'Content-Type': 'application/json', 'X-Rewrap-CSRF': '1' }, body: await file.files[0].text(), credentials: 'same-origin' });
            const j = await r.json(); if (!r.ok) throw new Error(j.error || r.statusText);
            toast(`Imported ${plural(j.findings, 'finding')} (${j.quantum_vulnerable} quantum-vulnerable)`); route();
          } catch (err) { toast(err.message); }
        } }, h('label', {}, 'Import a supplier\'s CycloneDX CBOM'), h('div', { class: 'actions' }, sel, file, h('button', { class: 'btn', type: 'submit' }, 'Import'))));
      }
    }
    if ((p.expired_exceptions || []).length) {
      v.append(h('div', { class: 'card error', style: 'margin-top:12px' }, `${plural(p.expired_exceptions.length, 'exception')} expired: ` + p.expired_exceptions.map(e => e.id).join(', ') + '. The findings they covered are back in the plan.'));
    }
    if (can('admin')) {
      const ta = h('textarea', { id: 'plancfg', class: 'mono', spellcheck: 'false' });
      ta.value = JSON.stringify(cfg, null, 2);
      v.append(h('h2', {}, 'Systems and exceptions'), h('form', { class: 'card', onsubmit: async e => {
        e.preventDefault();
        let body; try { body = JSON.parse(ta.value); } catch (err) { toast('Invalid JSON: ' + err.message); return; }
        try { await api('PUT', '/api/v1/ee/plan/config', body); toast('Plan saved'); route(); } catch (err) { toast(err.message); }
      } }, h('label', { for: 'plancfg' }, 'Systems: id, name, owner, classification (public, internal, confidential, restricted), secrecy_years, exposure (internet, third-party, backup, internal), patterns (location prefixes, globs, host:NAME or bucket:NAME), team, target_date (YYYY-MM-DD). Exceptions: id, pattern, reason, approver, expires (required; exceptions cannot be permanent). Vendors: id, name, contact, status (unknown, no-plan, planned, available, deployed), patterns, roadmap, evidence, due_date, last_reviewed.'), ta,
        h('button', { class: 'btn primary', type: 'submit', style: 'margin-top:10px' }, 'Save plan')));
    }
  },

  async compliance(v) {
    const packs = await api('GET', '/api/v1/ee/compliance');
    const sel = (location.hash.split('?')[1] || '').replace('pack=', '') || packs[0].id;
    const r = await api('GET', '/api/v1/ee/compliance/' + encodeURIComponent(sel));
    v.append(h('div', { class: 'head' },
      h('div', {}, h('h1', {}, 'Compliance'), h('div', { class: 'muted' }, 'Evidence from the latest scan of every source, mapped to framework requirements.')),
      h('div', { class: 'actions' },
        h('button', { class: 'btn', onclick: () => openBlob(`/api/v1/ee/compliance/${sel}?format=html`) }, 'Printable report'),
        h('button', { class: 'btn', onclick: () => download(`/api/v1/ee/compliance/${sel}`, `rewrap-${sel}.json`) }, 'JSON'),
        scoped() ? null : h('button', { class: 'btn primary', onclick: () => download('/api/v1/ee/cbom', 'rewrap-cbom.cdx.json') }, 'Download CBOM'))));
    v.append(h('div', { class: 'packs' }, packs.map(p => h('button', { class: 'card pack' + (p.id === sel ? ' active' : ''), onclick: () => { location.hash = '#/compliance?pack=' + p.id; } },
      h('strong', {}, p.title), h('div', { class: 'muted', style: 'font-size:12.5px' }, p.reference)))));
    v.append(h('div', { class: 'card', style: 'margin-top:12px' }, h('div', { class: 'legend' },
      ['fail', 'warn', 'pass', 'not assessed'].map(s => h('span', { class: 'st-' + s.replace(' ', '-') }, `${r.summary[s] || 0} ${s}`)))));
    for (const c of r.controls) {
      v.append(h('div', { class: 'card control' },
        h('div', { class: 'row' }, h('strong', {}, `${c.id} · ${c.title}`), pill(c.status, 'st-' + c.status.replace(' ', '-'))),
        h('div', { class: 'muted', style: 'font-size:12.5px' }, c.reference),
        h('p', {}, c.detail),
        c.examples && c.examples.length ? h('div', {}, c.examples.map(e => h('div', {}, h('code', {}, e)))) : null));
    }
    v.append(h('p', { class: 'muted', style: 'font-size:12.5px;margin-top:16px' }, r.disclaimer));
  },

  async users(v) {
    const users = await api('GET', '/api/v1/ee/users');
    v.append(h('div', { class: 'head' }, h('div', {}, h('h1', {}, 'Users'), h('div', { class: 'muted' }, 'Accounts are created on first single sign-on. A role set here overrides the identity provider\'s groups.'))),
      table([
        { label: 'User', render: u => [h('strong', {}, u.name || u.email), h('div', { class: 'muted' }, u.email)] },
        { label: 'Role', render: u => h('select', { 'aria-label': 'Role for ' + u.email, onchange: async e => {
          try { await api('PATCH', `/api/v1/ee/users/${u.id}`, { role: e.target.value }); toast('Role updated'); } catch (err) { toast(err.message); } } },
          ['viewer', 'operator', 'admin'].map(r => h('option', { value: r, selected: r === u.role }, r))) },
        { label: 'Source of role', render: u => u.role_locked ? 'set by admin' : 'identity provider' },
        { label: 'Status', render: u => u.disabled ? pill('disabled', 'st-failed') : pill('active', 'st-done') },
        { label: 'Last sign-in', render: u => ago(u.last_login) },
        { label: '', render: u => h('button', { class: 'btn small', onclick: async () => {
          try { await api('PATCH', `/api/v1/ee/users/${u.id}`, { disabled: !u.disabled }); route(); } catch (e) { toast(e.message); } } }, u.disabled ? 'Enable' : 'Disable') },
      ], users, 'No users yet. They appear after their first SSO sign-in.'));
  },

  async tokens(v) {
    v.append(h('div', { class: 'head' }, h('div', {}, h('h1', {}, 'API tokens'), h('div', { class: 'muted' }, 'Personal tokens for scripts and CI. A token never has more rights than you.'))));
    if (me.id === 'admin-token') {
      v.append(h('div', { class: 'card empty' }, 'Personal tokens belong to user accounts. Sign in with SSO to create one.'));
      return;
    }
    let tokens;
    try { tokens = await api('GET', '/api/v1/ee/tokens'); } catch (e) { v.append(h('div', { class: 'card error' }, e.message)); return; }
    const name = h('input', { id: 'tname', required: true, placeholder: 'ci-pipeline' });
    const role = h('select', { id: 'trole' }, ['viewer', 'operator', 'admin'].filter(r => RANK[r] <= RANK[me.role]).map(r => h('option', { value: r }, r)));
    const days = h('input', { id: 'tdays', type: 'number', min: 1, max: 365, value: 90, style: 'width:90px' });
    const out = h('div');
    v.append(h('form', { class: 'inline card', onsubmit: async e => {
      e.preventDefault();
      try {
        const t = await api('POST', '/api/v1/ee/tokens', { name: name.value, role: role.value, expires_days: +days.value });
        out.replaceChildren(h('div', { class: 'card', style: 'margin-top:12px' }, h('strong', {}, 'Copy the token now: it is not shown again.'), h('div', { class: 'secret mono', style: 'margin-top:8px' }, t.token)));
        name.value = '';
        const list = await api('GET', '/api/v1/ee/tokens'); renderList(list);
      } catch (err) { toast(err.message); }
    } }, h('div', { style: 'flex:1' }, h('label', { for: 'tname' }, 'Name'), name), h('div', {}, h('label', { for: 'trole' }, 'Role'), role),
      h('div', {}, h('label', { for: 'tdays' }, 'Expires in (days, at most 365)'), days), h('button', { class: 'btn primary', type: 'submit' }, 'Create token')), out);
    const listEl = h('div', { style: 'margin-top:12px' });
    const renderList = list => listEl.replaceChildren(table([
      { label: 'Name', render: t => t.name }, { label: 'Role', render: t => t.role },
      { label: 'Created', render: t => ago(t.created) }, { label: 'Last used', render: t => ago(t.last_used) },
      { label: 'Expires', render: t => t.expires ? new Date(t.expires).toLocaleDateString() : 'never' },
      { label: '', render: t => h('button', { class: 'btn small', onclick: async () => {
        if (!confirm(`Revoke token ${t.name}?`)) return;
        try { await api('DELETE', `/api/v1/ee/tokens/${t.id}`); renderList(await api('GET', '/api/v1/ee/tokens')); } catch (e) { toast(e.message); } } }, 'Revoke') },
    ], list, 'No tokens.'));
    renderList(tokens);
    v.append(listEl);
  },
};

// ---------------------------------------------------------------- trends

// A small SVG chart: one or two series over dates. Bars for counts, a line
// for the score; values are labelled at the start and end so the change is
// readable without hovering.
function seriesChart(points, series, opts) {
  const W = 560, H = 220, L = 36, R = 12, T = 14, B = 26;
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.setAttribute('class', 'chart');
  svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', opts.label);
  const add = (tag, a, text) => { const e = document.createElementNS(ns, tag); for (const k in a) e.setAttribute(k, a[k]); if (text !== undefined) e.textContent = text; svg.append(e); return e; };
  const max = opts.max || Math.max(1, ...points.flatMap(p => series.map(s => p[s.key])));
  const n = points.length, step = (W - L - R) / Math.max(n, 1);
  const x = i => L + step * i + step / 2, y = v => H - B - (v / max) * (H - T - B);
  for (const g of [0, 0.5, 1]) {
    const v = Math.round(max * g);
    add('line', { x1: L, x2: W - R, y1: y(v), y2: y(v), class: 'grid' });
    add('text', { x: L - 6, y: y(v) + 3, 'text-anchor': 'end' }, v);
  }
  for (const s of series) {
    if (s.kind === 'bar') {
      points.forEach((p, i) => { const r = add('rect', { x: x(i) - Math.max(step * 0.35, 0.5), width: Math.max(step * 0.7, 1), y: y(p[s.key]), height: H - B - y(p[s.key]), class: s.cls });
        r.append(Object.assign(document.createElementNS(ns, 'title'), { textContent: `${p.date}: ${p[s.key]} ${s.name}` })); });
    } else {
      add('polyline', { points: points.map((p, i) => `${x(i)},${y(p[s.key])}`).join(' '), class: s.cls });
    }
  }
  if (n) {
    add('text', { x: L, y: H - 6 }, points[0].date);
    add('text', { x: W - R, y: H - 6, 'text-anchor': 'end' }, points[n - 1].date);
  }
  return svg;
}

function sparkline(values) {
  const W = 120, H = 28, ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.setAttribute('class', 'spark'); svg.setAttribute('aria-hidden', 'true');
  if (values.length > 1) {
    const max = Math.max(1, ...values), step = W / (values.length - 1);
    const pl = document.createElementNS(ns, 'polyline');
    pl.setAttribute('points', values.map((v, i) => `${i * step},${H - 3 - (v / max) * (H - 6)}`).join(' '));
    svg.append(pl);
  }
  return svg;
}

// The post-quantum share of real traffic, from Zeek, firewall and proxy
// access logs (rewrap traffic, or an agent with a logs source).
views.traffic = async function traffic(v) {
  const t = await api('GET', '/api/v1/traffic');
  const c = t.coverage, tot = c.total;
  const pct = x => { const n = x.post_quantum + x.classical; return n ? Math.round(1000 * x.post_quantum / n) / 10 + '%' : 'n/a'; };
  v.append(h('div', { class: 'head' }, h('div', {}, h('h1', {}, 'Traffic'),
    h('div', { class: 'muted' }, 'What real connections negotiated, from network sensor, firewall and proxy logs' + (t.sources ? ` (${plural(t.sources, 'log source')}` + (c.from && !c.from.startsWith('0001') ? `, ${c.from.slice(0, 10)} to ${c.to.slice(0, 10)}` : '') + ')' : '') + (t.scoped ? ': your applications only.' : '.')))));
  if (!t.sources) {
    v.append(h('div', { class: 'card empty' },
      h('p', {}, 'No traffic logs read yet.'),
      h('p', {}, 'Add a logs source to an agent (a folder of Zeek, firewall or proxy access logs), or import a report from ', h('code', {}, 'rewrap traffic --format json'), ' on the Jobs page.')));
    return;
  }
  const failedPart = tot.failed_handshakes ? `, ${tot.failed_handshakes.toLocaleString()} failed handshakes` : '';
  v.append(h('div', { class: 'grid' },
    h('div', { class: 'card kpi score headline', style: 'grid-column:span 2' },
      t.share === undefined ? h('div', { class: 'v c-critical' }, '?') : h('div', { class: 'v' }, pct(tot)),
      h('div', { class: 'l' }, t.share === undefined ? 'Not known: no connection says which key exchange it used. This is not a clean result.'
        : `of connections used a post-quantum key exchange (${tot.post_quantum.toLocaleString()} of ${(tot.post_quantum + tot.classical).toLocaleString()} with a known key exchange)`)),
    h('div', { class: 'card kpi' }, h('div', { class: 'v' }, tot.connections.toLocaleString()), h('div', { class: 'l' }, `connections${failedPart}`)),
    h('div', { class: 'card kpi' }, h('div', { class: 'v' }, c.services.length.toLocaleString()), h('div', { class: 'l' }, 'services seen')),
    h('div', { class: 'card kpi' }, h('div', { class: 'v' + (c.suspect_paths && c.suspect_paths.length ? ' c-high' : '') }, (c.suspect_paths || []).length), h('div', { class: 'l' }, 'paths that may drop the handshake'))));
  const days = c.days.filter(d => d.post_quantum + d.classical > 0).map(d => ({ date: d.date, share: Math.round(1000 * d.post_quantum / (d.post_quantum + d.classical)) / 10 }));
  if (days.length > 1) {
    v.append(h('div', { class: 'card', style: 'margin-top:12px' }, h('strong', {}, 'Post-quantum share by day'),
      h('div', { class: 'legend' }, h('span', {}, 'share of connections with a known key exchange, %')),
      seriesChart(days, [{ key: 'share', kind: 'line', cls: 'line' }], { label: 'Post-quantum share of connections per day', max: 100 })));
  }
  if (hasExt('planning')) {
    const apps = await api('GET', '/api/v1/ee/traffic/applications').catch(() => null);
    if (apps && apps.applications.length) {
      const unowned = apps.unowned.connections ? ` Connections to services no application claims: ${apps.unowned.connections.toLocaleString()} (${pct(apps.unowned)} post-quantum); add them to the plan to see their owner.` : '';
      const tgt = apps.below_target ? ` ${plural(apps.below_target, 'application')} below the target share get a ticket when Jira or ServiceNow is connected.` : '';
      v.append(h('h2', {}, 'By application'), h('p', { class: 'muted' }, 'Services are matched to applications as findings are, lowest post-quantum share first. Targets come from the plan (traffic_min_share, or an application\'s min_pq_share).' + tgt + unowned), paged([
        { label: 'Share', render: a => h('strong', { class: a.below_target ? 'c-high' : null }, pct(a)) },
        { label: 'Target', render: a => a.target === undefined ? h('span', { class: 'muted' }, 'none') : a.below_target ? pill(`below ${a.target}%`, 'c-high') : pill(`${a.target}% met`, 'c-none') },
        { label: 'Application', render: a => a.name },
        { label: 'Owner', render: a => a.owner || h('span', { class: 'muted' }, 'none') },
        { label: 'Services', num: true, render: a => a.services },
        { label: 'Connections', num: true, render: a => a.connections },
        { label: 'Paths to check', num: true, render: a => a.suspect_paths ? h('span', { class: 'c-high' }, a.suspect_paths) : '' },
      ], apps.applications, 'No application has traffic yet.'));
    }
  }
  if (c.suspect_paths && c.suspect_paths.length) {
    v.append(h('h2', {}, 'Paths that may drop the post-quantum handshake'),
      h('p', { class: 'muted' }, 'Handshakes from these client networks fail while other networks reach the same service with a post-quantum key exchange: a firewall, proxy or ISP may drop the larger handshake. Confirm each from a machine in that network.'),
      paged([
        { label: 'Confidence', render: p => pill(p.confidence, p.confidence === 'high' ? 'c-high' : 'c-medium') },
        { label: 'Client network', render: p => h('code', {}, p.client_network) },
        { label: 'Service', cls: 'wrap', render: p => h('code', {}, p.service) },
        { label: 'Failed', num: true, render: p => p.failed_handshakes },
        { label: 'Classical', num: true, render: p => p.classical },
        { label: 'Check', cls: 'wrap', render: p => p.check ? h('code', {}, p.check) : 'test by hand (SSH)' },
      ], c.suspect_paths, 'None.'));
  }
  v.append(h('h2', {}, 'Services'), h('p', { class: 'muted' }, 'Lowest post-quantum share first.'), paged([
    { label: 'Share', render: x => h('strong', {}, pct(x)) },
    { label: 'Service', cls: 'wrap', render: x => h('code', {}, x.location) },
    { label: 'Post-quantum', num: true, render: x => x.post_quantum },
    { label: 'Classical', num: true, render: x => x.classical },
    { label: 'Unknown', num: true, render: x => x.unknown },
    { label: 'Failed', num: true, render: x => x.failed_handshakes },
  ], c.services, 'No services.'));
  if (c.per_request) v.append(h('p', { class: 'muted' }, `${c.per_request} of these connections are requests from access logs without a connection number, so each keep-alive request counted as a handshake. Log the connection number (nginx: $connection and $connection_requests) to count connections.`));
  if (t.reports && (t.reports.length > 1 || t.reports.some(r => r.stale || r.duplicate))) {
    v.append(h('h2', {}, 'Log sources'), h('p', { class: 'muted' }, 'Each source\'s own figures. A service several sources report is counted once, from the most cautious report, so one source cannot raise another\'s figures; a source whose share looks out of line is worth a look.'), paged([
      { label: 'Share', render: r => h('strong', {}, pct(r)) },
      { label: 'Source', cls: 'wrap', render: r => h('code', {}, r.source) },
      { label: 'From', render: r => r.agent || h('span', { class: 'muted' }, 'imported') },
      { label: 'Services', num: true, render: r => r.services },
      { label: 'Connections', num: true, render: r => r.connections },
      { label: 'Counted', render: r => r.stale ? h('span', { class: 'muted' }, 'no: its logs end over 30 days before the newest') : r.duplicate ? h('span', { class: 'muted' }, 'no: the same report as another source') : 'yes' },
    ], t.reports, 'None.'));
  }
  const never = c.clients.filter(x => x.never_post_quantum);
  if (!t.scoped) {
    v.append(h('h2', {}, 'Client networks that never used a post-quantum key exchange'),
      h('p', { class: 'muted' }, 'Clients to update. Addresses are grouped by network (IPv4 /24, IPv6 /64).'),
      paged([
        { label: 'Network', render: x => h('code', {}, x.group) },
        { label: 'Classical', num: true, render: x => x.classical },
        { label: 'Failed', num: true, render: x => x.failed_handshakes },
      ], never, 'Every client network used a post-quantum key exchange at least once.'));
  }
};

views.trends = async function trends(v) {
  const days = +(new URLSearchParams(location.hash.split('?')[1] || '').get('days') || 90);
  const t = await api('GET', '/api/v1/ee/trends?days=' + days);
  const period = h('select', { id: 'days', 'aria-label': 'Period', onchange: e => { location.hash = '#/trends?days=' + e.target.value; } },
    [[30, 'Last 30 days'], [90, 'Last 90 days'], [365, 'Last year']].map(([d, l]) => h('option', { value: d, selected: d === days }, l)));
  v.append(h('div', { class: 'head' },
    h('div', {}, h('h1', {}, 'Trends'), h('div', { class: 'muted' }, 'How exposure changes as findings are fixed, for the whole organization and for each application.')),
    h('div', { class: 'actions' }, period, h('button', { class: 'btn', onclick: () => download(`/api/v1/ee/trends?days=${days}&format=csv`, `rewrap-trends-${t.to}.csv`) }, 'CSV'))));
  if (!t.points.length) {
    v.append(h('div', { class: 'card empty' }, 'No scans in this period yet. Trends appear after the first scan, and fill in as you rescan.'));
    return;
  }
  const first = t.points[0], last = t.points[t.points.length - 1];
  const delta = (a, b, lowerIsBetter) => {
    const d = b - a; if (!d) return h('span', { class: 'muted' }, 'no change');
    const good = lowerIsBetter ? d < 0 : d > 0;
    return h('span', { class: good ? 'c-none' : 'c-critical' }, `${d > 0 ? '+' : ''}${d} since ${first.date}`);
  };
  v.append(h('div', { class: 'tiles' },
    h('div', { class: 'card tile' }, h('strong', {}, last.progress + '%'), h('div', { class: 'muted' }, 'of findings already safe'), h('div', {}, delta(first.progress, last.progress, false))),
    h('div', { class: 'card tile' }, h('strong', { class: 'c-' + scoreClass(last.score) }, String(last.score)), h('div', { class: 'muted' }, 'exposure score'), h('div', {}, delta(first.score, last.score, false))),
    h('div', { class: 'card tile' }, h('strong', {}, String(last.at_risk)), h('div', { class: 'muted' }, 'findings at risk'), h('div', {}, delta(first.at_risk, last.at_risk, true))),
    h('div', { class: 'card tile' }, h('strong', { class: 'c-critical' }, String(last.critical)), h('div', { class: 'muted' }, 'critical'), h('div', {}, delta(first.critical, last.critical, true))),
    ));
  v.append(h('div', { class: 'charts' },
    h('div', { class: 'card' }, h('strong', {}, 'Findings at risk'), h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'b-high' }), 'at risk'), h('span', {}, h('i', { class: 'b-critical' }), 'critical')),
      seriesChart(t.points, [{ key: 'at_risk', kind: 'bar', cls: 'bar-risk', name: 'at risk' }, { key: 'critical', kind: 'bar', cls: 'bar-crit', name: 'critical' }], { label: 'Findings at risk and critical findings per day' })),
    h('div', { class: 'card' }, h('strong', {}, 'Progress'), h('div', { class: 'legend' }, h('span', {}, 'share of findings already post-quantum or fixed, %')),
      seriesChart(t.points, [{ key: 'progress', kind: 'line', cls: 'line' }], { label: 'Share of findings already safe per day', max: 100 }))));
  v.append(h('h2', {}, 'By application'), table([
    { label: 'Application', render: s => [h('strong', {}, s.name), s.owner ? h('div', { class: 'muted' }, s.owner) : null] },
    { label: 'Trend', render: s => s.points.length ? sparkline(s.points.map(p => p.at_risk)) : h('span', { class: 'muted' }, 'not scanned yet') },
    { label: 'At risk then', num: true, render: s => s.points.length ? s.start : '' },
    { label: 'Now', num: true, render: s => s.points.length ? s.now : '' },
    { label: 'Change', num: true, render: s => !s.points.length ? '' : s.change < 0 ? h('strong', { class: 'c-none' }, String(s.change)) : s.change > 0 ? h('strong', { class: 'c-critical' }, '+' + s.change) : h('span', { class: 'muted' }, '0') },
  ], t.systems, 'No applications yet. Import owners on the Plan page to see each application\'s trend.'));
};

// ---------------------------------------------------------------- AI agents

views['ai-agents'] = async function aiAgents(v) {
  const [d, pol, ch] = await Promise.all([api('GET', '/api/v1/ee/agentwatch'), api('GET', '/api/v1/ee/agentwatch/policy'), api('GET', '/api/v1/ee/agentwatch/alerts')]);
  const t = d.totals || {};
  const sevPill = s => s ? pill(s, 'c-' + s) : h('span', { class: 'muted' }, 'ok');
  const ticketBtn = (label, apply) => h('button', { class: 'btn' + (apply ? ' primary' : ''), onclick: async () => {
    try {
      const r = await api('POST', '/api/v1/ee/agentwatch/tickets' + (apply ? '?apply=true' : ''));
      const counts = {}; for (const a of r.actions) counts[a.kind] = (counts[a.kind] || 0) + 1;
      const what = Object.entries(counts).map(([k, n]) => `${n} ${k}`).join(', ') || 'nothing to do';
      toast((apply ? 'Tickets: ' : 'Preview: ') + what + (r.error ? ' (' + r.error + ')' : ''));
    } catch (e) { toast(e.message); }
  } }, label);
  v.append(h('div', { class: 'head' },
    h('div', {}, h('h1', {}, 'AI agents'), h('div', { class: 'muted' }, 'AI coding agents on your machines: what they may do, which keys they can reach, who owns them, and whether policy ', h('strong', {}, d.policy || pol.name || 'baseline'), ' allows it.')),
    h('div', { class: 'actions' },
      h('button', { class: 'btn', onclick: () => download('/api/v1/ee/agentwatch?format=csv', 'ai-agents.csv') }, 'CSV'),
      h('button', { class: 'btn', onclick: () => download('/api/v1/ee/agentwatch/export', 'ai-agents.json') }, 'Export JSON'),
      can('operator') && hasExt('planning') ? ticketBtn('Preview tickets', false) : null,
      can('admin') && hasExt('planning') ? ticketBtn('File tickets', true) : null)));
  if (!d.agents.length) {
    v.append(h('div', { class: 'card empty' },
      h('p', {}, 'No AI agent reports yet. Turn on agentwatch in an agent\'s agent.json and it reports every 6 hours:'),
      h('pre', { class: 'mono' }, '"agentwatch": {"enabled": true}'),
      h('p', {}, 'Or run rewrap-agentwatch on a machine and upload its report with an operator token:'),
      h('pre', { class: 'mono' }, 'rewrap-agentwatch agents --format json -o agents.json\ncurl -H "Authorization: Bearer $TOKEN" --data-binary @agents.json ' + location.origin + '/api/v1/ee/agentwatch/reports')));
  } else {
    v.append(h('div', { class: 'tiles' },
      h('div', { class: 'card tile' }, h('strong', {}, String(t.agents || 0)), h('div', { class: 'muted' }, `agents on ${plural(t.machines || 0, 'machine')}`), h('div', {}, `${t.running || 0} running, ${t.mcp_servers || 0} MCP servers`)),
      h('div', { class: 'card tile' }, h('strong', { class: t.bypass ? 'c-critical' : 'c-none' }, String(t.bypass || 0)), h('div', { class: 'muted' }, 'act without asking (bypass)')),
      h('div', { class: 'card tile' }, h('strong', { class: t.reach_secrets ? 'c-high' : 'c-none' }, String(t.reach_secrets || 0)), h('div', { class: 'muted' }, 'can read keys or credentials')),
      h('div', { class: 'card tile' }, h('strong', { class: t.plaintext_credentials ? 'c-high' : 'c-none' }, String(t.plaintext_credentials || 0)), h('div', { class: 'muted' }, 'credentials in plain text')),
      h('div', { class: 'card tile' }, h('strong', { class: t.unowned ? 'c-medium' : 'c-none' }, String(t.unowned || 0)), h('div', { class: 'muted' }, 'without an owner')),
      h('div', { class: 'card tile' }, h('strong', { class: t.violations_critical ? 'c-critical' : t.violations_high ? 'c-high' : 'c-none' }, String((t.violations_critical || 0) + (t.violations_high || 0))), h('div', { class: 'muted' }, 'critical and high violations'))));
    v.append(h('h2', {}, 'By owner'), table([
      { label: 'Owner', render: o => o.owner === 'unowned' ? h('span', { class: 'c-medium' }, 'unowned') : h('strong', {}, o.owner) },
      { label: 'Agents', num: true, render: o => o.agents },
      { label: 'Violations', num: true, render: o => o.violations },
      { label: 'Worst', render: o => sevPill(o.worst) },
    ], d.by_owner, ''));
    const q = h('input', { type: 'search', placeholder: 'Filter by machine, user, owner or agent', 'aria-label': 'Filter agents' });
    const box = h('div');
    const draw = () => {
      const s = q.value.toLowerCase();
      const rows = d.agents.filter(r => !s || [r.host, r.agent.user, r.owner_label, r.agent.name, r.agent.owner.system_name || ''].join(' ').toLowerCase().includes(s));
      box.replaceChildren(table([
        { label: 'Worst', render: r => sevPill(r.worst) },
        { label: 'Agent', render: r => [h('strong', {}, r.agent.name), h('div', { class: 'muted' }, [r.agent.version, r.agent.running ? 'running' : 'installed'].filter(Boolean).join(' · '))] },
        { label: 'Machine', render: r => [r.host, h('div', { class: 'muted' }, 'account ' + r.agent.user + ' · ' + ago(r.received))] },
        { label: 'Owner', render: r => [r.owner_label === 'unowned' ? h('span', { class: 'c-medium' }, 'unowned') : r.owner_label, r.agent.owner.system_name ? h('div', { class: 'muted' }, r.agent.owner.system_name) : null] },
        { label: 'May', render: r => { const c = r.agent.capabilities; return [c.approval === 'bypass' ? pill('bypass', 'c-critical') : h('span', {}, c.approval), h('div', { class: 'muted' }, `shell ${c.shell} · sandbox ${c.sandbox}`)]; } },
        { label: 'MCP', num: true, render: r => (r.agent.mcp_servers || []).length },
        { label: 'Keys in reach', num: true, render: r => { const n = (r.agent.reach || []).length; return n ? h('span', { class: 'c-high', title: r.agent.reach.map(x => `${x.path} (${x.kind}${x.unencrypted ? ', unencrypted' : ''})`).join('\n') }, String(n)) : '0'; } },
        { label: 'Violations', cls: 'paths', render: r => (r.agent.violations || []).length ? h('ul', { class: 'plain' }, r.agent.violations.map(x => h('li', {}, pill(x.severity, 'c-' + x.severity), ' ', x.message))) : h('span', { class: 'muted' }, 'none') },
      ], rows, 'No agent matches.'));
    };
    q.oninput = draw; draw();
    v.append(h('h2', {}, 'Agents'), q, box);
    if ((d.alerts || []).length) v.append(h('h2', {}, 'Recent alerts'), table([
      { label: 'Severity', render: a => pill(a.severity, 'c-' + a.severity) },
      { label: 'When', render: a => ago(a.time) },
      { label: 'Alert', cls: 'paths', render: a => [a.message, h('div', { class: 'muted' }, [a.host, a.user && 'account ' + a.user, a.source === 'event' ? 'from the agent\'s log' : 'from a report'].filter(Boolean).join(' · '))] },
    ], d.alerts.slice(0, 20), ''));
    if ((d.unknown_agents || []).length) v.append(h('h2', {}, 'Possible AI agents Rewrap does not recognize'), h('p', { class: 'muted' }, 'Describe them in a families file (PUT /api/v1/ee/agentwatch/families), or ignore them with ignore_unknown in the policy.'), table([
      { label: 'Program', render: u => [h('strong', { class: 'mono' }, u.exe.split('/').pop()), h('div', { class: 'muted' }, u.host + ' · account ' + u.user + ' · pid ' + u.pid)] },
      { label: 'Why', render: u => (u.signals || []).join(', ') },
    ], d.unknown_agents, ''));
    if ((d.mcp_configs || []).length) v.append(h('h2', {}, 'MCP configurations outside known agents'), table([
      { label: 'Worst', render: c => sevPill(((c.violations || [])[0] || {}).severity) },
      { label: 'File', cls: 'paths', render: c => [h('span', { class: 'mono' }, c.path), h('div', { class: 'muted' }, c.host + ' · account ' + c.user)] },
      { label: 'Servers', render: c => (c.servers || []).map(s => s.name).join(', ') },
      { label: 'Violations', cls: 'paths', render: c => (c.violations || []).length ? h('ul', { class: 'plain' }, c.violations.map(x => h('li', {}, pill(x.severity, 'c-' + x.severity), ' ', x.message))) : h('span', { class: 'muted' }, 'none') },
    ], d.mcp_configs, ''));
  }
  const sendingTo = c => c.webhook || c.slack ? `Sending to: ${[c.webhook && 'webhook', c.slack && 'Slack'].filter(Boolean).join(' and ')}, from ${c.min_severity} up.` : 'No channel set.';
  const chState = h('span', { id: 'aw-channels' }, sendingTo(ch));
  v.append(h('h2', {}, 'Alerts'), h('p', { class: 'muted' }, 'Alerts go to the audit log (and so to your SIEM) always; here they can also go to a webhook or Slack. ', chState));
  if (can('admin')) {
    // Plain text, not type=url: a browser that rejects a URL blocks the form
    // with a bubble that is easy to miss, and nothing is saved. Rewrap
    // checks the address and says why, below the buttons.
    const wh = h('input', { id: 'aw-webhook', type: 'text', inputmode: 'url', spellcheck: 'false', placeholder: 'https://siem.example.com/hook (kept secret: not shown again)', autocomplete: 'off' });
    const sl = h('input', { id: 'aw-slack', type: 'text', inputmode: 'url', spellcheck: 'false', placeholder: 'https://hooks.slack.com/services/… (kept secret)', autocomplete: 'off' });
    const result = h('p', { id: 'aw-alerts-result', role: 'status', 'aria-live': 'polite', class: 'muted', style: 'margin:10px 0 0' });
    const say = (text, bad) => { result.className = bad ? 'error' : 'muted'; result.textContent = text; };
    const looksLikeURL = v => /^https?:\/\/\S+$/i.test(v);
    const min = h('select', { id: 'aw-min', 'aria-label': 'Minimum severity' }, ['critical', 'high', 'medium', 'low'].map(s => h('option', { value: s, selected: s === ch.min_severity }, 'from ' + s)));
    v.append(h('form', { class: 'card', onsubmit: async e => {
      e.preventDefault();
      const body = { min_severity: min.value };
      for (const [field, key, name] of [[wh, 'webhook_url', 'Webhook'], [sl, 'slack_webhook_url', 'Slack']]) {
        const v = field.value.trim();
        if (!v) continue;
        if (!looksLikeURL(v)) { say(`Not saved: the ${name} address must start with https:// (or http:// to this machine).`, true); field.focus(); return; }
        body[key] = v;
      }
      try {
        const r = await api('PUT', '/api/v1/ee/agentwatch/alerts', body);
        const to = [r.webhook && 'webhook', r.slack && 'Slack'].filter(Boolean);
        wh.value = ''; sl.value = ''; chState.textContent = sendingTo(r);
        say(to.length ? `Saved: sending to ${to.join(' and ')}, from ${r.min_severity} up. Send a test alert to check.` : `Saved: no channel set, so alerts go only to the audit log.`);
        toast('Alert channels saved');
      } catch (err) { say('Not saved: ' + err.message, true); }
    } }, h('label', { for: 'aw-webhook' }, 'Webhook URL (JSON)'), wh, h('label', { for: 'aw-slack' }, 'Slack incoming webhook'), sl, h('label', { for: 'aw-min' }, 'Send'), min,
      h('div', { class: 'actions', style: 'margin-top:10px' },
        h('button', { class: 'btn primary', type: 'submit' }, 'Save channels'),
        h('button', { class: 'btn', type: 'button', onclick: async () => { if (!confirm('Stop sending alerts to the webhook and Slack?')) return; try { await api('PUT', '/api/v1/ee/agentwatch/alerts', { webhook_url: '', slack_webhook_url: '' }); toast('Alert channels cleared'); route(); } catch (err) { toast(err.message); } } }, 'Clear channels'),
        h('button', { class: 'btn', type: 'button', onclick: async () => {
          try { const r = await api('POST', '/api/v1/ee/agentwatch/alerts/test'); say(r.ok ? 'Test alert sent.' : 'Test alert not delivered: ' + r.error, !r.ok); }
          catch (err) { say(/no alert channel/.test(err.message) ? 'No channel saved yet: enter a webhook or Slack address and choose Save channels first.' : 'Test alert not sent: ' + err.message, true); }
        } }, 'Send test alert')), result));
  }
  v.append(h('h2', {}, 'Policy'));
  if (can('admin')) {
    const ta = h('textarea', { id: 'awpolicy', class: 'mono', spellcheck: 'false' });
    ta.value = JSON.stringify(pol, null, 2);
    v.append(h('form', { class: 'card', onsubmit: async e => {
      e.preventDefault();
      let body; try { body = JSON.parse(ta.value); } catch (err) { toast('Invalid JSON: ' + err.message); return; }
      try { await api('PUT', '/api/v1/ee/agentwatch/policy', body); toast('Policy saved'); route(); } catch (err) { toast(err.message); }
    } }, h('label', { for: 'awpolicy' }, 'The organization\'s policy for AI agents. Every field is optional: allowed_families, min_versions, bypass, secrets_in_reach, forbidden_paths, allowed_mcp, no_shell_hosts, plaintext_credentials, secrets_touched, require_owner (docs/agentwatch.md). It applies to every report, including those already received.'), ta,
      h('button', { class: 'btn primary', type: 'submit', style: 'margin-top:10px' }, 'Save policy')));
  } else {
    v.append(h('pre', { class: 'card mono' }, JSON.stringify(pol, null, 2)));
  }
};

// ---------------------------------------------------------------- agility drill

// A tabletop crypto-agility drill: "if this algorithm broke tomorrow, what
// would have to change, who owns it, in what order, and how long". It reads
// the latest scans and the plan, and changes nothing.
const PATH_LABEL = { config: 'Change a setting', library: 'Upgrade a library', reissue: 'Reissue keys or certificates', code: 'Change code',
  reencrypt: 'Re-encrypt stored data', vendor: 'Wait for the vendor', hardware: 'Replace hardware', unknown: 'Not enough evidence' };
const STAGE_LABEL = { 1: 'Libraries, suppliers, hardware', 2: 'Certificate authorities', 3: 'Certificates, settings, code', 4: 'Stored data' };
function dayRange(r) { return r[0] === r[1] ? String(r[0]) : `${r[0]}–${r[1]}`; }
function workLabel(it) { return (it.ca ? 'Reissue certificate authorities' : PATH_LABEL[it.path] || it.path) + (it.vendor ? ` (${it.vendor})` : ''); }

views.drill = async function drill(v) {
  const q = new URLSearchParams(location.hash.split('?')[1] || '');
  const scenarios = await api('GET', '/api/v1/ee/drill/scenarios');
  const id = q.get('scenario') || 'quantum';
  const sc = scenarios.find(s => s.id === id) || scenarios[0];
  const params = new URLSearchParams({ scenario: sc.id });
  for (const p of sc.params || []) if (q.get('param.' + p.name)) params.set('param.' + p.name, q.get('param.' + p.name));
  const pick = h('select', { id: 'scenario', 'aria-label': 'Scenario', onchange: e => { location.hash = '#/drill?scenario=' + e.target.value; } },
    scenarios.map(s => h('option', { value: s.id, selected: s.id === sc.id }, s.name)));
  const inputs = (sc.params || []).map(p => h('input', { id: 'p-' + p.name, placeholder: p.name + (p.required ? '' : ' (optional)'), title: p.help, value: q.get('param.' + p.name) || '',
    onchange: e => { const n = new URLSearchParams(q); n.set('scenario', sc.id); n.set('param.' + p.name, e.target.value.trim()); location.hash = '#/drill?' + n.toString(); } }));
  const save = can('operator') && !scoped() ? h('button', { class: 'btn primary', type: 'button', onclick: async () => {
    try { await api('POST', '/api/v1/ee/drill/runs?' + params.toString()); toast('Drill saved: it appears in the trend'); route(true); } catch (e) { toast(e.message); }
  } }, 'Save this run') : null;
  v.append(h('div', { class: 'head' },
    h('div', {}, h('h1', {}, 'Crypto-agility drill'), h('div', { class: 'muted' }, 'If an algorithm broke tomorrow: what would have to change, who owns it, in what order, and how long. Read-only: nothing is changed.')),
    h('div', { class: 'actions' }, pick, ...inputs,
      h('button', { class: 'btn', type: 'button', onclick: () => openBlob('/api/v1/ee/drill?format=html&' + params.toString()) }, 'Board report'),
      h('button', { class: 'btn', type: 'button', onclick: () => download('/api/v1/ee/drill?format=csv&' + params.toString(), `rewrap-drill-${sc.id}.csv`) }, 'CSV'),
      save)));
  v.append(h('p', { class: 'muted' }, sc.summary, ' ', h('strong', {}, 'Replace with: '), sc.replace));
  // Tickets: one per application with work, in the tracker connected on the
  // Plan page, apart from the plan's own tickets.
  const tk = can('operator') && !scoped() ? await api('GET', '/api/v1/ee/tickets').catch(() => ({})) : {};
  const tkOut = h('div', { role: 'status', 'aria-live': 'polite' });
  const drillTickets = async apply => {
    tkOut.replaceChildren(h('span', { class: 'spin', 'aria-hidden': 'true' }), apply ? ' Opening tickets…' : ' Previewing…');
    try {
      const run = await api('POST', `/api/v1/ee/drill/tickets?${params.toString()}${apply ? '&apply=true' : ''}`);
      tkOut.replaceChildren(h('div', { class: 'card' }, h('strong', {}, (run.dry_run ? 'Preview: ' : 'Done: ') + (run.actions.length ? plural(run.actions.length, 'change') : 'nothing to change')),
        run.error ? h('div', { class: 'error' }, run.error) : null,
        h('ul', {}, run.actions.map(a => h('li', {}, pill(a.kind, a.error ? 'st-failed' : 'st-done'), ' ', a.system, a.ticket ? [' · ', a.url ? h('a', { href: a.url, target: '_blank', rel: 'noopener' }, a.ticket) : a.ticket] : null, h('span', { class: 'muted' }, ' — ' + (a.error || a.reason)))))));
    } catch (e) { tkOut.replaceChildren(h('div', { class: 'card error' }, e.message)); }
  };
  if (tk.configured) {
    v.append(h('div', { class: 'card' }, h('strong', {}, 'Drill tickets'),
      h('p', { class: 'muted' }, `One ${tk.tracker === 'jira' ? 'Jira issue' : 'ServiceNow ticket'} per application with work, saying what it would have to change if this happened, in order. Separate from the plan's tickets; running it again updates them and closes those with nothing left.`),
      h('div', { class: 'actions' },
        h('button', { class: 'btn', type: 'button', onclick: () => drillTickets(false) }, 'Preview tickets'),
        can('admin') ? h('button', { class: 'btn', type: 'button', onclick: () => { if (confirm('Open and update drill tickets now?')) drillTickets(true); } }, 'Open tickets') : null),
      tkOut));
  }
  const missing = (sc.params || []).filter(p => p.required && !params.get('param.' + p.name));
  if (missing.length) {
    v.append(h('div', { class: 'card empty' }, `This scenario needs ${missing.map(p => p.name + ' (' + p.help + ')').join(', ')}: type it above and press Enter.`));
    return;
  }
  let r;
  try { r = await api('GET', '/api/v1/ee/drill?' + params.toString()); }
  catch (e) { v.append(h('div', { class: 'card error' }, e.message)); return; }
  if (!r.affected) {
    v.append(h('div', { class: 'card empty' }, `Nothing in the ${r.scanned} findings is affected by this scenario: agility score 100/100.`));
    return;
  }
  v.append(h('div', { class: 'tiles' },
    h('div', { class: 'card tile' }, h('strong', { class: 'c-' + scoreClass(r.score) }, r.score + '/100'), h('div', { class: 'muted' }, `agility score: affected usage that could switch within ${r.window_days} days`)),
    h('div', { class: 'card tile' }, h('strong', {}, String(r.affected)), h('div', { class: 'muted' }, `affected findings of ${r.scanned}, in ${plural(r.systems.filter(x => x.id).length, 'system')}`)),
    h('div', { class: 'card tile' }, h('strong', {}, `${r.median_days} / ${r.p90_days} d`), h('div', { class: 'muted' }, 'until half / 90% could switch')),
    h('div', { class: 'card tile' }, h('strong', {}, `${r.slowest_days} d`), h('div', { class: 'muted' }, 'slowest system, most estimate')),
    h('div', { class: 'card tile' }, h('strong', { class: r.unknown_findings ? 'c-high' : '' }, String(r.unknown_findings)), h('div', { class: 'muted' }, 'findings with no estimate'))));
  const runs = await api('GET', '/api/v1/ee/drill/runs?scenario=' + encodeURIComponent(sc.id));
  if (runs.length > 1) {
    v.append(h('div', { class: 'card' }, h('strong', {}, 'Agility score over time'), h('div', { class: 'legend' }, h('span', {}, `${runs.length} saved runs of this scenario`)),
      seriesChart(runs.map(x => ({ date: x.time.slice(0, 10), score: x.score })), [{ key: 'score', kind: 'line', cls: 'line' }], { label: 'Agility score per saved run', max: 100 })));
  }
  if ((r.critical_path || []).length) {
    const crit = r.systems[0];
    v.append(h('h2', {}, `Critical path: ${crit.name}, up to ${crit.end_days[1]} days`),
      h('ol', { class: 'card' }, r.critical_path.map(it => h('li', {}, h('strong', {}, STAGE_LABEL[it.stage] + ': '), `${workLabel(it)}, ${dayRange(it.effort_days)} days (${plural(it.findings, 'finding')})`, h('div', { class: 'muted' }, it.why)))));
  }
  v.append(h('h2', {}, 'Systems'), table([
    { label: 'System', render: s => [h('strong', {}, s.name), s.owner ? h('div', { class: 'muted' }, s.owner) : null] },
    { label: 'Findings', num: true, render: s => s.findings },
    { label: 'Days', num: true, render: s => [dayRange(s.end_days), s.unknown ? h('div', {}, pill('+ unknown', 'st-queued')) : null] },
    { label: 'Deadline', render: s => [s.deadline || s.target_date || '', s.late ? h('div', {}, pill('late', 'st-failed')) : null] },
  ], r.systems));
  v.append(h('h2', {}, 'Work, by owner'), table([
    { label: 'Work', render: it => [h('strong', {}, workLabel(it)), it.excepted ? h('div', { class: 'muted' }, `${it.excepted} under an exception`) : null] },
    { label: 'System', render: it => [it.system_name, it.owner ? h('div', { class: 'muted' }, it.owner) : null] },
    { label: 'Stage', render: it => STAGE_LABEL[it.stage] },
    { label: 'Findings', num: true, render: it => it.findings },
    { label: 'Done by day', num: true, render: it => it.unknown ? pill('unknown', 'st-queued') : dayRange(it.end_days) },
    { label: 'Why', render: it => [h('span', { class: 'muted' }, it.why), (it.examples || []).length ? h('div', { class: 'mono muted' }, it.examples[0]) : null] },
  ], r.items));
  v.append(h('h2', {}, 'How to read it'), h('ul', { class: 'muted' }, r.notes.map(n => h('li', {}, n))));
};

// ---------------------------------------------------------------- setup wizard

// The first-run guide: name the organization, choose what to scan, connect an
// agent, run the first scan. Each step uses the same API as the rest of the UI.
const SOURCE_KINDS = [
  { id: 'folder', label: 'Folder', ph: '/srv/data  or  D:\\Shares\\Finance', make: v => v,
    ok: v => /^(\/|[A-Za-z]:[\\/]|\\\\)/.test(v), hint: 'an absolute path on the agent\'s machine' },
  { id: 's3', label: 'S3 bucket', ph: 'my-bucket/backups', make: v => 's3://' + v.replace(/^s3:\/\//, ''),
    ok: v => /^(s3:\/\/)?[a-z0-9][a-z0-9.-]{1,61}[a-z0-9](\/.*)?$/.test(v), hint: 'a bucket name, optionally with a prefix' },
  { id: 'tls', label: 'Website or TLS service', ph: 'www.example.com  or  mail.example.com:465', make: v => 'tls://' + v.replace(/^(tls|https?):\/\//, '').replace(/\/.*$/, ''),
    ok: v => /^((tls|https?):\/\/)?[A-Za-z0-9.-]+(:\d+)?\/?$/.test(v), hint: 'a host name, optionally with a port' },
  { id: 'db', label: 'Database', ph: 'postgres://scanner@db.internal:5432/app', make: v => v,
    ok: v => /^(postgres|postgresql|mysql|sqlite):\/\//.test(v) && !/:[^@/]*@/.test(v.replace(/^[a-z]+:\/\//, '')), hint: 'a postgres://, mysql:// or sqlite:// address, without a password' },
  { id: 'k8s', label: 'Kubernetes cluster', ph: 'in-cluster  or  a kubectl context such as prod-eks', make: v => 'k8s://' + v.replace(/^k8s:\/\//, ''),
    ok: v => /^(k8s:\/\/)?[A-Za-z0-9_.@:-]+$/.test(v), hint: 'in-cluster for an agent running in the cluster, or a kubectl context on the agent\'s machine' },
  { id: 'traffic', label: 'Network logs (Zeek or firewall)', ph: '/opt/zeek/logs/current', make: v => 'traffic://' + v.replace(/^traffic:\/\//, ''),
    ok: v => /^(traffic:\/\/)?\/./.test(v), hint: 'a folder of Zeek ssl.log / ssh.log files, or firewall TLS logs exported as CSV, on the agent\'s machine: read in place, nothing is contacted' },
  { id: 'winstore', label: 'Windows certificate stores', ph: 'personal  or  LocalMachine/My', make: v => v.toLowerCase() === 'personal' ? 'winstore://' : 'winstore://' + v.replace(/^winstore:\/\//, '').replace(/\\/g, '/'),
    ok: v => v.toLowerCase() === 'personal' || /^(winstore:\/\/)?(LocalMachine|CurrentUser)[\/\\][^\/\\]+$/i.test(v), hint: '"personal" (the machine and user personal stores) or a store such as LocalMachine/My: certificates on a Windows agent, with whether each private key is exportable or in a TPM' },
  { id: 'adcs', label: 'AD CS certificate templates', ph: 'ad', make: () => 'adcs://ad',
    ok: v => /^(adcs:\/\/)?ad$/.test(v), hint: 'the templates of the forest a domain-joined Windows agent belongs to: algorithm, key size, validity' },
];

function shellQuote(s) { return /^[A-Za-z0-9_\/.:@%+=,-]+$/.test(s) ? s : "'" + s.replace(/'/g, "'\\''") + "'"; }
function psQuote(s) { return "'" + s.replace(/'/g, "''") + "'"; }

function copyBlock(text, label) {
  const pre = h('pre', { class: 'secret mono' }, text);
  return h('div', { class: 'copy' }, pre, h('button', { class: 'btn small', type: 'button', 'aria-label': 'Copy ' + (label || 'command'), onclick: async e => {
    try { await navigator.clipboard.writeText(text); e.target.textContent = 'Copied'; setTimeout(() => { e.target.textContent = 'Copy'; }, 1500); }
    catch (_) { toast('Select the text and copy it'); }
  } }, 'Copy'));
}

// The platform tab to show first: the visitor's own, as the browser reports it.
function guessPlatform() {
  const p = ((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent || '').toLowerCase();
  return p.includes('mac') ? 'mac' : p.includes('win') ? 'win' : 'deb';
}
const PLATFORMS = [['deb', 'Debian / Ubuntu'], ['rpm', 'RHEL / Rocky / Fedora'], ['mac', 'macOS'], ['win', 'Windows']];

function installSteps(platform, server, sources) {
  const src = sources.map(x => '--source ' + shellQuote(x)).join(' ');
  const rel = 'https://github.com/miteshpant/rewrap/releases/latest';
  switch (platform) {
    case 'deb': return [
      ['Download the .deb for your machine from the releases page, then install it:', `sudo apt install ./rewrap_*_amd64.deb`],
      ['Enroll the agent (it asks for the token below):', `sudo rewrap-agent enroll --server ${shellQuote(server)} ${src}`],
      ['Start it:', 'sudo systemctl enable --now rewrap-agent'], rel];
    case 'rpm': return [
      ['Download the .rpm for your machine from the releases page, then install it:', `sudo dnf install ./rewrap-*.x86_64.rpm`],
      ['Enroll the agent (it asks for the token below):', `sudo rewrap-agent enroll --server ${shellQuote(server)} ${src}`],
      ['Start it:', 'sudo systemctl enable --now rewrap-agent'], rel];
    case 'mac': return [
      ['Install with Homebrew:', 'brew install miteshpant/tap/rewrap'],
      ['Enroll the agent (it asks for the token below):', `rewrap-agent enroll --config "$(brew --prefix)/etc/rewrap/agent.json" --server ${shellQuote(server)} ${src}`],
      ['Start it:', 'brew services start rewrap'], null];
    case 'win': return [
      ['Download and run the .msi from the releases page. Then, in PowerShell as administrator, enroll the agent (it asks for the token below):',
        `& 'C:\\Program Files\\Rewrap\\rewrap-agent.exe' enroll --server ${psQuote(server)} ` + sources.map(x => '--source ' + psQuote(x)).join(' ')],
      ['Start it:', 'Set-Service RewrapAgent -StartupType Automatic; Start-Service RewrapAgent'], rel];
  }
  return [];
}

views.setup = async function setup(v) {
  if (!can('admin')) { v.append(h('div', { class: 'card empty' }, 'Setup needs an administrator.')); return; }
  const st = await api('GET', '/api/v1/setup');
  const saved = JSON.parse(sessionStorage.getItem('rewrap-setup') || '{}');
  const w = Object.assign({ step: 1, org: st.org_name || '', sources: [], agentId: '', agentName: '', token: '', platform: guessPlatform(), server: location.origin }, saved);
  const save = () => { const { token, ...keep } = w; sessionStorage.setItem('rewrap-setup', JSON.stringify(keep)); };
  const body = h('div');
  const steps = ['Name', 'What to scan', 'Connect an agent', 'First scan'];
  const stepper = () => h('ol', { class: 'stepper', 'aria-label': 'Setup steps' }, steps.map((t, i) =>
    h('li', { class: i + 1 === w.step ? 'now' : i + 1 < w.step ? 'done' : '', 'aria-current': i + 1 === w.step ? 'step' : null }, h('span', {}, i + 1), t)));
  const go = n => { w.step = n; save(); render(); };
  const skip = async () => {
    if (!confirm('Skip the setup guide? You can open it again from the Overview page.')) return;
    try { await api('PUT', '/api/v1/setup', { completed: true }); sessionStorage.removeItem('rewrap-setup'); document.querySelector('.side a[data-route="setup"]').hidden = true; location.hash = '#/'; } catch (e) { toast(e.message); }
  };
  v.append(h('div', { class: 'head' },
    h('div', {}, h('h1', {}, 'Get started'), h('div', { class: 'muted' }, 'Four steps to your first quantum-exposure report. About 15 minutes.')),
    h('button', { class: 'link', type: 'button', onclick: skip }, 'Skip setup')), body);

  const render = () => {
    clearTimeout(timer);
    body.replaceChildren(stepper(), ({ 1: stepName, 2: stepSources, 3: stepAgent, 4: stepScan })[w.step]());
    const f = body.querySelector('input,select,button.primary'); if (f) f.focus();
  };

  function stepName() {
    const name = h('input', { id: 'org', required: true, maxlength: 100, value: w.org, placeholder: 'Acme Security', autocomplete: 'organization' });
    return h('form', { class: 'card wizard', onsubmit: async e => {
      e.preventDefault();
      try { await api('PUT', '/api/v1/setup', { org_name: name.value }); w.org = name.value.trim(); go(2); } catch (err) { toast(err.message); }
    } },
      h('h2', {}, 'What is your organization called?'),
      h('p', { class: 'muted' }, 'It appears on reports and the dashboard.'),
      h('label', { for: 'org' }, 'Organization name'), name,
      h('div', { class: 'actions next' }, h('button', { class: 'btn primary', type: 'submit' }, 'Continue')));
  }

  function stepSources() {
    const list = h('div', { class: 'sources' });
    const err = h('p', { class: 'error', role: 'alert' });
    const rows = (w.sources.length ? w.sources : [{ kind: 'folder', value: '' }]).map(x => ({ ...x }));
    const draw = () => list.replaceChildren(...rows.map((r, i) => {
      const kind = SOURCE_KINDS.find(k => k.id === r.kind) || SOURCE_KINDS[0];
      return h('div', { class: 'source-row' },
        h('select', { 'aria-label': 'Kind of source ' + (i + 1), onchange: e => { r.kind = e.target.value; draw(); } },
          SOURCE_KINDS.map(k => h('option', { value: k.id, selected: k.id === r.kind }, k.label))),
        h('input', { 'aria-label': kind.label + ' ' + (i + 1), value: r.value, placeholder: kind.ph, oninput: e => { r.value = e.target.value; } }),
        rows.length > 1 ? h('button', { class: 'btn small', type: 'button', 'aria-label': 'Remove source ' + (i + 1), onclick: () => { rows.splice(i, 1); draw(); } }, 'Remove') : null);
    }));
    draw();
    return h('form', { class: 'card wizard', onsubmit: e => {
      e.preventDefault();
      const out = [];
      for (const r of rows) {
        const val = r.value.trim(); if (!val) continue;
        const k = SOURCE_KINDS.find(x => x.id === r.kind);
        if (!k.ok(val)) { err.textContent = `"${val}" doesn't look like ${k.hint}.`; return; }
        out.push({ kind: r.kind, value: val, location: k.make(val) });
      }
      if (!out.length) { err.textContent = 'Add at least one place to scan.'; return; }
      w.sources = out; go(3);
    } },
      h('h2', {}, 'What should Rewrap look at first?'),
      h('p', { class: 'muted' }, 'Pick a few places that hold sensitive data: file shares, backups, buckets, public websites, databases. Scans only read; nothing is changed or uploaded. You can add more later.'),
      list,
      h('button', { class: 'btn small', type: 'button', onclick: () => { rows.push({ kind: 'folder', value: '' }); draw(); list.lastChild.querySelector('input').focus(); } }, 'Add another'),
      err,
      h('div', { class: 'actions next' }, h('button', { class: 'btn', type: 'button', onclick: () => go(1) }, 'Back'), h('button', { class: 'btn primary', type: 'submit' }, 'Continue')));
  }

  function stepAgent() {
    const box = h('div', { class: 'card wizard' });
    const locations = w.sources.map(x => x.location);
    const drawWaiting = async () => {
      const agents = await api('GET', '/api/v1/agents').catch(() => []);
      const a = agents.find(x => x.id === w.agentId);
      const status = box.querySelector('#agent-status');
      if (!status || !document.body.contains(box)) return; // left the page
      if (a && a.online) {
        status.replaceChildren(pill('connected', 'st-done'), ` ${a.name}${a.hostname ? ' on ' + a.hostname : ''} is connected and reports ${plural(a.sources.length, 'source')}.`);
        box.querySelector('#to-scan').disabled = false;
        return;
      }
      timer = setTimeout(drawWaiting, 2000);
    };
    const drawCreated = () => {
      const steps = installSteps(w.platform, w.server, locations);
      const rel = steps.pop();
      box.replaceChildren(
        h('h2', {}, 'Install the agent next to your data'),
        h('p', { class: 'muted' }, 'The agent runs on a machine that can reach the places you chose. It reads them, keeps any keys on that machine, and sends back only what it found.'),
        h('div', { class: 'tabs', role: 'tablist' }, PLATFORMS.map(([id, label]) =>
          h('button', { type: 'button', role: 'tab', 'aria-selected': String(w.platform === id), class: 'tab' + (w.platform === id ? ' on' : ''), onclick: () => { w.platform = id; save(); drawCreated(); } }, label))),
        ...(rel ? [h('p', {}, h('a', { href: rel, target: '_blank', rel: 'noopener' }, 'Releases page'), ' (download the newest version).')] : []),
        ...steps.map(([what, cmd]) => [h('p', {}, what), copyBlock(cmd)]).flat(),
        h('p', {}, h('strong', {}, `Token for ${w.agentName}`), ' (paste it when enroll asks; it is shown only now):'),
        w.token ? copyBlock(w.token, 'token') : h('p', { class: 'error' }, 'The token is no longer shown. ', h('button', { class: 'link', type: 'button', onclick: newToken }, 'Create a new one')),
        h('p', { id: 'agent-status', role: 'status', 'aria-live': 'polite' }, h('span', { class: 'spin', 'aria-hidden': 'true' }), ` Waiting for ${w.agentName} to connect…`),
        h('div', { class: 'actions next' },
          h('button', { class: 'btn', type: 'button', onclick: () => go(2) }, 'Back'),
          h('button', { class: 'btn primary', type: 'button', id: 'to-scan', disabled: true, onclick: () => go(4) }, 'Continue')));
      drawWaiting();
    };
    async function newToken() {
      try {
        if (w.agentId) await api('DELETE', `/api/v1/agents/${w.agentId}`).catch(() => {});
        const a = await api('POST', '/api/v1/agents', { name: w.agentName });
        Object.assign(w, { agentId: a.id, token: a.token }); save(); drawCreated();
      } catch (e) { toast(e.message); }
    }
    (async () => {
      const agents = await api('GET', '/api/v1/agents');
      if (w.agentId && agents.some(a => a.id === w.agentId)) { drawCreated(); return; }
      const existing = agents.filter(a => a.online);
      const name = h('input', { id: 'agent-name', required: true, value: w.agentName || 'agent-1', pattern: '[A-Za-z0-9._\\-]{1,64}', title: 'Letters, digits, dots, dashes and underscores' });
      const server = h('input', { id: 'server-url', required: true, type: 'url', value: w.server });
      box.replaceChildren(
        h('h2', {}, 'Connect an agent'),
        existing.length ? h('div', { class: 'card', style: 'margin:8px 0 12px' },
          h('p', {}, `${plural(existing.length, 'agent')} already connected: `, existing.map(a => h('strong', {}, a.name + ' ')),
            h('span', { class: 'muted' }, '(for example the one rewrap up starts). It scans the places it was set up with, not the ones above; the one rewrap up starts scans the folder given to rewrap up --scan, sample files by default.')),
          h('div', { class: 'actions' }, existing.map(a => h('button', { class: 'btn', type: 'button', onclick: () => { Object.assign(w, { agentId: a.id, agentName: a.name, token: '' }); go(4); } }, `Scan with ${a.name}`)))) : null,
        h('form', { onsubmit: async e => {
          e.preventDefault();
          w.agentName = name.value.trim(); w.server = server.value.trim().replace(/\/+$/, ''); await newToken();
        } },
          h('label', { for: 'agent-name' }, 'Name for the new agent'), name,
          h('label', { for: 'server-url' }, 'Address the agent uses to reach this server'), server,
          h('p', { class: 'muted' }, 'Agents on other machines need an address they can reach, over HTTPS. 127.0.0.1 works only on this machine.'),
          h('div', { class: 'actions next' }, h('button', { class: 'btn', type: 'button', onclick: () => go(2) }, 'Back'), h('button', { class: 'btn primary', type: 'submit' }, 'Create agent token'))));
      const f = box.querySelector('button.primary'); if (f) f.focus();
    })().catch(e => toast(e.message));
    return box;
  }

  function stepScan() {
    const box = h('div', { class: 'card wizard' });
    const progress = h('div', { role: 'status', 'aria-live': 'polite' });
    const results = h('div');
    const run = async btn => {
      btn.disabled = true;
      try {
        const agents = await api('GET', '/api/v1/agents');
        const a = agents.find(x => x.id === w.agentId);
        if (!a) throw new Error('The agent is no longer registered. Go back and create it again.');
        const ids = [];
        for (const loc of a.sources) ids.push((await api('POST', '/api/v1/jobs', { kind: 'scan', agent_id: a.id, location: loc })).id);
        const wait = async () => {
          if (!document.body.contains(box)) return; // left the page
          const jobs = (await api('GET', '/api/v1/jobs')).filter(j => ids.includes(j.id));
          progress.replaceChildren(table([
            { label: 'Status', render: j => pill(j.status, 'st-' + j.status) },
            { label: 'Location', cls: 'wrap', render: j => [h('code', {}, j.location), j.error ? h('div', { class: 'error', style: 'font-size:12px' }, j.error) : null] },
          ], jobs));
          if (jobs.every(j => ['done', 'failed', 'cancelled'].includes(j.status))) { showResults(); return; }
          timer = setTimeout(wait, 1500);
        };
        await wait();
      } catch (e) { toast(e.message); btn.disabled = false; }
    };
    const showResults = async () => {
      const [ov, worst] = await Promise.all([api('GET', '/api/v1/overview'), api('GET', '/api/v1/inventory?risk=high')]);
      results.replaceChildren(
        h('h2', {}, 'Your first results'),
        h('div', { class: 'grid' },
          ov.assessment === 'none'
            ? h('div', { class: 'card kpi score' }, h('div', { class: 'v c-critical' }, '?'), h('div', { class: 'l' }, 'Nothing could be read. Check the agent can read the sources.'))
            : h('div', { class: 'card kpi score', id: 'first-score' }, h('div', { class: 'v c-' + scoreClass(ov.score) }, ov.score), h('div', { class: 'l' }, 'Exposure score (100 = nothing at risk)')),
          h('div', { class: 'card kpi' }, h('div', { class: 'v' }, ov.objects.toLocaleString()), h('div', { class: 'l' }, 'objects scanned')),
          h('div', { class: 'card kpi' }, h('div', { class: 'v c-high' }, ov.quantum_vulnerable.toLocaleString()), h('div', { class: 'l' }, 'quantum-vulnerable'))),
        h('h2', {}, worst.length ? 'Fix these first' : 'No high or critical findings'),
        worst.length ? table([
          { label: 'Risk', render: f => pill(f.risk, 'c-' + f.risk) },
          { label: 'Location', cls: 'wrap', render: f => h('code', {}, f.location) },
          { label: 'What to do', render: f => f.advice || f.migrate },
        ], worst.slice(0, 5)) : null,
        h('div', { class: 'actions next' },
          ov.latest.length ? h('button', { class: 'btn', type: 'button', onclick: () => openReport(ov.latest[0].id) }, 'Open the full report') : null,
          h('button', { class: 'btn primary', type: 'button', onclick: async () => {
            try { await api('PUT', '/api/v1/setup', { completed: true }); sessionStorage.removeItem('rewrap-setup'); document.querySelector('.side a[data-route="setup"]').hidden = true; toast('Setup complete'); location.hash = '#/'; } catch (e) { toast(e.message); }
          } }, 'Finish: go to the dashboard')));
    };
    box.append(
      h('h2', {}, 'Run the first scan'),
      h('p', { class: 'muted' }, `${w.agentName} scans every source it reported. Large folders take a few minutes; you can leave this page and come back.`),
      h('div', { class: 'actions next' },
        h('button', { class: 'btn', type: 'button', onclick: () => go(3) }, 'Back'),
        h('button', { class: 'btn primary', type: 'button', id: 'run-scan', onclick: e => run(e.target) }, 'Run the first scan')),
      progress, results);
    return box;
  }

  render();
};

// ---------------------------------------------------------------- shell

function poll() {
  clearTimeout(timer);
  timer = setTimeout(() => { if (document.visibilityState === 'visible') route(true); else poll(); }, 10000);
}

async function route(quiet) {
  // Only the Overview refreshes itself. Its timer must not outlive it: it
  // would redraw whichever page is open, resetting its filters and search.
  clearTimeout(timer);
  const name = (location.hash.replace(/^#\/?/, '').split('?')[0]) || 'overview';
  const needs = { compliance: 'compliance', plan: 'planning', trends: 'planning', drill: 'planning', users: 'users', tokens: 'users', 'ai-agents': 'agentwatch' }[name];
  if (needs && !hasExt(needs)) { location.hash = '#/'; return; }
  const fn = views[name] || views.overview;
  document.querySelectorAll('.side a').forEach(a => a.classList.toggle('active', a.dataset.route === name));
  const v = h('div');
  try {
    await fn(v);
    const view = document.getElementById('view');
    view.replaceChildren(v);
    if (!quiet) view.focus();
  } catch (e) {
    if (!quiet) document.getElementById('view').replaceChildren(h('div', { class: 'card error' }, e.message));
  }
  if (name === 'overview') poll();
}

function showLogin() {
  document.getElementById('app').hidden = true;
  document.getElementById('banner').hidden = true;
  document.getElementById('login').hidden = false;
  document.getElementById('sso').hidden = !hasExt('sso');
}

async function maybeSetup() {
  // A new installation opens the setup guide for administrators.
  if (!can('admin')) return;
  try {
    const st = await api('GET', '/api/v1/setup');
    document.querySelector('.side a[data-route="setup"]').hidden = st.completed;
    // Until it is finished or skipped, open it on the first visit of each
    // browser session (rewrap up has already run a scan by then). Not when
    // results were imported and no agent is enrolled: that team is using
    // uploads, and the guide stays one click away on the Overview page.
    const importedOnly = st.scans > 0 && st.agents === 0;
    if (!st.completed && !importedOnly && !sessionStorage.getItem('rewrap-setup-shown') && (location.hash === '' || location.hash === '#/')) {
      sessionStorage.setItem('rewrap-setup-shown', '1');
      location.hash = '#/setup';
    }
  } catch (_) {}
}

async function start() {
  try { info = await (await fetch('/api/v1/info')).json(); } catch (_) {}
  try {
    me = await api('GET', '/api/v1/me');
  } catch (_) { showLogin(); return; }
  document.getElementById('login').hidden = true;
  document.getElementById('app').hidden = false;
  document.getElementById('me').textContent = `${me.name} · ${me.role}` + (me.scope ? ` · limited to ${scopeText(me.scope)}` : '');
  document.querySelectorAll('.side a').forEach(el => {
    el.hidden = (el.dataset.role && !can(el.dataset.role)) || (el.dataset.ext && !hasExt(el.dataset.ext));
  });
  await maybeSetup();
  route();
}

document.getElementById('login-form').addEventListener('submit', async e => {
  e.preventDefault();
  // Accept the value as copied from .env: with or without the name and quotes.
  sessionStorage.setItem('rewrap-token', document.getElementById('token').value.trim().replace(/^REWRAP_ADMIN_TOKEN=/, '').replace(/^["']|["']$/g, ''));
  document.getElementById('login-error').textContent = '';
  try { await api('GET', '/api/v1/me'); start(); } catch (err) {
    sessionStorage.removeItem('rewrap-token');
    document.getElementById('login-error').textContent = 'That token was not accepted.';
  }
});
document.getElementById('logout').addEventListener('click', async () => {
  sessionStorage.removeItem('rewrap-token');
  try { await fetch('/auth/logout', { method: 'POST', credentials: 'same-origin' }); } catch (_) {}
  location.hash = ''; showLogin();
});
window.addEventListener('hashchange', () => route());
start();
