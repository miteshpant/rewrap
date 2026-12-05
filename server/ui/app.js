// Rewrap control plane UI. No framework, no build step.
// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

const RISKS = ['critical', 'high', 'medium', 'low', 'none'];
const RANK = { viewer: 1, operator: 2, admin: 3 };
let me = null;
let info = { extensions: [] };
let timer = null;

// ---------------------------------------------------------------- helpers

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
    v.append(h('div', { class: 'grid' },
      ov.assessment === 'none'
        ? h('div', { class: 'card kpi score' }, h('div', { class: 'v c-critical' }, '?'), h('div', { class: 'l' }, 'Not assessed: nothing could be read yet. This is not a clean result.'))
        : h('div', { class: 'card kpi score' }, h('div', { class: 'v c-' + scoreClass(ov.score) }, ov.score),
            h('div', { class: 'l' }, 'Exposure score (100 = nothing at risk)' + (ov.assessment === 'partial' ? ` · incomplete evidence (${ov.errors} unreadable)` : ''))),
      h('div', { class: 'card kpi' }, h('div', { class: 'v' }, ov.objects.toLocaleString()), h('div', { class: 'l' }, 'objects scanned')),
      h('div', { class: 'card kpi' }, h('div', { class: 'v' }, ov.findings.toLocaleString()), h('div', { class: 'l' }, 'objects with cryptography')),
      h('div', { class: 'card kpi' }, h('div', { class: 'v c-high' }, ov.quantum_vulnerable.toLocaleString()), h('div', { class: 'l' }, 'quantum-vulnerable')),
      h('div', { class: 'card kpi' }, h('div', { class: 'v c-critical' }, (ov.by_risk.critical || 0).toLocaleString()), h('div', { class: 'l' }, 'critical'))));
    if (!ov.sources) {
      v.append(h('div', { class: 'card empty', style: 'margin-top:16px' },
        h('p', {}, 'No scans yet.'), h('p', {}, 'Register an agent on the ', h('a', { href: '#/agents' }, 'Agents'), ' page, then start a scan from ', h('a', { href: '#/jobs' }, 'Jobs'), '.')));
      return;
    }
    v.append(h('div', { class: 'two', style: 'margin-top:12px' },
      h('div', { class: 'card' }, h('strong', {}, 'Score history'), trendChart(ov.trend)),
      h('div', { class: 'card' }, h('strong', {}, 'Risk distribution'), riskBar(ov.by_risk),
        h('div', { style: 'margin-top:12px' }, h('strong', {}, 'How to fix'),
          ...Object.entries(ov.by_migrate).map(([k, n]) => h('div', { class: 'legend', style: 'justify-content:space-between;margin-top:4px' },
            h('span', {}, { rewrap: 'Header-only rewrap', 'decrypt-reencrypt': 'Decrypt & re-encrypt (needs key)', manual: 'Manual (rotate / reissue)' }[k] || k), h('span', {}, n)))))));
    v.append(h('h2', {}, 'Sources'), table([
      { label: 'Score', render: s => h('strong', { class: 'c-' + scoreClass(s.score) }, s.score) },
      { label: 'Location', cls: 'wrap', render: s => h('code', {}, s.location) },
      { label: 'Agent', render: s => s.agent_name },
      { label: 'Findings', num: true, render: s => s.findings },
      { label: 'Quantum-vulnerable', num: true, render: s => s.quantum_vulnerable },
      { label: 'Critical', num: true, render: s => s.critical },
      { label: 'Scanned', render: s => ago(s.finished) },
      { label: '', render: s => h('button', { class: 'btn small', onclick: () => openReport(s.id) }, 'Report') },
    ], ov.latest));
  },

  async inventory(v) {
    const state = { risk: 'low', q: '', qv: false };
    const results = h('div');
    const load = async () => {
      const qs = new URLSearchParams({ risk: state.risk, q: state.q });
      if (state.qv) qs.set('quantum_vulnerable', 'true');
      const rows = await api('GET', '/api/v1/inventory?' + qs);
      results.replaceChildren(h('p', { class: 'muted' }, `${rows.length} findings`), table([
        { label: 'Risk', render: f => [pill(f.risk, 'c-' + f.risk), f.quantum_vulnerable ? h('div', { class: 'muted', style: 'font-size:12px' }, 'quantum-vulnerable') : null] },
        { label: 'Location', cls: 'wrap', render: f => [h('code', {}, f.location), f.detail ? h('div', { class: 'muted', style: 'font-size:12px' }, f.detail) : null] },
        { label: 'Format', render: f => f.format },
        { label: 'Algorithms', render: f => algos(f) },
        { label: 'Fix', render: f => [f.migrate, f.advice ? h('div', { class: 'muted', style: 'font-size:12px' }, f.advice) : null] },
      ], rows, 'No findings match.'));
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
        const agentSel = h('select', { id: 'agent', onchange: () => fillLoc() }, agents.map(a => h('option', { value: a.id }, a.name + (a.online ? '' : ' (offline)'))));
        const fillLoc = () => {
          const a = agents.find(x => x.id === agentSel.value);
          loc.replaceChildren(...(a.sources.length ? a.sources.map(s => h('option', { value: s }, s)) : [h('option', { value: '' }, 'agent has not reported sources yet')]));
        };
        fillLoc();
        const kind = h('select', { id: 'kind' }, h('option', { value: 'scan' }, 'Scan'), h('option', { value: 'plan' }, 'Plan migration (dry run)'), h('option', { value: 'migrate' }, 'Migrate'));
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
      { label: 'Location', cls: 'wrap', render: j => h('code', {}, j.location) },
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
          out.replaceChildren(h('div', { class: 'card', style: 'margin-top:12px' },
            h('strong', {}, `Agent "${a.name}" registered. Copy the token now: it is not shown again.`),
            h('label', {}, 'Token'), h('div', { class: 'secret mono' }, a.token),
            h('label', {}, 'agent.json'), h('pre', { class: 'secret mono' }, cfg),
            h('label', {}, 'Run'), h('pre', { class: 'secret mono' }, 'REWRAP_AGENT_TOKEN=<token> rewrap-agent --config agent.json')));
          name.value = '';
        } catch (err) { toast(err.message); }
      } }, h('div', { style: 'flex:1' }, h('label', { for: 'agent-name' }, 'New agent name'), name), h('button', { class: 'btn primary', type: 'submit' }, 'Register agent')), out);
    }
    v.append(h('h2', {}, 'Registered agents'), table([
      { label: 'Status', render: a => pill(a.online ? 'online' : 'offline', a.online ? 'st-done' : 'st-queued') },
      { label: 'Name', render: a => [h('strong', {}, a.name), a.hostname ? h('div', { class: 'muted' }, a.hostname) : null] },
      { label: 'Sources', cls: 'wrap', render: a => a.sources.map(s => h('div', {}, h('code', {}, s))) },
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
    const [entries, verify] = await Promise.all([api('GET', '/api/v1/audit'), api('GET', '/api/v1/audit/verify')]);
    v.append(h('div', { class: 'head' }, h('div', {}, h('h1', {}, 'Audit log'),
      h('div', { class: 'muted' }, 'Hash-chained: editing or deleting any entry breaks every later hash.')),
      verify.valid ? pill('chain verified', 'c-none') : pill(`chain broken at #${verify.first_invalid_seq}`, 'c-critical')),
      table([
        { label: '#', num: true, render: e => e.seq },
        { label: 'Time', render: e => new Date(e.time).toLocaleString() },
        { label: 'Actor', render: e => e.actor },
        { label: 'Action', render: e => h('code', {}, e.action) },
        { label: 'Target', cls: 'wrap', render: e => e.target },
        { label: 'Details', cls: 'wrap', render: e => e.details },
        { label: 'Hash', render: e => h('code', { title: e.hash }, e.hash.slice(0, 12) + '…') },
      ], entries, 'No entries.'),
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
        h('button', { class: 'btn', onclick: () => download('/api/v1/ee/plan', 'rewrap-plan.json') }, 'JSON'))));
    v.append(h('div', { class: 'tiles' },
      [[t.progress + '%', 'ready'], [t.at_risk, 'at risk'], [t.overdue_systems, 'systems overdue'], [t.excepted, 'accepted risks'], [t.unassigned, 'at risk without an owner']]
        .concat((p.vendors || []).length ? [[t.vendors_without_plan, 'vendors without a plan']] : [])
        .map(([n, l]) => h('div', { class: 'card tile' }, h('strong', {}, String(n)), h('div', { class: 'muted' }, l)))));
    v.append(h('h2', {}, 'Systems'), table([
      { label: 'System', render: s => [h('strong', {}, s.system.name), h('div', { class: 'muted' }, (s.system.patterns || []).join(', '))] },
      { label: 'Owner', render: s => s.system.owner || '' },
      { label: 'Target', cls: 'nowrap', render: s => s.system.target_date || 'not set' },
      { label: 'Progress', num: true, render: s => s.progress + '%' },
      { label: 'At risk', num: true, render: s => s.at_risk },
      { label: 'Status', render: s => s.no_evidence ? pill('no evidence', 'c-high') : s.overdue ? pill('overdue', 'c-critical')
          : s.at_risk === 0 && s.excepted === 0 ? pill('done', 'c-none') : s.at_risk === 0 ? pill('accepted risks only', 'c-medium') : pill('on track', 'c-low') },
    ], p.systems, 'No systems yet. Define them below to assign owners and target dates.'));
    v.append(h('h2', {}, 'Top risks'), table([
      { label: 'Score', num: true, render: i => h('strong', {}, String(i.priority.score)) },
      { label: 'Location', cls: 'wrap', render: i => h('code', {}, i.finding.location) },
      { label: 'System', render: i => i.system || h('span', { class: 'muted' }, 'unassigned') },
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
      } }, h('label', { for: 'plancfg' }, 'Systems: id, name, owner, classification (public, internal, confidential, restricted), secrecy_years, exposure (internet, third-party, backup, internal), patterns (location prefixes or globs), target_date (YYYY-MM-DD). Exceptions: id, pattern, reason, approver, expires (required; exceptions cannot be permanent). Vendors: id, name, contact, status (unknown, no-plan, planned, available, deployed), patterns, roadmap, evidence, due_date, last_reviewed.'), ta,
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
        h('button', { class: 'btn primary', onclick: () => download('/api/v1/ee/cbom', 'rewrap-cbom.cdx.json') }, 'Download CBOM'))));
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
    const days = h('input', { id: 'tdays', type: 'number', min: 0, value: 90, style: 'width:90px' });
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
      h('div', {}, h('label', { for: 'tdays' }, 'Expires (days, 0 = never)'), days), h('button', { class: 'btn primary', type: 'submit' }, 'Create token')), out);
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

// ---------------------------------------------------------------- shell

function poll() {
  clearTimeout(timer);
  timer = setTimeout(() => { if (document.visibilityState === 'visible') route(true); else poll(); }, 10000);
}

async function route(quiet) {
  const name = (location.hash.replace(/^#\/?/, '').split('?')[0]) || 'overview';
  const needs = { compliance: 'compliance', plan: 'planning', users: 'users', tokens: 'users' }[name];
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

async function start() {
  try { info = await (await fetch('/api/v1/info')).json(); } catch (_) {}
  try {
    me = await api('GET', '/api/v1/me');
  } catch (_) { showLogin(); return; }
  document.getElementById('login').hidden = true;
  document.getElementById('app').hidden = false;
  document.getElementById('me').textContent = `${me.name} · ${me.role}`;
  document.querySelectorAll('.side a').forEach(el => {
    el.hidden = (el.dataset.role && !can(el.dataset.role)) || (el.dataset.ext && !hasExt(el.dataset.ext));
  });
  if (hasExt('license')) {
    api('GET', '/api/v1/ee/license').then(l => {
      const b = document.getElementById('banner');
      if (l.status !== 'licensed') { b.textContent = `Rewrap Enterprise: ${l.message || l.status}`; b.hidden = false; }
    }).catch(() => {});
  }
  route();
}

document.getElementById('login-form').addEventListener('submit', async e => {
  e.preventDefault();
  sessionStorage.setItem('rewrap-token', document.getElementById('token').value.trim());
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
