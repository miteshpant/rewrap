// Rewrap control plane UI. No framework, no build step.
// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

const RISKS = ['critical', 'high', 'medium', 'low', 'none'];
const RANK = { viewer: 1, operator: 2, admin: 3 };
let me = null;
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
  const headers = { 'Content-Type': 'application/json' };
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

async function openReport(scanId) {
  try {
    const res = await fetch(`/api/v1/scans/${encodeURIComponent(scanId)}/report?format=html`, { headers: { Authorization: 'Bearer ' + token() }, credentials: 'same-origin' });
    if (!res.ok) throw new Error(res.statusText);
    const url = URL.createObjectURL(await res.blob());
    window.open(url, '_blank', 'noopener');
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  } catch (e) { toast('Could not open report: ' + e.message); }
}

// ---------------------------------------------------------------- views

const views = {
  async overview(v) {
    const ov = await api('GET', '/api/v1/overview');
    v.append(h('div', { class: 'head' },
      h('div', {}, h('h1', {}, 'Overview'), h('div', { class: 'muted' }, `${plural(ov.sources, 'source')} · ${ov.agents_online}/${plural(ov.agents_total, 'agent')} online · ${plural(ov.jobs_active, 'active job')}`)),
      can('operator') ? h('a', { class: 'btn primary', href: '#/jobs' }, 'New scan') : null));
    v.append(h('div', { class: 'grid' },
      h('div', { class: 'card kpi score' }, h('div', { class: 'v c-' + scoreClass(ov.score) }, ov.score), h('div', { class: 'l' }, 'Exposure score (100 = nothing at risk)')),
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
        { label: 'Recipient type', render: p => h('code', {}, p.kem) },
        { label: 'Secrecy', num: true, render: p => (p.secrecy_years || 0) + ' y' },
        { label: 'Status', render: p => p.deprecated ? pill('deprecated', 'c-high') : pill('active', 'c-none') },
        { label: 'Description', render: p => p.description || '' },
      ], ps.policies));
    if (can('admin')) {
      const custom = { default: ps.default, policies: ps.policies.filter(p => !['pq-hybrid', 'pq-hybrid-25y', 'legacy-x25519'].includes(p.name)) };
      const ta = h('textarea', { id: 'pjson', class: 'mono', spellcheck: 'false' });
      ta.value = JSON.stringify(custom, null, 2);
      v.append(h('h2', {}, 'Custom policies'), h('form', { class: 'card', onsubmit: async e => {
        e.preventDefault();
        let body; try { body = JSON.parse(ta.value); } catch (err) { toast('Invalid JSON: ' + err.message); return; }
        try { await api('PUT', '/api/v1/policies', body); toast('Policies saved'); route(); } catch (err) { toast(err.message); }
      } }, h('label', { for: 'pjson' }, 'JSON, merged over the built-in policies. Recipient types: X25519MLKEM768, kms:aws, kms:gcp, kms:azure, kms:vault.'), ta,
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
      ], entries, 'No entries.'));
  },
};

// ---------------------------------------------------------------- shell

function poll() {
  clearTimeout(timer);
  timer = setTimeout(() => { if (document.visibilityState === 'visible') route(true); else poll(); }, 10000);
}

async function route(quiet) {
  const name = (location.hash.replace(/^#\/?/, '').split('?')[0]) || 'overview';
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
  document.getElementById('login').hidden = false;
  fetch('/api/v1/info').then(r => r.json()).then(i => { document.getElementById('sso').hidden = !(i.extensions || []).includes('sso'); }).catch(() => {});
}

async function start() {
  try {
    me = await api('GET', '/api/v1/me');
  } catch (_) { showLogin(); return; }
  document.getElementById('login').hidden = true;
  document.getElementById('app').hidden = false;
  document.getElementById('me').textContent = `${me.name} · ${me.role}`;
  document.querySelectorAll('[data-role]').forEach(el => { el.hidden = !can(el.dataset.role); });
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
