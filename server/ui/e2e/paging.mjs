// SPDX-License-Identifier: FSL-1.1-ALv2
//
// End-to-end test of the long lists in the web UI, in a real browser
// against a real server: 60 sources with different scores. The Overview
// lists sources worst first, a page at a time; the Inventory pages its
// findings and keeps its filters; the Audit log pages newest first. Fails on console errors.
//
//   node server/ui/e2e/paging.mjs <bin-dir>
import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const { chromium } = createRequire(import.meta.url)('playwright');
const bin = process.argv[2];
if (!bin) { console.error('usage: paging.mjs <bin-dir>'); process.exit(2); }
const work = mkdtempSync(join(tmpdir(), 'rewrap-paging-'));
const port = 23000 + Math.floor(Math.random() * 1000);
const url = `http://127.0.0.1:${port}`;
const admin = 'paging-e2e-admin-token';
const procs = [];
const cleanup = () => procs.forEach(p => { try { p.kill(); } catch (_) {} });
process.on('exit', cleanup);
const fail = msg => { console.error('FAIL: ' + msg); cleanup(); process.exit(1); };
const api = async (method, path, body) => {
  const r = await fetch(url + path, { method, headers: { Authorization: 'Bearer ' + admin, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  if (!r.ok) fail(`${method} ${path}: ${r.status} ${await r.text()}`);
  return r.headers.get('content-type')?.includes('json') ? r.json() : r.text();
};

procs.push(spawn(join(bin, 'rewrap-server'), ['--addr', `127.0.0.1:${port}`, '--db', join(work, 'server.db')], { stdio: 'ignore', env: { ...process.env, REWRAP_ADMIN_TOKEN: admin } }));
for (let i = 0; ; i++) { try { if ((await fetch(url + '/healthz')).ok) break; } catch (_) {} if (i > 100) fail('server'); await new Promise(r => setTimeout(r, 100)); }
await api('PUT', '/api/v1/setup', { org_name: 'Paging Corp', completed: true });

// 60 sources, named so that alphabetical order is not worst-first order:
// src-00 is clean, every 7th source holds critical findings.
const finding = (src, i, risk) => ({ location: `${src}/key${i}.pem`, format: 'Private key', risk, quantum_vulnerable: risk !== 'none', algorithms: [{ name: risk === 'none' ? 'ML-KEM-768' : 'RSA-2048', kind: 'asymmetric', quantum_vulnerable: risk !== 'none' }] });
for (let n = 0; n < 60; n++) {
  const src = `/srv/src-${String(n).padStart(2, '0')}`;
  const risk = n === 0 ? 'none' : n % 7 === 0 ? 'critical' : n % 3 === 0 ? 'high' : 'low';
  // Each source is scanned twice (the same findings), so the audit log
  // holds more than one page.
  for (let k = 0; k < 2; k++) await api('POST', '/api/v1/scans/import', { source: src, findings: Array.from({ length: 1 + (n % 4) }, (_, i) => finding(src, i, risk)) });
}

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
const errors = [];
page.on('console', m => { if (m.type() === 'error' && !/status of 401/.test(m.text())) errors.push(m.text()); });
page.on('pageerror', e => errors.push(e.message));
await page.goto(url);
await page.fill('#token', admin);
await page.click('text=Sign in with token');
await page.getByRole('heading', { name: 'Overview' }).waitFor();

// UI-1: worst first, 25 a page.
const sources = page.locator('h2:has-text("Sources") ~ div').first();
await sources.getByText('1–25 of 60').waitFor();
const scores = async () => (await sources.locator('tbody tr td:first-child').allInnerTexts()).map(Number);
const first = await scores();
if (first.length !== 25) fail(`overview page 1 has ${first.length} rows`);
if (first.some((s, i) => i && s < first[i - 1])) fail('overview not sorted by score: ' + first.join(','));
const ov = await api('GET', '/api/v1/overview');
if (first[0] !== Math.min(...ov.latest.map(s => s.score))) fail('overview does not start with the lowest score');
await sources.getByRole('button', { name: 'Next' }).click();
await sources.getByText('26–50 of 60').waitFor();
const second = await scores();
if (second[0] < first.at(-1)) fail('page 2 starts below page 1');
await sources.getByRole('button', { name: 'Next' }).click();
await sources.getByText('51–60 of 60').waitFor();
if (!(await sources.getByRole('button', { name: 'Next' }).isDisabled())) fail('Next enabled on the last page');
await sources.getByRole('button', { name: 'Previous' }).click();
await sources.getByText('26–50 of 60').waitFor();

// UI-2: the Inventory, 50 a page; a filter starts again at page 1.
await page.click('nav >> text=Inventory');
await page.getByRole('heading', { name: 'Inventory' }).waitFor();
const inv = await api('GET', '/api/v1/inventory?risk=low&limit=500');
await page.getByText(`1–50 of ${inv.length}`).waitFor();
if (await page.locator('main tbody tr').count() !== 50) fail('inventory page 1 is not 50 rows');
if ((await page.locator('main tbody tr').first().innerText()).indexOf('critical') < 0) fail('inventory does not start with a critical finding');
// TR-17: a location wraps after a "/", never inside a word.
{
  const loc = page.locator('main tbody tr').first().locator('code.path');
  if (await loc.count() !== 1 || await loc.locator('wbr').count() < 2) fail('inventory location has no line-break opportunities after "/"');
  if (await loc.evaluate(e => getComputedStyle(e).wordBreak) === 'break-all') fail('inventory location breaks inside words');
}
await page.getByRole('button', { name: 'Next' }).click();
await page.getByText(`51–100 of ${inv.length}`).waitFor();
await page.selectOption('#risk', 'critical');
const crit = inv.filter(f => f.risk === 'critical').length;
await page.getByText(`${crit} findings`, { exact: true }).waitFor();
if (crit > 50) fail('test data: too many critical findings for one page');
if (await page.getByRole('button', { name: 'Next' }).count()) fail('pager shown for one page of results');
await page.selectOption('#risk', 'low');
await page.getByText(`1–50 of ${inv.length}`).waitFor();

// UI-3: the Audit log, 100 entries a page, newest first, paged on the
// server. 120 imports and the setup wrote over 100 entries.
const newest = (await api('GET', '/api/v1/audit?limit=1'))[0].seq;
if (newest <= 100) fail(`test data: only ${newest} audit entries`);
await page.click('nav >> text=Audit log');
await page.getByRole('heading', { name: 'Audit log' }).waitFor();
await page.getByText(`Entries #${newest} to #${newest - 99}, newest first`).waitFor();
if (await page.locator('main tbody tr').count() !== 100) fail('audit page 1 is not 100 rows');
if (!(await page.getByRole('button', { name: 'Newer' }).isDisabled())) fail('Newer enabled on the newest page');
await page.getByRole('button', { name: 'Older' }).click();
await page.getByText(`Entries #${newest - 100} to `).waitFor();
await page.getByRole('button', { name: 'Newer' }).click();
await page.getByText(`Entries #${newest} to #${newest - 99}, newest first`).waitFor();

// Review HR-17: a source not assessed (nothing read, score 0) comes after
// the sources at risk, shown as "?", and before the clean one. Review HR-26:
// a source with a high finding that is not quantum-vulnerable is at risk too.
await api('POST', '/api/v1/scans/import', { source: '/srv/unread', findings: [] });
await api('POST', '/api/v1/scans/import', { source: '/srv/weak-hash', findings: [{ location: '/srv/weak-hash/app.conf', format: 'Config', risk: 'high', quantum_vulnerable: false, algorithms: [{ name: 'MD5', kind: 'hash', quantum_vulnerable: false }] }] });
await page.click('nav >> text=Overview');
await page.getByRole('heading', { name: 'Overview' }).waitFor();
const src2 = page.locator('h2:has-text("Sources") ~ div').first();
await src2.getByText('1–25 of 62').waitFor();
const firstRow = await src2.locator('tbody tr td:first-child').first().innerText();
if (firstRow === '?') fail('a source not assessed sorts first');
await src2.getByRole('button', { name: 'Next' }).click();
await src2.getByRole('button', { name: 'Next' }).click();
await src2.getByText('51–62 of 62').waitFor();
const tail = await src2.locator('tbody tr td:first-child').allInnerTexts();
if (tail.at(-2) !== '?' || tail.at(-1) !== '100') fail('not assessed should come after the sources at risk and before the clean one: ' + tail.join(','));

await browser.close();
if (errors.length) fail('console errors: ' + errors.join('; '));
console.log('paging: ok');
cleanup();
