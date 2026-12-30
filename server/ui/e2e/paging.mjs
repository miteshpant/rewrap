// SPDX-License-Identifier: FSL-1.1-ALv2
//
// End-to-end test of the long lists in the web UI, in a real browser
// against a real server: 60 sources with different scores. The Overview
// lists sources worst first, a page at a time. Fails on console errors.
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
  await api('POST', '/api/v1/scans/import', { source: src, findings: Array.from({ length: 1 + (n % 4) }, (_, i) => finding(src, i, risk)) });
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

await browser.close();
if (errors.length) fail('console errors: ' + errors.join('; '));
console.log('paging: ok');
cleanup();
