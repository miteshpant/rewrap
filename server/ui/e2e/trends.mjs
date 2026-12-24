// SPDX-License-Identifier: FSL-1.1-ALv2
//
// End-to-end test of the Trends page, in a real browser against a real
// server: the dummy Acme company (pkg/plan/testdata/acme) with 13 weeks of
// scan history in which teams fix findings at different speeds. Checks the
// tiles, both charts, the per-application table and the CSV export, and
// fails on console errors. With SCREENSHOTS set it also captures the Plan,
// Trends and Overview pages of the same data (used in the README).
//
//   node server/ui/e2e/trends.mjs <bin-dir>
import { createRequire } from 'node:module';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(import.meta.url)('playwright');
const here = dirname(fileURLToPath(import.meta.url));
const acme = join(here, '../../../pkg/plan/testdata/acme');
const bin = process.argv[2];
if (!bin) { console.error('usage: trends.mjs <bin-dir>'); process.exit(2); }
const work = mkdtempSync(join(tmpdir(), 'rewrap-trends-'));
const port = 21000 + Math.floor(Math.random() * 1000);
const url = `http://127.0.0.1:${port}`;
const admin = 'trends-e2e-admin-token';
const procs = [];
const cleanup = () => procs.forEach(p => { try { p.kill(); } catch (_) {} });
process.on('exit', cleanup);
const fail = msg => { console.error('FAIL: ' + msg); cleanup(); process.exit(1); };
const api = async (method, path, body, type = 'application/json') => {
  const r = await fetch(url + path, { method, headers: { Authorization: 'Bearer ' + admin, 'Content-Type': type }, body: typeof body === 'string' ? body : body && JSON.stringify(body) });
  if (!r.ok) fail(`${method} ${path}: ${r.status} ${await r.text()}`);
  return r.headers.get('content-type')?.includes('json') ? r.json() : r.text();
};

const db = join(work, 'server.db');
procs.push(spawn(join(bin, 'rewrap-server'), ['--addr', `127.0.0.1:${port}`, '--db', db], { stdio: 'ignore', env: { ...process.env, REWRAP_ADMIN_TOKEN: admin } }));
for (let i = 0; ; i++) { try { if ((await fetch(url + '/healthz')).ok) break; } catch (_) {} if (i > 100) fail('server'); await new Promise(r => setTimeout(r, 100)); }
await api('PUT', '/api/v1/setup', { org_name: 'Acme', completed: true });
await api('POST', '/api/v1/ee/plan/owners?source=servicenow', readFileSync(join(acme, 'cmdb_ci_server.json'), 'utf8'), 'text/plain');

// 13 weekly scans of every machine. Each application fixes its findings at
// its own pace (some fast, some stalled), so the lines tell a story.
const estate = JSON.parse(readFileSync(join(acme, 'estate.json'), 'utf8'));
const pace = app => { let h = 0; for (const c of app || 'shadow') h = (h * 31 + c.charCodeAt(0)) % 997; return [0, 0.04, 0.08, 0.12][h % 4]; };
const kinds = [['RSA-2048', 'critical'], ['RSA-1024', 'critical'], ['ECDH-P256', 'high'], ['RSA-2048', 'high']];
const stamps = [];
for (let w = 12; w >= 0; w--) {
  for (const [n, m] of estate.entries()) {
    const total = 3 + (n % 3);
    const left = Math.max(0, Math.round(total * (1 - pace(m.app) * (12 - w))));
    const findings = [];
    for (let k = 0; k < total; k++) {
      const [alg, risk] = kinds[(n + k) % kinds.length];
      const fixed = k >= left;
      findings.push({ location: `/srv/${m.host}/data/file${k}.enc`, format: 'OpenPGP message', risk: fixed ? 'none' : risk, quantum_vulnerable: !fixed,
        algorithms: [{ name: fixed ? 'ML-KEM-768' : alg }] });
    }
    const res = await api('POST', '/api/v1/scans/import', { source: '/srv/' + m.host, host: m.host, findings });
    stamps.push([res.id, new Date(Date.now() - w * 7 * 864e5 - 3600e3).toISOString()]);
  }
}
// The server stamps imports with the time they arrive; date them back.
writeFileSync(join(work, 'stamps.json'), JSON.stringify(stamps));
execFileSync('python3', ['-I', '-c', `import json,sqlite3,sys
c=sqlite3.connect(sys.argv[1]); c.executemany('UPDATE scans SET finished=? WHERE id=?', [(t,i) for i,t in json.load(open(sys.argv[2]))]); c.commit()`, db, join(work, 'stamps.json')]);

const t = await api('GET', '/api/v1/ee/trends?days=90');
const first = t.points[0], last = t.points[t.points.length - 1];
if (t.points.length < 85 || !(last.at_risk < first.at_risk) || !(last.progress > first.progress)) fail('trend data: ' + JSON.stringify({ n: t.points.length, first, last }));
const improving = t.systems.filter(s => s.change < 0).length, stalled = t.systems.filter(s => s.points.length && s.change === 0).length;
if (!improving || !stalled) fail(`expected improving and stalled applications: ${improving}, ${stalled}`);

const browser = await chromium.launch();
const shots = process.env.SCREENSHOTS;
const page = await browser.newPage({ viewport: { width: 1280, height: 860 }, deviceScaleFactor: shots ? 2 : 1 });
const errors = [];
page.on('console', m => { if (m.type() === 'error' && !/status of 401/.test(m.text())) errors.push(m.text()); });
page.on('pageerror', e => errors.push(e.message));
await page.goto(url);
await page.fill('#token', admin);
await page.click('text=Sign in with token');
await page.getByRole('heading', { name: 'Overview' }).waitFor();
// The Overview leads with progress, which moves, not the score, which a
// large estate with critical findings keeps low.
const head = await page.locator('.headline').innerText();
if (!head.includes(`${last.progress}%`) || !head.includes(`+${last.progress - first.progress} points since`)) fail('overview headline: ' + head);
if (shots) await page.screenshot({ path: join(shots, 'overview.png') });
await page.click('.side a[data-route="trends"]');
await page.getByRole('heading', { name: 'Trends' }).waitFor();
if ((await page.locator('svg.chart').count()) !== 2) fail('charts missing');
if ((await page.locator('svg.chart rect').count()) < 85) fail('too few bars');
const tile = (await page.locator('.tile', { hasText: 'findings at risk' }).innerText());
if (!tile.includes(String(last.at_risk)) || !tile.includes(`${last.at_risk - first.at_risk} since`)) fail('at-risk tile: ' + tile);
const rows = await page.locator('table tbody tr').count();
if (rows !== t.systems.length) fail(`application rows: ${rows} of ${t.systems.length}`);
if ((await page.locator('table svg.spark').count()) < 20) fail('sparklines missing');
if (shots) await page.screenshot({ path: join(shots, 'trends.png') });
await page.selectOption('#days', '30');
await page.waitForURL(/days=30/);
await page.getByRole('heading', { name: 'Trends' }).waitFor();
const [dl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'CSV' }).click()]);
const csv = readFileSync(await dl.path(), 'utf8').trim().split('\n');
if (csv[0] !== 'date,scope,owner,score,progress,at_risk,critical,quantum_vulnerable,owned' || csv.length < 31) fail('csv: ' + csv.slice(0, 2).join(' | '));
await page.goto(url + '/#/plan');
await page.getByRole('heading', { name: 'Migration plan' }).waitFor();
if (shots) await page.screenshot({ path: join(shots, 'plan.png') });
// Federal inventory: the summary says what is missing (the sample CMDB has
// no FISMA IDs), then the CSV downloads.
let dialogText = '';
page.once('dialog', d => { dialogText = d.message(); d.accept(); });
const [fed] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Federal inventory' }).click()]);
if (!/\d+ rows: \d+ instances/.test(dialogText) || !dialogText.includes('Missing a FISMA system ID for')) fail('federal summary: ' + dialogText);
const fedCsv = readFileSync(await fed.path(), 'utf8').trim().split('\n');
if (!fedCsv[0].startsWith('Priority,Agency system ID (FISMA)') || fedCsv.length < 10) fail('federal csv: ' + fedCsv.slice(0, 2).join(' | '));
// The M-26-15 migration plan: one row per system, fix or replace, phases, TLS 1.3.
page.once('dialog', d => { dialogText = d.message(); d.accept(); });
const [mig] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Federal migration plan (OMB M-26-15)' }).click()]);
if (!/\d+ systems: \d+ to fix in place, \d+ to replace, \d+ to review\./.test(dialogText)) fail('migration plan summary: ' + dialogText);
const migCsv = readFileSync(await mig.path(), 'utf8').trim().split('\n');
if (!migCsv[0].includes('Fix or replace') || !migCsv[0].includes('TLS 1.3 requirement') || migCsv.length < 5) fail('migration plan csv: ' + migCsv.slice(0, 2).join(' | '));
if (errors.length) fail('console errors: ' + errors.join(' | '));
await browser.close();
console.log(`federal inventory: ${fedCsv.length - 1} rows, migration plan: ${migCsv.length - 1} systems; trends OK: ${t.points.length} days, at risk ${first.at_risk} → ${last.at_risk}, progress ${first.progress}% → ${last.progress}%; ${improving} applications improving, ${stalled} stalled`);
cleanup();
