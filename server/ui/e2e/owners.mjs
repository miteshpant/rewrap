// SPDX-License-Identifier: FSL-1.1-ALv2
//
// End-to-end test of owner import (roadmap A4), in a real browser against a
// real server and agent: the agent scans demo data, an administrator
// uploads a CMDB export naming the agent's machine on the Plan page, and
// every finding at risk gets that application's owner. Fails on console
// errors.
//
//   node server/ui/e2e/owners.mjs <bin-dir>
import { createRequire } from 'node:module';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir, hostname } from 'node:os';
import { join } from 'node:path';

const { chromium } = createRequire(import.meta.url)('playwright');
const bin = process.argv[2];
if (!bin) { console.error('usage: owners.mjs <bin-dir>'); process.exit(2); }
const work = mkdtempSync(join(tmpdir(), 'rewrap-owners-'));
const port = 19000 + Math.floor(Math.random() * 1000);
const url = `http://127.0.0.1:${port}`;
const admin = 'owners-e2e-admin-token';
const procs = [];
const run = (cmd, args, opts = {}) => { const p = spawn(join(bin, cmd), args, { stdio: ['pipe', 'ignore', 'inherit'], ...opts }); procs.push(p); return p; };
const cleanup = () => procs.forEach(p => { try { p.kill(); } catch (_) {} });
process.on('exit', cleanup);
const fail = msg => { console.error('FAIL: ' + msg); cleanup(); process.exit(1); };
const api = async (method, path, body) => {
  const r = await fetch(url + path, { method, headers: { Authorization: 'Bearer ' + admin, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  if (!r.ok) fail(`${method} ${path}: ${r.status} ${await r.text()}`);
  return r.json();
};
const until = async (what, f, ms = 30000) => {
  for (const end = Date.now() + ms; Date.now() < end; await new Promise(r => setTimeout(r, 300))) { const v = await f(); if (v) return v; }
  fail('timed out: ' + what);
};

run('rewrap-server', ['--addr', `127.0.0.1:${port}`, '--db', join(work, 'server.db')], { env: { ...process.env, REWRAP_ADMIN_TOKEN: admin } });
await until('server', async () => { try { return (await fetch(url + '/healthz')).ok; } catch (_) { return false; } });
execFileSync(join(bin, 'rewrap'), ['demo', join(work, 'demo')], { stdio: 'ignore' });
const data = join(work, 'demo', 'data');
const agent = await api('POST', '/api/v1/agents', { name: 'files' });
writeFileSync(join(work, 'agent.json'), JSON.stringify({ server: url, sources: [data], token_file: join(work, 'token'), state_dir: join(work, 'state'), keyring: join(work, 'kr.json'), poll_interval: '300ms' }));
writeFileSync(join(work, 'token'), agent.token);
run('rewrap-agent', ['--config', join(work, 'agent.json')]);
await until('agent online', async () => (await api('GET', '/api/v1/agents')).some(a => a.online && a.sources.length));
const job = await api('POST', '/api/v1/jobs', { kind: 'scan', agent_id: agent.id, location: data });
await until('scan', async () => (await api('GET', '/api/v1/jobs')).some(j => j.id === job.id && j.status === 'done'));
await api('PUT', '/api/v1/setup', { completed: true });

// The CMDB export names this machine (the agent's host) by its short name.
const host = hostname().split('.')[0];
const csv = `Application,Owner,Support group,Host name\nFile Server,Dana Lee,Storage Ops,${host}\nPayroll,Ana Ruiz,HR Systems,payroll-01\n`;
const csvPath = join(work, 'cmdb.csv');
writeFileSync(csvPath, csv);

const browser = await chromium.launch();
const shots = process.env.SCREENSHOTS;
const page = await browser.newPage(shots ? { viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2 } : {});
const errors = [];
page.on('console', m => { if (m.type() === 'error' && !/status of 401/.test(m.text())) errors.push(m.text()); });
page.on('pageerror', e => errors.push(e.message));
await page.goto(url);
await page.fill('#token', admin);
await page.click('text=Sign in with token');
await page.getByRole('heading', { name: 'Overview' }).waitFor();
await page.goto(url + '/#/plan');
await page.getByRole('heading', { name: 'Migration plan' }).waitFor();
await page.getByRole('heading', { name: 'Findings without an owner' }).waitFor().catch(() => fail('gaps not listed before the import'));
await page.setInputFiles('#owners-file', csvPath);
await page.getByRole('button', { name: 'Import', exact: true }).click();
await page.getByText('Imported 2 applications').waitFor({ timeout: 10000 }).catch(() => fail('no import summary'));
if (/\bnull\b|undefined/.test(await page.locator('form', { hasText: 'Import owners' }).innerText())) fail('import summary shows null or undefined');
if (shots) await page.screenshot({ path: join(shots, 'owners.png'), fullPage: true });
const tile = await page.locator('.tile', { hasText: 'have an owner' }).locator('strong').textContent();
if (tile.trim() !== '100%') fail('owner coverage after import: ' + tile);
if (await page.getByRole('heading', { name: 'Findings without an owner' }).count()) fail('gaps still listed after the import');
const owners = await page.locator('table').filter({ hasText: 'Why' }).locator('tbody tr td:nth-child(3)').allTextContents();
if (!owners.length || !owners.every(o => o.startsWith('Dana Lee'))) fail('top risks owners: ' + owners.join(' | '));
const p = await api('GET', '/api/v1/ee/plan');
if (p.totals.owner_coverage !== 100 || p.totals.owned !== p.totals.at_risk) fail('plan totals: ' + JSON.stringify(p.totals));
const payroll = p.systems.find(s => s.system.name === 'Payroll');
if (!payroll || !payroll.no_evidence) fail('Payroll should show no evidence (never scanned)');
// A second application on the same machine: the place is shared, and with no
// platform owner the tie is shown for someone to confirm.
const second = await fetch(url + '/api/v1/ee/plan/owners?source=backups', { method: 'POST', headers: { Authorization: 'Bearer ' + admin, 'Content-Type': 'text/plain' },
  body: `Application,Owner,Host name\nBackups,Lee Chen,${host}\n` });
if (!second.ok) fail('second import: ' + second.status + ' ' + await second.text());
await page.reload();
await page.getByRole('heading', { name: 'Shared between applications' }).waitFor().catch(() => fail('shared place not listed'));
const shared = page.locator('table').filter({ hasText: 'Also claimed by' });
if (!/confirm owner/.test(await shared.innerText())) fail('undecided tie not flagged');
const p2 = await api('GET', '/api/v1/ee/plan');
if (p2.shared?.length !== 1 || p2.shared[0].decided || p2.totals.at_risk !== p.totals.at_risk) fail('shared plan: ' + JSON.stringify(p2.shared));

// The Overview refreshes itself every 10 seconds; leaving it must stop
// that, or the Inventory page is redrawn and loses its filter and search.
await page.goto(url + '/#/');
await page.getByRole('heading', { name: 'Overview', exact: true }).waitFor();
await page.click('.side a[data-route="inventory"]');
await page.getByRole('heading', { name: 'Inventory', exact: true }).waitFor();
await page.selectOption('#risk', 'critical');
await Promise.all([page.waitForResponse(r => r.url().includes('/api/v1/inventory?') && r.url().includes('q=archive')),
  page.getByRole('searchbox', { name: 'Search' }).fill('archive')]);
await page.waitForTimeout(300);
const shown = () => page.locator('#view p.muted', { hasText: 'findings' }).first().innerText();
const before = await shown();
if (!/^[1-9]\d* findings?$/.test(before)) fail('inventory search shows: ' + before);
await page.waitForTimeout(11000);
const after = { risk: await page.locator('#risk').inputValue(), q: await page.getByRole('searchbox', { name: 'Search' }).inputValue(), shown: await shown() };
if (after.risk !== 'critical' || after.q !== 'archive' || after.shown !== before) fail('inventory filters reset by the Overview refresh: ' + JSON.stringify({ before, after }));

if (errors.length) fail('console errors: ' + errors.join(' | '));
await browser.close();
console.log(`owner import OK: ${p.totals.owned} of ${p.totals.at_risk} findings at risk assigned to Dana Lee (File Server)`);
cleanup();
