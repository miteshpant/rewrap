// SPDX-License-Identifier: FSL-1.1-ALv2
//
// End-to-end test of ticket sync in a real browser: a real server with an
// agent's scan and an imported owner list, connected to a fake ServiceNow;
// an administrator previews (nothing written), syncs (a ticket opens, assigned
// to the owner's group), and syncs again (nothing to change).
//
//   node server/ui/e2e/tickets.mjs <bin-dir>   (bin-dir holds rewrap, rewrap-server, rewrap-agent, faketracker)
import { createRequire } from 'node:module';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir, hostname } from 'node:os';
import { join } from 'node:path';

const { chromium } = createRequire(import.meta.url)('playwright');
const bin = process.argv[2];
if (!bin) { console.error('usage: tickets.mjs <bin-dir>'); process.exit(2); }
const work = mkdtempSync(join(tmpdir(), 'rewrap-tickets-'));
const port = 20000 + Math.floor(Math.random() * 1000), snPort = port + 1000;
const url = `http://127.0.0.1:${port}`, sn = `http://127.0.0.1:${snPort}`;
const admin = 'tickets-e2e-admin-token';
const procs = [];
const run = (cmd, args, opts = {}) => { const p = spawn(join(bin, cmd), args, { stdio: ['pipe', 'ignore', 'inherit'], ...opts }); procs.push(p); return p; };
const cleanup = () => procs.forEach(p => { try { p.kill(); } catch (_) {} });
process.on('exit', cleanup);
const fail = msg => { console.error('FAIL: ' + msg); cleanup(); process.exit(1); };
const api = async (method, path, body, type = 'application/json') => {
  const r = await fetch(url + path, { method, headers: { Authorization: 'Bearer ' + admin, 'Content-Type': type }, body: typeof body === 'string' ? body : body && JSON.stringify(body) });
  if (!r.ok) fail(`${method} ${path}: ${r.status} ${await r.text()}`);
  return r.json();
};
const until = async (what, f, ms = 30000) => {
  for (const end = Date.now() + ms; Date.now() < end; await new Promise(r => setTimeout(r, 300))) { const v = await f(); if (v) return v; }
  fail('timed out: ' + what);
};
const snRecords = async () => (await (await fetch(sn + '/api/now/table/incident?sysparm_query=correlation_id=rewrap:file-server', { headers: { Authorization: 'Bearer sn-e2e' } })).json()).result;

run('faketracker', ['-addr', `127.0.0.1:${snPort}`, '-kind', 'servicenow', '-token', 'sn-e2e', '-groups', 'Storage Ops,Security Operations']);
writeFileSync(join(work, 'ee.json'), JSON.stringify({ secure_cookie: false, tickets: { servicenow: { url: sn, default_group: 'Security Operations' }, report_url: url + '/#/plan' } }));
run('rewrap-server', ['--addr', `127.0.0.1:${port}`, '--db', join(work, 'server.db')],
  { env: { ...process.env, REWRAP_ADMIN_TOKEN: admin, REWRAP_EE_CONFIG: join(work, 'ee.json'), REWRAP_SERVICENOW_TOKEN: 'sn-e2e' } });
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
await api('POST', '/api/v1/ee/plan/owners?source=cmdb', `Application,Owner,Support group,Host name\nFile Server,Dana Lee,Storage Ops,${hostname().split('.')[0]}\n`, 'text/plain');

const browser = await chromium.launch();
const shots = process.env.SCREENSHOTS;
const page = await browser.newPage(shots ? { viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2 } : {});
const errors = [];
page.on('console', m => { if (m.type() === 'error' && !/status of 401/.test(m.text())) errors.push(m.text()); });
page.on('pageerror', e => errors.push(e.message));
page.on('dialog', d => d.accept());
await page.goto(url);
await page.fill('#token', admin);
await page.click('text=Sign in with token');
await page.getByRole('heading', { name: 'Overview' }).waitFor();
await page.goto(url + '/#/plan');
const card = page.locator('.card', { hasText: 'One ServiceNow ticket per application' });
await card.waitFor().catch(() => fail('tickets card not shown'));
await card.getByRole('button', { name: 'Preview' }).click();
await card.getByText('Nothing was changed yet').waitFor().catch(() => fail('preview summary missing'));
if ((await snRecords()).length) fail('preview wrote a ticket');
await card.getByRole('button', { name: 'Sync now' }).click();
await card.getByRole('link', { name: 'INC0000001' }).waitFor({ timeout: 15000 }).catch(() => fail('no ticket link after sync'));
if (shots) await page.screenshot({ path: join(shots, 'tickets.png'), fullPage: true });
const recs = await snRecords();
if (recs.length !== 1 || recs[0].active !== 'true') fail('ServiceNow records: ' + JSON.stringify(recs));
await card.getByRole('button', { name: 'Sync now' }).click();
await card.getByText('nothing to change').waitFor().catch(() => fail('second sync changed something'));
if ((await snRecords()).length !== 1) fail('duplicate ticket');
// The ticket stays listed after a sync that changed nothing, and after a
// reload (it disappeared from the page before, while still in the tracker).
await card.getByRole('link', { name: 'INC0000001' }).waitFor({ timeout: 5000 }).catch(() => fail('the ticket vanished from the page after a sync with nothing to change'));
await card.getByText('unchanged', { exact: true }).waitFor({ timeout: 5000 }).catch(() => fail('the ticket is not marked unchanged'));
await page.reload();
await page.locator('.card', { hasText: 'One ServiceNow ticket per application' }).getByRole('link', { name: 'INC0000001' }).waitFor({ timeout: 10000 }).catch(() => fail('the ticket is not listed after a reload'));
if (errors.length) fail('console errors: ' + errors.join(' | '));
await browser.close();
console.log('ticket sync OK: preview wrote nothing, sync opened INC0000001 for File Server, second sync changed nothing and still lists it');
cleanup();
