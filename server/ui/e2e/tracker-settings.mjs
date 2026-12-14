// SPDX-License-Identifier: FSL-1.1-ALv2
//
// End-to-end test of connecting a tracker in the browser: a server with no
// tracker in its configuration file, a fake Jira, and an administrator who
// tests a wrong token (refused), tests and saves the right one, syncs (an
// issue opens), and disconnects. The token must never come back to the page
// or the API.
//
//   node server/ui/e2e/tracker-settings.mjs <bin-dir>   (bin-dir holds rewrap-server and faketracker)
import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const { chromium } = createRequire(import.meta.url)('playwright');
const bin = process.argv[2];
if (!bin) { console.error('usage: tracker-settings.mjs <bin-dir>'); process.exit(2); }
const work = mkdtempSync(join(tmpdir(), 'rewrap-tracker-'));
const port = 22000 + Math.floor(Math.random() * 1000), jiraPort = port + 1000;
const url = `http://127.0.0.1:${port}`, jira = `http://127.0.0.1:${jiraPort}`;
const admin = 'tracker-e2e-admin-token', TOKEN = 'jira-e2e-token-7f3a';
const procs = [];
const run = (cmd, args, opts = {}) => { const p = spawn(join(bin, cmd), args, { stdio: ['pipe', 'ignore', 'inherit'], ...opts }); procs.push(p); return p; };
const cleanup = () => procs.forEach(p => { try { p.kill(); } catch (_) {} });
process.on('exit', cleanup);
const fail = msg => { console.error('FAIL: ' + msg); cleanup(); process.exit(1); };
const api = async (method, path, body, type = 'application/json') => {
  const r = await fetch(url + path, { method, headers: { Authorization: 'Bearer ' + admin, 'Content-Type': type }, body: typeof body === 'string' ? body : body && JSON.stringify(body) });
  const text = await r.text();
  if (!r.ok) fail(`${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
};
const until = async (what, f, ms = 20000) => {
  for (const end = Date.now() + ms; Date.now() < end; await new Promise(r => setTimeout(r, 300))) { const v = await f(); if (v) return v; }
  fail('timed out: ' + what);
};

run('faketracker', ['-addr', `127.0.0.1:${jiraPort}`, '-kind', 'jira', '-token', TOKEN, '-project', 'SEC']);
run('rewrap-server', ['--addr', `127.0.0.1:${port}`, '--db', join(work, 'server.db')], { env: { ...process.env, REWRAP_ADMIN_TOKEN: admin } });
await until('server', async () => { try { return (await fetch(url + '/healthz')).ok; } catch (_) { return false; } });
await api('PUT', '/api/v1/setup', { completed: true });
// One application with findings at risk, owned through the CMDB.
await api('POST', '/api/v1/scans/import', { source: '/srv/files-01', host: 'files-01', findings: [
  { location: '/srv/files-01/a.pgp', format: 'OpenPGP message', risk: 'critical', quantum_vulnerable: true, algorithms: [{ name: 'RSA-2048' }] }] });
await api('POST', '/api/v1/ee/plan/owners?source=cmdb', 'Application,Owner,Support group,Host name\nFile Server,Dana Lee,Storage Ops,files-01\n', 'text/plain');

const browser = await chromium.launch();
const shots = process.env.SCREENSHOTS;
const page = await browser.newPage(shots ? { viewport: { width: 1280, height: 1000 }, deviceScaleFactor: 2 } : {});
const errors = [];
page.on('console', m => { if (m.type() === 'error' && !/status of (401|400)/.test(m.text())) errors.push(m.text()); });
page.on('pageerror', e => errors.push(e.message));
page.on('dialog', d => d.accept());
await page.goto(url);
await page.fill('#token', admin);
await page.click('text=Sign in with token');
await page.getByRole('heading', { name: 'Overview' }).waitFor();
await page.goto(url + '/#/plan');
await page.getByRole('heading', { name: 'Migration plan' }).waitFor();
const card = page.locator('.card', { hasText: 'Tickets' }).first();
await card.getByRole('button', { name: 'Connect Jira or ServiceNow' }).click();

await card.getByLabel('Site address').fill(jira);
await card.getByLabel('Project key').fill('sec');
await card.getByLabel('Account email').fill('bot@example.com');
await card.getByLabel('API token').fill('wrong-token');
await card.getByRole('button', { name: 'Test connection' }).click();
await card.getByText('failed', { exact: true }).waitFor().catch(() => fail('a wrong token was not reported'));
if (!/401/.test(await card.innerText())) fail('the failure does not say why');

await card.getByLabel('API token').fill(TOKEN);
await card.getByRole('button', { name: 'Test connection' }).click();
await card.getByText(/Signed in as Rewrap Bot; project SEC/).waitFor().catch(() => fail('test connection did not succeed'));
await card.getByLabel('Sync').selectOption('1h');
if (shots) await card.screenshot({ path: join(shots, 'tracker-settings.png') });
await card.getByRole('button', { name: 'Save' }).click();

// The card now offers Preview and Sync now, and says it syncs hourly.
await page.getByRole('button', { name: 'Sync now' }).waitFor().catch(() => fail('no Sync now after saving'));
const plan = page.locator('.card', { hasText: 'Tickets' }).first();
if (!/Syncs every 1h/.test(await plan.innerText())) fail('auto-sync interval not shown');
await plan.getByRole('button', { name: 'Sync now' }).click();
await plan.getByRole('link', { name: /^SEC-\d+/ }).first().waitFor({ timeout: 15000 }).catch(() => fail('no Jira issue after sync'));

// The token never comes back: not in the page, not from the API.
if ((await page.content()).includes(TOKEN)) fail('the token is in the page');
const settings = await api('GET', '/api/v1/ee/tickets/settings');
if (JSON.stringify(settings).includes(TOKEN) || settings.has_token !== true) fail('settings API: ' + JSON.stringify(settings));
const audit = JSON.stringify(await api('GET', '/api/v1/audit'));
if (audit.includes(TOKEN) || !audit.includes('tickets.settings.update')) fail('audit log');

// Reopen the settings: the token field says it is saved, not what it is.
await plan.getByRole('button', { name: 'Connection settings' }).click();
if (!/saved/.test(await plan.getByLabel('API token').getAttribute('placeholder'))) fail('saved token not indicated');
await plan.getByRole('button', { name: 'Cancel' }).click();
await plan.getByRole('button', { name: 'Disconnect' }).click();
await page.getByRole('button', { name: 'Connect Jira or ServiceNow' }).waitFor().catch(() => fail('not disconnected'));

if (errors.length) fail('console errors: ' + errors.join(' | '));
await browser.close();
console.log('tracker settings OK: wrong token refused, connected, synced a Jira issue, token never shown, disconnected');
cleanup();
