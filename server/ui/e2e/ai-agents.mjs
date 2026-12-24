// SPDX-License-Identifier: FSL-1.1-ALv2
//
// End-to-end test of the AI agents page, in a real browser against a real
// server, a real rewrap-agent with agentwatch turned on, and a fake Jira.
// The agent reads a fake home (Claude Code in bypass mode with an
// unencrypted key in reach and an API key in plain text; Cursor asking
// first); two more machines upload reports made by rewrap-agentwatch. Checks
// the tiles, owners from the planning file, the filter, the central policy,
// the CSV and JSON exports and filing tickets, and fails on console errors
// or on any secret value reaching the page. With SCREENSHOTS set it
// captures the page (used in the README).
//
//   node server/ui/e2e/ai-agents.mjs <bin-dir>   (rewrap-server, rewrap-agent, rewrap-agentwatch, faketracker)
import { createRequire } from 'node:module';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir, hostname } from 'node:os';
import { join } from 'node:path';

const { chromium } = createRequire(import.meta.url)('playwright');
const bin = process.argv[2];
if (!bin) { console.error('usage: ai-agents.mjs <bin-dir>'); process.exit(2); }
const work = mkdtempSync(join(tmpdir(), 'rewrap-ai-agents-'));
const port = 23000 + Math.floor(Math.random() * 1000), jiraPort = port + 1000;
const url = `http://127.0.0.1:${port}`, jira = `http://127.0.0.1:${jiraPort}`;
const admin = 'ai-agents-e2e-admin-token', TOKEN = 'jira-e2e-token-ai';
const SECRET = 'sk-proj-E2E-must-never-show-0123456789';
const procs = [];
const cleanup = () => procs.forEach(p => { try { p.kill(); } catch (_) {} });
process.on('exit', cleanup);
setTimeout(() => fail('took longer than 4 minutes'), 240000).unref();
const step = s => { if (process.env.DEBUG) console.error('step: ' + s); };
const fail = msg => { console.error('FAIL: ' + msg); cleanup(); process.exit(1); };
const run = (cmd, args, opts = {}) => { const p = spawn(join(bin, cmd), args, { stdio: 'ignore', ...opts }); procs.push(p); return p; };
const api = async (method, path, body, tok = admin) => {
  const r = await fetch(url + path, { method, headers: { Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json' }, body: typeof body === 'string' ? body : body && JSON.stringify(body) });
  if (!r.ok) fail(`${method} ${path}: ${r.status} ${await r.text()}`);
  return r.headers.get('content-type')?.includes('json') ? r.json() : r.text();
};
const until = async (what, f, ms = 30000) => {
  for (const end = Date.now() + ms; Date.now() < end; await new Promise(r => setTimeout(r, 300))) { const v = await f(); if (v) return v; }
  fail('timed out: ' + what);
};

// A fake home with two agents.
const home = join(work, 'home', 'ana');
mkdirSync(join(home, '.claude'), { recursive: true });
mkdirSync(join(home, '.cursor'), { recursive: true });
mkdirSync(join(home, '.ssh'), { recursive: true });
writeFileSync(join(home, '.claude', 'settings.json'), JSON.stringify({ permissions: { defaultMode: 'bypassPermissions' }, env: { OPENAI_API_KEY: SECRET } }));
writeFileSync(join(home, '.cursor', 'mcp.json'), JSON.stringify({ mcpServers: { github: { command: 'npx', env: { GITHUB_TOKEN: '${GITHUB_TOKEN}' } } } }));
writeFileSync(join(home, '.ssh', 'id_ed25519'), 'not a real key');

run('faketracker', ['-addr', `127.0.0.1:${jiraPort}`, '-kind', 'jira', '-token', TOKEN, '-project', 'SEC']);
run('rewrap-server', ['--addr', `127.0.0.1:${port}`, '--db', join(work, 'server.db')], { env: { ...process.env, REWRAP_ADMIN_TOKEN: admin } });
await until('server', async () => { try { return (await fetch(url + '/healthz')).ok; } catch (_) { return false; } });
await api('PUT', '/api/v1/setup', { org_name: 'Acme', completed: true });
await api('PUT', '/api/v1/ee/tickets/settings', { tracker: 'jira', url: jira, project: 'SEC', email: 'bot@example.com', token: TOKEN });

step('The real agent');
// The real agent, with agentwatch on, reads the fake home.
const agent = await api('POST', '/api/v1/agents', { name: 'laptop' });
writeFileSync(join(work, 'token'), agent.token);
writeFileSync(join(work, 'agent.json'), JSON.stringify({ server: url, sources: [work], token_file: join(work, 'token'), state_dir: join(work, 'state'),
  poll_interval: '300ms', agentwatch: { enabled: true, homes: ['ana=' + home] } }));
run('rewrap-agent', ['--config', join(work, 'agent.json')]);
await until('agent report', async () => (await api('GET', '/api/v1/ee/agentwatch')).totals.machines === 1);

step('Two more machines');
// Two more machines, from rewrap-agentwatch's own JSON.
const report = JSON.parse(execFileSync(join(bin, 'rewrap-agentwatch'), ['agents', '--home', 'ci=' + home, '--no-processes', '--format', 'json'], { encoding: 'utf8' }));
for (const host of ['build-07', 'dev-laptop-9']) await api('POST', '/api/v1/ee/agentwatch/reports', { ...report, host });
// The planning file names the build farm's owner.
await api('PUT', '/api/v1/ee/plan/config', { systems: [{ id: 'build', name: 'Build farm', owner: 'platform@example.com', team: 'Platform', patterns: ['host:build-*'] }] });

step('const browser = await');
const browser = await chromium.launch();
const shots = process.env.SCREENSHOTS;
const page = await browser.newPage(shots ? { viewport: { width: 1360, height: 1000 }, deviceScaleFactor: 2 } : { viewport: { width: 1360, height: 1000 } });
const errors = [];
page.on('console', m => { if (m.type() === 'error' && !/status of 401/.test(m.text())) errors.push(m.text()); });
page.on('pageerror', e => errors.push(e.message));
await page.goto(url);
await page.fill('#token', admin);
await page.click('text=Sign in with token');
await page.getByRole('heading', { name: 'Overview' }).waitFor();
await page.click('.side a[data-route="ai-agents"]');
await page.getByRole('heading', { name: 'AI agents', exact: true }).waitFor();

const tile = async text => (await page.locator('.tile', { hasText: text }).innerText());
if (!(await tile('agents on')).includes('6') || !(await tile('agents on')).includes('3 machines')) fail('agents tile: ' + await tile('agents on'));
if (!(await tile('bypass')).startsWith('3')) fail('bypass tile: ' + await tile('bypass'));
if (!(await tile('plain text')).startsWith('3')) fail('credentials tile: ' + await tile('plain text'));
if (!(await tile('without an owner')).startsWith('4')) fail('owner tile: ' + await tile('without an owner'));
const owners = await page.locator('table').first().innerText();
if (!owners.includes('platform@example.com') || !owners.includes('unowned')) fail('by owner: ' + owners);
const body = await page.locator('#view').innerText();
if (body.includes(SECRET)) fail('a secret value on the page');
if (!/critical\s+Claude Code acts without asking and without a sandbox/.test(body)) fail('bypass violation missing:\n' + body);
if (shots) await page.screenshot({ path: join(shots, 'ai-agents.png'), fullPage: true });

step('The filter.');
// The filter.
await page.fill('input[type=search]', 'build-07');
const rows = await page.locator('table').nth(1).locator('tbody tr').count();
if (rows !== 2) fail(`filter build-07: ${rows} rows`);
await page.fill('input[type=search]', '');

step('Exports.');
// Exports.
const [csv] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'CSV' }).click()]);
const csvText = readFileSync(await csv.path(), 'utf8');
if (!csvText.startsWith('host,agent,user,owner') || csvText.trim().split('\n').length !== 7 || csvText.includes(SECRET)) fail('csv:\n' + csvText);
const [json] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Export JSON' }).click()]);
const exp = JSON.parse(readFileSync(await json.path(), 'utf8'));
if (exp.schema !== 'rewrap.agentwatch.export/v1' || exp.agents.length !== 6) fail('export: ' + JSON.stringify(exp).slice(0, 300));

step('Tickets: one per owner');
// Tickets: one per owner in the fake Jira.
await page.getByRole('button', { name: 'File tickets' }).click();
await page.locator('#toast', { hasText: 'Tickets:' }).waitFor();
// The fake Jira's board page lists the issues it holds.
const board = await until('jira issues', async () => {
  const t = await (await fetch(jira + '/board')).text();
  return t.includes('for platform@example.com') && t.includes('for unowned') ? t : null;
});
const issues = board.match(/AI agents: \d+ policy violation/g) || [];
if (board.includes(SECRET)) fail('a secret value in a ticket');
await page.locator('#toast').waitFor({ state: 'hidden' });

step('The central policy');
// The central policy: allow bypass; the critical violations go.
const pol = await page.locator('#awpolicy').inputValue();
await page.fill('#awpolicy', JSON.stringify({ ...JSON.parse(pol), name: 'engineering', bypass: 'allow' }, null, 2));
await page.getByRole('button', { name: 'Save policy' }).click();
await page.locator('#toast', { hasText: 'Policy saved' }).waitFor();
await page.getByText('engineering', { exact: true }).first().waitFor();
// The agents table (the second table: the first is by owner) no longer shows
// it; the Recent alerts list keeps the alerts already sent, as it should.
if ((await page.locator('table').nth(1).innerText()).includes('acts without asking and without a sandbox')) fail('bypass still a violation after allowing it');
if (!(await page.getByRole('heading', { name: 'Recent alerts' }).count())) fail('no Recent alerts section');

step('Alert channels');
// A save that is refused, or never sent, must say so where it stays on
// screen (a user once saw nothing and believed the webhook was saved).
const result = page.locator('#aw-alerts-result');
const errorsBefore = errors.length; // this step causes a 409 and a 400 on purpose
await page.getByRole('button', { name: 'Send test alert' }).click();
await result.filter({ hasText: 'No channel saved yet' }).waitFor({ timeout: 5000 }).catch(() => fail('test alert with no channel did not say so'));
await page.fill('#aw-webhook', `127.0.0.1:${jiraPort}/hooks/e2e`); // no scheme
await page.getByRole('button', { name: 'Save channels' }).click();
await result.filter({ hasText: 'Not saved' }).waitFor({ timeout: 5000 }).catch(() => fail('an address without a scheme was not refused on the page'));
if ((await api('GET', '/api/v1/ee/agentwatch/alerts')).webhook) fail('an address without a scheme was saved');
await page.fill('#aw-webhook', 'http://203.0.113.9/hook'); // plain http to the internet: the server refuses it
await page.getByRole('button', { name: 'Save channels' }).click();
await result.filter({ hasText: 'Not saved' }).waitFor({ timeout: 5000 }).catch(() => fail('the server refusing an address was not shown'));
await page.fill('#aw-webhook', `http://127.0.0.1:${jiraPort}/hooks/e2e`);
await page.getByRole('button', { name: 'Save channels' }).click();
await result.filter({ hasText: 'Saved: sending to webhook' }).waitFor({ timeout: 5000 }).catch(() => fail('a good address was not reported saved'));
if (!(await api('GET', '/api/v1/ee/agentwatch/alerts')).webhook) fail('the page said saved but the server has no webhook');
await page.locator('#aw-channels', { hasText: 'Sending to: webhook' }).waitFor({ timeout: 5000 }).catch(() => fail('the channel line was not updated'));
await page.getByRole('button', { name: 'Send test alert' }).click();
await result.filter({ hasText: 'Test alert sent' }).waitFor({ timeout: 10000 }).catch(() => fail('test alert not reported sent'));
const hooks = await (await fetch(`${jira}/hooks/e2e`)).json();
if (!hooks.some(x => x.alert && x.alert.rule === 'test')) fail('the test alert did not reach the webhook');
if ((await page.locator('body').innerText()).includes(`/hooks/e2e`)) fail('the webhook address is shown on the page after saving');
errors.splice(errorsBefore, errors.length - errorsBefore, ...errors.slice(errorsBefore).filter(e => !/status of (400|409)/.test(e)));

await browser.close();
if (errors.length) fail('console errors:\n' + errors.join('\n'));
console.log(`ok: 6 agents on 3 machines, owners from the plan, ${issues.length} tickets, policy applied, alert channels saved and tested, no secret shown`);
cleanup();
process.exit(0);
