// SPDX-License-Identifier: FSL-1.1-ALv2
//
// End-to-end test of the first-run setup guide, in a real browser against a
// real server and agent:
//   sign in → guide opens → name the organization → add a folder → create an
//   agent token → enroll and start the agent with the token the page shows →
//   page sees it connect → run the first scan → results → finish.
// Fails on any console error. Prints how long the guided flow took.
//
//   node server/ui/e2e/wizard.mjs <bin-dir>    (bin-dir holds rewrap, rewrap-server, rewrap-agent)
import { createRequire } from 'node:module';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const { chromium } = createRequire(import.meta.url)('playwright');

const bin = process.argv[2];
if (!bin) { console.error('usage: wizard.mjs <bin-dir>'); process.exit(2); }
const work = mkdtempSync(join(tmpdir(), 'rewrap-wizard-'));
const port = 18000 + Math.floor(Math.random() * 1000);
const url = `http://127.0.0.1:${port}`;
const admin = 'wizard-e2e-admin-token';
const procs = [];
const run = (cmd, args, opts = {}) => { const p = spawn(join(bin, cmd), args, { stdio: ['pipe', 'inherit', 'inherit'], ...opts }); procs.push(p); return p; };
const cleanup = () => procs.forEach(p => { try { p.kill(); } catch (_) {} });
process.on('exit', cleanup);

const fail = msg => { console.error('FAIL: ' + msg); cleanup(); process.exit(1); };

run('rewrap-server', ['--addr', `127.0.0.1:${port}`, '--db', join(work, 'server.db')], { env: { ...process.env, REWRAP_ADMIN_TOKEN: admin } });
for (let i = 0; ; i++) {
  try { if ((await fetch(url + '/healthz')).ok) break; } catch (_) {}
  if (i > 100) fail('server did not start');
  await new Promise(r => setTimeout(r, 100));
}
execFileSync(join(bin, 'rewrap'), ['demo', join(work, 'demo')], { stdio: 'ignore' });
const folder = join(work, 'demo', 'data');

const browser = await chromium.launch();
const shots = process.env.SCREENSHOTS; // optional: a folder for screenshots of each step
const page = await browser.newPage(shots ? { viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2 } : {});
const shot = async name => { if (shots) await page.screenshot({ path: join(shots, name + '.png'), fullPage: true }); };
const errors = [];
// The sign-in page probes /api/v1/me before a token is entered: that 401 is expected.
page.on('console', m => { if (m.type() === 'error' && !/status of 401/.test(m.text())) errors.push(m.text()); });
page.on('pageerror', e => errors.push(e.message));
const t0 = Date.now();

await page.goto(url);
// Pasted as it appears in .env, quotes included: the sign-in accepts it.
await page.fill('#token', `"${admin}"`);
await page.click('text=Sign in with token');
await page.waitForURL(/#\/setup$/, { timeout: 10000 }).catch(() => fail('the setup guide did not open for a new installation'));

// 1. Name
await shot('1-name');
await page.getByLabel('Organization name').fill('Acme Security');
await page.getByRole('button', { name: 'Continue' }).click();

// 2. What to scan: a bad value is refused, then a folder.
await page.getByLabel('Folder 1').fill('relative/path');
await page.getByRole('button', { name: 'Continue' }).click();
await page.getByText("doesn't look like an absolute path").waitFor();
await page.getByLabel('Folder 1').fill(folder);
await shot('2-sources');
await page.getByRole('button', { name: 'Continue' }).click();

// 3. Connect an agent
await page.getByLabel('Name for the new agent').fill('e2e-agent');
await page.getByRole('button', { name: 'Create agent token' }).click();
await page.getByText('Token for e2e-agent').waitFor();
const blocks = await page.locator('.copy pre').allTextContents();
const token = blocks[blocks.length - 1].trim();
const enroll = blocks.find(b => b.includes('rewrap-agent enroll'));
if (!/^rwa_/.test(token)) fail('no agent token shown: ' + token);
await shot('3-agent');
if (!enroll.includes(`--server ${url}`) || !enroll.includes(`--source ${folder}`)) fail('enroll command lacks the server or source: ' + enroll);
for (const tab of ['RHEL / Rocky / Fedora', 'macOS', 'Windows', 'Debian / Ubuntu']) {
  await page.getByRole('tab', { name: tab }).click();
  if (!(await page.locator('.copy pre').allTextContents()).some(b => b.includes('enroll'))) fail('no enroll command on the ' + tab + ' tab');
}
// Do what the page says: enroll (token on standard input) and start the agent.
const cfg = join(work, 'agent.json');
const en = run('rewrap-agent', ['enroll', '--config', cfg, '--server', url, '--source', folder]);
en.stdin.end(token + '\n');
await new Promise((res, rej) => en.on('exit', c => c === 0 ? res() : rej(new Error('enroll exited ' + c)))).catch(e => fail(e.message));
writeFileSync(join(work, 'started'), '');
run('rewrap-agent', ['--config', cfg]);
await page.getByText(/e2e-agent( on .+)? is connected/).waitFor({ timeout: 30000 }).catch(() => fail('the page never saw the agent connect'));
await shot('3-agent-connected');
await page.getByRole('button', { name: 'Continue' }).click();

// 4. First scan
await page.getByRole('button', { name: 'Run the first scan' }).click();
await page.getByRole('heading', { name: 'Your first results' }).waitFor({ timeout: 60000 }).catch(() => fail('the first scan did not finish'));
const score = Number((await page.locator('#first-score .v').textContent()).trim());
if (!(score >= 0 && score < 100)) fail('unexpected score for the demo data: ' + score);
await page.getByRole('heading', { name: 'Fix these first' }).waitFor();
await shot('4-results');
const seconds = ((Date.now() - t0) / 1000).toFixed(1);
await page.getByRole('button', { name: 'Finish: go to the dashboard' }).click();
await page.waitForURL(/#\/$/);
await page.getByRole('heading', { name: 'Overview' }).waitFor();
if (await page.locator('.side a[data-route="setup"]').isVisible()) fail('"Get started" still shown after finishing');

const st = await (await fetch(url + '/api/v1/setup', { headers: { Authorization: 'Bearer ' + admin } })).json();
if (!st.completed || st.org_name !== 'Acme Security' || st.scans < 1) fail('server state after the guide: ' + JSON.stringify(st));

// Signing in again does not reopen the guide.
await page.goto(url + '/');
await page.reload();
await page.getByRole('heading', { name: 'Overview' }).waitFor();
if (page.url().includes('#/setup')) fail('the guide reopened after it was finished');

// The Agents page shows enroll commands for each platform, for this
// server's own address (not a placeholder), and nothing like "null".
await page.goto(url + '/#/agents');
await page.getByLabel('New agent name').fill('second-agent');
await page.getByRole('button', { name: 'Register agent' }).click();
const reg = page.locator('.card', { hasText: 'Copy the token now' });
await reg.waitFor();
for (const tab of ['Debian / Ubuntu', 'macOS', 'Windows']) {
  await reg.getByRole('tab', { name: tab }).click();
  const text = await reg.innerText();
  if (!text.includes('enroll') || !text.includes(url)) fail(`Agents page, ${tab}: no enroll command for ${url}`);
  if (/rewrap\.example\.com|\bnull\b|undefined/.test(text)) fail(`Agents page, ${tab}: placeholder or null shown`);
}
if (!(await reg.innerText()).includes('Set-Service RewrapAgent')) fail('Agents page: Windows steps missing');

if (errors.length) fail('console errors: ' + errors.join(' | '));
await browser.close();
console.log(`setup guide OK: sign-in to first results in ${seconds} s (score ${score})`);
cleanup();
