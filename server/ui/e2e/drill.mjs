// SPDX-License-Identifier: FSL-1.1-ALv2
//
// End-to-end test of the Agility drill page, in a real browser against a
// real server: a small company with three applications, a supplier and a
// certificate authority. Checks the tiles, the critical path, the systems
// and work tables, saving runs (the trend chart appears), a scenario with a
// parameter, the board report, and fails on console errors. With
// SCREENSHOTS set it captures the page.
//
//   node server/ui/e2e/drill.mjs <bin-dir>
import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const { chromium } = createRequire(import.meta.url)('playwright');
const bin = process.argv[2];
if (!bin) { console.error('usage: drill.mjs <bin-dir>'); process.exit(2); }
const work = mkdtempSync(join(tmpdir(), 'rewrap-drill-'));
const port = 22000 + Math.floor(Math.random() * 1000);
const url = `http://127.0.0.1:${port}`;
const admin = 'drill-e2e-admin-token';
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
await api('PUT', '/api/v1/setup', { org_name: 'Example Corp', completed: true });
await api('PUT', '/api/v1/ee/plan/config', {
  organization: 'Example Corp',
  systems: [
    { id: 'payments', name: 'Payments', owner: 'payments@example.com', classification: 'restricted', patterns: ['/srv/payments/', 'host:pay.example.com'], target_date: '2027-03-31', hva: 'yes' },
    { id: 'identity', name: 'Identity', owner: 'iam@example.com', classification: 'confidential', patterns: ['/srv/pki/'] },
    { id: 'archive', name: 'Archive', owner: 'records@example.com', classification: 'restricted', secrecy_years: 25, patterns: ['/srv/archive/'] },
  ],
  vendors: [{ id: 'acme', name: 'Acme Gateways', status: 'planned', due_date: '2027-09-30', patterns: ['/srv/payments/gateway/'] }],
});
const f = (location, format, algos, extra = {}) => ({ location, format, risk: 'critical', quantum_vulnerable: true, algorithms: algos.map(name => ({ name, kind: /DSA|ECDSA|SIG/.test(name) ? 'signature' : 'asymmetric', quantum_vulnerable: true })), ...extra });
const findings = [
  f('/srv/payments/app/libssl.so.1.1', 'Cryptographic library', ['RSA', 'ECDH'], { detail: 'OpenSSL 1.1.1w' }),
  f('tls://pay.example.com:443', 'TLS endpoint', ['X25519']),
  f('/srv/payments/gateway/fw.bin', 'Private key', ['RSA-2048']),
  f('/srv/pki/root.pem', 'X.509 certificate', ['RSA-4096'], { labels: { subject: 'CN=Example Root', issuer: 'CN=Example Root' } }),
  f('/srv/pki/www.pem', 'X.509 certificate', ['ECDSA-P256'], { labels: { subject: 'CN=www', issuer: 'CN=Example Root' } }),
  f('/srv/pki/api.pem', 'X.509 certificate', ['ECDSA-P256'], { labels: { subject: 'CN=api', issuer: 'CN=Example Root' } }),
  ...Array.from({ length: 12 }, (_, i) => f(`/srv/archive/2019/box${i}.tar.gpg`, 'OpenPGP message', ['RSA-3072'], { migrate: 'decrypt-reencrypt' })),
];
await api('POST', '/api/v1/scans/import', { source: '/srv', findings });

// A test Jira for the drill's tickets.
const jiraPort = port + 1000;
procs.push(spawn(join(bin, 'faketracker'), ['-addr', `127.0.0.1:${jiraPort}`, '-kind', 'jira', '-token', 'drill-jira', '-project', 'SEC'], { stdio: 'ignore' }));
for (let i = 0; ; i++) { try { if ((await fetch(`http://127.0.0.1:${jiraPort}/board`)).ok) break; } catch (_) {} if (i > 100) fail('test Jira'); await new Promise(r => setTimeout(r, 100)); }
await api('PUT', '/api/v1/ee/tickets/settings', { tracker: 'jira', url: `http://127.0.0.1:${jiraPort}`, project: 'SEC', email: 'bot@example.com', token: 'drill-jira' });

const browser = await chromium.launch();
const shots = process.env.SCREENSHOTS;
const page = await browser.newPage({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: shots ? 2 : 1 });
const errors = [];
page.on('console', m => { if (m.type() === 'error' && !/status of 401/.test(m.text())) errors.push(m.text()); });
page.on('pageerror', e => errors.push(e.message));
await page.goto(url);
await page.fill('#token', admin);
await page.click('text=Sign in with token');
await page.getByRole('heading', { name: 'Overview' }).waitFor();
await page.click('nav >> text=Agility drill');
await page.getByRole('heading', { name: 'Crypto-agility drill' }).waitFor();
await page.getByText(/agility score: affected usage/).waitFor();
const body = await page.locator('main').innerText();
for (const want of ['Critical path: Payments', 'Payments', 'Identity', 'Archive', 'Reissue certificate authorities', 'Wait for the vendor (acme)', 'Re-encrypt stored data', 'late']) {
  if (!body.includes(want)) fail(`drill page lacks "${want}"`);
}

// Two saved runs make the trend chart.
for (let i = 0; i < 2; i++) {
  await page.click('text=Save this run');
  await page.getByText('Drill saved').waitFor();
  await page.waitForTimeout(400);
}
await page.getByText('Agility score over time').waitFor();
if (shots) { await page.locator('#toast').waitFor({ state: 'hidden' }); await page.screenshot({ path: join(shots, 'drill.png'), fullPage: true }); }

// Drill tickets: a preview, then one ticket per application in the test Jira.
await page.click('text=Preview tickets');
await page.getByText(/^Preview: 3 changes/).waitFor();
page.once('dialog', d => d.accept());
await page.click('text=Open tickets');
await page.getByText(/^Done: 3 changes/).waitFor();
const board = await (await fetch(`http://127.0.0.1:${jiraPort}/board`)).text();
for (const app of ['Payments', 'Identity', 'Archive']) if (!board.includes(`Crypto-agility drill (quantum): ${app}`)) fail('no drill ticket for ' + app);

// A scenario with a parameter.
await page.selectOption('#scenario', 'library-flaw');
await page.getByText(/This scenario needs library/).waitFor();
await page.fill('#p-library', 'openssl');
await page.press('#p-library', 'Enter');
await page.locator('#p-library').dispatchEvent('change');
await page.getByText('Upgrade a library').first().waitFor();

// The board report opens as a page of its own.
const report = await api('GET', '/api/v1/ee/drill?scenario=quantum&format=html');
if (!report.includes('Crypto-agility drill') || !report.includes('Example Corp')) fail('board report');
const runs = await api('GET', '/api/v1/ee/drill/runs?scenario=quantum');
if (runs.length !== 2) fail('saved runs: ' + runs.length);

await browser.close();
if (errors.length) fail('console errors: ' + errors.join('; '));
console.log('drill page: ok (score ' + runs[1].score + ', ' + runs[1].affected + ' affected)');
cleanup();
