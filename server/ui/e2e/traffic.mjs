// SPDX-License-Identifier: FSL-1.1-ALv2
//
// End-to-end test of the Traffic page in a real browser: three days of
// Zeek ssl.log written here (an office network on post-quantum key
// exchange, a branch whose post-quantum handshakes fail behind a
// middlebox, a legacy service), read by the real `rewrap traffic`, imported
// into a real server. Checks the share, the suspect path with its pqcheck
// command, the services and the client networks, and fails on console
// errors. Three applications in the plan give the By application table and
// the board report's traffic section. With SCREENSHOTS set it captures the
// page (used in the README).
//
//   node server/ui/e2e/traffic.mjs <bin-dir>
import { createRequire } from 'node:module';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const { chromium } = createRequire(import.meta.url)('playwright');
const bin = process.argv[2];
if (!bin) { console.error('usage: traffic.mjs <bin-dir>'); process.exit(2); }
const work = mkdtempSync(join(tmpdir(), 'rewrap-traffic-'));
const port = 24000 + Math.floor(Math.random() * 1000);
const url = `http://127.0.0.1:${port}`;
const admin = 'traffic-e2e-admin-token';
const procs = [];
const cleanup = () => procs.forEach(p => { try { p.kill(); } catch (_) {} });
process.on('exit', cleanup);
const fail = msg => { console.error('FAIL: ' + msg); cleanup(); process.exit(1); };
const api = async (method, path, body) => {
  const r = await fetch(url + path, { method, headers: { Authorization: 'Bearer ' + admin, 'Content-Type': 'application/json' }, body: typeof body === 'string' ? body : body && JSON.stringify(body) });
  if (!r.ok) fail(`${method} ${path}: ${r.status} ${await r.text()}`);
  return r.json();
};

// Three days of connections, as a Zeek sensor would log them.
const rows = ['#separator \\x09', '#path\tssl', '#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tversion\tcipher\tcurve\tserver_name\testablished\tresumed'];
const start = Date.UTC(2026, 11, 28) / 1000;
for (let day = 0; day < 3; day++) {
  let t = start + day * 86400 + 8 * 3600;
  const add = (client, sni, curve, est = 'T', res = 'F') => rows.push([t += 37, client, '192.0.2.10', 443, 'TLSv13', 'TLS_AES_128_GCM_SHA256', est === 'T' ? curve : '-', sni, est, res].join('\t'));
  for (let i = 0; i < 40; i++) add(`10.10.0.${i % 50 + 1}`, 'portal.example.com', 'X25519MLKEM768');
  for (let i = 0; i < 30; i++) add(`10.10.0.${i % 50 + 1}`, 'api.example.com', i % [2, 3, 10][day] === 0 ? 'x25519' : 'X25519MLKEM768');
  for (let i = 0; i < 12; i++) { add(`10.20.4.${i % 9 + 1}`, 'portal.example.com', '-', 'F'); add(`10.20.4.${i % 9 + 1}`, 'portal.example.com', 'x25519'); }
  for (let i = 0; i < 25; i++) add(`172.16.8.${i % 20 + 1}`, 'legacy.example.com', 'secp256r1');
}
mkdirSync(join(work, 'zeek'));
writeFileSync(join(work, 'zeek', 'ssl.log'), rows.join('\n') + '\n');
const report = join(work, 'traffic.json');
execFileSync(join(bin, 'rewrap'), ['traffic', '--format', 'json', '-o', report, join(work, 'zeek')], { stdio: 'ignore' });
const res = JSON.parse(readFileSync(report, 'utf8'));
if (!res.traffic_coverage) fail('rewrap traffic wrote no traffic_coverage');
res.source = '/var/log/zeek';

procs.push(spawn(join(bin, 'rewrap-server'), ['--addr', `127.0.0.1:${port}`, '--db', join(work, 'server.db')], { stdio: 'ignore', env: { ...process.env, REWRAP_ADMIN_TOKEN: admin } }));
for (let i = 0; ; i++) { try { if ((await fetch(url + '/healthz')).ok) break; } catch (_) {} if (i > 100) fail('server'); await new Promise(r => setTimeout(r, 100)); }
await api('PUT', '/api/v1/setup', { org_name: 'Example Corp', completed: true });
await api('PUT', '/api/v1/ee/plan/config', { organization: 'Example Corp', traffic_min_share: 70, systems: [
  { id: 'portal', name: 'Customer portal', owner: 'web@example.com', patterns: ['tls://portal.example.com'] },
  { id: 'api', name: 'Public API', owner: 'api@example.com', patterns: ['tls://api.example.com'] },
  { id: 'billing', name: 'Legacy billing', owner: 'finance-it@example.com', patterns: ['tls://legacy.example.com'] },
] });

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

// Before any log is read the page says how to add one.
await page.click('nav >> text=Traffic');
await page.getByText('No traffic logs read yet.').waitFor();

await api('POST', '/api/v1/scans/import', res);
await page.reload();
await page.getByRole('heading', { name: 'Traffic' }).waitFor();
const tr = await api('GET', '/api/v1/traffic');
const tot = tr.coverage.total;
const share = Math.round(1000 * tot.post_quantum / (tot.post_quantum + tot.classical)) / 10 + '%';
const main = page.locator('main');
await main.getByText(share, { exact: true }).waitFor().catch(() => fail('share ' + share + ' not shown'));
await main.getByText(`of connections used a post-quantum key exchange (${tot.post_quantum} of ${tot.post_quantum + tot.classical}`).waitFor();
await main.getByText('Post-quantum share by day').waitFor();
const body = await main.innerText();
for (const want of ['Paths that may drop the post-quantum handshake', '10.20.4.0/24', 'rewrap pqcheck tls://portal.example.com:443', 'tls://legacy.example.com:443', '172.16.8.0/24']) {
  if (!body.includes(want)) fail(`traffic page lacks "${want}"`);
}
// By application: lowest share first, the portal with its path to check.
await main.getByRole('heading', { name: 'By application' }).waitFor();
const firstApp = await main.locator('h2:has-text("By application") ~ div tbody tr').first().innerText();
if (!firstApp.includes('Legacy billing') || !firstApp.startsWith('0%')) fail('applications not worst first: ' + firstApp);
const portalCells = await main.locator('h2:has-text("By application") ~ div tbody tr', { hasText: 'Customer portal' }).locator('td').allInnerTexts();
if (portalCells.at(-1).trim() !== '1') fail('portal row lacks its path to check: ' + portalCells.join(' | '));
// Target 70%: Legacy billing (0%) and Public API (68.9%) are below it.
const appsJSON = await api('GET', '/api/v1/ee/traffic/applications');
if (appsJSON.below_target !== 2) fail('applications below target: ' + appsJSON.below_target);
await main.getByText('below 70%').first().waitFor();
await main.getByText('70% met').waitFor();
const board = await (await fetch(url + '/api/v1/ee/plan?format=html', { headers: { Authorization: 'Bearer ' + admin } })).text();
if (!board.includes('Real traffic') || !board.includes('Customer portal')) fail('board report lacks the traffic section');
const firstService = await main.locator('h2:has-text("Services") ~ div tbody tr').first().innerText();
if (!firstService.includes('legacy.example.com') || !firstService.startsWith('0%')) fail('services not worst first: ' + firstService);
if (shots) await page.screenshot({ path: join(shots, 'traffic.png'), fullPage: true });

await browser.close();
if (errors.length) fail('console errors: ' + errors.join('; '));
console.log(`traffic page: ok (${share} post-quantum, ${tr.coverage.suspect_paths.length} suspect path)`);
cleanup();
